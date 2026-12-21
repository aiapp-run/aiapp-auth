// src/boundary.ts
var FORBIDDEN_PROTOTYPE_KEYS = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
var DEFAULT_BOUNDED_JSON_MAX_BYTES = 2 * 1024 * 1024;
var sharedTextEncoder = null;
function hasForbiddenPrototypeKeys(value, maxDepth = 16) {
  const boundedMaxDepth = Number.isSafeInteger(maxDepth) && maxDepth >= 0 ? maxDepth : 16;
  const seen = /* @__PURE__ */ new Set();
  const stack = [[value, 0]];
  while (stack.length > 0) {
    const entry = stack.pop();
    if (entry === void 0) continue;
    const [node, depth] = entry;
    if (node === null || typeof node !== "object") continue;
    if (depth > boundedMaxDepth) return true;
    if (seen.has(node)) continue;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        stack.push([node[i], depth + 1]);
      }
      continue;
    }
    for (const key of Object.getOwnPropertyNames(node)) {
      if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) return true;
      stack.push([Reflect.get(node, key), depth + 1]);
    }
  }
  return false;
}
async function readBoundedTextResponse(res, maxBytes = DEFAULT_BOUNDED_JSON_MAX_BYTES) {
  const rawLength = res.headers.get("content-length");
  if (rawLength !== null) {
    const trimmedLength = rawLength.trim();
    if (!/^[0-9]+$/.test(trimmedLength)) {
      if (res.body !== null) {
        await res.body.cancel().catch(() => {
        });
      }
      return { ok: false, error: "too_large" };
    }
    const declared = Number(trimmedLength);
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      if (res.body !== null) {
        await res.body.cancel().catch(() => {
        });
      }
      return { ok: false, error: "too_large" };
    }
  }
  let text;
  if (res.body !== null) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
    let totalBytes = 0;
    const parts = [];
    try {
      for (; ; ) {
        const { done, value } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {
          });
          return { ok: false, error: "too_large" };
        }
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
      text = parts.join("");
    } catch {
      await reader.cancel().catch(() => {
      });
      return { ok: false, error: "invalid_utf8" };
    } finally {
      reader.releaseLock();
    }
  } else {
    text = await res.text();
    if ((sharedTextEncoder ??= new TextEncoder()).encode(text).byteLength > maxBytes) {
      return { ok: false, error: "too_large" };
    }
  }
  return { ok: true, text };
}
function parseJsonWithProtoGuard(raw, maxChars = DEFAULT_BOUNDED_JSON_MAX_BYTES) {
  if (raw.length > maxChars) {
    return { ok: false, error: "too_large" };
  }
  let value;
  try {
    value = JSON.parse(raw);
  } catch {
    return { ok: false, error: "invalid_json" };
  }
  if (hasForbiddenPrototypeKeys(value)) {
    return { ok: false, error: "unsafe_json" };
  }
  return { ok: true, value };
}
async function readBoundedJsonResponse(res, maxBytes = DEFAULT_BOUNDED_JSON_MAX_BYTES) {
  const textResult = await readBoundedTextResponse(res, maxBytes);
  if (!textResult.ok) {
    return { ok: false, error: textResult.error === "too_large" ? "too_large" : "invalid_json" };
  }
  const guarded = parseJsonWithProtoGuard(textResult.text, maxBytes);
  if (!guarded.ok) {
    return { ok: false, error: guarded.error === "too_large" ? "too_large" : "invalid_json" };
  }
  return { ok: true, value: guarded.value };
}

// src/host.ts
var AIAPP_AUTH_SERVICE_KEY = "aiappAuth";
var name = "@aiapp-run/dsh-auth";
var inject = ["tools"];
var AiappAuthError = class extends Error {
  code;
  constructor(code, message) {
    super(message);
    this.name = "AiappAuthError";
    this.code = code;
  }
};
var CLIENT_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
var SERVICE_ALIAS_RE = /^[A-Za-z0-9._-]{1,64}$/;
var SCOPE_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/i;
var TOKEN_CACHE_SKEW_MS = 3e4;
var OAUTH_FETCH_TIMEOUT_MS = 1e4;
var PKCE_STATE_TTL_MS = 10 * 6e4;
var MAX_PENDING_PKCE = 32;
var MAX_SCOPED_TOKEN_CACHE = 64;
function isPlainRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function buildTimeoutSignal(timeoutMs) {
  return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(timeoutMs) : void 0;
}
function isDisallowedRedirectResponse(res) {
  return String(res.type) === "opaqueredirect" || res.status >= 300 && res.status < 400;
}
function cancelResponseBody(res) {
  void res.body?.cancel().catch(() => {
  });
}
function isValidOpaqueToken(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 8192 && !/[\s\x00-\x1f\x7f]/.test(value);
}
function normalizeHttpOrigin(raw) {
  if (typeof raw !== "string") {
    throw new AiappAuthError("aiapp_auth_invalid_config", "authOrigin must be a string");
  }
  const trimmed = raw.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AiappAuthError("aiapp_auth_invalid_config", "authOrigin must be a valid http(s) URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "" || parsed.origin !== trimmed) {
    throw new AiappAuthError("aiapp_auth_invalid_config", "authOrigin must be a canonical http(s) origin");
  }
  return parsed.origin;
}
function normalizeRedirectUri(raw) {
  if (typeof raw !== "string") {
    throw new AiappAuthError("aiapp_auth_invalid_config", "redirectUri must be a string");
  }
  const trimmed = raw.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AiappAuthError("aiapp_auth_invalid_config", "redirectUri must be a valid URL");
  }
  const isLoopbackHttp = parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
  if (parsed.username !== "" || parsed.password !== "" || trimmed.includes("#") || parsed.protocol !== "https:" && !isLoopbackHttp) {
    throw new AiappAuthError("aiapp_auth_invalid_config", "redirectUri must be https or loopback http");
  }
  return parsed.toString();
}
function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}
function randomBase64Url(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}
async function deriveS256Challenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return toBase64Url(new Uint8Array(digest));
}
function normalizeScopes(scopes) {
  const unique = /* @__PURE__ */ new Set();
  for (const scope of scopes) {
    if (typeof scope !== "string" || !SCOPE_RE.test(scope)) {
      throw new AiappAuthError("aiapp_auth_invalid_scope", `Invalid scope: ${String(scope)}`);
    }
    unique.add(scope);
  }
  return [...unique].sort();
}
function createAiappAuthService(options) {
  const authOrigin = normalizeHttpOrigin(options.authOrigin);
  if (!CLIENT_ID_RE.test(options.clientId)) {
    throw new AiappAuthError("aiapp_auth_invalid_config", "clientId is invalid");
  }
  const clientId = options.clientId;
  const defaultRedirectUri = normalizeRedirectUri(options.redirectUri);
  const mode = options.mode ?? "oauth-pkce";
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const nowMs = options.nowMs ?? (() => Date.now());
  const pendingPkce = /* @__PURE__ */ new Map();
  const scopedTokenCache = /* @__PURE__ */ new Map();
  let masterAccessToken = null;
  let masterRefreshToken = null;
  let grantedScopes = [];
  let masterExpiresAtMs = 0;
  return {
    getStatus() {
      if (mode === "sso") {
        return { mode: "sso", authenticated: true, authOrigin, grantedScopes: [] };
      }
      return {
        mode: "oauth-pkce",
        authenticated: masterAccessToken !== null && masterExpiresAtMs > nowMs(),
        authOrigin,
        grantedScopes: [...grantedScopes]
      };
    },
    async beginPkceLogin(input) {
      const requestedScopes = normalizeScopes(input.scopes);
      if (requestedScopes.length === 0) {
        throw new AiappAuthError("aiapp_auth_invalid_scope", "At least one scope is required");
      }
      const redirectUri = input.redirectUri !== void 0 ? normalizeRedirectUri(input.redirectUri) : defaultRedirectUri;
      const codeVerifier = randomBase64Url(32);
      const state = randomBase64Url(24);
      const codeChallenge = await deriveS256Challenge(codeVerifier);
      const now = nowMs();
      for (const [pendingState, entry] of pendingPkce) {
        if (entry.expiresAtMs <= now) {
          pendingPkce.delete(pendingState);
        }
      }
      if (pendingPkce.size >= MAX_PENDING_PKCE) {
        const oldestState = pendingPkce.keys().next().value;
        if (oldestState !== void 0) {
          pendingPkce.delete(oldestState);
        }
      }
      pendingPkce.set(state, { codeVerifier, redirectUri, expiresAtMs: now + PKCE_STATE_TTL_MS });
      const authorizeUrl = new URL(`${authOrigin}/api/oauth/authorize`);
      authorizeUrl.searchParams.set("response_type", "code");
      authorizeUrl.searchParams.set("client_id", clientId);
      authorizeUrl.searchParams.set("redirect_uri", redirectUri);
      authorizeUrl.searchParams.set("scope", requestedScopes.join(" "));
      authorizeUrl.searchParams.set("code_challenge", codeChallenge);
      authorizeUrl.searchParams.set("code_challenge_method", "S256");
      authorizeUrl.searchParams.set("state", state);
      return { authorizeUrl: authorizeUrl.toString(), state };
    },
    async completePkceLogin(input) {
      const pending = pendingPkce.get(input.state);
      pendingPkce.delete(input.state);
      if (pending === void 0 || pending.expiresAtMs <= nowMs()) {
        throw new AiappAuthError("aiapp_auth_invalid_state", "Unknown or expired PKCE state");
      }
      const signal = buildTimeoutSignal(OAUTH_FETCH_TIMEOUT_MS);
      const res = await fetchImpl(`${authOrigin}/api/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        cache: "no-store",
        redirect: "manual",
        ...signal !== void 0 ? { signal } : {},
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: clientId,
          code: input.code,
          redirect_uri: pending.redirectUri,
          code_verifier: pending.codeVerifier
        }).toString()
      });
      if (isDisallowedRedirectResponse(res) || !res.ok) {
        cancelResponseBody(res);
        throw new AiappAuthError("aiapp_auth_token_exchange_failed", `OAuth token exchange failed (${String(res.status)})`);
      }
      const bodyResult = await readBoundedJsonResponse(res);
      const parsed = bodyResult.ok ? bodyResult.value : null;
      if (!isPlainRecord(parsed) || !isValidOpaqueToken(parsed["access_token"])) {
        throw new AiappAuthError("aiapp_auth_token_exchange_failed", `OAuth token exchange failed (${String(res.status)})`);
      }
      masterAccessToken = parsed["access_token"];
      masterRefreshToken = isValidOpaqueToken(parsed["refresh_token"]) ? parsed["refresh_token"] : null;
      const rawScope = typeof parsed["scope"] === "string" ? parsed["scope"] : "";
      grantedScopes = [...new Set(rawScope.split(/\s+/).filter((s) => s.length > 0))].sort();
      const expiresIn = typeof parsed["expires_in"] === "number" && Number.isSafeInteger(parsed["expires_in"]) && parsed["expires_in"] > 0 ? parsed["expires_in"] : 3600;
      masterExpiresAtMs = nowMs() + expiresIn * 1e3;
      scopedTokenCache.clear();
      return this.getStatus();
    },
    async getServiceAuth(request) {
      if (!SERVICE_ALIAS_RE.test(request.serviceAlias)) {
        throw new AiappAuthError("aiapp_auth_invalid_service", "Invalid serviceAlias");
      }
      const requestedScopes = normalizeScopes(request.scopes);
      if (mode === "sso") {
        return { mode: "sso", scopes: requestedScopes };
      }
      if (masterAccessToken === null) {
        throw new AiappAuthError("aiapp_auth_not_authenticated", "AI App OAuth2 login is required");
      }
      const grantedSet = new Set(grantedScopes);
      const missing = requestedScopes.filter((s) => !grantedSet.has(s));
      if (missing.length > 0) {
        throw new AiappAuthError(
          "aiapp_auth_scope_not_granted",
          `Requested scopes not granted: ${missing.join(", ")}`
        );
      }
      const cacheKey = `${request.serviceAlias}:${requestedScopes.join(" ")}`;
      const cached = scopedTokenCache.get(cacheKey);
      const now = nowMs();
      if (cached !== void 0 && cached.expiresAtMs - TOKEN_CACHE_SKEW_MS > now) {
        return { mode: "bearer", token: cached.token, scopes: requestedScopes };
      }
      const needsDownscope = requestedScopes.length > 0 && (requestedScopes.length !== grantedScopes.length || requestedScopes.some((s, idx) => s !== grantedScopes[idx]));
      if (masterRefreshToken !== null && (needsDownscope || masterExpiresAtMs - TOKEN_CACHE_SKEW_MS <= now)) {
        const signal = buildTimeoutSignal(OAUTH_FETCH_TIMEOUT_MS);
        const res = await fetchImpl(`${authOrigin}/api/oauth/token`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          cache: "no-store",
          redirect: "manual",
          ...signal !== void 0 ? { signal } : {},
          body: new URLSearchParams({
            grant_type: "refresh_token",
            client_id: clientId,
            refresh_token: masterRefreshToken,
            ...requestedScopes.length > 0 ? { scope: requestedScopes.join(" ") } : {}
          }).toString()
        });
        if (isDisallowedRedirectResponse(res) || !res.ok) {
          cancelResponseBody(res);
          throw new AiappAuthError("aiapp_auth_refresh_failed", `OAuth downscoped token refresh failed (${String(res.status)})`);
        }
        const bodyResult = await readBoundedJsonResponse(res);
        const parsed = bodyResult.ok ? bodyResult.value : null;
        if (!isPlainRecord(parsed) || !isValidOpaqueToken(parsed["access_token"])) {
          throw new AiappAuthError("aiapp_auth_refresh_failed", `OAuth downscoped token refresh failed (${String(res.status)})`);
        }
        const expiresIn = typeof parsed["expires_in"] === "number" && Number.isSafeInteger(parsed["expires_in"]) && parsed["expires_in"] > 0 ? parsed["expires_in"] : 3600;
        const token = parsed["access_token"];
        for (const [entryKey, entry] of scopedTokenCache) {
          if (entry.expiresAtMs <= now) {
            scopedTokenCache.delete(entryKey);
          }
        }
        if (scopedTokenCache.size >= MAX_SCOPED_TOKEN_CACHE) {
          const oldestKey = scopedTokenCache.keys().next().value;
          if (oldestKey !== void 0) {
            scopedTokenCache.delete(oldestKey);
          }
        }
        scopedTokenCache.set(cacheKey, { token, expiresAtMs: now + expiresIn * 1e3 });
        return { mode: "bearer", token, scopes: requestedScopes };
      }
      if (masterExpiresAtMs <= now) {
        throw new AiappAuthError("aiapp_auth_token_expired", "AI App OAuth2 token expired");
      }
      if (needsDownscope) {
        throw new AiappAuthError(
          "aiapp_auth_downscope_unavailable",
          "offline_access refresh_token is required to mint downscoped service tokens"
        );
      }
      return { mode: "bearer", token: masterAccessToken, scopes: requestedScopes };
    },
    async logout() {
      const tokensToRevoke = /* @__PURE__ */ new Set();
      if (masterRefreshToken !== null) tokensToRevoke.add(masterRefreshToken);
      if (masterAccessToken !== null) tokensToRevoke.add(masterAccessToken);
      for (const entry of scopedTokenCache.values()) {
        tokensToRevoke.add(entry.token);
      }
      masterAccessToken = null;
      masterRefreshToken = null;
      grantedScopes = [];
      masterExpiresAtMs = 0;
      scopedTokenCache.clear();
      pendingPkce.clear();
      for (const token of tokensToRevoke) {
        const signal = buildTimeoutSignal(OAUTH_FETCH_TIMEOUT_MS);
        await fetchImpl(`${authOrigin}/api/oauth/revoke`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          cache: "no-store",
          redirect: "manual",
          ...signal !== void 0 ? { signal } : {},
          body: new URLSearchParams({ token, client_id: clientId }).toString()
        }).then((res) => {
          cancelResponseBody(res);
        }).catch(() => {
        });
      }
    }
  };
}
function resolveEffectiveAuthMode(configuredMode, authOrigin, currentOrigin) {
  if (configuredMode === "sso") return "sso";
  if (configuredMode === "oauth-pkce") return "oauth-pkce";
  const runtimeOrigin = currentOrigin ?? (typeof globalThis.location === "object" && globalThis.location !== null && typeof globalThis.location.origin === "string" ? globalThis.location.origin : void 0);
  return runtimeOrigin !== void 0 && runtimeOrigin === authOrigin ? "sso" : "oauth-pkce";
}
function apply(ctx, config = {}) {
  const authOrigin = typeof config.authOrigin === "string" && config.authOrigin.length > 0 ? normalizeHttpOrigin(config.authOrigin) : "https://auth.aiapp.run";
  const clientId = typeof config.clientId === "string" && config.clientId.length > 0 ? config.clientId : "dsh-auth";
  const redirectUri = typeof config.redirectUri === "string" && config.redirectUri.length > 0 ? config.redirectUri : "http://127.0.0.1:4321/callback";
  const mode = resolveEffectiveAuthMode(config.mode, authOrigin);
  const service = createAiappAuthService({ authOrigin, clientId, redirectUri, mode });
  if (typeof ctx.provide === "function") {
    ctx.provide(AIAPP_AUTH_SERVICE_KEY, service);
  } else if (typeof ctx.set === "function") {
    ctx.set(AIAPP_AUTH_SERVICE_KEY, service);
  }
  const disposeTool = ctx.tools?.register({
    name: "@aiapp-run/dsh-auth:status",
    description: "Return current AI App authentication status (mode, authOrigin, grantedScopes).",
    parameters: { type: "object", properties: {}, additionalProperties: false },
    output: {
      schema: { type: "object" },
      render: (_args, value) => [{ type: "text", text: JSON.stringify(value) }]
    },
    execute: async () => service.getStatus()
  });
  return () => {
    disposeTool?.();
  };
}
export {
  AIAPP_AUTH_SERVICE_KEY,
  AiappAuthError,
  apply,
  createAiappAuthService,
  inject,
  name,
  resolveEffectiveAuthMode
};
