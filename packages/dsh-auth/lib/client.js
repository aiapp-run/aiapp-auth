window.__ModuleLoader__.load({id:"@aiapp-run/dsh-auth",factory:require=>{var module={exports:{}};var exports=module.exports;
"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name2 in all)
    __defProp(target, name2, { get: all[name2], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/client.ts
var client_exports = {};
__export(client_exports, {
  DshSsoSidebarFooterAction: () => DshSsoSidebarFooterAction,
  apply: () => apply,
  buildLoginHref: () => buildLoginHref,
  inject: () => inject,
  name: () => name,
  parseSessionPayload: () => parseSessionPayload,
  sanitizeSameOriginPath: () => sanitizeSameOriginPath
});
module.exports = __toCommonJS(client_exports);
var React = __toESM(require("react"), 1);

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

// src/client.ts
var h = React.createElement;
var name = "@aiapp-run/dsh-auth";
var inject = ["slots"];
var SSO_FOOTER_SLOT_ID = "aiapp-dsh-auth-sso";
var SESSION_FETCH_TIMEOUT_MS = 8e3;
var SESSION_JSON_MAX_BYTES = 64 * 1024;
var UNSAFE_TEXT_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;
function isZhLocale() {
  if (typeof document === "undefined") return false;
  const lang = document.documentElement?.lang ?? "";
  return lang.toLowerCase().startsWith("zh");
}
function sanitizeSameOriginPath(raw, fallback) {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || !trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.startsWith("/\\") || trimmed.includes("\\") || UNSAFE_TEXT_CHARS_RE.test(trimmed)) {
    return fallback;
  }
  return trimmed;
}
function sanitizeSessionText(raw, maxLen) {
  if (typeof raw !== "string" || UNSAFE_TEXT_CHARS_RE.test(raw)) return void 0;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) return void 0;
  return trimmed;
}
function parseSessionPayload(raw) {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return {
      loading: false,
      authenticated: false,
      loginUrl: "/auth/login",
      logoutUrl: "/auth/logout"
    };
  }
  const record = raw;
  if (record["authenticated"] !== true) {
    return {
      loading: false,
      authenticated: false,
      loginUrl: sanitizeSameOriginPath(record["loginUrl"], "/auth/login"),
      logoutUrl: "/auth/logout"
    };
  }
  const rawUser = record["user"];
  const userRecord = typeof rawUser === "object" && rawUser !== null && !Array.isArray(rawUser) ? rawUser : null;
  const userId = userRecord ? sanitizeSessionText(userRecord["id"], 128) : void 0;
  const displayName = userRecord ? sanitizeSessionText(userRecord["displayName"], 128) : void 0;
  return {
    loading: false,
    authenticated: true,
    ...userId !== void 0 ? { userId } : {},
    ...displayName !== void 0 ? { displayName } : {},
    loginUrl: "/auth/login",
    logoutUrl: sanitizeSameOriginPath(record["logoutUrl"], "/auth/logout")
  };
}
function buildLoginHref(loginUrl) {
  const safeLoginUrl = sanitizeSameOriginPath(loginUrl, "/auth/login");
  if (typeof window === "undefined") return safeLoginUrl;
  let returnTo = `${window.location.pathname}${window.location.search}`;
  try {
    const params = new URLSearchParams(window.location.search);
    if (!params.has("panel") && typeof document !== "undefined" && typeof document.querySelector === "function" && document.querySelector("[data-store-panel]") !== null) {
      params.set("panel", "store");
      const suffix = params.toString();
      returnTo = `${window.location.pathname || "/"}${suffix ? `?${suffix}` : ""}`;
    }
  } catch {
  }
  const sep = safeLoginUrl.includes("?") ? "&" : "?";
  const lang = isZhLocale() ? "zh-CN" : "en";
  return `${safeLoginUrl}${sep}return_to=${encodeURIComponent(returnTo || "/")}&lang=${lang}`;
}
function renderLegalLinksRow(zh) {
  const lang = zh ? "zh-CN" : "en";
  const linkStyle = {
    color: "inherit",
    opacity: 0.75,
    textDecoration: "underline",
    fontSize: "11px"
  };
  return h(
    "div",
    {
      "data-testid": "dsh-sso-legal-links",
      style: {
        display: "flex",
        justifyContent: "center",
        gap: "10px",
        flexWrap: "wrap",
        padding: "0 4px"
      }
    },
    h(
      "a",
      {
        href: `/terms?lang=${lang}`,
        target: "_blank",
        rel: "noopener noreferrer",
        style: linkStyle
      },
      zh ? "\u670D\u52A1\u6761\u6B3E" : "Terms"
    ),
    h(
      "a",
      {
        href: `/privacy?lang=${lang}`,
        target: "_blank",
        rel: "noopener noreferrer",
        style: linkStyle
      },
      zh ? "\u9690\u79C1\u653F\u7B56" : "Privacy"
    )
  );
}
function DshSsoSidebarFooterAction() {
  const [session, setSession] = React.useState({
    loading: true,
    authenticated: false,
    loginUrl: "/auth/login",
    logoutUrl: "/auth/logout"
  });
  const [busy, setBusy] = React.useState(false);
  const [signOutError, setSignOutError] = React.useState(null);
  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, SESSION_FETCH_TIMEOUT_MS);
    void fetch("/api/auth/session", {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "manual",
      signal: controller.signal
    }).then(async (res) => {
      if (String(res.type) === "opaqueredirect" || !res.ok) {
        void res.body?.cancel().catch(() => {
        });
        return null;
      }
      const parsed = await readBoundedJsonResponse(res, SESSION_JSON_MAX_BYTES);
      return parsed.ok ? parsed.value : null;
    }).then((data) => {
      if (!mountedRef.current) return;
      setSession(parseSessionPayload(data));
    }).catch(() => {
      if (!mountedRef.current) return;
      setSession({
        loading: false,
        authenticated: false,
        loginUrl: "/auth/login",
        logoutUrl: "/auth/logout"
      });
    }).finally(() => {
      clearTimeout(timer);
    });
    return () => {
      mountedRef.current = false;
      clearTimeout(timer);
      controller.abort();
    };
  }, []);
  const zh = isZhLocale();
  const handleSignIn = () => {
    if (typeof window === "undefined") return;
    window.location.assign(buildLoginHref(session.loginUrl));
  };
  const handleSignOut = () => {
    if (busy) return;
    setBusy(true);
    setSignOutError(null);
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, SESSION_FETCH_TIMEOUT_MS);
    void fetch(sanitizeSameOriginPath(session.logoutUrl, "/auth/logout"), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "manual",
      signal: controller.signal
    }).then((res) => {
      void res.body?.cancel().catch(() => {
      });
      const signedOut = res.ok || String(res.type) === "opaqueredirect" || res.status >= 300 && res.status < 400;
      if (!mountedRef.current) return;
      if (!signedOut) {
        setSignOutError(zh ? "\u9000\u51FA\u767B\u5F55\u5931\u8D25\uFF0C\u8BF7\u91CD\u8BD5" : "Sign-out failed. Please retry.");
        return;
      }
      setSession({
        loading: false,
        authenticated: false,
        loginUrl: "/auth/login",
        logoutUrl: "/auth/logout"
      });
    }).catch(() => {
      if (!mountedRef.current) return;
      setSignOutError(zh ? "\u9000\u51FA\u767B\u5F55\u8D85\u65F6\u6216\u7F51\u7EDC\u5F02\u5E38\uFF0C\u8BF7\u91CD\u8BD5" : "Sign-out failed. Please retry.");
    }).finally(() => {
      clearTimeout(timer);
      if (mountedRef.current) {
        setBusy(false);
      }
    });
  };
  if (session.authenticated) {
    const label = session.displayName ?? session.userId ?? (zh ? "\u5DF2\u767B\u5F55" : "Signed in");
    return h(
      "div",
      {
        style: {
          display: "flex",
          flexDirection: "column",
          gap: "6px",
          width: "100%"
        }
      },
      h(
        "div",
        {
          "data-testid": "dsh-sso-footer",
          style: {
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            width: "100%",
            padding: "6px 8px",
            borderRadius: "8px",
            fontSize: "13px"
          }
        },
        h(
          "span",
          {
            style: {
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
              fontWeight: 500
            },
            title: label
          },
          label
        ),
        h(
          "button",
          {
            type: "button",
            disabled: busy,
            onClick: handleSignOut,
            "data-testid": "dsh-sso-logout-button",
            style: {
              border: "1px solid currentColor",
              background: "transparent",
              color: "inherit",
              borderRadius: "6px",
              padding: "4px 8px",
              fontSize: "12px",
              cursor: busy ? "wait" : "pointer",
              flexShrink: 0
            }
          },
          zh ? "\u9000\u51FA\u767B\u5F55" : "Sign out"
        )
      ),
      signOutError !== null ? h(
        "div",
        {
          role: "alert",
          "data-testid": "dsh-sso-logout-error",
          style: {
            fontSize: "11px",
            color: "#dc2626",
            padding: "0 4px",
            textAlign: "center"
          }
        },
        signOutError
      ) : null,
      renderLegalLinksRow(zh)
    );
  }
  return h(
    "div",
    {
      style: {
        display: "flex",
        flexDirection: "column",
        gap: "6px",
        width: "100%"
      }
    },
    h(
      "button",
      {
        type: "button",
        disabled: session.loading,
        onClick: handleSignIn,
        "data-testid": "dsh-sso-login-button",
        style: {
          width: "100%",
          padding: "8px 12px",
          borderRadius: "8px",
          border: "1px solid currentColor",
          background: "transparent",
          color: "inherit",
          fontSize: "13px",
          fontWeight: 500,
          cursor: "pointer"
        }
      },
      zh ? "SSO \u767B\u5F55" : "Sign in with SSO"
    ),
    renderLegalLinksRow(zh)
  );
}
function apply(ctx) {
  if (!ctx?.slots || typeof ctx.slots.inject !== "function" || typeof ctx.slots.register !== "function") {
    return;
  }
  const registerFooter = () => ctx.slots.inject(
    "sidebar.footer.action",
    () => ctx.slots.register(
      {
        name: "sidebar.footer.action",
        id: SSO_FOOTER_SLOT_ID
      },
      DshSsoSidebarFooterAction
    )
  );
  if (typeof ctx.effect === "function") {
    ctx.effect(registerFooter);
  } else {
    registerFooter();
  }
}

return module.exports}});
