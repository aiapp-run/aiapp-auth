import { readBoundedJsonResponse } from './boundary.ts';

export const AIAPP_AUTH_SERVICE_KEY = 'aiappAuth' as const;
export const name = '@aiapp-run/dsh-auth';
export const inject = ['tools'] as const;

export type AiappAuthMode = 'auto' | 'sso' | 'oauth-pkce';

export interface AiappAuthPluginConfig {
  readonly authOrigin?: unknown;
  readonly clientId?: unknown;
  readonly redirectUri?: unknown;
  readonly mode?: unknown;
}

export interface AiappAuthPkceStartInput {
  readonly scopes: readonly string[];
  readonly redirectUri?: string;
}

export interface AiappAuthPkceCompleteInput {
  readonly code: string;
  readonly state: string;
}

export interface AiappServiceAuthRequest {
  readonly serviceAlias: string;
  readonly scopes: readonly string[];
}

export type AiappServiceAuthResult =
  | { readonly mode: 'sso'; readonly scopes: readonly string[] }
  | { readonly mode: 'bearer'; readonly token: string; readonly scopes: readonly string[] };

export interface AiappAuthStatusSnapshot {
  readonly mode: 'sso' | 'oauth-pkce';
  readonly authenticated: boolean;
  readonly authOrigin: string;
  readonly grantedScopes: readonly string[];
}

export interface AiappAuthService {
  getStatus(): AiappAuthStatusSnapshot;
  beginPkceLogin(input: AiappAuthPkceStartInput): Promise<{ readonly authorizeUrl: string; readonly state: string }>;
  completePkceLogin(input: AiappAuthPkceCompleteInput): Promise<AiappAuthStatusSnapshot>;
  getServiceAuth(request: AiappServiceAuthRequest): Promise<AiappServiceAuthResult>;
  logout(): Promise<void>;
}

export interface AiappAuthHostContext {
  readonly tools?: {
    register(tool: {
      readonly name: string;
      readonly description: string;
      readonly parameters: Readonly<Record<string, unknown>>;
      readonly output: {
        readonly schema: Readonly<Record<string, unknown>>;
        render(args: unknown, value: unknown): readonly { readonly type: 'text'; readonly text: string }[];
      };
      readonly execute: (input: unknown) => Promise<unknown>;
    }): () => void;
  };
  readonly provide?: (name: string, service: unknown) => unknown;
  readonly set?: (name: string, service: unknown) => unknown;
}

export interface CreateAiappAuthServiceOptions {
  readonly authOrigin: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly mode?: 'sso' | 'oauth-pkce';
  readonly fetchImpl?: typeof fetch;
  readonly nowMs?: () => number;
}

export class AiappAuthError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'AiappAuthError';
    this.code = code;
  }
}

const CLIENT_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const SERVICE_ALIAS_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SCOPE_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/i;
const TOKEN_CACHE_SKEW_MS = 30_000;
const OAUTH_FETCH_TIMEOUT_MS = 10_000;
const PKCE_STATE_TTL_MS = 10 * 60_000;
const MAX_PENDING_PKCE = 32;
const MAX_SCOPED_TOKEN_CACHE = 64;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function buildTimeoutSignal(timeoutMs: number): AbortSignal | undefined {
  return typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
    ? AbortSignal.timeout(timeoutMs)
    : undefined;
}

function isDisallowedRedirectResponse(res: Response): boolean {
  return String(res.type) === 'opaqueredirect' || (res.status >= 300 && res.status < 400);
}

function cancelResponseBody(res: Response): void {
  void res.body?.cancel().catch(() => {});
}

function isValidOpaqueToken(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 8192 && !/[\s\x00-\x1f\x7f]/.test(value);
}

function normalizeHttpOrigin(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'authOrigin must be a string');
  }
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'authOrigin must be a valid http(s) URL');
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.origin !== trimmed
  ) {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'authOrigin must be a canonical http(s) origin');
  }
  return parsed.origin;
}

function normalizeRedirectUri(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'redirectUri must be a string');
  }
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'redirectUri must be a valid URL');
  }
  const isLoopbackHttp =
    parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
  if (
    parsed.username !== '' ||
    parsed.password !== '' ||
    trimmed.includes('#') ||
    (parsed.protocol !== 'https:' && !isLoopbackHttp)
  ) {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'redirectUri must be https or loopback http');
  }
  return parsed.toString();
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

async function deriveS256Challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return toBase64Url(new Uint8Array(digest));
}

function normalizeScopes(scopes: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const scope of scopes) {
    if (typeof scope !== 'string' || !SCOPE_RE.test(scope)) {
      throw new AiappAuthError('aiapp_auth_invalid_scope', `Invalid scope: ${String(scope)}`);
    }
    unique.add(scope);
  }
  return [...unique].sort();
}

export function createAiappAuthService(options: CreateAiappAuthServiceOptions): AiappAuthService {
  const authOrigin = normalizeHttpOrigin(options.authOrigin);
  if (!CLIENT_ID_RE.test(options.clientId)) {
    throw new AiappAuthError('aiapp_auth_invalid_config', 'clientId is invalid');
  }
  const clientId = options.clientId;
  const defaultRedirectUri = normalizeRedirectUri(options.redirectUri);
  const mode: 'sso' | 'oauth-pkce' = options.mode ?? 'oauth-pkce';
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const nowMs = options.nowMs ?? (() => Date.now());

  const pendingPkce = new Map<string, { readonly codeVerifier: string; readonly redirectUri: string; readonly expiresAtMs: number }>();
  const scopedTokenCache = new Map<string, { readonly token: string; readonly expiresAtMs: number }>();

  let masterAccessToken: string | null = null;
  let masterRefreshToken: string | null = null;
  let grantedScopes: string[] = [];
  let masterExpiresAtMs = 0;

  return {
    getStatus(): AiappAuthStatusSnapshot {
      if (mode === 'sso') {
        return { mode: 'sso', authenticated: true, authOrigin, grantedScopes: [] };
      }
      return {
        mode: 'oauth-pkce',
        authenticated: masterAccessToken !== null && masterExpiresAtMs > nowMs(),
        authOrigin,
        grantedScopes: [...grantedScopes],
      };
    },

    async beginPkceLogin(input: AiappAuthPkceStartInput) {
      const requestedScopes = normalizeScopes(input.scopes);
      if (requestedScopes.length === 0) {
        throw new AiappAuthError('aiapp_auth_invalid_scope', 'At least one scope is required');
      }
      const redirectUri = input.redirectUri !== undefined ? normalizeRedirectUri(input.redirectUri) : defaultRedirectUri;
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
        if (oldestState !== undefined) {
          pendingPkce.delete(oldestState);
        }
      }
      pendingPkce.set(state, { codeVerifier, redirectUri, expiresAtMs: now + PKCE_STATE_TTL_MS });

      const authorizeUrl = new URL(`${authOrigin}/api/oauth/authorize`);
      authorizeUrl.searchParams.set('response_type', 'code');
      authorizeUrl.searchParams.set('client_id', clientId);
      authorizeUrl.searchParams.set('redirect_uri', redirectUri);
      authorizeUrl.searchParams.set('scope', requestedScopes.join(' '));
      authorizeUrl.searchParams.set('code_challenge', codeChallenge);
      authorizeUrl.searchParams.set('code_challenge_method', 'S256');
      authorizeUrl.searchParams.set('state', state);

      return { authorizeUrl: authorizeUrl.toString(), state };
    },

    async completePkceLogin(input: AiappAuthPkceCompleteInput) {
      const pending = pendingPkce.get(input.state);
      pendingPkce.delete(input.state);
      if (pending === undefined || pending.expiresAtMs <= nowMs()) {
        throw new AiappAuthError('aiapp_auth_invalid_state', 'Unknown or expired PKCE state');
      }

      const signal = buildTimeoutSignal(OAUTH_FETCH_TIMEOUT_MS);
      const res = await fetchImpl(`${authOrigin}/api/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        cache: 'no-store',
        redirect: 'manual',
        ...(signal !== undefined ? { signal } : {}),
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: input.code,
          redirect_uri: pending.redirectUri,
          code_verifier: pending.codeVerifier,
        }).toString(),
      });
      if (isDisallowedRedirectResponse(res) || !res.ok) {
        cancelResponseBody(res);
        throw new AiappAuthError('aiapp_auth_token_exchange_failed', `OAuth token exchange failed (${String(res.status)})`);
      }
      const bodyResult = await readBoundedJsonResponse(res);
      const parsed: unknown = bodyResult.ok ? bodyResult.value : null;
      if (!isPlainRecord(parsed) || !isValidOpaqueToken(parsed['access_token'])) {
        throw new AiappAuthError('aiapp_auth_token_exchange_failed', `OAuth token exchange failed (${String(res.status)})`);
      }

      masterAccessToken = parsed['access_token'];
      masterRefreshToken = isValidOpaqueToken(parsed['refresh_token']) ? parsed['refresh_token'] : null;
      const rawScope = typeof parsed['scope'] === 'string' ? parsed['scope'] : '';
      grantedScopes = [...new Set(rawScope.split(/\s+/).filter((s) => s.length > 0))].sort();
      const expiresIn =
        typeof parsed['expires_in'] === 'number' && Number.isSafeInteger(parsed['expires_in']) && parsed['expires_in'] > 0
          ? parsed['expires_in']
          : 3600;
      masterExpiresAtMs = nowMs() + expiresIn * 1000;
      scopedTokenCache.clear();

      return this.getStatus();
    },

    async getServiceAuth(request: AiappServiceAuthRequest): Promise<AiappServiceAuthResult> {
      if (!SERVICE_ALIAS_RE.test(request.serviceAlias)) {
        throw new AiappAuthError('aiapp_auth_invalid_service', 'Invalid serviceAlias');
      }
      const requestedScopes = normalizeScopes(request.scopes);
      if (mode === 'sso') {
        return { mode: 'sso', scopes: requestedScopes };
      }

      if (masterAccessToken === null) {
        throw new AiappAuthError('aiapp_auth_not_authenticated', 'AI App OAuth2 login is required');
      }
      const grantedSet = new Set(grantedScopes);
      const missing = requestedScopes.filter((s) => !grantedSet.has(s));
      if (missing.length > 0) {
        throw new AiappAuthError(
          'aiapp_auth_scope_not_granted',
          `Requested scopes not granted: ${missing.join(', ')}`,
        );
      }

      const cacheKey = `${request.serviceAlias}:${requestedScopes.join(' ')}`;
      const cached = scopedTokenCache.get(cacheKey);
      const now = nowMs();
      if (cached !== undefined && cached.expiresAtMs - TOKEN_CACHE_SKEW_MS > now) {
        return { mode: 'bearer', token: cached.token, scopes: requestedScopes };
      }

      const needsDownscope =
        requestedScopes.length > 0 &&
        (requestedScopes.length !== grantedScopes.length ||
          requestedScopes.some((s, idx) => s !== grantedScopes[idx]));

      if (masterRefreshToken !== null && (needsDownscope || masterExpiresAtMs - TOKEN_CACHE_SKEW_MS <= now)) {
        const signal = buildTimeoutSignal(OAUTH_FETCH_TIMEOUT_MS);
        const res = await fetchImpl(`${authOrigin}/api/oauth/token`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          cache: 'no-store',
          redirect: 'manual',
          ...(signal !== undefined ? { signal } : {}),
          body: new URLSearchParams({
            grant_type: 'refresh_token',
            client_id: clientId,
            refresh_token: masterRefreshToken,
            ...(requestedScopes.length > 0 ? { scope: requestedScopes.join(' ') } : {}),
          }).toString(),
        });
        if (isDisallowedRedirectResponse(res) || !res.ok) {
          cancelResponseBody(res);
          throw new AiappAuthError('aiapp_auth_refresh_failed', `OAuth downscoped token refresh failed (${String(res.status)})`);
        }
        const bodyResult = await readBoundedJsonResponse(res);
        const parsed: unknown = bodyResult.ok ? bodyResult.value : null;
        if (!isPlainRecord(parsed) || !isValidOpaqueToken(parsed['access_token'])) {
          throw new AiappAuthError('aiapp_auth_refresh_failed', `OAuth downscoped token refresh failed (${String(res.status)})`);
        }
        const expiresIn =
          typeof parsed['expires_in'] === 'number' && Number.isSafeInteger(parsed['expires_in']) && parsed['expires_in'] > 0
            ? parsed['expires_in']
            : 3600;
        const token = parsed['access_token'];
        for (const [entryKey, entry] of scopedTokenCache) {
          if (entry.expiresAtMs <= now) {
            scopedTokenCache.delete(entryKey);
          }
        }
        if (scopedTokenCache.size >= MAX_SCOPED_TOKEN_CACHE) {
          const oldestKey = scopedTokenCache.keys().next().value;
          if (oldestKey !== undefined) {
            scopedTokenCache.delete(oldestKey);
          }
        }
        scopedTokenCache.set(cacheKey, { token, expiresAtMs: now + expiresIn * 1000 });
        return { mode: 'bearer', token, scopes: requestedScopes };
      }

      if (masterExpiresAtMs <= now) {
        throw new AiappAuthError('aiapp_auth_token_expired', 'AI App OAuth2 token expired');
      }
      if (needsDownscope) {
        throw new AiappAuthError(
          'aiapp_auth_downscope_unavailable',
          'offline_access refresh_token is required to mint downscoped service tokens',
        );
      }
      return { mode: 'bearer', token: masterAccessToken, scopes: requestedScopes };
    },

    async logout(): Promise<void> {
      const tokensToRevoke = new Set<string>();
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
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          cache: 'no-store',
          redirect: 'manual',
          ...(signal !== undefined ? { signal } : {}),
          body: new URLSearchParams({ token, client_id: clientId }).toString(),
        })
          .then((res) => {
            cancelResponseBody(res);
          })
          .catch(() => {});
      }
    },
  };
}

export function resolveEffectiveAuthMode(
  configuredMode: unknown,
  authOrigin: string,
  currentOrigin?: string,
): 'sso' | 'oauth-pkce' {
  if (configuredMode === 'sso') return 'sso';
  if (configuredMode === 'oauth-pkce') return 'oauth-pkce';
  const runtimeOrigin =
    currentOrigin ??
    (typeof globalThis.location === 'object' &&
    globalThis.location !== null &&
    typeof globalThis.location.origin === 'string'
      ? globalThis.location.origin
      : undefined);
  return runtimeOrigin !== undefined && runtimeOrigin === authOrigin ? 'sso' : 'oauth-pkce';
}

export function apply(ctx: AiappAuthHostContext, config: AiappAuthPluginConfig = {}): () => void {
  const authOrigin =
    typeof config.authOrigin === 'string' && config.authOrigin.length > 0
      ? normalizeHttpOrigin(config.authOrigin)
      : 'https://auth.aiapp.run';
  const clientId =
    typeof config.clientId === 'string' && config.clientId.length > 0
      ? config.clientId
      : 'dsh-auth';
  const redirectUri =
    typeof config.redirectUri === 'string' && config.redirectUri.length > 0
      ? config.redirectUri
      : 'http://127.0.0.1:4321/callback';
  const mode = resolveEffectiveAuthMode(config.mode, authOrigin);

  const service = createAiappAuthService({ authOrigin, clientId, redirectUri, mode });
  if (typeof ctx.provide === 'function') {
    ctx.provide(AIAPP_AUTH_SERVICE_KEY, service);
  } else if (typeof ctx.set === 'function') {
    ctx.set(AIAPP_AUTH_SERVICE_KEY, service);
  }

  const disposeTool = ctx.tools?.register({
    name: '@aiapp-run/dsh-auth:status',
    description: 'Return current AI App authentication status (mode, authOrigin, grantedScopes).',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: { type: 'object' },
      render: (_args: unknown, value: unknown) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    execute: async () => service.getStatus(),
  });

  return () => {
    disposeTool?.();
  };
}
