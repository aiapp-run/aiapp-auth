import type { IncomingMessage } from 'node:http';
import {
  buildTimeoutSignal,
  cancelResponseBody,
  extractBearerHeaderToken,
  hasDuplicateAuthCookie,
  isRecord,
  readBoundedJsonResponse,
} from './request-guards.ts';

export interface AiappVerifiedUser {
  id: string;
  scopes: string[];
}

export interface AiappSessionVerifierOptions {
  issuerOrigin: string;
  clientId?: string;
  clientSecret?: string;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
}

export interface AiappSessionRequestLike {
  readonly headers: IncomingMessage['headers'];
}

function cookieHeaderValue(req: AiappSessionRequestLike): string | null {
  const raw: unknown = req.headers['cookie'];
  if (typeof raw === 'string') return raw;
  if (Array.isArray(raw)) {
    const parts = raw.filter((v): v is string => typeof v === 'string');
    return parts.length > 0 ? parts.join('; ') : null;
  }
  return null;
}

function singleHeaderValue(
  req: AiappSessionRequestLike,
  name: string,
): { present: boolean; value: string | null } {
  const raw = req.headers[name.toLowerCase()];
  if (raw === undefined) return { present: false, value: null };
  if (typeof raw === 'string') return { present: true, value: raw };
  if (Array.isArray(raw)) {
    if (raw.length === 0) return { present: false, value: null };
    if (raw.length === 1 && typeof raw[0] === 'string') {
      return { present: true, value: raw[0] };
    }
    return { present: true, value: null };
  }
  return { present: true, value: null };
}

const MAX_BEARER_TOKEN_CHARS = 8_192;
const MAX_COOKIE_HEADER_CHARS = 16_384;
const TOKEN_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const COOKIE_CONTROL_CHAR_RE = /[\u0000-\u0008\u000a-\u001f\u007f]/;

function isValidTokenValue(token: string): boolean {
  return (
    token.length > 0 &&
    token.length <= MAX_BEARER_TOKEN_CHARS &&
    /^\S+$/.test(token) &&
    !TOKEN_CONTROL_CHAR_RE.test(token)
  );
}

function extractBearerToken(req: AiappSessionRequestLike): { present: boolean; token: string | null } {
  const auth = singleHeaderValue(req, 'authorization');
  if (auth.present) {
    if (auth.value === null) return { present: true, token: null };
    const candidate = extractBearerHeaderToken(auth.value);
    return { present: true, token: candidate && isValidTokenValue(candidate) ? candidate : null };
  }
  const sessionHeader = singleHeaderValue(req, 'x-aiapp-session');
  if (sessionHeader.present) {
    if (sessionHeader.value === null || TOKEN_CONTROL_CHAR_RE.test(sessionHeader.value)) {
      return { present: true, token: null };
    }
    const trimmed = sessionHeader.value.trim();
    return { present: true, token: isValidTokenValue(trimmed) ? trimmed : null };
  }
  return { present: false, token: null };
}

function parseScopes(raw: unknown): string[] {
  if (typeof raw !== 'string') return ['app:identity'];
  const scopes = raw
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return scopes.length > 0 ? scopes : ['app:identity'];
}

/**
 * Create a pluggable `verifySession` function compatible with `aiapp-core`'s
 * `DevServerOptions['verifySession']` (ZA01 seam).
 *
 * Verifies AI App SSO credentials in order:
 *   1. Bearer / `x-aiapp-session` OAuth2 token via RFC 7662 `/api/auth/oauth2/introspect`
 *      when `clientId` + `clientSecret` are configured.
 *   2. Session cookie (or Bearer session JWT) via `GET /api/auth/get-session`.
 *
 * Returns `{ id, scopes }` on positive verification, `null` for guest / unverified
 * / revoked credentials, and throws on upstream unavailability so `aiapp-core`
 * logs the outage and fails closed without falling back to synthetic tokens.
 */
export function createAiappSessionVerifier(
  options: AiappSessionVerifierOptions,
): (req: AiappSessionRequestLike) => Promise<AiappVerifiedUser | null> {
  const baseOrigin = options.issuerOrigin.replace(/\/+$/, '');
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const rawTimeout = options.timeoutMs;
  const timeoutMs =
    typeof rawTimeout === 'number' && Number.isSafeInteger(rawTimeout) && rawTimeout > 0
      ? Math.min(rawTimeout, 60_000)
      : 5000;

  return async (req: AiappSessionRequestLike): Promise<AiappVerifiedUser | null> => {
    const authToken = extractBearerToken(req);
    const cookie = cookieHeaderValue(req);
    if (authToken.present && authToken.token === null) return null;
    const bearer = authToken.token;
    if (!bearer && !cookie) return null;
    if (
      cookie &&
      (cookie.length > MAX_COOKIE_HEADER_CHARS ||
        COOKIE_CONTROL_CHAR_RE.test(cookie) ||
        hasDuplicateAuthCookie(cookie))
    ) {
      return null;
    }

    if (bearer && options.clientId && options.clientSecret) {
      const form = new URLSearchParams({
        token: bearer,
        client_id: options.clientId,
        client_secret: options.clientSecret,
      });
      const res = await fetchImpl(`${baseOrigin}/api/auth/oauth2/introspect`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: form.toString(),
        redirect: 'manual',
        signal: buildTimeoutSignal(timeoutMs),
      });
      if (res.status >= 500) {
        await cancelResponseBody(res);
        throw new Error(`Auth introspect unavailable (${res.status})`);
      }
      if (!res.ok) {
        await cancelResponseBody(res);
      } else {
        const parsed = await readBoundedJsonResponse(res, 65_536);
        const data = parsed.ok ? parsed.value : undefined;
        if (isRecord(data)) {
          const active = Reflect.get(data, 'active');
          const sub = Reflect.get(data, 'sub');
          if (active === true && typeof sub === 'string' && sub.length > 0) {
            return {
              id: sub,
              scopes: parseScopes(Reflect.get(data, 'scope')),
            };
          }
        }
      }
    }

    const forwardHeaders: Record<string, string> = { Accept: 'application/json' };
    if (cookie && !authToken.present) forwardHeaders['cookie'] = cookie;
    if (bearer) forwardHeaders['authorization'] = `Bearer ${bearer}`;

    const sessionRes = await fetchImpl(`${baseOrigin}/api/auth/get-session`, {
      method: 'GET',
      headers: forwardHeaders,
      redirect: 'manual',
      signal: buildTimeoutSignal(timeoutMs),
    });
    if (sessionRes.status >= 500) {
      await cancelResponseBody(sessionRes);
      throw new Error(`Auth session endpoint unavailable (${sessionRes.status})`);
    }
    if (!sessionRes.ok) {
      await cancelResponseBody(sessionRes);
      return null;
    }

    const parsedSession = await readBoundedJsonResponse(sessionRes, 65_536);
    if (!parsedSession.ok) return null;
    const payload = parsedSession.value;
    if (!isRecord(payload)) return null;
    const user = Reflect.get(payload, 'user');
    if (!isRecord(user)) return null;
    const isAnonymous = Reflect.get(user, 'isAnonymous');
    const id = Reflect.get(user, 'id');
    if (isAnonymous === true) return null;
    if (typeof id !== 'string' || id.length === 0) return null;

    return {
      id,
      scopes: ['app:identity'],
    };
  };
}
