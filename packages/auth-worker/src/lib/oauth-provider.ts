import { oauthProvider } from '@better-auth/oauth-provider';
import type { DomonAuthBindings } from '../env';
import {
  isAllowedHttpOriginOrCallbackUrl,
  parseBoundedJson,
  readBoundedTextResponse,
} from './request-guards';
import { resolveTrustedAuthOrigins } from './trusted-origins';

export const APP_IDENTITY_SCOPE = 'app:identity';
const MAX_INTROSPECT_RESPONSE_BYTES = 64 * 1024;
const MAX_INTROSPECT_JSON_DEPTH = 32;

function toPlainRecord(parsed: unknown): Record<string, unknown> | null {
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }
  const proto: unknown = Object.getPrototypeOf(parsed);
  if (proto !== Object.prototype && proto !== null) {
    return null;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(parsed)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    out[key] = Reflect.get(parsed, key);
  }
  return out;
}

export async function appOAuthAuthResponse(
  request: Request,
  handle: () => Promise<Response>,
  db?: D1Database,
): Promise<Response> {
  const response = await handle();
  const pathname = new URL(request.url).pathname;
  if (!/^\/api\/auth\/(?:oauth2|admin\/oauth2)(?:\/|$)/.test(pathname)) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set('Cache-Control', 'no-store');
  headers.set('Pragma', 'no-cache');
  headers.set('Referrer-Policy', 'no-referrer');

  if (pathname === '/api/auth/oauth2/introspect' && response.status === 200 && db !== undefined) {
    const bounded = await readBoundedTextResponse(response, MAX_INTROSPECT_RESPONSE_BYTES);
    if (!bounded.ok) {
      headers.delete('content-length');
      headers.set('Content-Type', 'application/json; charset=utf-8');
      return new Response(JSON.stringify({ error: 'invalid_introspection_response' }), {
        status: 502,
        headers,
      });
    }
    const parsedJson = parseBoundedJson(bounded.text, MAX_INTROSPECT_RESPONSE_BYTES, MAX_INTROSPECT_JSON_DEPTH);
    const record = parsedJson.ok ? toPlainRecord(parsedJson.value) : null;
    const sub = record !== null ? Reflect.get(record, 'sub') : undefined;
    if (record !== null && Reflect.get(record, 'active') === true && typeof sub === 'string' && sub.length > 0) {
      try {
        const userRow = await db
          .prepare('SELECT name, email FROM users WHERE id = ? AND coalesce(is_anonymous, 0) = 0 LIMIT 1')
          .bind(sub)
          .first<{ name: string | null; email: string | null }>();
        if (userRow !== null) {
          const existingName = Reflect.get(record, 'name');
          const trimmedName = typeof userRow.name === 'string' ? userRow.name.trim() : '';
          if (trimmedName.length > 0 && (typeof existingName !== 'string' || existingName.trim().length === 0)) {
            record['name'] = trimmedName;
          }
          const existingEmail = Reflect.get(record, 'email');
          const trimmedEmail = typeof userRow.email === 'string' ? userRow.email.trim() : '';
          if (trimmedEmail.length > 0 && (typeof existingEmail !== 'string' || existingEmail.trim().length === 0)) {
            record['email'] = trimmedEmail;
          }
        }
      } catch {
        // Degrade gracefully without breaking active introspection.
      }
      headers.delete('content-length');
      headers.set('Content-Type', 'application/json; charset=utf-8');
      return new Response(JSON.stringify(record), {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    }
    headers.delete('content-length');
    return new Response(bounded.text, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function appOAuthEnabled(
  env:
    | Pick<
        DomonAuthBindings,
        'APP_SSO_ENABLED' | 'BETTER_AUTH_SECRET' | 'PUBLIC_BASE_URL' | 'AUTH_TRUSTED_ORIGINS'
      >
    | undefined,
  origin: string,
): boolean {
  if (
    env?.APP_SSO_ENABLED !== '1' ||
    !env.BETTER_AUTH_SECRET ||
    !isAllowedHttpOriginOrCallbackUrl(env.PUBLIC_BASE_URL) ||
    !isAllowedHttpOriginOrCallbackUrl(origin)
  ) {
    return false;
  }
  try {
    if (new URL(env.PUBLIC_BASE_URL).origin !== env.PUBLIC_BASE_URL) {
      return false;
    }
    if (new URL(origin).origin !== origin) {
      return false;
    }
  } catch {
    return false;
  }
  if (env.PUBLIC_BASE_URL === origin) {
    return true;
  }
  return resolveTrustedAuthOrigins(env.PUBLIC_BASE_URL, env.AUTH_TRUSTED_ORIGINS).includes(origin);
}

export function appOAuthProvider() {
  return oauthProvider({
    disableJwtPlugin: true,
    scopes: [APP_IDENTITY_SCOPE],
    grantTypes: ['authorization_code'],
    codeExpiresIn: 60,
    accessTokenExpiresIn: 300,
    storeTokens: 'hashed',
    storeClientSecret: 'encrypted',
    allowDynamicClientRegistration: false,
    allowUnauthenticatedClientRegistration: false,
    allowPublicClientPrelogin: false,
    clientPrivileges: async () => false,
    loginPage: '/auth/app-login',
    consentPage: '/auth/app-consent',
    schema: {
      oauthClient: { modelName: 'appOauthClient' },
      oauthAccessToken: { modelName: 'appOauthAccessToken' },
      oauthRefreshToken: { modelName: 'appOauthRefreshToken' },
      oauthConsent: { modelName: 'appOauthConsent' },
    },
  });
}
