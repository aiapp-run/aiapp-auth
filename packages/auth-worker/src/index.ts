import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';
import { createAuth } from './auth';
import type { DomonAuthBindings } from './env';
import { appOAuthAuthResponse } from './lib/oauth-provider';
import {
  acceptsMediaType,
  hasDuplicateAuthCookie,
  isCrossSiteFetch,
  isFormUrlEncodedContentType,
  isJsonContentType,
  jsonNoStoreResponse,
  methodNotAllowedResponse,
  notAcceptableResponse,
  validateContentLength,
  validateQueryParams,
  validateRequestHeaders,
} from './lib/request-guards';
import type { AuthRouteEnv } from './lib/web-session';
import { appIdentityRouter } from './routes/app-identity';
import { authUiRouter } from './routes/auth-ui';
import { dshRouter } from './routes/dsh';
import { dshConfigSnapshotRouter } from './routes/dsh-config-snapshot';
import { productAuthRouter } from './routes/product-auth';

export type { DomonAuthBindings, AppEnv, AppVariables } from './env';
export { createAuth, type DomonAuth } from './auth';
export {
  APP_IDENTITY_SCOPE,
  appOAuthAuthResponse,
  appOAuthEnabled,
  appOAuthProvider,
} from './lib/oauth-provider';
export {
  assertManagedAppOAuthRequest,
  ensureManagedOAuthClient,
  managedClientRegistrationSecret,
  managedOAuthClientId,
  parseManagedClientId,
  readManagedOAuthClient,
  synthesizeFirstPartyOAuthConsent,
  type ManagedAppFamily,
  type ManagedOAuthClient,
} from './lib/managed-clients';
export {
  createAiappSessionVerifier,
  type AiappSessionVerifierOptions,
  type AiappVerifiedUser,
} from './verify-session';

export function readRequestCf(raw: unknown): Parameters<typeof createAuth>[1] {
  if (raw instanceof Request) {
    const cf = raw.cf;
    if (typeof cf === 'object' && cf !== null && !Array.isArray(cf)) {
      return cf as Parameters<typeof createAuth>[1];
    }
  }
  return undefined;
}

const BASE_SECURITY_HEADERS: readonly (readonly [string, string])[] = [
  ['x-content-type-options', 'nosniff'],
  ['x-frame-options', 'DENY'],
  ['referrer-policy', 'no-referrer'],
];

function isJsonApiRoute(pathname: string): boolean {
  return (
    pathname === '/health' ||
    pathname === '/api/usage/ai-policy' ||
    pathname === '/api/dsh/config-snapshot' ||
    pathname.startsWith('/api/dsh/config-snapshot/') ||
    pathname.startsWith('/api/app-identity/') ||
    pathname === '/api/auth/session' ||
    pathname === '/api/auth/brand' ||
    pathname === '/api/auth/sessions' ||
    pathname.startsWith('/api/auth/sessions/') ||
    pathname === '/api/auth/token' ||
    pathname === '/api/auth/embed-ticket' ||
    pathname === '/api/auth/embed-ticket/redeem' ||
    pathname === '/api/auth/oauth2/token' ||
    pathname === '/api/auth/oauth2/revoke' ||
    pathname === '/.well-known/oauth-authorization-server' ||
    pathname === '/.well-known/oauth-authorization-server/api/auth' ||
    pathname === '/api/auth/.well-known/oauth-authorization-server'
  );
}

function isSensitiveApiPath(pathname: string): boolean {
  if (pathname === '/api/auth/brand') return false;
  return (
    pathname === '/api/auth' ||
    pathname.startsWith('/api/auth/') ||
    pathname === '/api/app-identity' ||
    pathname.startsWith('/api/app-identity/')
  );
}

function applySecurityHeaders(res: Response, pathname: string): Response {
  const needsNoStore =
    isSensitiveApiPath(pathname) || (res.status >= 400 && !res.headers.has('cache-control'));
  const entries = needsNoStore
    ? [...BASE_SECURITY_HEADERS, ['cache-control', 'no-store'] as const]
    : BASE_SECURITY_HEADERS;

  try {
    for (const [name, value] of entries) {
      res.headers.set(name, value);
    }
    return res;
  } catch {
    const headers = new Headers(res.headers);
    for (const [name, value] of entries) {
      headers.set(name, value);
    }
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }
}

const MAX_REQUEST_PATHNAME_LENGTH = 2048;

function isSafeRequestPathname(pathname: string): boolean {
  if (pathname.length > MAX_REQUEST_PATHNAME_LENGTH) return false;
  if (/%(?:25|2e|5c|0[0-9a-f]|1[0-9a-f]|7f)/i.test(pathname)) return false;
  let current = pathname;
  for (let round = 0; round < 4; round += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return false;
    }
    if (next.length > MAX_REQUEST_PATHNAME_LENGTH || /[\u0000-\u001f\u007f\\]/.test(next)) {
      return false;
    }
    if (next.split('/').some((seg) => seg === '.' || seg === '..')) {
      return false;
    }
    if (next === current) {
      return !next.includes('%');
    }
    current = next;
  }
  return !current.includes('%');
}

const LOG_SECRET_REDACT_RE =
  /\b(?:Bearer\s+[A-Za-z0-9._-]+|sk-(?:ant-)?[A-Za-z0-9_-]{6,})\b|https?:\/\/[^\s/@]+:[^\s/@]+@/gi;

function redactErrorForLog(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error);
  return raw.replace(LOG_SECRET_REDACT_RE, '[redacted]').slice(0, 256);
}

export function createDomonAuthApp() {
  const app = new Hono<AuthRouteEnv>();

  app.use('*', async (c, next) => {
    const requestUrl = new URL(c.req.url);
    const pathname = requestUrl.pathname;
    if (!isSafeRequestPathname(pathname)) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_REQUEST_PATH' }, 400),
        pathname,
      );
    }
    const headerStatus = validateRequestHeaders(c.req.raw.headers);
    if (headerStatus === 'invalid') {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_REQUEST_HEADERS' }, 400),
        pathname,
      );
    }
    if (headerStatus === 'too_large') {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'REQUEST_HEADER_FIELDS_TOO_LARGE' }, 431),
        pathname,
      );
    }
    const reqOriginHeader = c.req.header('origin');
    const secFetchSite = c.req.header('sec-fetch-site');
    const isCrossOrigin =
      isCrossSiteFetch(secFetchSite) ||
      (reqOriginHeader !== undefined && reqOriginHeader !== requestUrl.origin);
    if (
      isCrossOrigin &&
      ((c.req.method === 'OPTIONS' && pathname.startsWith('/api/')) ||
        (c.req.method !== 'GET' &&
          c.req.method !== 'HEAD' &&
          (pathname === '/api/dsh/config-snapshot' ||
            pathname.startsWith('/api/dsh/config-snapshot/'))))
    ) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'CROSS_ORIGIN_FORBIDDEN' }, 403),
        pathname,
      );
    }
    if (
      (pathname === '/health' ||
        pathname === '/auth' ||
        pathname === '/account' ||
        pathname.startsWith('/account/') ||
        pathname.startsWith('/auth/account') ||
        pathname === '/api/dsh' ||
        pathname.startsWith('/api/dsh/') ||
        pathname.startsWith('/api/app-identity/') ||
        pathname === '/api/auth/session' ||
    pathname === '/api/auth/brand' ||
        pathname === '/api/auth/sessions' ||
        pathname.startsWith('/api/auth/sessions/') ||
        pathname === '/api/auth/token' ||
        pathname === '/api/auth/embed-ticket' ||
        pathname === '/api/auth/embed-ticket/redeem' ||
        pathname === '/api/usage/ai-policy') &&
      !validateQueryParams(requestUrl)
    ) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_QUERY_PARAMS' }, 400),
        pathname,
      );
    }
    if (isJsonApiRoute(pathname) && !acceptsMediaType(c.req.header('accept'), 'application/json')) {
      return applySecurityHeaders(notAcceptableResponse(c.req.method), pathname);
    }
    if (hasDuplicateAuthCookie(c.req.header('cookie'))) {
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'INVALID_COOKIE' }, 400),
        pathname,
      );
    }
    if (
      (c.req.method === 'POST' ||
        c.req.method === 'PUT' ||
        c.req.method === 'PATCH' ||
        c.req.method === 'DELETE') &&
      (isSensitiveApiPath(pathname) ||
        pathname === '/api/dsh/config-snapshot' ||
        pathname.startsWith('/api/dsh/config-snapshot/'))
    ) {
      const maxBytes =
        pathname === '/api/dsh/config-snapshot' || pathname.startsWith('/api/dsh/config-snapshot/')
          ? 96 * 1024
          : 64 * 1024;
      const lenStatus = validateContentLength(c.req.header('content-length'), maxBytes);
      if (lenStatus === 'invalid') {
        return applySecurityHeaders(
          jsonNoStoreResponse({ error: 'INVALID_CONTENT_LENGTH' }, 400),
          pathname,
        );
      }
      if (lenStatus === 'too_large') {
        return applySecurityHeaders(
          jsonNoStoreResponse({ error: 'PAYLOAD_TOO_LARGE' }, 413),
          pathname,
        );
      }
    }
    const requestId = c.req.header('x-request-id') ?? crypto.randomUUID();
    c.set('requestId', requestId);
    const origin = c.env.PUBLIC_BASE_URL || new URL(c.req.url).origin;
    const cf = readRequestCf(c.req.raw);
    c.set('auth', createAuth(c.env, cf, origin));
    await next();
    c.res = applySecurityHeaders(c.res, pathname);
  });

  app.onError((error, c) => {
    const pathname = new URL(c.req.url).pathname;
    if (error instanceof HTTPException) {
      if (error.res !== undefined) {
        return applySecurityHeaders(error.res, pathname);
      }
      console.error('[aiapp-auth-worker] HTTPException:', redactErrorForLog(error));
      return applySecurityHeaders(
        jsonNoStoreResponse({ error: 'REQUEST_FAILED' }, error.status),
        pathname,
      );
    }
    console.error('[aiapp-auth-worker] unhandled error:', redactErrorForLog(error));
    return applySecurityHeaders(jsonNoStoreResponse({ error: 'INTERNAL_ERROR' }, 500), pathname);
  });

  app.on(['GET', 'HEAD'], '/health', (c) => {
    c.header('Cache-Control', 'no-store');
    if (c.req.method === 'HEAD') {
      return c.body(null, 200, { 'content-type': 'application/json; charset=UTF-8' });
    }
    return c.json({ ok: true, service: 'aiapp-auth-worker' });
  });
  app.all('/health', () => methodNotAllowedResponse(['GET', 'HEAD']));

  app.on(['GET', 'HEAD'], '/api/auth/brand', (c) => {
    c.header('Cache-Control', 'public, max-age=300');
    if (c.req.method === 'HEAD') {
      return c.body(null, 200, { 'content-type': 'application/json; charset=UTF-8' });
    }
    const rawName = c.env.AUTH_BRAND_NAME?.trim() ?? '';
    const rawSubtitle = c.env.AUTH_BRAND_SUBTITLE?.trim() ?? '';
    const rawAccent = c.env.AUTH_BRAND_ACCENT?.trim() ?? '';
    return c.json({
      name: rawName.length > 0 && rawName.length <= 80 ? rawName : 'AI App Auth',
      subtitle: rawSubtitle.length > 0 && rawSubtitle.length <= 160 ? rawSubtitle : 'Open AI App Identity & OAuth2',
      accentColor: /^#[0-9a-fA-F]{6}$/.test(rawAccent) ? rawAccent : '#2563eb',
    });
  });
  app.all('/api/auth/brand', () => methodNotAllowedResponse(['GET', 'HEAD']));

  app.route('/', authUiRouter);
  app.route('/', productAuthRouter);
  app.route('/', appIdentityRouter);
  app.route('/', dshConfigSnapshotRouter);
  app.route('/', dshRouter);

  app.options('/api/auth/oauth2/authorize', () =>
    applySecurityHeaders(methodNotAllowedResponse(['GET']), '/api/auth/oauth2/authorize'),
  );

  app.all('/api/auth/*', (c) => {
    const pathname = new URL(c.req.url).pathname;
    if (pathname === '/api/auth/oauth2/token' || pathname === '/api/auth/oauth2/revoke') {
      if (c.req.method !== 'POST') {
        return methodNotAllowedResponse(['POST']);
      }
      const rawType = c.req.header('content-type');
      if (!isFormUrlEncodedContentType(rawType) && !isJsonContentType(rawType)) {
        return jsonNoStoreResponse({ error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
      }
    }
    return appOAuthAuthResponse(c.req.raw, () => c.get('auth').handler(c.req.raw), c.env.DATABASE);
  });

  return app;
}

const workerApp = createDomonAuthApp();

export default {
  fetch: (request: Request, env: DomonAuthBindings, ctx: ExecutionContext) =>
    workerApp.fetch(request, env, ctx),
};
