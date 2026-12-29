import { Hono, type Context } from 'hono';
import {
  acceptsMediaType,
  cancelResponseBody,
  jsonNoStoreResponse,
  methodNotAllowedResponse,
  notAcceptableResponse,
  readBoundedTextResponse,
} from '../lib/request-guards';
import { resolveAuthBrandPayload, resolveAuthCanonicalOrigin, stampAuthUiBrandHtml } from '../lib/brand';
import type { AuthRouteEnv } from '../lib/web-session';

export const ACCOUNT_PANELS = [
  'connections',
  'app-permissions',
  'profile',
  'bots',
  'publisher',
] as const;

export type AccountPanel = (typeof ACCOUNT_PANELS)[number];

export function parseAccountPanel(raw: unknown): AccountPanel | null {
  if (typeof raw !== 'string') {
    return null;
  }
  for (const panel of ACCOUNT_PANELS) {
    if (raw === panel) {
      return panel;
    }
  }
  return null;
}

type QueryPanelResult =
  | { readonly present: false }
  | { readonly present: true; readonly panel: AccountPanel | null };

function readValidatedQueryPanel(url: URL): QueryPanelResult {
  const values = url.searchParams.getAll('panel');
  if (values.length === 0) {
    return { present: false };
  }
  if (values.length !== 1) {
    return { present: true, panel: null };
  }
  return { present: true, panel: parseAccountPanel(values[0]) };
}

function invalidPanelResponse(): Response {
  return jsonNoStoreResponse(
    { error: 'INVALID_ACCOUNT_PANEL' },
    400,
    { 'Cache-Control': 'private, no-store' },
  );
}

function redirectToPanel(c: Context<AuthRouteEnv>, panel: AccountPanel | null): Response {
  c.header('Cache-Control', 'private, no-store');
  return c.redirect(panel ? `/auth/?panel=${panel}` : '/auth/', 302);
}

const AUTH_UI_SPA_PATHS = new Set([
  '/auth/',
  '/auth/login',
  '/auth/app-login',
  '/auth/app-consent',
  '/auth/apps',
  '/auth/recovery',
]);

const SAFE_RECOVERY_PARAM_RE = /^[A-Za-z0-9._-]{1,256}$/;
const SAFE_RECOVERY_CTX_RE = /^[A-Za-z0-9_-]{12,64}$/;
const VALID_RECOVERY_MODES: ReadonlySet<string> = new Set(['recover', 'reset', 'verified']);

function handleAccountRecoveryRedirect(c: Context<AuthRouteEnv>): Response {
  const url = new URL(c.req.url);
  const preserved = new URLSearchParams();
  const modeValues = url.searchParams.getAll('mode');
  if (modeValues.length === 1 && VALID_RECOVERY_MODES.has(modeValues[0]!)) {
    preserved.set('mode', modeValues[0]!);
  }
  const tokenValues = url.searchParams.getAll('token');
  if (tokenValues.length === 1 && SAFE_RECOVERY_PARAM_RE.test(tokenValues[0]!)) {
    preserved.set('token', tokenValues[0]!);
  }
  const errorValues = url.searchParams.getAll('error');
  if (errorValues.length === 1 && SAFE_RECOVERY_PARAM_RE.test(errorValues[0]!)) {
    preserved.set('error', errorValues[0]!);
  }
  const ctxValues = url.searchParams.getAll('ctx');
  if (ctxValues.length === 1 && SAFE_RECOVERY_CTX_RE.test(ctxValues[0]!)) {
    preserved.set('ctx', ctxValues[0]!);
  }
  const query = preserved.toString();
  c.header('Cache-Control', 'private, no-store');
  c.header('Referrer-Policy', 'no-referrer');
  return c.redirect(query.length > 0 ? `/auth/recovery?${query}` : '/auth/recovery', 302);
}

const AUTH_UI_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
].join('; ');

export const authUiRouter = new Hono<AuthRouteEnv>();

authUiRouter.get('/', (c) => {
  const url = new URL(c.req.url);
  const panelQuery = readValidatedQueryPanel(url);
  if (!panelQuery.present) {
    c.header('Cache-Control', 'private, no-store');
    return c.redirect(`/auth/${url.search}`, 302);
  }
  if (!panelQuery.panel) {
    return invalidPanelResponse();
  }
  return redirectToPanel(c, panelQuery.panel);
});

authUiRouter.get('/login', (c) => {
  const url = new URL(c.req.url);
  const panelQuery = readValidatedQueryPanel(url);
  if (panelQuery.present && !panelQuery.panel) {
    return invalidPanelResponse();
  }
  c.header('Cache-Control', 'private, no-store');
  return c.redirect(`/auth/login${url.search}`, 302);
});
authUiRouter.all('/login', () => methodNotAllowedResponse(['GET', 'HEAD']));

function handleAccountRoot(c: Context<AuthRouteEnv>): Response {
  const panelQuery = readValidatedQueryPanel(new URL(c.req.url));
  if (panelQuery.present && !panelQuery.panel) {
    return invalidPanelResponse();
  }
  return redirectToPanel(c, panelQuery.present ? panelQuery.panel : null);
}

function handleAccountPanel(c: Context<AuthRouteEnv>): Response {
  const panel = parseAccountPanel(c.req.param('panel'));
  if (!panel) {
    return invalidPanelResponse();
  }
  return redirectToPanel(c, panel);
}

authUiRouter.get('/account/recovery', handleAccountRecoveryRedirect);
authUiRouter.all('/account/recovery', () => methodNotAllowedResponse(['GET', 'HEAD']));
authUiRouter.get('/account/recovery/', handleAccountRecoveryRedirect);
authUiRouter.all('/account/recovery/', () => methodNotAllowedResponse(['GET', 'HEAD']));
authUiRouter.get('/auth/account/recovery', handleAccountRecoveryRedirect);
authUiRouter.all('/auth/account/recovery', () => methodNotAllowedResponse(['GET', 'HEAD']));
authUiRouter.get('/auth/account/recovery/', handleAccountRecoveryRedirect);
authUiRouter.all('/auth/account/recovery/', () => methodNotAllowedResponse(['GET', 'HEAD']));
authUiRouter.get('/account', handleAccountRoot);
authUiRouter.get('/account/:panel', handleAccountPanel);
authUiRouter.get('/auth/account', handleAccountRoot);
authUiRouter.get('/auth/account/:panel', handleAccountPanel);

authUiRouter.get('/auth', (c) => {
  const url = new URL(c.req.url);
  const panelQuery = readValidatedQueryPanel(url);
  if (panelQuery.present && !panelQuery.panel) {
    return invalidPanelResponse();
  }
  c.header('Cache-Control', 'private, no-store');
  return c.redirect(`/auth/${url.search}`, 302);
});

authUiRouter.all('/', () => methodNotAllowedResponse(['GET', 'HEAD']));
authUiRouter.all('/auth', () => methodNotAllowedResponse(['GET', 'HEAD']));
authUiRouter.all('/auth/account/:panel', () => methodNotAllowedResponse(['GET', 'HEAD']));

authUiRouter.all('/auth/*', async (c) => {
  if (c.req.method !== 'GET' && c.req.method !== 'HEAD') {
    return methodNotAllowedResponse(['GET', 'HEAD']);
  }

  const assets = c.env.ASSETS;
  if (!assets) {
    return jsonNoStoreResponse(
      {
        error: 'AUTH_UI_UNAVAILABLE',
        message: 'Auth UI assets binding is not configured',
      },
      503,
    );
  }

const MAX_AUTH_UI_HTML_BYTES = 1024 * 1024;
const SAFE_ASSET_REQUEST_HEADERS = [
  'accept',
  'accept-encoding',
  'if-none-match',
  'if-modified-since',
  'range',
  'if-range',
] as const;

function buildSanitizedAssetRequest(targetUrl: URL, incoming: Request): Request {
  const headers = new Headers();
  for (const name of SAFE_ASSET_REQUEST_HEADERS) {
    const value = incoming.headers.get(name);
    if (value !== null) {
      headers.set(name, value);
    }
  }
  return new Request(targetUrl, {
    method: incoming.method,
    headers,
  });
}

  const url = new URL(c.req.url);
  if (AUTH_UI_SPA_PATHS.has(url.pathname)) {
    if (!acceptsMediaType(c.req.header('accept'), 'text/html')) {
      return notAcceptableResponse(c.req.method);
    }
    const panelQuery = readValidatedQueryPanel(url);
    if (panelQuery.present && !panelQuery.panel) {
      return invalidPanelResponse();
    }
    const indexUrl = new URL('/', url.origin);
    const assetRes = await assets.fetch(new Request(indexUrl, { method: 'GET' }));
    if (!assetRes.ok) {
      await cancelResponseBody(assetRes);
      return jsonNoStoreResponse({ error: 'AUTH_UI_INDEX_MISSING', status: assetRes.status }, 503);
    }
    const canonicalUrl = `${resolveAuthCanonicalOrigin(url, c.env.PUBLIC_BASE_URL, c.req.raw.headers, c.env.AUTH_TRUSTED_ORIGINS)}${url.pathname}`;
    const headers = new Headers(assetRes.headers);
    headers.set('Content-Type', 'text/html; charset=utf-8');
    headers.set('Cache-Control', 'private, no-store');
    headers.set('Content-Security-Policy', AUTH_UI_CSP);
    headers.set('Referrer-Policy', 'no-referrer');
    headers.set('X-Frame-Options', 'DENY');
    headers.set('Link', `<${canonicalUrl}>; rel="canonical"`);
    headers.delete('Content-Length');
    headers.delete('Content-Encoding');
    headers.delete('ETag');
    if (c.req.method === 'HEAD') {
      await cancelResponseBody(assetRes);
      return new Response(null, { status: 200, headers });
    }
    const htmlRead = await readBoundedTextResponse(assetRes, MAX_AUTH_UI_HTML_BYTES);
    if (!htmlRead.ok) {
      return jsonNoStoreResponse({ error: 'AUTH_UI_INDEX_UNAVAILABLE' }, 502);
    }
    const stampedHtml = stampAuthUiBrandHtml(htmlRead.text, resolveAuthBrandPayload(c.env), canonicalUrl);
    return new Response(stampedHtml, {
      status: 200,
      headers,
    });
  }

  const strippedPath = url.pathname.replace(/^\/auth/, '') || '/';
  const assetUrl = new URL(`${strippedPath}${url.search}`, url.origin);
  const assetRes = await assets.fetch(buildSanitizedAssetRequest(assetUrl, c.req.raw));
  if (!assetRes.ok && assetRes.status !== 304) {
    await cancelResponseBody(assetRes);
    return c.notFound();
  }

  const headers = new Headers(assetRes.headers);
  if (strippedPath.startsWith('/assets/')) {
    headers.set('Cache-Control', 'public, max-age=31536000, immutable');
  }
  if (c.req.method === 'HEAD' || assetRes.status === 304) {
    await cancelResponseBody(assetRes);
    return new Response(null, {
      status: assetRes.status,
      headers,
    });
  }
  return new Response(assetRes.body, {
    status: assetRes.status,
    headers,
  });
});
