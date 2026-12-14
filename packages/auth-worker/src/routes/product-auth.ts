import { Hono } from 'hono';
import { and, eq } from 'drizzle-orm';
import { deleteCookie, getCookie } from 'hono/cookie';
import { getDb } from '../db/client';
import { sessions } from '../db/schema';
import { revokeToken } from '../lib/jwt-denylist';
import { APP_OAUTH_DISCOVERY_PATHS, appOAuthDiscoveryResponse } from '../lib/oauth-discovery';
import {
  cancelResponseBody,
  extractBearerHeaderToken,
  isJsonContentType,
  jsonNoStoreResponse,
  methodNotAllowedResponse,
  readBoundedJsonResponse,
} from '../lib/request-guards';
import { signSessionJwt, verifySessionJwt } from '../lib/session-jwt';
import {
  type AuthRouteEnv,
  readCookieWebSession,
  verifyWebSessionCsrf,
  webSessionOriginAllowed,
} from '../lib/web-session';
import { jsonBodyLimit, rateLimitedWrite, requireUser, resolveUser } from '../middleware/auth-guard';
import { webSessionRouter } from './web-session';

export const productAuthRouter = new Hono<AuthRouteEnv>();

for (const path of APP_OAUTH_DISCOVERY_PATHS) {
  productAuthRouter.all(path, (c) => appOAuthDiscoveryResponse(c.req.raw, c.env));
}

productAuthRouter.route('/api', webSessionRouter);

const authBodyLimit = jsonBodyLimit(64 * 1024);

productAuthRouter.post('/api/auth/session', authBodyLimit, async (c) => {
  const user = await resolveUser(c);
  if (!user) return jsonNoStoreResponse({ message: 'Unauthorized' }, 401);
  return c.json({ ok: true, success: true });
});

productAuthRouter.delete('/api/auth/session', async (c) => {
  if (!webSessionOriginAllowed(c)) {
    return c.json({ code: 'origin_invalid', message: 'Invalid origin' }, 403);
  }
  const auth = c.get('auth');
  const context = await auth.$context;
  const current = await auth.api.getSession({ headers: c.req.raw.headers });

  const signedOut = await auth.handler(
    new Request(new URL('/api/auth/sign-out', c.req.url), {
      method: 'POST',
      headers: c.req.raw.headers,
    }),
  );
  if (!signedOut.ok) return signedOut;

  try {
    if (current) {
      await context.internalAdapter.deleteSession(current.session.token);
    }
    for (const cookie of signedOut.headers.getSetCookie()) {
      c.header('Set-Cookie', cookie, { append: true });
    }
  } finally {
    await cancelResponseBody(signedOut);
  }

  const rawAuthHeader = c.req.header('authorization');
  const bearerToken = extractBearerHeaderToken(rawAuthHeader) ?? undefined;
  const token = bearerToken ?? getCookie(c, 'auth_token');
  if (token) {
    const claims = await verifySessionJwt(token, c.env);
    if (claims?.sessionId) {
      const source = await getDb(c.env).query.sessions.findFirst({
        where: and(eq(sessions.id, claims.sessionId), eq(sessions.userId, claims.sub)),
      });
      if (source) {
        await context.internalAdapter.deleteSession(source.token);
      }
    }
    if (token.startsWith('eyJ') && c.env.KV) {
      try {
        await revokeToken(c.env.KV, token);
      } catch {
      }
    }
  }

  deleteCookie(c, 'auth_token', { path: '/' });
  return c.json({ ok: true, success: true });
});

productAuthRouter.post(
  '/api/auth/token',
  async (c, next) => {
    const rawType = c.req.header('content-type');
    if (rawType !== undefined && !isJsonContentType(rawType)) {
      return jsonNoStoreResponse({ error: 'UNSUPPORTED_MEDIA_TYPE' }, 415);
    }
    await next();
  },
  authBodyLimit,
  requireUser,
  rateLimitedWrite('auth-token'),
  async (c) => {
    c.header('Cache-Control', 'private, no-store');
    if (!webSessionOriginAllowed(c)) {
      return c.json({ code: 'origin_invalid', message: 'Invalid origin' }, 403);
    }
    const user = await resolveUser(c);
    if (!user) return c.json({ message: 'Unauthorized' }, 401);

    const source = await readCookieWebSession(c);
    const csrfHeader = c.req.header('X-CSRF-Token');
    if (
      csrfHeader !== undefined &&
      (!source || !webSessionOriginAllowed(c, true) || !(await verifyWebSessionCsrf(c, source)))
    ) {
      return c.json({ code: 'csrf_invalid', message: 'Invalid cookie session or CSRF token' }, 403);
    }

    const parsedBody = await readBoundedJsonResponse(c.req.raw, 4096, 64, true);
    if (!parsedBody.ok) {
      return c.json(
        {
          code: 'invalid_request',
          message: parsedBody.error === 'body_too_large' ? 'Body too large' : 'Invalid token request',
        },
        400,
      );
    }
    const body: unknown = parsedBody.value;

    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      Object.getOwnPropertyNames(body).some((key) => key !== 'workspace_id')
    ) {
      return c.json({ code: 'invalid_request', message: 'Invalid token request' }, 400);
    }

    const hasWorkspaceId = Object.hasOwn(body, 'workspace_id');
    const rawWorkspaceId = hasWorkspaceId ? Reflect.get(body, 'workspace_id') : undefined;
    if (hasWorkspaceId && (typeof rawWorkspaceId !== 'string' || !rawWorkspaceId)) {
      return c.json({ code: 'invalid_request', message: 'Invalid token request' }, 400);
    }

    const requested = typeof rawWorkspaceId === 'string' ? rawWorkspaceId : undefined;
    if (requested !== undefined && requested !== user.id) {
      return c.json({ code: 'workspace_access_denied', message: 'Workspace unavailable' }, 403);
    }

    const expiresAt = Math.min(
      Date.now() + 3600 * 1000,
      source?.session.expiresAt.getTime() ?? Infinity,
    );
    const sessionId = c.get('sessionId');
    const token = await signSessionJwt(
      {
        sub: user.id,
        email: user.email,
        name: user.name,
        ...(sessionId ? { sessionId } : {}),
      },
      c.env,
      expiresAt,
    );

    return c.json({
      token,
      expires_at: new Date(expiresAt).toISOString(),
      workspace: { id: user.id, name: 'Personal', type: 'personal' as const },
      role: 'owner' as const,
      permissions: ['owner:*'],
    });
  },
);

productAuthRouter.all('/api/auth/session', () =>
  methodNotAllowedResponse(['GET', 'HEAD', 'POST', 'DELETE']),
);
productAuthRouter.all('/api/auth/token', () => methodNotAllowedResponse(['POST']));
