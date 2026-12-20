import { Hono, type Handler } from 'hono';
import { and, count, desc, eq, gt } from 'drizzle-orm';
import { getDb } from '../db/client';
import { sessions } from '../db/schema';
import {
  type AuthRouteEnv,
  type CookieWebSession,
  deleteUserEmbedTickets,
  readCookieWebSession,
  verifyWebSessionCsrf,
  webSessionCsrf,
  webSessionOriginAllowed,
} from '../lib/web-session';
import {
  computeWeakEtag,
  matchesIfNoneMatch,
  methodNotAllowedResponse,
} from '../lib/request-guards';
import { jsonBodyLimit, rateLimitedWrite, requireUser } from '../middleware/auth-guard';

export const webSessionRouter = new Hono<AuthRouteEnv>();

webSessionRouter.use('/auth/*', async (c, next) => {
  c.header('Cache-Control', 'private, no-store');
  c.header('X-Content-Type-Options', 'nosniff');
  await next();
});

type WebSessionCheckResult =
  | { readonly ok: true; readonly source: CookieWebSession }
  | { readonly ok: false; readonly response: Response };

async function requireWebSession(
  c: Parameters<Handler<AuthRouteEnv>>[0],
  options: { readonly requireOrigin?: boolean; readonly requireCsrf?: boolean } = {},
): Promise<WebSessionCheckResult> {
  if (!webSessionOriginAllowed(c, options.requireOrigin ?? false)) {
    return {
      ok: false,
      response: c.json({ code: 'origin_invalid', message: 'Invalid origin' }, 403),
    };
  }
  const source = await readCookieWebSession(c);
  if (!source) {
    return {
      ok: false,
      response: c.json({ code: 'no_session', message: 'No live cookie session' }, 401),
    };
  }
  if (options.requireCsrf && !(await verifyWebSessionCsrf(c, source))) {
    return {
      ok: false,
      response: c.json({ code: 'csrf_invalid', message: 'Invalid CSRF token' }, 403),
    };
  }
  return { ok: true, source };
}

webSessionRouter.get('/auth/session', async (c) => {
  const sessionCheck = await requireWebSession(c);
  if (!sessionCheck.ok) return sessionCheck.response;
  const { source } = sessionCheck;
  return c.json({
    user: {
      id: source.user.id,
      email: source.user.email,
      name: source.user.name,
      email_verified: source.user.emailVerified,
      has_personal_workspace: true,
    },
    has_personal_workspace: true,
    csrf_token: await webSessionCsrf(source, c.env.BETTER_AUTH_SECRET),
    expires_at: source.session.expiresAt.toISOString(),
    absolute_expires_at: source.session.expiresAt.toISOString(),
  });
});

webSessionRouter.get('/auth/sessions', async (c) => {
  const sessionCheck = await requireWebSession(c);
  if (!sessionCheck.ok) return sessionCheck.response;
  const { source } = sessionCheck;
  const rows = await getDb(c.env)
    .select({
      id: sessions.id,
      createdAt: sessions.createdAt,
      expiresAt: sessions.expiresAt,
    })
    .from(sessions)
    .where(and(eq(sessions.userId, source.user.id), gt(sessions.expiresAt, new Date())))
    .orderBy(desc(sessions.createdAt), desc(sessions.id));

  const payload = {
    sessions: rows.map((row) => ({
      id: row.id,
      createdAt: row.createdAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      current: row.id === source.session.id,
    })),
  };

  const etag = await computeWeakEtag(payload);
  c.header('ETag', etag);
  if (matchesIfNoneMatch(c.req.header('If-None-Match'), etag)) {
    return c.body(null, 304);
  }
  return c.json(payload);
});

const webSessionBodyLimit = jsonBodyLimit(64 * 1024);

webSessionRouter.delete(
  '/auth/sessions/:sessionId',
  webSessionBodyLimit,
  requireUser,
  rateLimitedWrite('auth-revoke-session'),
  async (c) => {
    const sessionCheck = await requireWebSession(c, { requireOrigin: true, requireCsrf: true });
    if (!sessionCheck.ok) return sessionCheck.response;
    const { source } = sessionCheck;
    const sessionId = c.req.param('sessionId');
    if (sessionId.length === 0 || sessionId.length > 128 || /[\x00-\x1f\x7f\s]/.test(sessionId)) {
      return c.json({ code: 'invalid_session_id', message: 'Invalid session id' }, 400);
    }
    const target = await getDb(c.env)
      .select({ id: sessions.id, token: sessions.token })
      .from(sessions)
      .where(and(eq(sessions.id, sessionId), eq(sessions.userId, source.user.id)))
      .get();
    if (target) {
      const context = await c.get('auth').$context;
      await context.internalAdapter.deleteSession(target.token);
    }
    return c.json({ ok: true, id: sessionId, revoked: target !== undefined });
  },
);

webSessionRouter.post(
  '/auth/sessions/revoke-all',
  webSessionBodyLimit,
  requireUser,
  rateLimitedWrite('auth-revoke-all'),
  async (c) => {
    const sessionCheck = await requireWebSession(c, { requireOrigin: true, requireCsrf: true });
    if (!sessionCheck.ok) return sessionCheck.response;
    const { source } = sessionCheck;
    const total = await getDb(c.env)
      .select({ value: count() })
      .from(sessions)
      .where(eq(sessions.userId, source.user.id))
      .get();
    const context = await c.get('auth').$context;
    await context.internalAdapter.deleteUserSessions(source.user.id);
    await deleteUserEmbedTickets(c.env.DATABASE, source.user.id);
    return c.json({ revoked: total?.value ?? 0 });
  },
);

webSessionRouter.all('/auth/sessions', () => methodNotAllowedResponse(['GET', 'HEAD']));
webSessionRouter.all('/auth/sessions/revoke-all', () => methodNotAllowedResponse(['POST']));

webSessionRouter.all('/auth/sessions/:sessionId', () => methodNotAllowedResponse(['DELETE']));
