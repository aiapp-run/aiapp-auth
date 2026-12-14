import type { MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { extractBearerHeaderToken, jsonNoStoreResponse } from '../lib/request-guards';
import { getCookie } from 'hono/cookie';
import { and, eq, gt } from 'drizzle-orm';
import { getDb } from '../db/client';
import { sessions, users } from '../db/schema';
import { isTokenRevoked } from '../lib/jwt-denylist';
import { verifySessionJwt } from '../lib/session-jwt';
import type { AuthRouteEnv } from '../lib/web-session';

export interface ResolvedUser {
  id: string;
  email: string;
  name: string;
  emailVerified: boolean;
}

export async function resolveUser(c: Parameters<MiddlewareHandler<AuthRouteEnv>>[0]): Promise<ResolvedUser | null> {
  const cachedUserId = c.get('userId');
  if (cachedUserId) {
    const row = await getDb(c.env)
      .select({ id: users.id, email: users.email, name: users.name, emailVerified: users.emailVerified })
      .from(users)
      .where(eq(users.id, cachedUserId))
      .get();
    if (row) return row;
  }

  const rawAuthHeader = c.req.header('authorization');
  let token: string | undefined;
  if (rawAuthHeader !== undefined) {
    const candidate = extractBearerHeaderToken(rawAuthHeader);
    if (candidate === null) {
      return null;
    }
    token = candidate;
  } else {
    const current = await c.get('auth').api.getSession({
      headers: c.req.raw.headers,
      query: { disableCookieCache: true, disableRefresh: true },
    });
    if (current) {
      const dbSession = await getDb(c.env)
        .select({ id: sessions.id, expiresAt: sessions.expiresAt })
        .from(sessions)
        .where(and(eq(sessions.id, current.session.id), gt(sessions.expiresAt, new Date())))
        .get();
      if (dbSession) {
        c.set('userId', current.user.id);
        c.set('sessionId', dbSession.id);
        c.set('sessionExpiresAt', dbSession.expiresAt.getTime());
        return {
          id: current.user.id,
          email: current.user.email,
          name: current.user.name,
          emailVerified: current.user.emailVerified,
        };
      }
    }
    token = getCookie(c, 'auth_token');
  }
  if (!token) return null;

  if (c.env.KV && (await isTokenRevoked(c.env.KV, token))) {
    return null;
  }

  const claims = await verifySessionJwt(token, c.env);
  if (!claims) return null;

  if (claims.sessionId) {
    const dbSession = await getDb(c.env)
      .select({ id: sessions.id, expiresAt: sessions.expiresAt })
      .from(sessions)
      .where(
        and(
          eq(sessions.id, claims.sessionId),
          eq(sessions.userId, claims.sub),
          gt(sessions.expiresAt, new Date()),
        ),
      )
      .get();
    if (!dbSession) return null;
    c.set('sessionId', dbSession.id);
    c.set('sessionExpiresAt', dbSession.expiresAt.getTime());
  }

  const user = await getDb(c.env)
    .select({ id: users.id, email: users.email, name: users.name, emailVerified: users.emailVerified })
    .from(users)
    .where(eq(users.id, claims.sub))
    .get();
  if (!user) return null;

  c.set('userId', user.id);
  return user;
}

export const requireUser: MiddlewareHandler<AuthRouteEnv> = async (c, next) => {
  const user = await resolveUser(c);
  if (!user) {
    c.header('X-Content-Type-Options', 'nosniff');
    return c.json({ error: 'UNAUTHORIZED', message: 'Authentication required' }, 401);
  }
  await next();
};

export function rateLimitedWrite(scope: string): MiddlewareHandler<AuthRouteEnv> {
  return async (c, next) => {
    if (c.env.WRITE_RATE_LIMITER) {
      const key = `${scope}:${c.get('userId') ?? c.req.header('CF-Connecting-IP') ?? 'unknown'}`;
      const result = await c.env.WRITE_RATE_LIMITER.limit({ key });
      if (!result.success) {
        return jsonNoStoreResponse({ error: 'RATE_LIMITED', message: 'Too many requests' }, 429, {
          'Retry-After': '60',
        });
      }
    }
    await next();
  };
}

export function jsonBodyLimit(maxSize = 64 * 1024): MiddlewareHandler<AuthRouteEnv> {
  return bodyLimit({
    maxSize,
    onError: () =>
      jsonNoStoreResponse(
        {
          error: 'PAYLOAD_TOO_LARGE',
          message: `Request body exceeds ${maxSize} bytes`,
        },
        413,
      ),
  });
}
