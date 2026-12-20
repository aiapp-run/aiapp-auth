import type { D1Database } from '@cloudflare/workers-types';
import type { Context } from 'hono';
import { and, eq, gt } from 'drizzle-orm';
import { getDb } from '../db/client';
import { sessions, users } from '../db/schema';
import type { DomonAuth } from '../auth';
import type { AppEnv } from '../env';
import { importHmacSha256Key, isCrossSiteFetch } from './request-guards';

export interface AuthContextVariables {
  auth: DomonAuth;
}

export type AuthRouteEnv = {
  Bindings: AppEnv['Bindings'];
  Variables: AppEnv['Variables'] & AuthContextVariables;
};

export async function readCookieWebSession(c: Context<AuthRouteEnv>, recheckOnly = false) {
  const current = await c.get('auth').api.getSession({
    headers: c.req.raw.headers,
    ...(recheckOnly ? { query: { disableCookieCache: true, disableRefresh: true } } : {}),
  });
  if (!current) return undefined;
  return getDb(c.env)
    .select({ session: sessions, user: users })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(
      and(
        eq(sessions.id, current.session.id),
        eq(users.id, current.user.id),
        gt(sessions.expiresAt, new Date()),
      ),
    )
    .get();
}

export type CookieWebSession = NonNullable<Awaited<ReturnType<typeof readCookieWebSession>>>;

const encoder = new TextEncoder();

const csrfMessage = (source: CookieWebSession) =>
  encoder.encode(
    JSON.stringify([
      'domon-web-session-csrf-v1',
      source.user.id,
      source.session.id,
      source.session.createdAt.getTime(),
    ]),
  );

export async function webSessionCsrf(source: CookieWebSession, secret: string): Promise<string> {
  const signature = await crypto.subtle.sign(
    'HMAC',
    await importHmacSha256Key(secret),
    csrfMessage(source),
  );
  return Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function verifyWebSessionCsrf(
  c: Context<AuthRouteEnv>,
  source: CookieWebSession,
): Promise<boolean> {
  const token = c.req.header('X-CSRF-Token') ?? '';
  if (!/^[0-9a-f]{64}$/.test(token)) return false;
  const pairs = token.match(/../g);
  if (!pairs) return false;
  const signature = Uint8Array.from(pairs, (byte) => Number.parseInt(byte, 16));
  return crypto.subtle.verify(
    'HMAC',
    await importHmacSha256Key(c.env.BETTER_AUTH_SECRET),
    signature,
    csrfMessage(source),
  );
}

export function webSessionOriginAllowed(c: Context<AuthRouteEnv>, required = false): boolean {
  const origin = c.req.header('Origin');
  return (
    !isCrossSiteFetch(c.req.header('Sec-Fetch-Site')) &&
    (origin === undefined ? !required : origin === new URL(c.req.url).origin)
  );
}

export async function deleteUserEmbedTickets(db: D1Database, userId: string): Promise<void> {
  try {
    await db.prepare('DELETE FROM embed_tickets WHERE user_id = ?').bind(userId).run();
  } catch (err) {
    if (err instanceof Error && /no such table/i.test(err.message)) {
      return;
    }
    throw err;
  }
}
