import { env, SELF } from 'cloudflare:test';
import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { getDb } from '../src/db/client';
import {
  appOauthAccessTokens,
  appOauthClients,
  appOauthRefreshTokens,
  sessions,
} from '../src/db/schema';
import { createDomonAuthApp, type DomonAuthBindings } from '../src/index';

const workerEnv: DomonAuthBindings = env;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

async function readJsonRecord(res: Response): Promise<Record<string, unknown>> {
  const data: unknown = await res.json();
  if (!isRecord(data)) throw new Error('Expected JSON object');
  return data;
}

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

describe('domon-auth-worker web-session CSRF & revoke-all', () => {
  it('enforces origin, CSRF token, and deletes all D1 sessions on POST /api/auth/sessions/revoke-all', async () => {
    const email = `websess-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonWebSession123!';

    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password, name: 'Web Session User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());
    expect(cookie).toContain('better-auth.session_token=');

    const sessionRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(sessionRes.status).toBe(200);
    expect(sessionRes.headers.get('cache-control')).toBe('no-store');
    const sessionBody = (await sessionRes.json()) as {
      user: { email: string };
      csrf_token: string;
    };
    expect(sessionBody.user.email).toBe(email);
    expect(sessionBody.csrf_token.length).toBeGreaterThan(10);

    const noCsrfRes = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(noCsrfRes.status).toBe(403);
    expect(await noCsrfRes.json()).toMatchObject({ code: 'csrf_invalid' });

    const badOriginRes = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
      method: 'POST',
      headers: {
        Cookie: cookie,
        Origin: 'https://evil.example',
        'X-CSRF-Token': sessionBody.csrf_token,
      },
    });
    expect(badOriginRes.status).toBe(403);
    expect(await badOriginRes.json()).toMatchObject({ code: 'origin_invalid' });

    const revokeOkRes = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
      method: 'POST',
      headers: {
        Cookie: cookie,
        Origin: 'https://domon.test',
        'X-CSRF-Token': sessionBody.csrf_token,
      },
    });
    expect(revokeOkRes.status).toBe(200);
    expect(revokeOkRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(revokeOkRes.headers.get('x-frame-options')).toBe('DENY');
    expect(revokeOkRes.headers.get('referrer-policy')).toBe('no-referrer');
    expect(revokeOkRes.headers.get('cache-control')).toBe('no-store');
    const revokeBody = (await revokeOkRes.json()) as { revoked: number };
    expect(revokeBody.revoked).toBeGreaterThanOrEqual(1);

    const afterRevokeRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(afterRevokeRes.status).toBe(401);
    expect(await afterRevokeRes.json()).toMatchObject({ code: 'no_session' });
  });

  it('lists user sessions newest first on GET /api/auth/sessions, enforces auth/origin/isolation, and clears on revoke-all', async () => {
    const guestRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Origin: 'https://domon.test' },
    });
    expect(guestRes.status).toBe(401);

    const password = 'DomonWebSession123!';
    const emailA = `websess-a-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpA1 = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email: emailA, password, name: 'User A' }),
    });
    expect(signUpA1.status).toBe(200);
    const cookieA1 = extractCookieHeader(signUpA1.headers.getSetCookie());

    await new Promise((r) => setTimeout(r, 15));

    const signInA2 = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email: emailA, password }),
    });
    expect(signInA2.status).toBe(200);
    const cookieA2 = extractCookieHeader(signInA2.headers.getSetCookie());

    const badOriginRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookieA2, Origin: 'https://evil.example' },
    });
    expect(badOriginRes.status).toBe(403);

    const emailB = `websess-b-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpB = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email: emailB, password, name: 'User B' }),
    });
    expect(signUpB.status).toBe(200);
    const cookieB = extractCookieHeader(signUpB.headers.getSetCookie());

    const listARes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookieA2, Origin: 'https://domon.test' },
    });
    expect(listARes.status).toBe(200);
    expect(listARes.headers.get('cache-control')).toBe('no-store');
    expect(listARes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(listARes.headers.get('x-frame-options')).toBe('DENY');
    expect(listARes.headers.get('referrer-policy')).toBe('no-referrer');

    const bodyA = await readJsonRecord(listARes);
    const sessionsA = bodyA['sessions'];
    if (!Array.isArray(sessionsA)) throw new Error('Expected sessions array');
    expect(sessionsA).toHaveLength(2);
    const newest = sessionsA[0];
    const older = sessionsA[1];
    if (!isRecord(newest) || !isRecord(older)) throw new Error('Expected session objects');
    expect(newest['current']).toBe(true);
    expect(older['current']).toBe(false);
    expect(Date.parse(String(newest['createdAt']))).toBeGreaterThanOrEqual(
      Date.parse(String(older['createdAt'])),
    );
    for (const item of sessionsA) {
      if (!isRecord(item)) throw new Error('Expected session object');
      expect(Object.keys(item).sort()).toEqual(['createdAt', 'current', 'expiresAt', 'id']);
      expect(item).not.toHaveProperty('token');
    }

    const listBRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookieB, Origin: 'https://domon.test' },
    });
    expect(listBRes.status).toBe(200);
    const bodyB = await readJsonRecord(listBRes);
    const sessionsB = bodyB['sessions'];
    if (!Array.isArray(sessionsB) || !isRecord(sessionsB[0])) {
      throw new Error('Expected sessionsB[0]');
    }
    expect(sessionsB).toHaveLength(1);
    expect(sessionsB[0]['current']).toBe(true);
    const aIds = new Set(sessionsA.map((s) => (isRecord(s) ? String(s['id']) : '')));
    expect(aIds.has(String(sessionsB[0]['id']))).toBe(false);

    const sessionARes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookieA2, Origin: 'https://domon.test' },
    });
    const sessionABody = await readJsonRecord(sessionARes);
    const userA = sessionABody['user'];
    if (
      !isRecord(userA) ||
      typeof userA['id'] !== 'string' ||
      typeof sessionABody['csrf_token'] !== 'string'
    ) {
      throw new Error('Expected user.id and csrf_token');
    }

    const revokeAllRes = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
      method: 'POST',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
        'X-CSRF-Token': sessionABody['csrf_token'],
      },
    });
    expect(revokeAllRes.status).toBe(200);

    const afterRevokeA1 = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookieA1, Origin: 'https://domon.test' },
    });
    expect(afterRevokeA1.status).toBe(401);

    const remainingRows = await getDb(workerEnv)
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.userId, userA['id']));
    expect(remainingRows).toEqual([]);
  });

  it('emits deterministic weak ETag on GET /api/auth/sessions, serves 304 on If-None-Match, and updates ETag on session change', async () => {
    const password = 'DomonWebSession123!';
    const email = `websess-etag-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.31',
      },
      body: JSON.stringify({ email, password, name: 'ETag User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie1 = extractCookieHeader(signUpRes.headers.getSetCookie());

    const firstRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookie1, Origin: 'https://domon.test' },
    });
    expect(firstRes.status).toBe(200);
    expect(firstRes.headers.get('cache-control')).toBe('no-store');
    const firstEtag = firstRes.headers.get('etag');
    expect(firstEtag).toBeTruthy();
    expect(firstEtag?.startsWith('W/"')).toBe(true);

    const secondRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookie1, Origin: 'https://domon.test' },
    });
    expect(secondRes.status).toBe(200);
    expect(secondRes.headers.get('etag')).toBe(firstEtag);

    const notModifiedRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: {
        Cookie: cookie1,
        Origin: 'https://domon.test',
        'If-None-Match': firstEtag ?? '',
      },
    });
    expect(notModifiedRes.status).toBe(304);
    expect(await notModifiedRes.text()).toBe('');
    expect(notModifiedRes.headers.get('etag')).toBe(firstEtag);
    expect(notModifiedRes.headers.get('cache-control')).toBe('no-store');
    expect(notModifiedRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(notModifiedRes.headers.get('x-frame-options')).toBe('DENY');
    expect(notModifiedRes.headers.get('referrer-policy')).toBe('no-referrer');

    const staleRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: {
        Cookie: cookie1,
        Origin: 'https://domon.test',
        'If-None-Match': 'W/"stale-etag"',
      },
    });
    expect(staleRes.status).toBe(200);

    const signInRes = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.31',
      },
      body: JSON.stringify({ email, password }),
    });
    expect(signInRes.status).toBe(200);

    const afterChangeRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: {
        Cookie: cookie1,
        Origin: 'https://domon.test',
        'If-None-Match': firstEtag ?? '',
      },
    });
    expect(afterChangeRes.status).toBe(200);
    const updatedEtag = afterChangeRes.headers.get('etag');
    expect(updatedEtag).toBeTruthy();
    expect(updatedEtag).not.toBe(firstEtag);
  });

  it('revokes single own session idempotently on DELETE /api/auth/sessions/:sessionId with origin, CSRF, bodyLimit, and cross-user isolation', async () => {
    const password = 'DomonWebSession123!';
    const emailA = `websess-del-a-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpA1 = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.32',
      },
      body: JSON.stringify({ email: emailA, password, name: 'Delete User A' }),
    });
    expect(signUpA1.status).toBe(200);
    const cookieA1 = extractCookieHeader(signUpA1.headers.getSetCookie());

    await new Promise((r) => setTimeout(r, 15));

    const signInA2 = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.32',
      },
      body: JSON.stringify({ email: emailA, password }),
    });
    expect(signInA2.status).toBe(200);
    const cookieA2 = extractCookieHeader(signInA2.headers.getSetCookie());

    const emailB = `websess-del-b-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpB = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.33',
      },
      body: JSON.stringify({ email: emailB, password, name: 'Delete User B' }),
    });
    expect(signUpB.status).toBe(200);
    const cookieB = extractCookieHeader(signUpB.headers.getSetCookie());

    const listARes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookieA2, Origin: 'https://domon.test' },
    });
    expect(listARes.status).toBe(200);
    const etagBeforeDelete = listARes.headers.get('etag');
    const listABody = await readJsonRecord(listARes);
    const sessionsA = listABody['sessions'];
    if (!Array.isArray(sessionsA) || sessionsA.length !== 2) {
      throw new Error('Expected 2 sessions for user A');
    }
    const currentSessionA = sessionsA[0];
    const otherSessionA = sessionsA[1];
    if (
      !isRecord(currentSessionA) ||
      !isRecord(otherSessionA) ||
      typeof otherSessionA['id'] !== 'string' ||
      typeof currentSessionA['id'] !== 'string'
    ) {
      throw new Error('Expected session ids');
    }
    const targetSessionId = otherSessionA['id'];

    const listBRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookieB, Origin: 'https://domon.test' },
    });
    const listBBody = await readJsonRecord(listBRes);
    const sessionsB = listBBody['sessions'];
    if (!Array.isArray(sessionsB) || !isRecord(sessionsB[0]) || typeof sessionsB[0]['id'] !== 'string') {
      throw new Error('Expected session id for user B');
    }
    const sessionBId = sessionsB[0]['id'];

    const sessionARes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookieA2, Origin: 'https://domon.test' },
    });
    const sessionABody = await readJsonRecord(sessionARes);
    if (typeof sessionABody['csrf_token'] !== 'string') {
      throw new Error('Expected csrf_token');
    }
    const csrfA2 = sessionABody['csrf_token'];

    const guestDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: { Origin: 'https://domon.test' },
    });
    expect(guestDelRes.status).toBe(401);

    const badOriginDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://evil.example',
        'X-CSRF-Token': csrfA2,
      },
    });
    expect(badOriginDelRes.status).toBe(403);
    expect(await readJsonRecord(badOriginDelRes)).toMatchObject({ code: 'origin_invalid' });

    const noOriginDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        'X-CSRF-Token': csrfA2,
      },
    });
    expect(noOriginDelRes.status).toBe(403);
    expect(await readJsonRecord(noOriginDelRes)).toMatchObject({ code: 'origin_invalid' });

    const noCsrfDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
      },
    });
    expect(noCsrfDelRes.status).toBe(403);
    expect(await readJsonRecord(noCsrfDelRes)).toMatchObject({ code: 'csrf_invalid' });

    const oversizedDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
        'X-CSRF-Token': csrfA2,
        'Content-Type': 'application/json',
      },
      body: 'x'.repeat(65 * 1024),
    });
    expect(oversizedDelRes.status).toBe(413);

    const crossUserDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${sessionBId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
        'X-CSRF-Token': csrfA2,
      },
    });
    expect(crossUserDelRes.status).toBe(200);
    expect(await readJsonRecord(crossUserDelRes)).toEqual({
      ok: true,
      id: sessionBId,
      revoked: false,
    });

    const userBStillAliveRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookieB, Origin: 'https://domon.test' },
    });
    expect(userBStillAliveRes.status).toBe(200);

    const delOwnRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
        'X-CSRF-Token': csrfA2,
      },
    });
    expect(delOwnRes.status).toBe(200);
    expect(delOwnRes.headers.get('cache-control')).toBe('no-store');
    expect(await readJsonRecord(delOwnRes)).toEqual({
      ok: true,
      id: targetSessionId,
      revoked: true,
    });

    const idempotentDelRes = await SELF.fetch(`https://domon.test/api/auth/sessions/${targetSessionId}`, {
      method: 'DELETE',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
        'X-CSRF-Token': csrfA2,
      },
    });
    expect(idempotentDelRes.status).toBe(200);
    expect(await readJsonRecord(idempotentDelRes)).toEqual({
      ok: true,
      id: targetSessionId,
      revoked: false,
    });

    const revokedCookieRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookieA1, Origin: 'https://domon.test' },
    });
    expect(revokedCookieRes.status).toBe(401);

    const remainingSessionListRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: {
        Cookie: cookieA2,
        Origin: 'https://domon.test',
        'If-None-Match': etagBeforeDelete ?? '',
      },
    });
    expect(remainingSessionListRes.status).toBe(200);
    expect(remainingSessionListRes.headers.get('etag')).not.toBe(etagBeforeDelete);
    const remainingBody = await readJsonRecord(remainingSessionListRes);
    const remainingSessions = remainingBody['sessions'];
    if (!Array.isArray(remainingSessions)) throw new Error('Expected sessions array');
    expect(remainingSessions).toHaveLength(1);
    expect(isRecord(remainingSessions[0]) ? remainingSessions[0]['id'] : undefined).toBe(
      currentSessionA['id'],
    );
  });

  it('Wave 186B: rejects missing/cross-origin/null Origin and missing/forged/Bidi CSRF tokens fail-closed', async () => {
    const email = `websess-csrf-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonWebSession123!';
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.34',
      },
      body: JSON.stringify({ email, password, name: 'CSRF Guard User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    for (const badOrigin of [undefined, 'null', 'https://evil.test', 'http://domon.test']) {
      const headers: Record<string, string> = { Cookie: cookie };
      if (badOrigin !== undefined) headers['Origin'] = badOrigin;
      const res = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
        method: 'POST',
        headers,
      });
      expect(res.status).toBe(403);
      expect((await readJsonRecord(res))['code']).toBe('origin_invalid');
    }

    const sessionRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(sessionRes.status).toBe(200);
    const validCsrf = (await readJsonRecord(sessionRes))['csrf_token'];
    if (typeof validCsrf !== 'string') throw new Error('Expected csrf_token');

    for (const badCsrf of [undefined, '', 'forged-csrf-token', `${validCsrf}\u202e`, `${validCsrf}\u200b`]) {
      const headers: Record<string, string> = {
        Cookie: cookie,
        Origin: 'https://domon.test',
      };
      if (badCsrf !== undefined) headers['X-CSRF-Token'] = badCsrf;
      const res = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
        method: 'POST',
        headers,
      });
      expect(res.status).toBe(403);
      expect((await readJsonRecord(res))['code']).toBe('csrf_invalid');
    }

    const unauthDel = await SELF.fetch('https://domon.test/api/auth/sessions/nonexistent-id', {
      method: 'DELETE',
      headers: { Origin: 'https://domon.test', 'X-CSRF-Token': validCsrf },
    });
    expect([401, 403]).toContain(unauthDel.status);
  });

  it('Wave 320: concurrent revoke-all and session reads settle consistently with zero surviving D1 sessions', async () => {
    const email = `websess-race-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonWebSession123!';
    const clientIp = '198.51.100.220';

    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': clientIp,
      },
      body: JSON.stringify({ email, password, name: 'Race User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const sessionRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
    });
    expect(sessionRes.status).toBe(200);
    const sessionBody = await readJsonRecord(sessionRes);
    const csrfToken = sessionBody['csrf_token'];
    const userRec = sessionBody['user'];
    if (typeof csrfToken !== 'string' || !isRecord(userRec) || typeof userRec['id'] !== 'string') {
      throw new Error('Expected csrf_token and user.id');
    }

    const [revokeA, revokeB, readRace] = await Promise.all([
      SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: 'https://domon.test',
          'X-CSRF-Token': csrfToken,
          'CF-Connecting-IP': clientIp,
        },
      }),
      SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: 'https://domon.test',
          'X-CSRF-Token': csrfToken,
          'CF-Connecting-IP': clientIp,
        },
      }),
      SELF.fetch('https://domon.test/api/auth/session', {
        method: 'GET',
        headers: { Cookie: cookie, Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
      }),
    ]);

    expect([200, 401]).toContain(revokeA.status);
    expect([200, 401]).toContain(revokeB.status);
    expect([200, 401]).toContain(readRace.status);

    const afterRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
    });
    expect(afterRes.status).toBe(401);
    expect((await readJsonRecord(afterRes))['code']).toBe('no_session');

    const remaining = await getDb(workerEnv)
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.userId, userRec['id']))
      .all();
    expect(remaining).toHaveLength(0);
  });

  it('rejects cross-origin DELETE /api/auth/session and mixed-case Sec-Fetch-Site: Cross-Site', async () => {
    const email = `cors-session-${crypto.randomUUID()}@domon.test`;
    const password = 'DomonWebSession123!';
    const clientIp = '198.51.100.221';

    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': clientIp,
      },
      body: JSON.stringify({ email, password, name: 'CORS Guard User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const crossDeleteRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'DELETE',
      headers: { Cookie: cookie, Origin: 'https://evil.example', 'CF-Connecting-IP': clientIp },
    });
    expect(crossDeleteRes.status).toBe(403);

    const mixedCaseDeleteRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'DELETE',
      headers: { Cookie: cookie, 'Sec-Fetch-Site': 'Cross-Site', 'CF-Connecting-IP': clientIp },
    });
    expect(mixedCaseDeleteRes.status).toBe(403);

    const mixedCaseRevokeRes = await SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
      method: 'POST',
      headers: {
        Cookie: cookie,
        Origin: 'https://domon.test',
        'Sec-Fetch-Site': 'Cross-Site',
        'CF-Connecting-IP': clientIp,
      },
    });
    expect(mixedCaseRevokeRes.status).toBe(403);
  });

  it('cascades DELETE /api/auth/sessions/:sessionId to OAuth tokens and DSH session revocation (fail-closed on DSH outage)', async () => {
    const email = `websess-cascade-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonWebSession123!';
    const clientIp = '198.51.100.222';

    const signUp1 = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
      body: JSON.stringify({ email, password, name: 'Cascade User' }),
    });
    expect(signUp1.status).toBe(200);
    const cookie1 = extractCookieHeader(signUp1.headers.getSetCookie());

    await new Promise((r) => setTimeout(r, 15));

    const signIn2 = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
      body: JSON.stringify({ email, password }),
    });
    expect(signIn2.status).toBe(200);
    const cookie2 = extractCookieHeader(signIn2.headers.getSetCookie());

    const sessRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie2, Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
    });
    expect(sessRes.status).toBe(200);
    const sessBody = await readJsonRecord(sessRes);
    const userObj = sessBody['user'];
    const csrfToken = sessBody['csrf_token'];
    if (!isRecord(userObj) || typeof userObj['id'] !== 'string' || typeof csrfToken !== 'string') {
      throw new Error('Expected user.id and csrf_token');
    }
    const userId = userObj['id'];

    const listRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      method: 'GET',
      headers: { Cookie: cookie2, Origin: 'https://domon.test', 'CF-Connecting-IP': clientIp },
    });
    const listBody = await readJsonRecord(listRes);
    const sessionList = listBody['sessions'];
    if (!Array.isArray(sessionList) || sessionList.length !== 2) {
      throw new Error('Expected 2 sessions');
    }
    const currentSess = sessionList.find((s) => isRecord(s) && s['current'] === true);
    const siblingSess = sessionList.find((s) => isRecord(s) && s['current'] === false);
    if (
      !isRecord(currentSess) ||
      !isRecord(siblingSess) ||
      typeof currentSess['id'] !== 'string' ||
      typeof siblingSess['id'] !== 'string'
    ) {
      throw new Error('Expected current and sibling session ids');
    }
    const currentSessionId = currentSess['id'];
    const siblingSessionId = siblingSess['id'];

    const db = getDb(workerEnv);
    const clientId = `client_${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date();
    const later = new Date(Date.now() + 3_600_000);
    await db.insert(appOauthClients).values({
      id: clientId,
      clientId,
      redirectUris: JSON.stringify(['https://domon.test/cb']),
      createdAt: now,
      updatedAt: now,
    });

    const siblingRefreshId = `rt_sib_${crypto.randomUUID().slice(0, 8)}`;
    const currentRefreshId = `rt_cur_${crypto.randomUUID().slice(0, 8)}`;
    const siblingAccessId = `at_sib_${crypto.randomUUID().slice(0, 8)}`;
    const currentAccessId = `at_cur_${crypto.randomUUID().slice(0, 8)}`;

    await db.insert(appOauthRefreshTokens).values([
      {
        id: siblingRefreshId,
        token: `tok_${siblingRefreshId}`,
        clientId,
        sessionId: siblingSessionId,
        userId,
        expiresAt: later,
        createdAt: now,
        scopes: 'app:identity',
      },
      {
        id: currentRefreshId,
        token: `tok_${currentRefreshId}`,
        clientId,
        sessionId: currentSessionId,
        userId,
        expiresAt: later,
        createdAt: now,
        scopes: 'app:identity',
      },
    ]);
    await db.insert(appOauthAccessTokens).values([
      {
        id: siblingAccessId,
        token: `tok_${siblingAccessId}`,
        clientId,
        sessionId: siblingSessionId,
        userId,
        refreshId: siblingRefreshId,
        expiresAt: later,
        createdAt: now,
        scopes: 'app:identity',
      },
      {
        id: currentAccessId,
        token: `tok_${currentAccessId}`,
        clientId,
        sessionId: currentSessionId,
        userId,
        refreshId: currentRefreshId,
        expiresAt: later,
        createdAt: now,
        scopes: 'app:identity',
      },
    ]);

    const app = createDomonAuthApp();
    const dshCalls: Array<{ readonly user: string | null; readonly session: string | null }> = [];
    let dshStatus = 503;
    const envWithDsh: DomonAuthBindings = {
      ...workerEnv,
      DSH_ENABLED: '1',
      DSH_PLATFORM_SERVICE: {
        async fetch(input: RequestInfo | URL): Promise<Response> {
          const req = input instanceof Request ? input : new Request(input);
          dshCalls.push({
            user: req.headers.get('x-domon-dsh-user'),
            session: req.headers.get('x-domon-dsh-session'),
          });
          return new Response(null, { status: dshStatus });
        },
        connect(): never {
          throw new Error('connect not used in revocation test');
        },
      },
    };

    // Fail-closed when DSH session revocation is unavailable: session must survive in D1
    const failedDel = await app.fetch(
      new Request(`https://domon.test/api/auth/sessions/${encodeURIComponent(siblingSessionId)}`, {
        method: 'DELETE',
        headers: {
          Cookie: cookie2,
          Origin: 'https://domon.test',
          'X-CSRF-Token': csrfToken,
          'CF-Connecting-IP': clientIp,
        },
      }),
      envWithDsh,
    );
    expect(failedDel.status).toBeGreaterThanOrEqual(500);
    expect(dshCalls).toEqual([{ user: userId, session: siblingSessionId }]);
    const survivingSession = await db
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.id, siblingSessionId))
      .get();
    expect(survivingSession?.id).toBe(siblingSessionId);

    // When DSH revocation succeeds (204), session + bound OAuth tokens are revoked while sibling current session survives
    dshStatus = 204;
    const okDel = await app.fetch(
      new Request(`https://domon.test/api/auth/sessions/${encodeURIComponent(siblingSessionId)}`, {
        method: 'DELETE',
        headers: {
          Cookie: cookie2,
          Origin: 'https://domon.test',
          'X-CSRF-Token': csrfToken,
          'CF-Connecting-IP': clientIp,
        },
      }),
      envWithDsh,
    );
    expect(okDel.status).toBe(200);
    expect(await readJsonRecord(okDel)).toEqual({
      ok: true,
      id: siblingSessionId,
      revoked: true,
    });
    expect(dshCalls).toEqual([
      { user: userId, session: siblingSessionId },
      { user: userId, session: siblingSessionId },
    ]);

    const remainingAccess = await db
      .select({ id: appOauthAccessTokens.id, sessionId: appOauthAccessTokens.sessionId })
      .from(appOauthAccessTokens)
      .where(eq(appOauthAccessTokens.clientId, clientId))
      .all();
    expect(remainingAccess).toEqual([{ id: currentAccessId, sessionId: currentSessionId }]);

    const remainingRefresh = await db
      .select({ id: appOauthRefreshTokens.id, sessionId: appOauthRefreshTokens.sessionId })
      .from(appOauthRefreshTokens)
      .where(eq(appOauthRefreshTokens.clientId, clientId))
      .all();
    expect(remainingRefresh).toEqual([{ id: currentRefreshId, sessionId: currentSessionId }]);

    // Revoked session cookie1 is rejected; active session cookie2 remains valid
    const cookie1After = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie1, Origin: 'https://domon.test' },
    });
    expect(cookie1After.status).toBe(401);
  });
});
