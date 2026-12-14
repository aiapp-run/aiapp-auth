import { SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';

const ORIGIN = 'https://domon.test';

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

function expectSecurityHeaders(headers: Headers, cacheControl = 'private, no-store') {
  expect(headers.get('x-content-type-options')).toBe('nosniff');
  expect(headers.get('x-frame-options')).toBe('DENY');
  expect(headers.get('cache-control')).toBe(cacheControl);
}

async function signUpUser(prefix: string, ip: string): Promise<string> {
  const email = `${prefix}-${crypto.randomUUID().slice(0, 8)}@domon.test`;
  const res = await SELF.fetch(`${ORIGIN}/api/auth/sign-up/email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN, 'CF-Connecting-IP': ip },
    body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: prefix }),
  });
  expect(res.status).toBe(200);
  return extractCookieHeader(res.headers.getSetCookie());
}

async function signInSession(email: string, ip: string): Promise<string> {
  const res = await SELF.fetch(`${ORIGIN}/api/auth/sign-in/email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: ORIGIN, 'CF-Connecting-IP': ip },
    body: JSON.stringify({ email, password: 'DomonTestPassword123!' }),
  });
  expect(res.status).toBe(200);
  return extractCookieHeader(res.headers.getSetCookie());
}

async function readSessionInfo(cookie: string): Promise<{ user: { id: string }; csrf_token: string }> {
  const res = await SELF.fetch(`${ORIGIN}/api/auth/session`, {
    headers: { Cookie: cookie, Origin: ORIGIN },
  });
  expect(res.status).toBe(200);
  return (await res.json()) as { user: { id: string }; csrf_token: string };
}

async function listSessionIds(cookie: string): Promise<string[]> {
  const res = await SELF.fetch(`${ORIGIN}/api/auth/sessions`, {
    headers: { Cookie: cookie, Origin: ORIGIN },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { sessions: Array<{ id: string }> };
  return body.sessions.map((s) => s.id);
}

const FORGED_COOKIE = 'better-auth.session_token=matrix-forged-invalid-token';

describe('401 authentication isolation matrix (missing / forged / revoked sessions)', () => {
  it('fails closed with 401 on missing or forged sessions across snapshot, web-session, and app-identity surfaces', async () => {
    const noAuthGet = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`);
    expect(noAuthGet.status).toBe(401);
    expectSecurityHeaders(noAuthGet.headers);
    expect(await noAuthGet.json()).toEqual({ error: 'UNAUTHORIZED', message: 'Authentication required' });

    for (const [method, path, body, cacheControl] of [
      ['GET', '/api/dsh/config-snapshot', undefined, 'private, no-store'],
      [
        'PUT',
        '/api/dsh/config-snapshot',
        JSON.stringify({ entries: { k: { value: 1, updated_at: Date.now() } } }),
        'private, no-store',
      ],
      ['DELETE', '/api/dsh/config-snapshot/matrix-key', undefined, 'private, no-store'],
      ['GET', '/api/app-identity/authorizations', undefined, 'no-store'],
    ] as const) {
      const forged = await SELF.fetch(`${ORIGIN}${path}`, {
        method,
        headers: {
          Cookie: FORGED_COOKIE,
          ...(method === 'PUT' ? { 'Content-Type': 'application/json' } : {}),
        },
        ...(body !== undefined ? { body } : {}),
      });
      expect(forged.status).toBe(401);
      expectSecurityHeaders(forged.headers, cacheControl);
      const forgedBody = (await forged.json()) as { error?: unknown };
      expect(forgedBody.error).toBe('UNAUTHORIZED');
    }

    const forgedWebSession = await SELF.fetch(`${ORIGIN}/api/auth/session`, {
      headers: { Cookie: FORGED_COOKIE, Origin: ORIGIN },
    });
    expect(forgedWebSession.status).toBe(401);
    expectSecurityHeaders(forgedWebSession.headers, 'no-store');
    expect(await forgedWebSession.json()).toEqual({ code: 'no_session', message: 'No live cookie session' });

    const noAuthSessions = await SELF.fetch(`${ORIGIN}/api/auth/sessions`, { headers: { Origin: ORIGIN } });
    expect(noAuthSessions.status).toBe(401);
    expect(await noAuthSessions.json()).toEqual({ code: 'no_session', message: 'No live cookie session' });
  });

  it('rejects a revoked sibling session with 401 while the revoking session stays live', async () => {
    const cookieA1 = await signUpUser('matrix-revoke-a', '198.51.100.61');
    const aEmail = await userEmail(cookieA1);
    const cookieA2 = await signInSession(aEmail, '198.51.100.62');

    const a1Info = await readSessionInfo(cookieA1);
    const aSessionIds = await listSessionIds(cookieA1);
    expect(aSessionIds.length).toBe(2);
    const a2SessionId = aSessionIds[0]!;

    const revokeRes = await SELF.fetch(`${ORIGIN}/api/auth/sessions/${encodeURIComponent(a2SessionId)}`, {
      method: 'DELETE',
      headers: { Cookie: cookieA1, Origin: ORIGIN, 'X-CSRF-Token': a1Info.csrf_token },
    });
    expect(revokeRes.status).toBe(200);
    expect(await revokeRes.json()).toEqual({ ok: true, id: a2SessionId, revoked: true });

    const revokedGet = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      headers: { Cookie: cookieA2 },
    });
    expect(revokedGet.status).toBe(401);
    expectSecurityHeaders(revokedGet.headers);

    const siblingGet = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      headers: { Cookie: cookieA1 },
    });
    expect(siblingGet.status).toBe(200);
  });

  it('invalidates every session after revoke-all with 401 on all previously live cookies', async () => {
    const cookieB1 = await signUpUser('matrix-revoke-all-b', '198.51.100.63');
    const bEmail = await userEmail(cookieB1);
    const cookieB2 = await signInSession(bEmail, '198.51.100.64');
    const b1Info = await readSessionInfo(cookieB1);

    const revokeAllRes = await SELF.fetch(`${ORIGIN}/api/auth/sessions/revoke-all`, {
      method: 'POST',
      headers: { Cookie: cookieB1, Origin: ORIGIN, 'X-CSRF-Token': b1Info.csrf_token },
    });
    expect(revokeAllRes.status).toBe(200);

    for (const deadCookie of [cookieB1, cookieB2]) {
      const deadGet = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
        headers: { Cookie: deadCookie },
      });
      expect(deadGet.status).toBe(401);
      const deadSession = await SELF.fetch(`${ORIGIN}/api/auth/session`, {
        headers: { Cookie: deadCookie, Origin: ORIGIN },
      });
      expect(deadSession.status).toBe(401);
    }
  });
});

async function userEmail(cookie: string): Promise<string> {
  const res = await SELF.fetch(`${ORIGIN}/api/auth/session`, {
    headers: { Cookie: cookie, Origin: ORIGIN },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { user: { email: string } };
  return body.user.email;
}

describe('403 authorization isolation matrix (origin / CSRF / cross-subject)', () => {
  let cookieA = '';
  let cookieB = '';
  let csrfA = '';
  let csrfA2 = '';
  let cookieA2 = '';

  beforeAll(async () => {
    cookieA = await signUpUser('matrix-forbidden-a', '198.51.100.65');
    cookieB = await signUpUser('matrix-forbidden-b', '198.51.100.66');
    csrfA = (await readSessionInfo(cookieA)).csrf_token;
    const aEmail = await userEmail(cookieA);
    cookieA2 = await signInSession(aEmail, '198.51.100.67');
    csrfA2 = (await readSessionInfo(cookieA2)).csrf_token;
  });

  const deleteSession = (sessionId: string, extraHeaders: Record<string, string>) =>
    SELF.fetch(`${ORIGIN}/api/auth/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
      headers: { Cookie: cookieA, 'Content-Type': 'application/json', ...extraHeaders },
    });

  it('rejects cross-origin and missing-origin revocation mutations with 403 origin_invalid', async () => {
    const crossOriginRes = await deleteSession('matrix-target-session', {
      Origin: 'https://evil.example',
      'X-CSRF-Token': csrfA,
    });
    expect(crossOriginRes.status).toBe(403);
    expectSecurityHeaders(crossOriginRes.headers, 'no-store');
    expect(await crossOriginRes.json()).toEqual({ code: 'origin_invalid', message: 'Invalid origin' });

    const noOriginRes = await deleteSession('matrix-target-session', {
      'X-CSRF-Token': csrfA,
    });
    expect(noOriginRes.status).toBe(403);
    expect(await noOriginRes.json()).toEqual({ code: 'origin_invalid', message: 'Invalid origin' });
  });

  it('rejects foreign-session and foreign-user CSRF tokens with 403 csrf_invalid', async () => {
    const bSessionIds = await listSessionIds(cookieB);
    expect(bSessionIds.length).toBeGreaterThanOrEqual(1);

    const crossSessionRes = await deleteSession(bSessionIds[0]!, {
      Origin: ORIGIN,
      'X-CSRF-Token': csrfA2,
    });
    expect(crossSessionRes.status).toBe(403);
    expectSecurityHeaders(crossSessionRes.headers, 'no-store');
    expect(await crossSessionRes.json()).toEqual({ code: 'csrf_invalid', message: 'Invalid CSRF token' });

    const csrfB = (await readSessionInfo(cookieB)).csrf_token;
    const crossUserRes = await deleteSession('matrix-target-session', {
      Origin: ORIGIN,
      'X-CSRF-Token': csrfB,
    });
    expect(crossUserRes.status).toBe(403);
    expect(await crossUserRes.json()).toEqual({ code: 'csrf_invalid', message: 'Invalid CSRF token' });
  });

  it('denies cross-subject session revocation by user scoping without mutating the foreign session', async () => {
    const bSessionIds = await listSessionIds(cookieB);
    const scopedRes = await deleteSession(bSessionIds[0]!, {
      Origin: ORIGIN,
      'X-CSRF-Token': csrfA,
    });
    expect(scopedRes.status).toBe(200);
    expect(await scopedRes.json()).toEqual({ ok: true, id: bSessionIds[0], revoked: false });

    const bAfter = await listSessionIds(cookieB);
    expect(bAfter).toEqual(bSessionIds);
  });

  it('enforces same-origin on app-identity revocation with 403 SAME_ORIGIN_REQUIRED', async () => {
    const crossOriginRevoke = await SELF.fetch(`${ORIGIN}/api/app-identity/revoke`, {
      method: 'POST',
      headers: {
        Cookie: cookieA,
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ clientId: 'matrix-client', consentId: 'matrix-consent' }),
    });
    expect(crossOriginRevoke.status).toBe(403);
    expectSecurityHeaders(crossOriginRevoke.headers, 'no-store');
    expect(await crossOriginRevoke.json()).toEqual({ error: 'SAME_ORIGIN_REQUIRED' });
  });

  it('rejects cross-site sign-out through the shared before-hook with 403', async () => {
    const crossSiteSignOut = await SELF.fetch(`${ORIGIN}/api/auth/sign-out`, {
      method: 'POST',
      headers: {
        Cookie: cookieA,
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(crossSiteSignOut.status).toBe(403);
  });

  it('keeps config-snapshot state subject-isolated between two live sessions', async () => {
    const now = Date.now();
    const putA = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({ entries: { 'matrix-key-a': { value: 'from-a', updated_at: now } } }),
    });
    expect(putA.status).toBe(200);

    const getB = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      headers: { Cookie: cookieB },
    });
    expect(getB.status).toBe(200);
    const bodyB = (await getB.json()) as { entries: Record<string, unknown> };
    expect(bodyB.entries['matrix-key-a']).toBeUndefined();

    const putB = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookieB },
      body: JSON.stringify({ entries: { 'matrix-key-b': { value: 'from-b', updated_at: now } } }),
    });
    expect(putB.status).toBe(200);

    const getA = await SELF.fetch(`${ORIGIN}/api/dsh/config-snapshot`, {
      headers: { Cookie: cookieA },
    });
    expect(getA.status).toBe(200);
    const bodyA = (await getA.json()) as { entries: Record<string, unknown> };
    expect(bodyA.entries['matrix-key-a']).toBeDefined();
    expect(bodyA.entries['matrix-key-b']).toBeUndefined();
  });
});
