import { env, SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { getDb } from '../src/db/client';
import { appOauthConsents } from '../src/db/schema';
import { ensureManagedOAuthClient, type DomonAuthBindings } from '../src/index';

const workerEnv: DomonAuthBindings = env;

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

function expectSecurityHeaders(headers: Headers) {
  expect(headers.get('x-content-type-options')).toBe('nosniff');
  expect(headers.get('x-frame-options')).toBe('DENY');
  expect(headers.get('referrer-policy')).toBe('no-referrer');
  expect(headers.get('cache-control')).toBe('no-store');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

async function readJsonRecord(res: Response): Promise<Record<string, unknown>> {
  const data: unknown = await res.json();
  if (!isRecord(data)) throw new Error('Expected JSON object');
  return data;
}

describe('GET /api/app-identity/authorizations ETag & 304', () => {
  it('returns weak ETag, serves 304 on If-None-Match hit, and invalidates ETag after revoke', async () => {
    const email = `authz-etag-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonAuthzEtag123!';

    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password, name: 'Authz ETag User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const sessionRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'GET',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(sessionRes.status).toBe(200);
    const sessionBody = await readJsonRecord(sessionRes);
    const userObj = sessionBody['user'];
    if (!isRecord(userObj) || typeof userObj['id'] !== 'string') {
      throw new Error('Expected user.id');
    }
    const userId = userObj['id'];

    const storeClient = await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const consentId = `consent-${crypto.randomUUID()}`;
    const now = new Date();
    await getDb(workerEnv).insert(appOauthConsents).values({
      id: consentId,
      clientId: storeClient.clientId,
      userId,
      scopes: 'openid profile email',
      createdAt: now,
      updatedAt: now,
    });

    const firstRes = await SELF.fetch('https://domon.test/api/app-identity/authorizations', {
      method: 'GET',
      headers: { Cookie: cookie },
    });
    expect(firstRes.status).toBe(200);
    expectSecurityHeaders(firstRes.headers);
    const firstEtag = firstRes.headers.get('etag');
    expect(firstEtag).toBeTruthy();
    expect(firstEtag).toMatch(/^W\/"[0-9a-f]+"$/);
    const firstBody = await readJsonRecord(firstRes);
    const firstAuthz = firstBody['authorizations'];
    expect(Array.isArray(firstAuthz)).toBe(true);
    if (!Array.isArray(firstAuthz) || !isRecord(firstAuthz[0])) {
      throw new Error('Expected authorizations[0]');
    }
    expect(firstAuthz).toHaveLength(1);
    expect(firstAuthz[0]['consentId']).toBe(consentId);

    const notModifiedRes = await SELF.fetch('https://domon.test/api/app-identity/authorizations', {
      method: 'GET',
      headers: {
        Cookie: cookie,
        'If-None-Match': firstEtag!,
      },
    });
    expect(notModifiedRes.status).toBe(304);
    expectSecurityHeaders(notModifiedRes.headers);
    expect(notModifiedRes.headers.get('etag')).toBe(firstEtag);
    expect(await notModifiedRes.text()).toBe('');

    const revokeRes = await SELF.fetch('https://domon.test/api/app-identity/revoke', {
      method: 'POST',
      headers: {
        Cookie: cookie,
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ clientId: storeClient.clientId, consentId }),
    });
    expect(revokeRes.status).toBe(200);

    const afterRevokeRes = await SELF.fetch('https://domon.test/api/app-identity/authorizations', {
      method: 'GET',
      headers: {
        Cookie: cookie,
        'If-None-Match': firstEtag!,
      },
    });
    expect(afterRevokeRes.status).toBe(200);
    expectSecurityHeaders(afterRevokeRes.headers);
    const newEtag = afterRevokeRes.headers.get('etag');
    expect(newEtag).toMatch(/^W\/"[0-9a-f]+"$/);
    expect(newEtag).not.toBe(firstEtag);
    const afterBody = await readJsonRecord(afterRevokeRes);
    expect(afterBody['authorizations']).toEqual([]);

    const quotedComma304 = await SELF.fetch(
      'https://domon.test/api/app-identity/authorizations',
      {
        headers: {
          Cookie: cookie,
          'If-None-Match': `"other,tag", ${newEtag!}`,
        },
      },
    );
    expect(quotedComma304.status).toBe(304);

    const unclosedQuote200 = await SELF.fetch(
      'https://domon.test/api/app-identity/authorizations',
      {
        headers: {
          Cookie: cookie,
          'If-None-Match': `"unclosed, ${newEtag!}`,
        },
      },
    );
    expect(unclosedQuote200.status).toBe(200);

    const unauthRes = await SELF.fetch('https://domon.test/api/app-identity/authorizations');
    expect(unauthRes.status).toBe(401);
    expect(unauthRes.headers.get('cache-control')).toBe('no-store');
    expect(unauthRes.headers.get('x-content-type-options')).toBe('nosniff');

    const badCtxRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: { Origin: 'https://domon.test', 'Content-Type': 'application/json' },
      body: 'not-json',
    });
    expect(badCtxRes.status).toBe(400);
    expect(badCtxRes.headers.get('cache-control')).toBe('no-store');
    expect(badCtxRes.headers.get('x-content-type-options')).toBe('nosniff');
  });
});
