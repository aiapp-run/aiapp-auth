import { SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { CONFIG_SNAPSHOT_VERSION } from '../src/routes/dsh-config-snapshot';

function opaqueOf(etag: string): string {
  return etag.replace(/^W\//, '');
}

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
}

async function signUpUser(prefix: string): Promise<string> {
  const email = `${prefix}-${crypto.randomUUID().slice(0, 8)}@domon.test`;
  const res = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
    body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: prefix }),
  });
  expect(res.status).toBe(200);
  return extractCookieHeader(res.headers.getSetCookie());
}

describe('DSH config-snapshot DELETE and ETag/304', () => {
  let cookieA = '';
  let cookieB = '';

  beforeAll(async () => {
    cookieA = await signUpUser('snap-user-a');
    cookieB = await signUpUser('snap-user-b');
  });

  it('requires authentication on DELETE /api/dsh/config-snapshot/:key', async () => {
    const res = await SELF.fetch('https://domon.test/api/dsh/config-snapshot/some-key', {
      method: 'DELETE',
    });
    expect(res.status).toBe(401);
    expectSecurityHeaders(res.headers);
    expect(res.headers.get('cache-control')).toBe('private, no-store');
  });

  it('enforces printable ASCII and reserved key/prefix rejection on DELETE', async () => {
    const nonAsciiRes = await SELF.fetch(
      `https://domon.test/api/dsh/config-snapshot/${encodeURIComponent('bad-key-é')}`,
      { method: 'DELETE', headers: { Cookie: cookieA } },
    );
    expect(nonAsciiRes.status).toBe(400);
    expectSecurityHeaders(nonAsciiRes.headers);
    expect(nonAsciiRes.headers.get('cache-control')).toBe('private, no-store');

    const controlCharRes = await SELF.fetch(
      'https://domon.test/api/dsh/config-snapshot/bad%0Akey',
      { method: 'DELETE', headers: { Cookie: cookieA } },
    );
    expect(controlCharRes.status).toBe(400);

    const reservedKeyRes = await SELF.fetch(
      'https://domon.test/api/dsh/config-snapshot/dsh-settings-overrides',
      { method: 'DELETE', headers: { Cookie: cookieA } },
    );
    expect(reservedKeyRes.status).toBe(400);

    const reservedPrefixRes = await SELF.fetch(
      `https://domon.test/api/dsh/config-snapshot/${encodeURIComponent('credential-ref:secret')}`,
      { method: 'DELETE', headers: { Cookie: cookieA } },
    );
    expect(reservedPrefixRes.status).toBe(400);
  });

  it('deletes only the caller entry and returns idempotent { ok, key, deleted } with headers', async () => {
    const now = Date.now();

    for (const [cookie, val] of [
      [cookieA, 'from-a'],
      [cookieB, 'from-b'],
    ] as const) {
      const putRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({
          entries: {
            'shared-key': { value: val, updated_at: now },
          },
        }),
      });
      expect(putRes.status).toBe(200);
    }

    const delFirst = await SELF.fetch('https://domon.test/api/dsh/config-snapshot/shared-key', {
      method: 'DELETE',
      headers: { Cookie: cookieA },
    });
    expect(delFirst.status).toBe(200);
    expectSecurityHeaders(delFirst.headers);
    expect(delFirst.headers.get('cache-control')).toBe('private, no-store');
    expect(await delFirst.json()).toEqual({ ok: true, key: 'shared-key', deleted: true });

    const delSecond = await SELF.fetch('https://domon.test/api/dsh/config-snapshot/shared-key', {
      method: 'DELETE',
      headers: { Cookie: cookieA },
    });
    expect(delSecond.status).toBe(200);
    expectSecurityHeaders(delSecond.headers);
    expect(delSecond.headers.get('cache-control')).toBe('private, no-store');
    expect(await delSecond.json()).toEqual({ ok: true, key: 'shared-key', deleted: false });

    const getA = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(getA.status).toBe(200);
    const snapA = (await getA.json()) as { entries: Record<string, unknown> };
    expect(snapA.entries['shared-key']).toBeUndefined();

    const getB = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieB },
    });
    expect(getB.status).toBe(200);
    const snapB = (await getB.json()) as { entries: Record<string, { value: unknown }> };
    expect(snapB.entries['shared-key']?.value).toBe('from-b');
  });

  it('emits deterministic ETag on GET and returns 304 Not Modified on matching If-None-Match', async () => {
    const now = Date.now();

    const putRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({
        entries: {
          'etag-key-b': { value: { n: 2 }, updated_at: now },
          'etag-key-a': { value: { n: 1 }, updated_at: now },
        },
      }),
    });
    expect(putRes.status).toBe(200);

    const get1 = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(get1.status).toBe(200);
    expectSecurityHeaders(get1.headers);
    expect(get1.headers.get('cache-control')).toBe('private, no-store');
    const etag1 = get1.headers.get('etag');
    expect(etag1).toBeTruthy();

    const get2 = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(get2.status).toBe(200);
    expect(get2.headers.get('etag')).toBe(etag1);

    const notModified = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA, 'If-None-Match': etag1! },
    });
    expect(notModified.status).toBe(304);
    expectSecurityHeaders(notModified.headers);
    expect(notModified.headers.get('cache-control')).toBe('private, no-store');
    expect(notModified.headers.get('etag')).toBe(etag1);
    expect(await notModified.text()).toBe('');

    const mismatch = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA, 'If-None-Match': '"stale-etag"' },
    });
    expect(mismatch.status).toBe(200);

    const delRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot/etag-key-a', {
      method: 'DELETE',
      headers: { Cookie: cookieA },
    });
    expect(delRes.status).toBe(200);

    const afterDel = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA, 'If-None-Match': etag1! },
    });
    expect(afterDel.status).toBe(200);
    expect(afterDel.headers.get('etag')).not.toBe(etag1);
  });

  it('enforces If-Match optimistic concurrency on PUT (200 on match, 409 conflict on stale, 400 on malformed, backward-compatible when omitted)', async () => {
    const initialGet = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(initialGet.status).toBe(200);
    const etagBefore = initialGet.headers.get('etag');
    expect(etagBefore).toBeTruthy();

    const t1 = Date.now();
    const matchedPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': etagBefore!,
      },
      body: JSON.stringify({
        entries: {
          'cas-key': { value: 'v1', updated_at: t1 },
        },
      }),
    });
    expect(matchedPut.status).toBe(200);
    expectSecurityHeaders(matchedPut.headers);
    expect(matchedPut.headers.get('cache-control')).toBe('private, no-store');
    const etagAfter = matchedPut.headers.get('etag');
    expect(etagAfter).toBeTruthy();
    expect(etagAfter).not.toBe(etagBefore);

    const stalePut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': etagBefore!,
      },
      body: JSON.stringify({
        entries: {
          'cas-key': { value: 'stale-overwrite', updated_at: t1 + 1000 },
        },
      }),
    });
    expect(stalePut.status).toBe(409);
    expectSecurityHeaders(stalePut.headers);
    expect(stalePut.headers.get('cache-control')).toBe('private, no-store');
    expect(stalePut.headers.get('etag')).toBe(etagAfter);
    const staleBody = (await stalePut.json()) as { code: string; etag: string };
    expect(staleBody.code).toBe('CONFLICT');
    expect(staleBody.etag).toBe(etagAfter);

    for (const badIfMatch of ['unquoted-etag', '"a", unquoted', '""', 'W/invalid']) {
      const badPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookieA,
          'If-Match': badIfMatch,
        },
        body: JSON.stringify({
          entries: {
            'cas-key': { value: 'malformed-overwrite', updated_at: t1 + 2000 },
          },
        }),
      });
      expect(badPut.status).toBe(400);
      expectSecurityHeaders(badPut.headers);
      expect(badPut.headers.get('cache-control')).toBe('private, no-store');
      const badBody = (await badPut.json()) as { code: string };
      expect(badBody.code).toBe('BAD_REQUEST');
    }

    const verifyGet = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(verifyGet.status).toBe(200);
    expect(verifyGet.headers.get('etag')).toBe(etagAfter);
    const verifyBody = (await verifyGet.json()) as {
      entries: Record<string, { value: unknown }>;
    };
    expect(verifyBody.entries['cas-key']?.value).toBe('v1');

    const weakCandidate = `W/${opaqueOf(etagAfter!)}`;
    const weakIfMatchPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': weakCandidate,
      },
      body: JSON.stringify({
        entries: {
          'cas-key': { value: 'weak-must-not-overwrite', updated_at: t1 + 4000 },
        },
      }),
    });
    expect(weakIfMatchPut.status).toBe(409);
    expect(weakIfMatchPut.headers.get('etag')).toBe(etagAfter);
    const weakBody = (await weakIfMatchPut.json()) as { code: string };
    expect(weakBody.code).toBe('CONFLICT');

    const strongIfMatchPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': opaqueOf(etagAfter!),
      },
      body: JSON.stringify({
        entries: {
          'cas-key': { value: 'v3-strong', updated_at: t1 + 5000 },
        },
      }),
    });
    expect(strongIfMatchPut.status).toBe(200);
    const strongIfMatchBody = (await strongIfMatchPut.json()) as { version: string };
    expect(strongIfMatchBody.version).toBe('dsh-config-snapshot/v1');

    const legacyPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
      },
      body: JSON.stringify({
        entries: {
          'cas-key': { value: 'v2-legacy', updated_at: t1 + 3000 },
        },
      }),
    });
    expect(legacyPut.status).toBe(200);
  });

  it('rejects a weak If-Match candidate with 409 then succeeds on strong ETag retry — full chain', async () => {
    const t = Date.now();
    const seeded = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({
        entries: { 'weak-chain-key': { value: 'base', updated_at: t } },
      }),
    });
    expect(seeded.status).toBe(200);
    const strongEtag = seeded.headers.get('etag');
    expect(strongEtag).toBeTruthy();
    expect(strongEtag!.startsWith('W/')).toBe(false);

    const weakPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': `W/${opaqueOf(strongEtag!)}`,
      },
      body: JSON.stringify({
        entries: { 'weak-chain-key': { value: 'weak-write', updated_at: t + 1000 } },
      }),
    });
    expect(weakPut.status).toBe(409);
    expect(weakPut.headers.get('etag')).toBe(strongEtag);
    expect((await weakPut.json()) as { code: string }).toMatchObject({ code: 'CONFLICT' });

    const reread = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(reread.status).toBe(200);
    expect(reread.headers.get('etag')).toBe(strongEtag);
    expect(
      ((await reread.json()) as { entries: Record<string, { value: unknown }> }).entries['weak-chain-key']?.value,
    ).toBe('base');

    const strongRetry = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': opaqueOf(strongEtag!),
      },
      body: JSON.stringify({
        entries: { 'weak-chain-key': { value: 'strong-write', updated_at: t + 2000 } },
      }),
    });
    expect(strongRetry.status).toBe(200);
    expect(strongRetry.headers.get('etag')).not.toBe(strongEtag);

    const verified = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(verified.status).toBe(200);
    expect(
      ((await verified.json()) as { entries: Record<string, { value: unknown }> }).entries['weak-chain-key']?.value,
    ).toBe('strong-write');

    const cleanup = await SELF.fetch('https://domon.test/api/dsh/config-snapshot/weak-chain-key', {
      method: 'DELETE',
      headers: { Cookie: cookieA },
    });
    expect(cleanup.status).toBe(200);
  });


  it('recovers from a real CAS conflict: 409 surfaces the latest ETag, client re-reads, retry succeeds', async () => {
    const initialGet = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(initialGet.status).toBe(200);
    const staleEtag = initialGet.headers.get('etag');
    expect(staleEtag).toBeTruthy();

    const t = Date.now();
    const winnerPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({
        entries: { 'cas-recovery-key': { value: 'winner', updated_at: t } },
      }),
    });
    expect(winnerPut.status).toBe(200);
    const latestEtag = winnerPut.headers.get('etag');
    expect(latestEtag).toBeTruthy();
    expect(latestEtag).not.toBe(staleEtag);

    const conflictPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': staleEtag!,
      },
      body: JSON.stringify({
        entries: { 'cas-recovery-key': { value: 'loser', updated_at: t + 1000 } },
      }),
    });
    expect(conflictPut.status).toBe(409);
    expectSecurityHeaders(conflictPut.headers);
    expect(conflictPut.headers.get('cache-control')).toBe('private, no-store');
    expect(conflictPut.headers.get('etag')).toBe(latestEtag);
    const conflictBody = (await conflictPut.json()) as { code: string; etag: string };
    expect(conflictBody.code).toBe('CONFLICT');
    expect(conflictBody.etag).toBe(latestEtag);

    const rereadGet = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(rereadGet.status).toBe(200);
    expect(rereadGet.headers.get('etag')).toBe(latestEtag);
    const rereadBody = (await rereadGet.json()) as {
      entries: Record<string, { value: unknown }>;
    };
    expect(rereadBody.entries['cas-recovery-key']?.value).toBe('winner');

    const retryPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'If-Match': latestEtag!,
      },
      body: JSON.stringify({
        entries: { 'cas-recovery-key': { value: 'recovered', updated_at: t + 2000 } },
      }),
    });
    expect(retryPut.status).toBe(200);
    expect(retryPut.headers.get('etag')).not.toBe(latestEtag);

    const verifyGet = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(verifyGet.status).toBe(200);
    const verifyBody = (await verifyGet.json()) as {
      entries: Record<string, { value: unknown }>;
    };
    expect(verifyBody.entries['cas-recovery-key']?.value).toBe('recovered');
  });

  it('fail-closes illegal body version fields on PUT with 400 while accepting the current version', async () => {
    const t = Date.now();
    const matchingVersionPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({
        version: CONFIG_SNAPSHOT_VERSION,
        entries: { 'version-gate-key': { value: 'ok', updated_at: t } },
      }),
    });
    expect(matchingVersionPut.status).toBe(200);

    for (const badVersion of ['dsh-config-snapshot/v2', 'dsh-config-snapshot/v1 ', 123, null]) {
      const badVersionPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookieA },
        body: JSON.stringify({
          version: badVersion,
          entries: { 'version-gate-key': { value: 'blocked', updated_at: t + 1000 } },
        }),
      });
      expect(badVersionPut.status).toBe(400);
      expectSecurityHeaders(badVersionPut.headers);
      expect(badVersionPut.headers.get('cache-control')).toBe('private, no-store');
      const badBody = (await badVersionPut.json()) as { code: string };
      expect(badBody.code).toBe('BAD_REQUEST');
    }

    const verifyGet = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookieA },
    });
    expect(verifyGet.status).toBe(200);
    const verifyBody = (await verifyGet.json()) as {
      entries: Record<string, { value: unknown }>;
    };
    expect(verifyBody.entries['version-gate-key']?.value).toBe('ok');
  });
});

async function signInUser(email: string, ip: string): Promise<string> {
  const res = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: 'https://domon.test',
      'CF-Connecting-IP': ip,
    },
    body: JSON.stringify({ email, password: 'DomonTestPassword123!' }),
  });
  expect(res.status).toBe(200);
  return extractCookieHeader(res.headers.getSetCookie());
}

describe('DSH config-snapshot + sessions concurrent revocation boundaries', () => {
  it('immediately rejects revoked session on snapshot GET/PUT/DELETE while preserving sibling session, then invalidates all on revoke-all', async () => {
    const email = `snap-revoke-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.41',
      },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'Revoke User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie1 = extractCookieHeader(signUpRes.headers.getSetCookie());
    const cookie2 = await signInUser(email, '198.51.100.42');
    const otherSignUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.43',
      },
      body: JSON.stringify({
        email: `snap-revoke-other-${crypto.randomUUID().slice(0, 8)}@domon.test`,
        password: 'DomonTestPassword123!',
        name: 'Other User',
      }),
    });
    expect(otherSignUpRes.status).toBe(200);
    const otherCookie = extractCookieHeader(otherSignUpRes.headers.getSetCookie());

    const sessInfoRes = await SELF.fetch('https://domon.test/api/auth/session', {
      headers: { Cookie: cookie1, Origin: 'https://domon.test' },
    });
    expect(sessInfoRes.status).toBe(200);
    const sessInfo = (await sessInfoRes.json()) as { csrf_token: string };
    expect(typeof sessInfo.csrf_token).toBe('string');

    const listRes = await SELF.fetch('https://domon.test/api/auth/sessions', {
      headers: { Cookie: cookie1, Origin: 'https://domon.test' },
    });
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { sessions: Array<{ id: string; current: boolean }> };
    expect(listBody.sessions.length).toBeGreaterThanOrEqual(2);
    const siblingSession = listBody.sessions.find((s) => !s.current);
    expect(siblingSession).toBeDefined();

    const putRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookie1 },
      body: JSON.stringify({
        entries: {
          'revoke-boundary-key': { value: 'alive', updated_at: Date.now() },
        },
      }),
    });
    expect(putRes.status).toBe(200);

    const crossUserDel = await SELF.fetch(
      `https://domon.test/api/auth/sessions/${encodeURIComponent(siblingSession!.id)}`,
      {
        method: 'DELETE',
        headers: {
          Cookie: otherCookie,
          Origin: 'https://domon.test',
          'X-CSRF-Token': sessInfo.csrf_token,
        },
      },
    );
    expect(crossUserDel.status).toBe(403);

    const revokeSiblingRes = await SELF.fetch(
      `https://domon.test/api/auth/sessions/${encodeURIComponent(siblingSession!.id)}`,
      {
        method: 'DELETE',
        headers: {
          Cookie: cookie1,
          Origin: 'https://domon.test',
          'X-CSRF-Token': sessInfo.csrf_token,
        },
      },
    );
    expect(revokeSiblingRes.status).toBe(200);
    expect(await revokeSiblingRes.json()).toEqual({
      ok: true,
      id: siblingSession!.id,
      revoked: true,
    });

    const [revokedGet, revokedPut, revokedDel, activeGet] = await Promise.all([
      SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        headers: { Cookie: cookie2 },
      }),
      SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookie2 },
        body: JSON.stringify({
          entries: { 'after-revoke': { value: 'blocked', updated_at: Date.now() } },
        }),
      }),
      SELF.fetch('https://domon.test/api/dsh/config-snapshot/revoke-boundary-key', {
        method: 'DELETE',
        headers: { Cookie: cookie2 },
      }),
      SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        headers: { Cookie: cookie1 },
      }),
    ]);

    expect(revokedGet.status).toBe(401);
    expectSecurityHeaders(revokedGet.headers);
    expect(revokedGet.headers.get('cache-control')).toBe('private, no-store');
    expect(revokedPut.status).toBe(401);
    expect(revokedDel.status).toBe(401);
    expect(activeGet.status).toBe(200);

    const [revokeAllRes] = await Promise.all([
      SELF.fetch('https://domon.test/api/auth/sessions/revoke-all', {
        method: 'POST',
        headers: {
          Cookie: cookie1,
          Origin: 'https://domon.test',
          'X-CSRF-Token': sessInfo.csrf_token,
        },
      }),
      SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        headers: { Cookie: cookie1 },
      }),
    ]);
    expect(revokeAllRes.status).toBe(200);

    const afterRevokeAll = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      headers: { Cookie: cookie1 },
    });
    expect(afterRevokeAll.status).toBe(401);
    expectSecurityHeaders(afterRevokeAll.headers);
    expect(afterRevokeAll.headers.get('cache-control')).toBe('private, no-store');
  });

  it('rejects oversized PUT body (> 96 KiB) with 413 and prototype-pollution keys with 400', async () => {
    const email = `snap-hard-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.42',
      },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'Hardening User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const oversizedRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        entries: { big: { value: 'x'.repeat(100 * 1024), updated_at: Date.now() } },
      }),
    });
    expect(oversizedRes.status).toBe(413);
    expectSecurityHeaders(oversizedRes.headers);
    expect(oversizedRes.headers.get('cache-control')).toBe('no-store');

    for (const key of ['__proto__', 'constructor', 'prototype'] as const) {
      const protoPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: `{"entries":{"k":{"value":{"${key}":{"polluted":true}},"updated_at":${Date.now()}}}}`,
      });
      expect(protoPut.status, `PUT with nested ${key} should return 400`).toBe(400);
      expectSecurityHeaders(protoPut.headers);

      const protoDel = await SELF.fetch(`https://domon.test/api/dsh/config-snapshot/${key}`, {
        method: 'DELETE',
        headers: { Cookie: cookie },
      });
      expect(protoDel.status, `DELETE ${key} should return 400`).toBe(400);
      expectSecurityHeaders(protoDel.headers);
    }
  });

  it('enforces strict JSON Content-Type (415) and RFC 9110 quoted-comma/multi-ETag If-Match parsing on PUT', async () => {
    const email = `snap-etag-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.43',
      },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'ETag User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    for (const badContentType of ['text/plain', 'application/x-www-form-urlencoded', undefined]) {
      const headers: Record<string, string> = { Cookie: cookie };
      if (badContentType !== undefined) {
        headers['Content-Type'] = badContentType;
      }
      const res415 = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers,
        body: JSON.stringify({ entries: { k: { value: 1, updated_at: Date.now() } } }),
      });
      expect(res415.status, `Content-Type=${String(badContentType)} should return 415`).toBe(415);
      expectSecurityHeaders(res415.headers);
      expect(res415.headers.get('cache-control')).toBe('no-store');
    }

    const t1 = Date.now();
    const initPut = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ entries: { k: { value: 'v1', updated_at: t1 } } }),
    });
    expect(initPut.status).toBe(200);
    const etag1 = initPut.headers.get('etag');
    expect(etag1).toBeTruthy();

    const quotedCommaStale = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'If-Match': '"other,etag"',
      },
      body: JSON.stringify({ entries: { k: { value: 'v2', updated_at: t1 + 100 } } }),
    });
    expect(quotedCommaStale.status).toBe(409);

    const quotedCommaMultiMatch = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'If-Match': `"other,etag", ${etag1!}`,
      },
      body: JSON.stringify({ entries: { k: { value: 'v2', updated_at: t1 + 100 } } }),
    });
    expect(quotedCommaMultiMatch.status).toBe(200);

    for (const malformedIfMatch of [`*, ${etag1!}`, '"unclosed', `${etag1!},`]) {
      const badIfMatch = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          'If-Match': malformedIfMatch,
        },
        body: JSON.stringify({ entries: { k: { value: 'v3', updated_at: t1 + 200 } } }),
      });
      expect(badIfMatch.status, `If-Match=${malformedIfMatch} should return 400`).toBe(400);
    }

    const wildcardMatch = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'If-Match': '*',
      },
      body: JSON.stringify({ entries: { k: { value: 'v3', updated_at: t1 + 200 } } }),
    });
    expect(wildcardMatch.status).toBe(200);

    for (const [method, path] of [
      ['POST', '/api/dsh/config-snapshot'],
      ['DELETE', '/api/dsh/config-snapshot/k'],
    ] as const) {
      const crossRes = await SELF.fetch(`https://domon.test${path}`, {
        method,
        headers: {
          Cookie: cookie,
          Origin: 'https://evil.example',
          'Sec-Fetch-Site': 'cross-site',
        },
      });
      expect(crossRes.status, `Cross-origin ${method} ${path} -> 403`).toBe(403);
      expect(crossRes.headers.get('access-control-allow-origin')).toBeNull();
      expect(crossRes.headers.get('access-control-allow-credentials')).toBeNull();
    }
  });
});
