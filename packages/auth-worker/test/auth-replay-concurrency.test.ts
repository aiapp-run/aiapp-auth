import { env } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { DomonAuthBindings } from '../src/env';
import { isTokenRevoked, revokeToken } from '../src/lib/jwt-denylist';
import { parseBoundedJson } from '../src/lib/request-guards';
import { signSessionJwt, verifySessionJwt } from '../src/lib/session-jwt';

const workerEnv: DomonAuthBindings = env;

function toBase64Url(input: string): string {
  return btoa(input).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

describe('auth-worker replay, concurrency, and integer-overflow boundaries', () => {
  it('rejects tampered signatures, wrong secrets, and expired session JWTs fail-closed', async () => {
    const secretEnv = { BETTER_AUTH_SECRET: 'test-secret-0123456789abcdef0123456789' };
    const claims = {
      sub: 'user-replay-1',
      email: 'replay1@example.com',
      name: 'Replay User',
    };
    const token = await signSessionJwt(claims, secretEnv);
    const verified = await verifySessionJwt(token, secretEnv);
    expect(verified?.sub).toBe('user-replay-1');

    const [h, p, s] = token.split('.');
    // The last base64url char carries padding bits; flipping it may decode to the same bytes. Flip the first.
    const tamperedSig = `${s?.startsWith('A') ? 'B' : 'A'}${s?.slice(1) ?? ''}`;
    expect(await verifySessionJwt(`${h}.${p}.${tamperedSig}`, secretEnv)).toBeNull();
    expect(await verifySessionJwt(token, { BETTER_AUTH_SECRET: 'wrong-secret' })).toBeNull();

    const expiredToken = await signSessionJwt(claims, secretEnv, Date.now() - 10_000);
    expect(await verifySessionJwt(expiredToken, secretEnv)).toBeNull();
  });

  it('rejects non-safe-integer or non-positive exp in revokeToken and converges concurrent revocations', async () => {
    const kv = workerEnv.KV;
    if (!kv) throw new Error('KV binding missing in test environment');

    const overflowJwt = `${toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${toBase64Url(
      JSON.stringify({ exp: Number.MAX_SAFE_INTEGER + 100, sub: 'overflow' }),
    )}.sig`;
    const zeroExpJwt = `${toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${toBase64Url(
      JSON.stringify({ exp: 0, sub: 'zero' }),
    )}.sig`;

    expect(await revokeToken(kv, overflowJwt)).toBeNull();
    expect(await revokeToken(kv, zeroExpJwt)).toBeNull();

    const validJwt = await signSessionJwt(
      {
        sub: 'user-concurrent',
        email: 'concurrent@example.com',
        name: 'Concurrent User',
      },
      { BETTER_AUTH_SECRET: 'test-secret-0123456789abcdef0123456789' },
    );
    const results = await Promise.all([
      revokeToken(kv, validJwt),
      revokeToken(kv, validJwt),
      revokeToken(kv, validJwt),
      revokeToken(kv, validJwt),
    ]);
    expect(results.every((ttl) => ttl !== null && ttl > 0)).toBe(true);
    expect(await isTokenRevoked(kv, validJwt)).toBe(true);
  });

  it('enforces UTF-8 byteLength rather than UTF-16 code units in parseBoundedJson', () => {
    const cjkPayload = JSON.stringify({ note: '汉'.repeat(500) });
    expect(cjkPayload.length).toBeLessThan(1024);
    expect(new TextEncoder().encode(cjkPayload).byteLength).toBeGreaterThan(1024);
    expect(parseBoundedJson(cjkPayload, 1024)).toEqual({ ok: false, error: 'body_too_large' });
  });
});
