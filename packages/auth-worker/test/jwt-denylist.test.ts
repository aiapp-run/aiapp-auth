import { env } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { DomonAuthBindings } from '../src/env';
import { isTokenRevoked, revokeToken } from '../src/lib/jwt-denylist';

const workerEnv: DomonAuthBindings = env;

function requireKv() {
  const kv = workerEnv.KV;
  if (!kv) throw new Error('KV binding missing in test environment');
  return kv;
}

function toBase64Url(input: string): string {
  return btoa(input).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function makeJwt(payloadJson: string): string {
  const header = toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = toBase64Url(payloadJson);
  return `${header}.${payload}.sig`;
}

describe('jwt-denylist boundary parsing', () => {
  it('revokes valid unpadded base64url JWTs with length%4 of 2 and 3', async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 120;
    const mod2Payload = JSON.stringify({ exp: futureExp, sub: 'u' });
    const mod3Payload = JSON.stringify({ exp: futureExp, sub: 'u1' });
    expect(toBase64Url(mod2Payload).length % 4).toBe(2);
    expect(toBase64Url(mod3Payload).length % 4).toBe(3);

    const kv = requireKv();
    for (const payload of [mod2Payload, mod3Payload]) {
      const token = makeJwt(payload);
      const ttl = await revokeToken(kv, token);
      expect(ttl).toBeGreaterThan(0);
      expect(ttl).toBeLessThanOrEqual(120);
      expect(await isTokenRevoked(kv, token)).toBe(true);
    }
  });

  it('returns null and skips KV write for malformed, non-object, non-finite, or expired payloads', async () => {
    const pastExp = Math.floor(Date.now() / 1000) - 10;
    const invalidTokens = [
      'not-a-jwt',
      'a..c',
      makeJwt('null'),
      makeJwt('"123"'),
      makeJwt('[]'),
      makeJwt(JSON.stringify({ exp: '9999999999' })),
      makeJwt(JSON.stringify({ exp: pastExp })),
    ];

    const kv = requireKv();
    for (const token of invalidTokens) {
      expect(await revokeToken(kv, token)).toBeNull();
      expect(await isTokenRevoked(kv, token)).toBe(false);
    }
  });

  it('revokes short-lived JWTs with remaining < 60s by clamping KV TTL to >= 60s', async () => {
    const shortExp = Math.floor(Date.now() / 1000) + 15;
    const token = makeJwt(JSON.stringify({ exp: shortExp, sub: 'short-lived-user' }));
    const kv = requireKv();
    const ttl = await revokeToken(kv, token);
    expect(ttl).toBe(60);
    expect(await isTokenRevoked(kv, token)).toBe(true);
  });

  it('clamps far-future JWT TTL to 3600s, rejects prototype-polluted payloads, and handles concurrent revocations idempotently', async () => {
    const kv = requireKv();
    const futureExp = Math.floor(Date.now() / 1000) + 7200;
    const farFutureToken = makeJwt(JSON.stringify({ exp: futureExp, sub: 'far-future' }));
    const pollutedToken = makeJwt(`{"exp":${futureExp},"__proto__":{"admin":true}}`);

    const [ttlA, ttlB, pollutedTtl] = await Promise.all([
      revokeToken(kv, farFutureToken),
      revokeToken(kv, farFutureToken),
      revokeToken(kv, pollutedToken),
    ]);
    expect(ttlA).toBe(3600);
    expect(ttlB).toBe(3600);
    expect(pollutedTtl).toBeNull();

    const [revokedFar, revokedPolluted] = await Promise.all([
      isTokenRevoked(kv, farFutureToken),
      isTokenRevoked(kv, pollutedToken),
    ]);
    expect(revokedFar).toBe(true);
    expect(revokedPolluted).toBe(false);
  });
});
