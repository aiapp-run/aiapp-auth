import { describe, expect, it } from 'vitest';
import { Hono } from 'hono';
import { applyD1Migrations, env, SELF } from 'cloudflare:test';
import {
  computeWeakEtag,
  decodeBase64UrlUtf8,
  extractBearerHeaderToken,
  hasPrototypePollutionKey,
  isAllowedHttpOriginOrCallbackUrl,
  isLoopbackHostname,
  isValidForwardedHost,
  parseBoundedJson,
} from '../src/lib/request-guards';
import { resolveDomonCookieDomain } from '../src/auth';
import { createAuthSecondaryStorage } from '../src/lib/auth-secondary-storage';
import { appOAuthEnabled } from '../src/lib/oauth-provider';
import {
  assertManagedAppOAuthRequest,
  ensureManagedOAuthClient,
} from '../src/lib/managed-clients';
import { createDomonAuthApp } from '../src/index';
import { verifySessionJwt } from '../src/lib/session-jwt';
import { rateLimitedWrite } from '../src/middleware/auth-guard';
import { appIdentityRouter } from '../src/routes/app-identity';
import { authUiRouter } from '../src/routes/auth-ui';
import { dshRouter } from '../src/routes/dsh';
import { productAuthRouter } from '../src/routes/product-auth';
import { createAiappSessionVerifier } from '../src/verify-session';
import {
  verifyWebSessionCsrf,
  webSessionCsrf,
  webSessionOriginAllowed,
  type AuthRouteEnv,
  type CookieWebSession,
} from '../src/lib/web-session';

describe('domon-auth-worker Wave 18 boundary guards', () => {
  it('hasPrototypePollutionKey and parseBoundedJson handle >32-depth nesting iteratively without stack overflow', () => {
    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 64; i += 1) {
      deep = { next: deep };
    }
    expect(hasPrototypePollutionKey(deep, 32)).toBe(true);
    expect(parseBoundedJson(JSON.stringify(deep), 65_536, 32)).toEqual({
      ok: false,
      error: 'unsafe_json',
    });

    let deepArr: unknown[] = [1];
    for (let i = 0; i < 40; i += 1) {
      deepArr = [deepArr];
    }
    expect(hasPrototypePollutionKey(deepArr, 32)).toBe(true);

    expect(parseBoundedJson('{"__proto__":{"admin":true}}', 1024)).toEqual({
      ok: false,
      error: 'unsafe_json',
    });
    expect(parseBoundedJson('"abcdef"', 4)).toEqual({
      ok: false,
      error: 'body_too_large',
    });
  });

  it('appIdentityRouter and /api/product-auth/token reject prototype-polluted and >32-depth JSON with 400 and security headers', async () => {
    const contextRes = await appIdentityRouter.fetch(
      new Request('http://localhost/api/app-identity/context', {
        method: 'POST',
        headers: {
          Origin: 'http://localhost',
          'Content-Type': 'application/json',
        },
        body: '{"__proto__":{"admin":true},"oauthQuery":"client_id=1"}',
      }),
      {
        ...env,
        APP_SSO_ENABLED: '1',
        BETTER_AUTH_SECRET: 'test-secret-0123456789012345678901',
        PUBLIC_BASE_URL: 'http://localhost',
      },
    );
    expect(contextRes.status).toBe(400);

    let deep: Record<string, unknown> = { workspace_id: 'u1' };
    for (let i = 0; i < 40; i += 1) {
      deep = { nested: deep };
    }
    const tokenRes = await SELF.fetch('http://localhost/api/auth/token', {
      method: 'POST',
      headers: {
        Origin: 'http://localhost',
        'Content-Type': 'application/json',
        Authorization: 'Bearer invalid-session',
      },
      body: JSON.stringify(deep),
    });
    expect([400, 401]).toContain(tokenRes.status);
    expect(tokenRes.headers.get('cache-control')).toBe('no-store');
    expect(tokenRes.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('rateLimitedWrite returns 429 with Retry-After, no-store, and nosniff', async () => {
    const app = new Hono<AuthRouteEnv>();
    app.post('/limited', rateLimitedWrite('test-scope'), (c) => c.json({ ok: true }));
    const res = await app.fetch(
      new Request('http://localhost/limited', { method: 'POST' }),
      {
        ...env,
        WRITE_RATE_LIMITER: {
          limit: async () => ({ success: false }),
        },
      },
    );
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('60');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('createAiappSessionVerifier calls fetch unbound (strict-this) and rejects prototype-polluted upstream JSON', async () => {
    const strictFetch = function (this: unknown, input: RequestInfo | URL): Promise<Response> {
      if (this !== undefined) {
        throw new TypeError('Illegal invocation');
      }
      const url = String(input);
      if (url.endsWith('/api/auth/oauth2/introspect')) {
        return Promise.resolve(
          new Response('{"active":true,"sub":"user-1","__proto__":{"admin":true}}', { status: 200 }),
        );
      }
      return Promise.resolve(
        new Response('{"user":{"id":"user-1","__proto__":{"admin":true}}}', { status: 200 }),
      );
    };

    const verifier = createAiappSessionVerifier({
      issuerOrigin: 'https://auth.example.test',
      clientId: 'cid',
      clientSecret: 'csec',
      fetch: strictFetch,
    });

    const user = await verifier({
      headers: { authorization: 'Bearer tok-1' },
    });
    expect(user).toBeNull();
  });

  it('computeWeakEtag generates deterministic weak SHA-256 ETags', async () => {
    const etagA = await computeWeakEtag({ ok: true, items: [1, 2] });
    const etagB = await computeWeakEtag({ ok: true, items: [1, 2] });
    const etagC = await computeWeakEtag({ ok: true, items: [1, 3] });
    expect(etagA).toMatch(/^W\/"[0-9a-f]{64}"$/);
    expect(etagA).toBe(etagB);
    expect(etagA).not.toBe(etagC);
  });

  it('standalone dshRouter, productAuthRouter, and authUiRouter error responses enforce no-store and nosniff', async () => {
    const dshNotFound = await dshRouter.fetch(new Request('https://domon.test/dsh/app'), env);
    expect(dshNotFound.status).toBe(404);
    expect(dshNotFound.headers.get('cache-control')).toBe('no-store');
    expect(dshNotFound.headers.get('x-content-type-options')).toBe('nosniff');

    const unsupportedMedia = await productAuthRouter.fetch(
      new Request('https://domon.test/api/auth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: 'hello',
      }),
      env,
    );
    expect(unsupportedMedia.status).toBe(415);
    expect(unsupportedMedia.headers.get('cache-control')).toBe('no-store');
    expect(unsupportedMedia.headers.get('x-content-type-options')).toBe('nosniff');

    const authUiUnavailable = await authUiRouter.fetch(
      new Request('https://domon.test/auth/login'),
      { ...env, ASSETS: undefined },
    );
    expect(authUiUnavailable.status).toBe(503);
    expect(authUiUnavailable.headers.get('cache-control')).toBe('no-store');
    expect(authUiUnavailable.headers.get('x-content-type-options')).toBe('nosniff');

    const invalidPanel = await authUiRouter.fetch(
      new Request('https://domon.test/account?panel=invalid'),
      env,
    );
    expect(invalidPanel.status).toBe(400);
    expect(invalidPanel.headers.get('cache-control')).toBe('private, no-store');
    expect(invalidPanel.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('decodeBase64UrlUtf8 and verifySessionJwt reject malformed UTF-8 payloads without throwing', async () => {
    expect(decodeBase64UrlUtf8('/w')).toBeNull();

    const secret = 'wave21-test-secret-with-sufficient-length';
    const header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
    const invalidUtf8Payload = '__8'; // 0xff 0xff
    const signingInput = `${header}.${invalidUtf8Payload}`;
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signingInput)),
    );
    const sigB64 = btoa(String.fromCharCode(...sig))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    const result = await verifySessionJwt(`${signingInput}.${sigB64}`, {
      BETTER_AUTH_SECRET: secret,
    });
    expect(result).toBeNull();
  });

  it('isLoopbackHostname distinguishes exact loopback hosts from .localhost subdomains', () => {
    expect(isLoopbackHostname('127.0.0.1')).toBe(true);
    expect(isLoopbackHostname('LOCALHOST')).toBe(true);
    expect(isLoopbackHostname('[::1]')).toBe(true);
    expect(isLoopbackHostname('app.localhost')).toBe(false);
    expect(isLoopbackHostname('app.localhost', true)).toBe(true);
    expect(isLoopbackHostname('evil.example.com', true)).toBe(false);
  });

  it('isAllowedHttpOriginOrCallbackUrl and appOAuthEnabled reject control chars, credentials, hashes, and non-https schemes', () => {
    expect(isAllowedHttpOriginOrCallbackUrl('https://app.example.com/oauth/callback')).toBe(true);
    expect(isAllowedHttpOriginOrCallbackUrl('http://127.0.0.1:19858/oauth/callback')).toBe(true);
    expect(isAllowedHttpOriginOrCallbackUrl('http://localhost:3000/cb')).toBe(true);
    expect(isAllowedHttpOriginOrCallbackUrl('http://git.aiapp.localhost:19809/user/oauth2/domon-git/callback')).toBe(true);
    expect(isAllowedHttpOriginOrCallbackUrl('https://app.example.com/cb\n')).toBe(false);
    expect(isAllowedHttpOriginOrCallbackUrl('https://app.example.com/cb\t')).toBe(false);
    expect(isAllowedHttpOriginOrCallbackUrl('https://user:pass@app.example.com/cb')).toBe(false);
    expect(isAllowedHttpOriginOrCallbackUrl('https://app.example.com/cb#frag')).toBe(false);
    expect(isAllowedHttpOriginOrCallbackUrl('http://app.example.com/cb')).toBe(false);
    expect(isAllowedHttpOriginOrCallbackUrl('javascript:alert(1)')).toBe(false);

    expect(
      appOAuthEnabled(
        {
          APP_SSO_ENABLED: '1',
          BETTER_AUTH_SECRET: 'secret',
          PUBLIC_BASE_URL: 'https://auth.example.com',
        },
        'https://auth.example.com',
      ),
    ).toBe(true);
    expect(
      appOAuthEnabled(
        {
          APP_SSO_ENABLED: '1',
          BETTER_AUTH_SECRET: 'secret',
          PUBLIC_BASE_URL: 'http://auth.example.com',
        },
        'http://auth.example.com',
      ),
    ).toBe(false);
  });

  it('oauth2/token and oauth2/revoke enforce 405 Allow + 415 no-store/nosniff, and HEAD /health returns empty body', async () => {
    for (const path of ['/api/auth/oauth2/token', '/api/auth/oauth2/revoke']) {
      const res405 = await SELF.fetch(`https://domon.test${path}`, { method: 'GET' });
      expect(res405.status).toBe(405);
      expect(res405.headers.get('allow')).toBe('POST');
      expect(res405.headers.get('cache-control')).toBe('no-store');
      expect(res405.headers.get('x-content-type-options')).toBe('nosniff');

      const res415 = await SELF.fetch(`https://domon.test${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: 'foo=bar',
      });
      expect(res415.status).toBe(415);
      expect(res415.headers.get('cache-control')).toBe('no-store');
      expect(res415.headers.get('x-content-type-options')).toBe('nosniff');
    }

    const headHealth = await SELF.fetch('https://domon.test/health', { method: 'HEAD' });
    expect(headHealth.status).toBe(200);
    expect(headHealth.headers.get('cache-control')).toBe('no-store');
    expect(headHealth.headers.get('x-content-type-options')).toBe('nosniff');
    expect(await headHealth.text()).toBe('');
  });

  it('createAuthSecondaryStorage increments D1 rate-limit counters atomically and resets after expiry', async () => {
    if (!env.KV) throw new Error('KV binding missing');
    const storage = createAuthSecondaryStorage(env.KV, env.DATABASE);
    const key = `wave30-rl-${crypto.randomUUID()}`;
    expect(await storage.increment(key, 60)).toBe(1);
    expect(await storage.increment(key, 60)).toBe(2);

    await env.DATABASE.prepare('UPDATE auth_rate_limit_counters SET expires_at = ?1 WHERE key = ?2')
      .bind(Date.now() - 1000, key)
      .run();
    expect(await storage.increment(key, 60)).toBe(1);

    await storage.set(key, 'v1', 10);
    expect(await storage.getAndDelete(key)).toBe('v1');
    expect(await storage.get(key)).toBeNull();
  });

  it('onError returns sanitized 500 jsonNoStoreResponse without leaking SQL or stack details', async () => {
    const app = createDomonAuthApp();
    app.get('/_boom-sql', () => {
      throw new Error('SQLITE_CONSTRAINT: SELECT * FROM users WHERE secret=leak');
    });
    const res = await app.fetch(new Request('https://domon.test/_boom-sql'), env);
    expect(res.status).toBe(500);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    const text = await res.text();
    expect(text).not.toContain('SQLITE_CONSTRAINT');
    expect(text).not.toContain('secret=leak');
    expect(JSON.parse(text)).toEqual({ error: 'INTERNAL_ERROR' });
  });

  it('re-running applyD1Migrations is idempotent and preserves existing D1 rows', async () => {
    const migrations = env.TEST_MIGRATIONS;
    expect(migrations).toBeDefined();
    const userId = `wave42-user-${crypto.randomUUID()}`;
    const email = `${userId}@domon.test`;
    await env.DATABASE.prepare(
      'INSERT INTO users (id, name, email, email_verified) VALUES (?1, ?2, ?3, 1)',
    )
      .bind(userId, 'Wave 42 User', email)
      .run();

    await expect(applyD1Migrations(env.DATABASE, migrations!)).resolves.toBeUndefined();

    const row = await env.DATABASE.prepare('SELECT id, name, email FROM users WHERE id = ?1')
      .bind(userId)
      .first<{ id: string; name: string; email: string }>();
    expect(row).toEqual({ id: userId, name: 'Wave 42 User', email });
  });

  it('verifyWebSessionCsrf rejects uppercase hex, wrong length, tampered HMAC, and mismatched session fields', async () => {
    const now = new Date(1_700_000_000_000);
    const source: CookieWebSession = {
      user: {
        id: 'user-wave42-1',
        name: 'Wave 42 User',
        email: 'wave42@domon.test',
        emailVerified: true,
        image: null,
        createdAt: now,
        updatedAt: now,
        isAnonymous: false,
      },
      session: {
        id: 'sess-wave42-1',
        expiresAt: new Date(1_700_086_400_000),
        token: 'tok-wave42-1',
        createdAt: now,
        updatedAt: now,
        ipAddress: null,
        userAgent: null,
        userId: 'user-wave42-1',
        timezone: null,
        city: null,
        country: null,
        region: null,
        regionCode: null,
        colo: null,
        latitude: null,
        longitude: null,
      },
    };
    const secret = env.BETTER_AUTH_SECRET;
    const validToken = await webSessionCsrf(source, secret);
    expect(validToken).toMatch(/^[0-9a-f]{64}$/);

    const verifyWithHeader = async (
      csrfHeader: string | undefined,
      candidate: CookieWebSession = source,
    ): Promise<boolean> => {
      const app = new Hono<AuthRouteEnv>();
      let verified = false;
      app.post('/csrf-check', async (c) => {
        verified = await verifyWebSessionCsrf(c, candidate);
        return c.json({ verified });
      });
      const headers = new Headers();
      if (csrfHeader !== undefined) headers.set('X-CSRF-Token', csrfHeader);
      await app.fetch(new Request('https://domon.test/csrf-check', { method: 'POST', headers }), env);
      return verified;
    };

    expect(await verifyWithHeader(validToken)).toBe(true);
    expect(await verifyWithHeader(validToken.toUpperCase())).toBe(false);
    expect(await verifyWithHeader(validToken.slice(0, 62))).toBe(false);
    expect(await verifyWithHeader(`${validToken}00`)).toBe(false);
    expect(await verifyWithHeader(undefined)).toBe(false);

    const flippedLast = validToken.endsWith('0')
      ? `${validToken.slice(0, 63)}1`
      : `${validToken.slice(0, 63)}0`;
    expect(await verifyWithHeader(flippedLast)).toBe(false);
    expect(
      await verifyWithHeader(validToken, {
        ...source,
        session: { ...source.session, id: 'sess-wave42-2' },
      }),
    ).toBe(false);
    expect(
      await verifyWithHeader(validToken, {
        ...source,
        user: { ...source.user, id: 'user-wave42-2' },
      }),
    ).toBe(false);
  });

  it('webSessionOriginAllowed, appOAuthEnabled, and cross-origin guard reject uppercase, trailing-slash, and cross-site bypasses', async () => {
    const checkOrigin = async (
      headersInit: Record<string, string>,
      required: boolean,
    ): Promise<boolean> => {
      const app = new Hono<AuthRouteEnv>();
      let allowed = false;
      app.post('/origin-check', (c) => {
        allowed = webSessionOriginAllowed(c, required);
        return c.json({ allowed });
      });
      await app.fetch(
        new Request('https://domon.test/origin-check', {
          method: 'POST',
          headers: headersInit,
        }),
        env,
      );
      return allowed;
    };

    expect(await checkOrigin({ Origin: 'https://domon.test' }, true)).toBe(true);
    expect(await checkOrigin({}, false)).toBe(true);
    expect(await checkOrigin({}, true)).toBe(false);
    expect(await checkOrigin({ Origin: 'https://domon.test/' }, false)).toBe(false);
    expect(await checkOrigin({ Origin: 'https://DOMON.TEST' }, false)).toBe(false);
    expect(await checkOrigin({ Origin: 'HTTPS://domon.test' }, false)).toBe(false);
    expect(await checkOrigin({ 'Sec-Fetch-Site': 'cross-site' }, false)).toBe(false);
    expect(
      await checkOrigin({ Origin: 'https://domon.test', 'Sec-Fetch-Site': 'cross-site' }, true),
    ).toBe(false);
    expect(
      await checkOrigin({ Origin: 'https://domon.test', 'Sec-Fetch-Site': 'same-origin, cross-site' }, true),
    ).toBe(false);

    expect(
      appOAuthEnabled(
        {
          APP_SSO_ENABLED: '1',
          BETTER_AUTH_SECRET: 'secret',
          PUBLIC_BASE_URL: 'https://auth.example.com/',
        },
        'https://auth.example.com/',
      ),
    ).toBe(false);
    expect(
      appOAuthEnabled(
        {
          APP_SSO_ENABLED: '1',
          BETTER_AUTH_SECRET: 'secret',
          PUBLIC_BASE_URL: 'https://AUTH.example.com',
        },
        'https://AUTH.example.com',
      ),
    ).toBe(false);

    for (const bypassHeaders of [
      { Origin: 'https://domon.test/' },
      { Origin: 'https://DOMON.TEST' },
      { 'Sec-Fetch-Site': 'cross-site' },
      { 'Sec-Fetch-Site': 'same-origin, cross-site' },
    ]) {
      const res = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        method: 'POST',
        headers: { ...bypassHeaders, Accept: 'application/json' },
      });
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: 'CROSS_ORIGIN_FORBIDDEN' });
    }
  });

  it('oauth-discovery endpoints enforce no-store, security headers, no CORS wildcard, 404 on query, and 405/403 on OPTIONS/POST', async () => {
    const discoveryPaths = [
      '/.well-known/oauth-authorization-server',
      '/.well-known/oauth-authorization-server/api/auth',
      '/api/auth/.well-known/oauth-authorization-server',
    ];
    for (const path of discoveryPaths) {
      const getRes = await SELF.fetch(`https://domon.test${path}`, {
        headers: { Accept: 'application/json' },
      });
      expect(getRes.status).toBe(200);
      expect(getRes.headers.get('cache-control')).toBe('no-store');
      expect(getRes.headers.get('pragma')).toBe('no-cache');
      expect(getRes.headers.get('referrer-policy')).toBe('no-referrer');
      expect(getRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(getRes.headers.get('x-frame-options')).toBe('DENY');
      expect(getRes.headers.get('access-control-allow-origin')).toBeNull();

      const headRes = await SELF.fetch(`https://domon.test${path}`, {
        method: 'HEAD',
        headers: { Accept: 'application/json' },
      });
      expect(headRes.status).toBe(200);
      expect(headRes.headers.get('cache-control')).toBe('no-store');
      expect(headRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(await headRes.text()).toBe('');

      const queryRes = await SELF.fetch(`https://domon.test${path}?foo=bar`, {
        headers: { Accept: 'application/json' },
      });
      expect(queryRes.status).toBe(404);
      expect(queryRes.headers.get('cache-control')).toBe('no-store');
      expect(queryRes.headers.get('x-content-type-options')).toBe('nosniff');

      const postRes = await SELF.fetch(`https://domon.test${path}`, {
        method: 'POST',
        headers: { Accept: 'application/json' },
      });
      expect(postRes.status).toBe(405);
      expect(postRes.headers.get('allow')).toBe('GET, HEAD');
      expect(postRes.headers.get('cache-control')).toBe('no-store');
      expect(postRes.headers.get('x-content-type-options')).toBe('nosniff');
    }

    const crossOriginApiDiscovery = await SELF.fetch(
      'https://domon.test/api/auth/.well-known/oauth-authorization-server',
      {
        method: 'OPTIONS',
        headers: { Origin: 'https://evil.example', Accept: 'application/json' },
      },
    );
    expect(crossOriginApiDiscovery.status).toBe(403);
    expect(crossOriginApiDiscovery.headers.get('access-control-allow-origin')).toBeNull();
    expect(crossOriginApiDiscovery.headers.get('cache-control')).toBe('no-store');
    expect(await crossOriginApiDiscovery.json()).toEqual({ error: 'CROSS_ORIGIN_FORBIDDEN' });

    const sameOriginWellKnownOptions = await SELF.fetch(
      'https://domon.test/.well-known/oauth-authorization-server',
      {
        method: 'OPTIONS',
        headers: { Origin: 'https://domon.test', Accept: 'application/json' },
      },
    );
    expect(sameOriginWellKnownOptions.status).toBe(405);
    expect(sameOriginWellKnownOptions.headers.get('allow')).toBe('GET, HEAD');
    expect(sameOriginWellKnownOptions.headers.get('cache-control')).toBe('no-store');
  });

  it('product-auth /api/auth/session and /api/auth/token enforce CORS preflight 403/405, Allow headers, and no-store security headers', async () => {
    for (const path of ['/api/auth/session', '/api/auth/token']) {
      for (const headers of [
        { Origin: 'https://evil.example', Accept: 'application/json' },
        { 'Sec-Fetch-Site': 'cross-site', Accept: 'application/json' },
      ]) {
        const preflight = await SELF.fetch(`https://domon.test${path}`, {
          method: 'OPTIONS',
          headers,
        });
        expect(preflight.status).toBe(403);
        expect(preflight.headers.get('access-control-allow-origin')).toBeNull();
        expect(preflight.headers.get('cache-control')).toBe('no-store');
        expect(preflight.headers.get('x-content-type-options')).toBe('nosniff');
        expect(preflight.headers.get('x-frame-options')).toBe('DENY');
        expect(preflight.headers.get('referrer-policy')).toBe('no-referrer');
        expect(await preflight.json()).toEqual({ error: 'CROSS_ORIGIN_FORBIDDEN' });
      }
    }

    const sessionOptions = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'OPTIONS',
      headers: { Origin: 'https://domon.test', Accept: 'application/json' },
    });
    expect(sessionOptions.status).toBe(405);
    expect(sessionOptions.headers.get('allow')).toBe('GET, HEAD, POST, DELETE');
    expect(sessionOptions.headers.get('cache-control')).toBe('no-store');
    expect(sessionOptions.headers.get('x-content-type-options')).toBe('nosniff');

    for (const method of ['OPTIONS', 'GET']) {
      const tokenMethodRes = await SELF.fetch('https://domon.test/api/auth/token', {
        method,
        headers: { Origin: 'https://domon.test', Accept: 'application/json' },
      });
      expect(tokenMethodRes.status).toBe(405);
      expect(tokenMethodRes.headers.get('allow')).toBe('POST');
      expect(tokenMethodRes.headers.get('cache-control')).toBe('no-store');
      expect(tokenMethodRes.headers.get('x-content-type-options')).toBe('nosniff');
    }

    const unauthSessionPost = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Origin: 'https://domon.test', Accept: 'application/json' },
    });
    expect(unauthSessionPost.status).toBe(401);
    expect(unauthSessionPost.headers.get('cache-control')).toBe('no-store');
    expect(unauthSessionPost.headers.get('x-content-type-options')).toBe('nosniff');
    expect(unauthSessionPost.headers.get('x-frame-options')).toBe('DENY');
    expect(unauthSessionPost.headers.get('referrer-policy')).toBe('no-referrer');
  });

  it('dsh /api/usage/ai-policy enforces ETag/If-None-Match 304 and Cache-Control security headers', async () => {
    const first = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      headers: { Accept: 'application/json' },
    });
    expect(first.status).toBe(200);
    const etag = first.headers.get('etag');
    expect(etag).toMatch(/^W\/"[0-9a-f]+"$/);
    expect(first.headers.get('cache-control')).toBe('public, max-age=300, must-revalidate');
    expect(first.headers.get('x-content-type-options')).toBe('nosniff');
    expect(first.headers.get('x-frame-options')).toBe('DENY');
    expect(first.headers.get('referrer-policy')).toBe('no-referrer');

    const notModified = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      headers: {
        Accept: 'application/json',
        'If-None-Match': etag ?? '',
      },
    });
    expect(notModified.status).toBe(304);
    expect(notModified.headers.get('etag')).toBe(etag);
    expect(notModified.headers.get('cache-control')).toBe('public, max-age=300, must-revalidate');
    expect(notModified.headers.get('x-content-type-options')).toBe('nosniff');
    expect(await notModified.text()).toBe('');
  });

  it('web-session and app-identity routes enforce 405 Allow, 403 SAME_ORIGIN_REQUIRED, and no-store security headers', async () => {
    const methodMatrix: Array<{ method: string; path: string; allow: string }> = [
      { method: 'POST', path: '/api/auth/sessions', allow: 'GET, HEAD' },
      { method: 'GET', path: '/api/auth/sessions/revoke-all', allow: 'POST' },
      { method: 'GET', path: '/api/auth/sessions/sess-123', allow: 'DELETE' },
      { method: 'POST', path: '/api/auth/sessions/sess-123', allow: 'DELETE' },
      { method: 'GET', path: '/api/app-identity/context', allow: 'POST' },
      { method: 'POST', path: '/api/app-identity/authorizations', allow: 'GET, HEAD' },
      { method: 'GET', path: '/api/app-identity/revoke', allow: 'POST' },
    ];

    for (const entry of methodMatrix) {
      const res = await SELF.fetch(`https://domon.test${entry.path}`, {
        method: entry.method,
        headers: { Origin: 'https://domon.test', Accept: 'application/json' },
      });
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe(entry.allow);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(res.headers.get('x-frame-options')).toBe('DENY');
      expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    }

    for (const badHeaders of [
      { Accept: 'application/json' },
      { Origin: 'https://domon.test', 'Sec-Fetch-Site': 'cross-site', Accept: 'application/json' },
      { Origin: 'https://domon.test/', Accept: 'application/json' },
    ]) {
      const res = await SELF.fetch('https://domon.test/api/app-identity/context', {
        method: 'POST',
        headers: { ...badHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ oauthQuery: 'client_id=1' }),
      });
      expect(res.status).toBe(403);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('referrer-policy')).toBe('no-referrer');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(await res.json()).toEqual({ error: 'SAME_ORIGIN_REQUIRED' });
    }
  });

  it('index.ts /health, unmatched 404, and auth-ui SPA/405/CSP/security header boundaries are enforced', async () => {
    const healthGet = await SELF.fetch('https://domon.test/health', {
      headers: { Accept: 'application/json' },
    });
    expect(healthGet.status).toBe(200);
    expect(healthGet.headers.get('cache-control')).toBe('no-store');
    expect(healthGet.headers.get('x-content-type-options')).toBe('nosniff');
    expect(healthGet.headers.get('x-frame-options')).toBe('DENY');
    expect(healthGet.headers.get('referrer-policy')).toBe('no-referrer');
    expect(await healthGet.json()).toEqual({ ok: true, service: 'aiapp-auth-worker' });

    const healthPost = await SELF.fetch('https://domon.test/health', {
      method: 'POST',
      headers: { Accept: 'application/json' },
    });
    expect(healthPost.status).toBe(405);
    expect(healthPost.headers.get('allow')).toBe('GET, HEAD');
    expect(healthPost.headers.get('cache-control')).toBe('no-store');
    expect(healthPost.headers.get('x-content-type-options')).toBe('nosniff');

    const unmatched404 = await SELF.fetch('https://domon.test/nonexistent-wave45');
    expect(unmatched404.status).toBe(404);
    expect(unmatched404.headers.get('cache-control')).toBe('no-store');
    expect(unmatched404.headers.get('x-content-type-options')).toBe('nosniff');
    expect(unmatched404.headers.get('x-frame-options')).toBe('DENY');
    expect(unmatched404.headers.get('referrer-policy')).toBe('no-referrer');

    const spaGet = await SELF.fetch('https://domon.test/auth/login', {
      headers: { Accept: 'text/html' },
    });
    expect(spaGet.status).toBe(200);
    expect(spaGet.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(spaGet.headers.get('cache-control')).toBe('private, no-store');
    expect(spaGet.headers.get('x-frame-options')).toBe('DENY');
    expect(spaGet.headers.get('x-content-type-options')).toBe('nosniff');
    expect(spaGet.headers.get('referrer-policy')).toBe('no-referrer');
    const csp = spaGet.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");

    const spaNotAcceptable = await SELF.fetch('https://domon.test/auth/login', {
      headers: { Accept: 'application/json' },
    });
    expect(spaNotAcceptable.status).toBe(406);
    expect(spaNotAcceptable.headers.get('cache-control')).toBe('no-store');
    expect(spaNotAcceptable.headers.get('x-content-type-options')).toBe('nosniff');

    const authUiPost = await SELF.fetch('https://domon.test/auth/login', { method: 'POST' });
    expect(authUiPost.status).toBe(405);
    expect(authUiPost.headers.get('allow')).toBe('GET, HEAD');
    expect(authUiPost.headers.get('cache-control')).toBe('no-store');
    expect(authUiPost.headers.get('x-content-type-options')).toBe('nosniff');

    const authAsset404 = await SELF.fetch('https://domon.test/auth/missing-asset-wave45.js');
    expect(authAsset404.status).toBe(404);
    expect(authAsset404.headers.get('cache-control')).toBe('no-store');
    expect(authAsset404.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('assertManagedAppOAuthRequest enforces PKCE S256, exact redirect_uri, and bounded state/nonce lengths', async () => {
    const managed = await ensureManagedOAuthClient(env, 'dsh', 'domon-dsh');
    const validChallenge = 'a'.repeat(43);
    const baseQuery = {
      client_id: managed.clientId,
      redirect_uri: managed.callback,
      code_challenge_method: 'S256',
      code_challenge: validChallenge,
      state: 'state-ok',
      nonce: 'nonce-ok',
    };

    await expect(
      assertManagedAppOAuthRequest(env, { path: '/oauth2/authorize', query: baseQuery }),
    ).resolves.toBeUndefined();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, code_challenge_method: 'plain' },
      }),
    ).rejects.toThrow();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, code_challenge: 'too-short' },
      }),
    ).rejects.toThrow();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, redirect_uri: `${managed.callback}/evil` },
      }),
    ).rejects.toThrow();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, state: 's'.repeat(513) },
      }),
    ).rejects.toThrow();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, nonce: 'n'.repeat(513) },
      }),
    ).rejects.toThrow();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, state: '' },
      }),
    ).rejects.toThrow();

    await expect(
      assertManagedAppOAuthRequest(env, {
        path: '/oauth2/authorize',
        query: { ...baseQuery, resource: 'https://evil.example' },
      }),
    ).rejects.toThrow();
  });

  it('Wave 51: parseBoundedJson rejects oversized, malformed, deeply nested, and prototype-polluted JSON fail-closed', () => {
    expect(parseBoundedJson('{"ok":true}', 5)).toEqual({ ok: false, error: 'body_too_large' });
    expect(parseBoundedJson('{not-json', 1024)).toEqual({ ok: false, error: 'invalid_json' });
    expect(parseBoundedJson('{"__proto__":{"polluted":1}}', 1024)).toEqual({ ok: false, error: 'unsafe_json' });
    expect(parseBoundedJson('{"nested":{"constructor":{"prototype":{"x":1}}}}', 1024)).toEqual({
      ok: false,
      error: 'unsafe_json',
    });

    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 40; i += 1) {
      deep = { child: deep };
    }
    expect(parseBoundedJson(JSON.stringify(deep), 65536, 32)).toEqual({ ok: false, error: 'unsafe_json' });
    expect(parseBoundedJson('{"ok":true,"count":2}', 1024)).toEqual({ ok: true, value: { ok: true, count: 2 } });
  });

  it('Wave 55: oauth discovery and dsh-config-snapshot errors emit unified no-store and nosniff headers', async () => {
    const discoveryRes = await SELF.fetch('https://domon.test/.well-known/oauth-authorization-server/api/auth');
    expect(discoveryRes.headers.get('cache-control')).toBe('no-store');
    expect(discoveryRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(discoveryRes.headers.get('referrer-policy')).toBe('no-referrer');

    const badSnapshot = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ entries: [] }),
    });
    expect(badSnapshot.status).toBe(401);
    expect(badSnapshot.headers.get('cache-control')).toBe('private, no-store');
    expect(badSnapshot.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('Wave 56: verify-session rejects malformed cookies, control-char/oversized tokens, and expired sessions fail-closed', async () => {
    let fetchCalls = 0;
    const verifier = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      fetch: async () => {
        fetchCalls += 1;
        return new Response(JSON.stringify({ user: { id: 'u1' } }), { status: 200 });
      },
    });

    const rejectedHeaders: Array<Record<string, string>> = [
      { cookie: 'better-auth.session_token=a; better-auth.session_token=b' },
      { cookie: 'better-auth.session_token=abc\u0000def' },
      { cookie: `better-auth.session_token=${'a'.repeat(16_385)}` },
      { authorization: 'Bearer tok\u0007en' },
      { authorization: `Bearer ${'t'.repeat(8_193)}` },
      { 'x-aiapp-session': 'tok\u001fen' },
      { 'x-aiapp-session': 'two words' },
      { 'x-aiapp-session': 'x'.repeat(8_193) },
    ];

    for (const headers of rejectedHeaders) {
      await expect(verifier({ headers })).resolves.toBeNull();
    }
    expect(fetchCalls).toBe(0);

    const expiredVerifier = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      fetch: async () => new Response(JSON.stringify({ user: null }), { status: 401 }),
    });
    await expect(
      expiredVerifier({ headers: { authorization: 'Bearer valid-shaped-revoked-token' } }),
    ).resolves.toBeNull();
  });

  it('Wave 56: dsh, web-session, and app-identity enforce fail-closed auth, 405 Allow, and no-store + nosniff headers', async () => {
    const unauthorizedRoutes: Array<{ path: string; method: string; headers?: Record<string, string>; expectedStatus: number[] }> = [
      { path: '/api/auth/session', method: 'GET', expectedStatus: [401] },
      { path: '/api/auth/sessions', method: 'GET', expectedStatus: [401] },
      { path: '/api/auth/sessions/sess-1', method: 'DELETE', expectedStatus: [401] },
      { path: '/api/auth/sessions/revoke-all', method: 'POST', expectedStatus: [401] },
      { path: '/api/app-identity/authorizations', method: 'GET', expectedStatus: [401] },
      { path: '/api/app-identity/revoke', method: 'POST', expectedStatus: [401] },
      {
        path: '/api/app-identity/authorizations',
        method: 'GET',
        headers: { Authorization: `Bearer ${'t'.repeat(8_193)}` },
        expectedStatus: [401, 431],
      },
      {
        path: '/api/auth/sessions',
        method: 'GET',
        headers: { Cookie: 'better-auth.session_token=a; better-auth.session_token=b' },
        expectedStatus: [400],
      },
    ];

    for (const entry of unauthorizedRoutes) {
      const res = await SELF.fetch(`https://domon.test${entry.path}`, {
        method: entry.method,
        ...(entry.headers ? { headers: entry.headers } : {}),
      });
      expect(entry.expectedStatus).toContain(res.status);
      expect(res.headers.get('cache-control')).toContain('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    }

    const methodMatrix: Array<{ path: string; method: string; allow: string }> = [
      { path: '/api/auth/sessions/revoke-all', method: 'GET', allow: 'POST' },
      { path: '/api/auth/sessions/sess-1', method: 'GET', allow: 'DELETE' },
      { path: '/api/app-identity/context', method: 'GET', allow: 'POST' },
      { path: '/api/app-identity/authorizations', method: 'POST', allow: 'GET, HEAD' },
      { path: '/api/app-identity/revoke', method: 'GET', allow: 'POST' },
    ];

    for (const entry of methodMatrix) {
      const res = await SELF.fetch(`https://domon.test${entry.path}`, { method: entry.method });
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe(entry.allow);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    }
  });

  it('rejects malformed percent-encoding, encoded traversal, and control chars in request pathname', async () => {
    for (const badPath of [
      '/auth/assets/%zz-invalid.js',
      '/api/dsh/%00config-snapshot',
      '/auth/assets/sub%5cfile.js',
      '/auth/assets/%1fctrl.js',
      '/auth/assets/%252e%252e/secret.js',
      `/auth/assets/${'a'.repeat(2050)}.js`,
    ]) {
      const res = await SELF.fetch(`https://domon.test${badPath}`, {
        method: 'GET',
        headers: { accept: 'application/json' },
      });
      expect(res.status).toBe(400);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(await res.json()).toEqual({ error: 'INVALID_REQUEST_PATH' });
    }
  });

  it('rejects hostile query params and invalid route params on /auth, /account/:panel, and /api/dsh/*', async () => {
    for (const badQueryUrl of [
      'https://domon.test/auth?__proto__=pollute',
      'https://domon.test/auth?panel=profile&panel=security',
      `https://domon.test/api/dsh/models?q=${'a'.repeat(205)}`,
    ]) {
      const res = await SELF.fetch(badQueryUrl, {
        method: 'GET',
        headers: { accept: 'application/json' },
      });
      expect(res.status).toBe(400);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    }

    const badPanelRes = await SELF.fetch('https://domon.test/auth/account/unknown-panel', {
      method: 'GET',
      headers: { accept: 'application/json' },
    });
    expect(badPanelRes.status).toBe(400);
    expect(badPanelRes.headers.get('cache-control')).toContain('no-store');
    expect(await badPanelRes.json()).toEqual({ error: 'INVALID_ACCOUNT_PANEL' });
  });

  it('Wave 120: isValidForwardedHost and resolveDomonCookieDomain reject pre-trim control chars', () => {
    expect(isValidForwardedHost('domon.example:8443')).toBe(true);
    expect(isValidForwardedHost('\tdomon.example\n')).toBe(false);
    expect(isValidForwardedHost('domon.example\r')).toBe(false);
    expect(isValidForwardedHost('domon.example\u0000')).toBe(false);

    expect(resolveDomonCookieDomain('sub.aiapp.run')).toBe('sub.aiapp.run');
    expect(resolveDomonCookieDomain('\tsub.aiapp.run\n')).toBeNull();
    expect(resolveDomonCookieDomain('sub.aiapp.run\r')).toBeNull();
    expect(resolveDomonCookieDomain('sub.aiapp.run\u0000')).toBeNull();
  });

  it('Wave 129: extractBearerHeaderToken rejects pre-trim control chars and oversized tokens', () => {
    expect(extractBearerHeaderToken('  Bearer tok-123  ')).toBe('tok-123');
    expect(extractBearerHeaderToken('\tBearer tok-123\n')).toBeNull();
    expect(extractBearerHeaderToken('Bearer tok\u0000123')).toBeNull();
    expect(extractBearerHeaderToken(`Bearer ${'a'.repeat(8193)}`)).toBeNull();
    expect(extractBearerHeaderToken('Basic abc')).toBeNull();
  });

  it('Wave 130: createAiappSessionVerifier rejects pre-trim control chars in x-aiapp-session and duplicate auth cookies with 0 fetch', async () => {
    let fetchCalls = 0;
    const verifier = createAiappSessionVerifier({
      issuerOrigin: 'https://auth.domon.example',
      fetch: async () => {
        fetchCalls += 1;
        return new Response('{}', { status: 200 });
      },
    });
    expect(await verifier({ headers: { 'x-aiapp-session': '\tsess-123\n' } })).toBeNull();
    expect(
      await verifier({
        headers: { cookie: 'auth_token=a; auth_token=b' },
      }),
    ).toBeNull();
    expect(
      await verifier({
        headers: { cookie: ['better-auth.session_token=a', 'better-auth.session_token=b'] },
      } as never),
    ).toBeNull();
    expect(
      await verifier({
        headers: { authorization: ['Bearer tok1', 'Bearer tok2'] },
      } as never),
    ).toBeNull();
    expect(
      await verifier({
        headers: { 'x-aiapp-session': ['tok1', 'tok2'] },
      }),
    ).toBeNull();
    expect(fetchCalls).toBe(0);
  });

  it('Wave 145: readManagedOAuthClient rejects pre-trim control chars in sources and callbacks', async () => {
    const { managedOAuthClientId, readManagedOAuthClient } = await import('../src/lib/managed-clients');
    const clientId = managedOAuthClientId('store', 'web-main');
    const badSourcesEnv = {
      BETTER_AUTH_SECRET: '0123456789abcdef0123456789abcdef',
      STORE_OAUTH_CLIENT_SOURCES: '\tweb-main\n',
    } as never;
    await expect(readManagedOAuthClient(badSourcesEnv, clientId)).rejects.toThrow();

    const badCallbacksEnv = {
      BETTER_AUTH_SECRET: '0123456789abcdef0123456789abcdef',
      STORE_OAUTH_CLIENT_SOURCES: 'web-main',
      STORE_OAUTH_CLIENT_CALLBACKS: '\thttps://store.aiapp.run/callback\n',
    } as never;
    await expect(readManagedOAuthClient(badCallbacksEnv, clientId)).rejects.toThrow();
  });

  it('Wave 189B: redacts secrets in unhandled error logs, enforces rate-limit isolation, and rejects Bidi Accept headers', async () => {
    const { acceptsMediaType } = await import('../src/lib/request-guards');
    expect(acceptsMediaType('application/json\u202e', 'application/json')).toBe(false);
    expect(acceptsMediaType('application/json\u200b', 'application/json')).toBe(false);

    const { createAuthSecondaryStorage } = await import('../src/lib/auth-secondary-storage');
    if (!env.KV) throw new Error('KV binding missing');
    const storage = createAuthSecondaryStorage(env.KV, env.DATABASE);
    await Promise.all([
      storage.set('rl:w189:u1', '1', 60),
      storage.set('rl:w189:u2', '2', 60),
    ]);
    expect(await storage.get('rl:w189:u1')).toBe('1');
    expect(await storage.get('rl:w189:u2')).toBe('2');

    const { createDomonAuthApp } = await import('../src/index');
    const app = createDomonAuthApp();
    const logged: string[] = [];
    const origError = console.error;
    console.error = (...args: unknown[]) => {
      logged.push(args.map(String).join(' '));
    };
    try {
      const brokenEnv = {
        ...env,
        BETTER_AUTH_SECRET: '',
        DB: {
          prepare() {
            throw new Error('D1 failed with Bearer tok-secret-999 and https://u:p@db.internal');
          },
        },
      } as never;
      const res = await app.request(
        'https://domon.test/api/auth/sessions/revoke-all',
        {
          method: 'POST',
          headers: { Origin: 'https://domon.test' },
        },
        brokenEnv,
      );
      expect([401, 403, 500]).toContain(res.status);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      for (const line of logged) {
        expect(line.includes('tok-secret-999')).toBe(false);
        expect(line.includes('u:p@')).toBe(false);
      }
    } finally {
      console.error = origError;
    }
  });

  it('Wave 193B: secondary storage normalizes NaN/Infinity/negative TTLs and serializes concurrent increments', async () => {
    const { createAuthSecondaryStorage } = await import('../src/lib/auth-secondary-storage');
    if (!env.KV) throw new Error('KV binding missing');
    const storage = createAuthSecondaryStorage(env.KV, env.DATABASE);
    await storage.set('rl:w193:ttl', 'ok', Number.NaN);
    expect(await storage.get('rl:w193:ttl')).toBe('ok');

    const key = `rl:w193:conc:${crypto.randomUUID().slice(0, 8)}`;
    const counts = await Promise.all([
      storage.increment(key, Number.NaN),
      storage.increment(key, Number.POSITIVE_INFINITY),
      storage.increment(key, -10),
      storage.increment(key, 30),
    ]);
    expect(counts.slice().sort((a, b) => a - b)).toEqual([1, 2, 3, 4]);
  });

  it('Wave 195B: createAiappSessionVerifier fails closed on timeout/abort without leaking clientSecret', async () => {
    const { createAiappSessionVerifier } = await import('../src/verify-session');
    const verifier = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      clientId: 'cli-1',
      clientSecret: 'super-secret-client-195',
      fetch: async () => {
        throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
      },
    });
    await expect(
      verifier({
        headers: { authorization: 'Bearer tok-195-secret' },
      }),
    ).rejects.toThrow();
  });

  it('Wave 198B: revokeDshSession attaches timeout AbortSignal, verifySessionJwt rejects non-safe-integer exp, and appIdentityRouter rejects empty exp', async () => {
    const { revokeDshSession } = await import('../src/lib/dsh-session');
    let seenSignal: AbortSignal | undefined;
    await revokeDshSession(
      {
        DSH_ENABLED: '1',
        DSH_PLATFORM_SERVICE: {
          fetch: async (input: Request) => {
            seenSignal = input.signal;
            return new Response(null, { status: 204 });
          },
        },
      },
      'user-198',
      'sess-198',
    );
    expect(seenSignal).toBeInstanceOf(AbortSignal);

    const badToken = `${btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${btoa(
      JSON.stringify({
        iss: 'domon-auth',
        sub: 'u1',
        email: 'u1@domon.test',
        name: 'U1',
        exp: -100,
      }),
    )}.sig`;
    expect(await verifySessionJwt(badToken, env)).toBeNull();

    const emptyExpRes = await appIdentityRouter.fetch(
      new Request('http://localhost/api/app-identity/context', {
        method: 'POST',
        headers: {
          Origin: 'http://localhost',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          oauthQuery: 'client_id=c1&exp=',
        }),
      }),
      {
        ...env,
        APP_SSO_ENABLED: '1',
        BETTER_AUTH_SECRET: 'test-secret-0123456789012345678901',
        PUBLIC_BASE_URL: 'http://localhost',
      },
    );
    expect(emptyExpRes.status).toBe(400);
  });

  it('Wave 201B: createAiappSessionVerifier normalizes negative/NaN/Infinity timeoutMs before AbortSignal.timeout', async () => {
    for (const badTimeout of [-10, 0, Number.NaN, Number.POSITIVE_INFINITY]) {
      const verifier = createAiappSessionVerifier({
        issuerOrigin: 'https://domon.test',
        timeoutMs: badTimeout,
        fetch: async (_input, init) => {
          expect(init?.signal).toBeInstanceOf(AbortSignal);
          return new Response(
            JSON.stringify({ user: { id: 'u-201' } }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        },
      });
      const verified = await verifier({ headers: { cookie: 'better-auth.session_token=ok' } });
      expect(verified?.id).toBe('u-201');
    }
  });

  it('Wave 203B: createAiappSessionVerifier cancels response body on 401 and 503 responses', async () => {
    let cancelled401 = false;
    const v401 = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      fetch: async () =>
        new Response(
          new ReadableStream({
            cancel() {
              cancelled401 = true;
            },
          }),
          { status: 401 },
        ),
    });
    expect(await v401({ headers: { cookie: 'better-auth.session_token=bad' } })).toBeNull();
    expect(cancelled401).toBe(true);

    let cancelled503 = false;
    const v503 = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      fetch: async () =>
        new Response(
          new ReadableStream({
            cancel() {
              cancelled503 = true;
            },
          }),
          { status: 503 },
        ),
    });
    await expect(v503({ headers: { cookie: 'better-auth.session_token=ok' } })).rejects.toThrow(/unavailable/);
    expect(cancelled503).toBe(true);
  });

  it('Wave 209B: revokeDshSession cancels non-204 response body safely even if cancel rejects', async () => {
    const { revokeDshSession } = await import('../src/lib/dsh-session');
    let cancelled = false;
    await expect(
      revokeDshSession(
        {
          DSH_ENABLED: '1',
          DSH_PLATFORM_SERVICE: {
            fetch: async () =>
              new Response(
                new ReadableStream({
                  cancel() {
                    cancelled = true;
                    throw new Error('cancel failed');
                  },
                }),
                { status: 503 },
              ),
          },
        },
        'u-209',
        's-209',
      ),
    ).rejects.toThrow('DSH session revocation unavailable');
    expect(cancelled).toBe(true);
  });

  it('Wave 220: cancelResponseBody cancels unread stream safely and swallows cancel rejection', async () => {
    const { cancelResponseBody } = await import('../src/lib/request-guards');
    let cancelled = false;
    await cancelResponseBody(
      new Response(
        new ReadableStream({
          cancel() {
            cancelled = true;
            throw new Error('stream cancel error');
          },
        }),
        { status: 500 },
      ),
    );
    expect(cancelled).toBe(true);
  });

  it('Wave 231: buildTimeoutSignal links caller AbortSignal and enforces timeout', async () => {
    const { buildTimeoutSignal } = await import('../src/lib/request-guards');
    const solo = buildTimeoutSignal(10_000);
    expect(solo).toBeInstanceOf(AbortSignal);
    expect(solo.aborted).toBe(false);

    const caller = new AbortController();
    const linked = buildTimeoutSignal(10_000, caller.signal);
    expect(linked.aborted).toBe(false);
    caller.abort();
    expect(linked.aborted).toBe(true);
  });

  it('buildTimeoutSignal keeps a caller-linked signal bounded by its timeout', async () => {
    const { buildTimeoutSignal } = await import('../src/lib/request-guards');
    const caller = new AbortController();
    const linked = buildTimeoutSignal(20, caller.signal);

    expect(linked).not.toBe(caller.signal);
    await new Promise<void>((resolve) => {
      if (linked.aborted) {
        resolve();
      } else {
        linked.addEventListener('abort', () => resolve(), { once: true });
      }
    });
    expect(linked.reason?.name).toBe('TimeoutError');
    expect(caller.signal.aborted).toBe(false);
  });

  it('buildTimeoutSignal follows caller abort before timeout', async () => {
    const { buildTimeoutSignal } = await import('../src/lib/request-guards');
    const caller = new AbortController();
    const linked = buildTimeoutSignal(1_000, caller.signal);
    const reason = new Error('caller_aborted');

    caller.abort(reason);

    expect(linked).not.toBe(caller.signal);
    expect(linked.aborted).toBe(true);
    expect(linked.reason).toBe(reason);
  });

  it('buildTimeoutSignal fails explicitly when AbortSignal.any is unavailable', async () => {
    const { buildTimeoutSignal } = await import('../src/lib/request-guards');
    const originalDescriptor = Object.getOwnPropertyDescriptor(AbortSignal, 'any');
    Object.defineProperty(AbortSignal, 'any', { configurable: true, value: undefined });
    try {
      expect(() => buildTimeoutSignal(20, new AbortController().signal)).toThrow(TypeError);
    } finally {
      if (originalDescriptor === undefined) {
        Reflect.deleteProperty(AbortSignal, 'any');
      } else {
        Object.defineProperty(AbortSignal, 'any', originalDescriptor);
      }
    }
  });

  it('Wave 249: app.onError does not leak message from HTTPException without explicit res', async () => {
    const { HTTPException } = await import('hono/http-exception');
    const app = createDomonAuthApp();
    app.get('/__test-http-exception-leak', () => {
      throw new HTTPException(400, { message: 'secret_token=sk-leak1234567890' });
    });
    const res = await app.fetch(
      new Request('https://domon.test/__test-http-exception-leak'),
      env,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(400);
    const body = await res.text();
    expect(body).not.toContain('secret_token');
    expect(body).not.toContain('sk-leak');
    expect(JSON.parse(body)).toEqual({ error: 'REQUEST_FAILED' });
  });

  it('Wave 258: readBoundedJsonResponse fails closed on invalid UTF-8 stream bytes', async () => {
    const { readBoundedJsonResponse } = await import('../src/lib/request-guards');
    const invalidUtf8Stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([0x7b, 0xff, 0x7d]));
        controller.close();
      },
    });
    const res = new Response(invalidUtf8Stream, { status: 200 });
    expect(await readBoundedJsonResponse(res, 1024)).toEqual({
      ok: false,
      error: 'invalid_json',
    });
  });

  it('Wave 281: auth-secondary-storage increment is atomic under concurrency and resets expired windows', async () => {
    const { createAuthSecondaryStorage } = await import('../src/lib/auth-secondary-storage');
    if (!env.KV) throw new Error('KV binding required');
    const storage = createAuthSecondaryStorage(env.KV, env.DATABASE);
    const key = `rl:wave281:${crypto.randomUUID()}`;
    const counts = await Promise.all([
      storage.increment(key, 60),
      storage.increment(key, 60),
      storage.increment(key, 60),
      storage.increment(key, 60),
      storage.increment(key, 60),
    ]);
    expect([...counts].sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5]);

    await env.DATABASE.prepare('UPDATE auth_rate_limit_counters SET expires_at = ?1 WHERE key = ?2')
      .bind(Date.now() - 1_000, key)
      .run();
    expect(await storage.increment(key, 60)).toBe(1);
  });

  it('Wave 281: rateLimitedWrite returns 429 with Retry-After and no-store when limit fails', async () => {
    const { Hono } = await import('hono');
    const { rateLimitedWrite } = await import('../src/middleware/auth-guard');
    const app = new Hono<{ Bindings: typeof env }>();
    app.post('/limited', rateLimitedWrite('wave281'), (c) => c.json({ ok: true }));
    const limitedEnv = {
      ...env,
      WRITE_RATE_LIMITER: {
        limit: async () => ({ success: false }),
      },
    };
    const res = await app.fetch(
      new Request('https://domon.test/limited', {
        method: 'POST',
        headers: { 'CF-Connecting-IP': '198.51.100.42' },
      }),
      limitedEnv,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('60');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({ error: 'RATE_LIMITED', message: 'Too many requests' });
  });

  it('Wave 287: readBoundedJsonResponse and hasPrototypePollutionKey reject >maxDepth and >maxNodes without stack overflow', async () => {
    const { readBoundedJsonResponse } = await import('../src/lib/request-guards');
    const deepJson = `${'{"a":'.repeat(120)}1${'}'.repeat(120)}`;
    expect(parseBoundedJson(deepJson, 65_536)).toEqual({ ok: false, error: 'unsafe_json' });
    expect(await readBoundedJsonResponse(new Response(deepJson, { status: 200 }), 65_536)).toEqual({
      ok: false,
      error: 'unsafe_json',
    });

    const wide: Record<string, number> = {};
    for (let i = 0; i < 4200; i += 1) wide[`k${i}`] = i;
    expect(hasPrototypePollutionKey(wide)).toBe(true);
  });

  it('createAiappSessionVerifier enforces redirect:manual and cancels 3xx bodies fail-closed', async () => {
    const { createAiappSessionVerifier } = await import('../src/verify-session');
    const seenRedirects: Array<string | undefined> = [];
    let cancelledCount = 0;
    const verifier = createAiappSessionVerifier({
      issuerOrigin: 'https://auth.example.com',
      clientId: 'store_1',
      clientSecret: 'secret_1',
      fetch: async (_input, init) => {
        seenRedirects.push(init?.redirect);
        const body = new ReadableStream({
          cancel() {
            cancelledCount += 1;
          },
        });
        return new Response(body, { status: 302, headers: { location: 'https://evil.example/' } });
      },
    });
    const out = await verifier({ headers: { authorization: 'Bearer tok_1' } });
    expect(out).toBeNull();
    expect(seenRedirects).toEqual(['manual', 'manual']);
    expect(cancelledCount).toBe(2);
  });

  it('DSH proxy rejects cross-origin writes, strips client credentials and spoofed x-domon-* headers, and forces private no-store', async () => {
    const app = createDomonAuthApp();
    let dshCalls = 0;
    let capturedHeaders: Headers | null = null;
    const envWithDsh = {
      ...env,
      DSH_ENABLED: '1',
      DSH_PLATFORM_SERVICE: {
        async fetch(input: RequestInfo | URL): Promise<Response> {
          dshCalls += 1;
          const req = input instanceof Request ? input : new Request(input);
          capturedHeaders = new Headers(req.headers);
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'cache-control': 'public, max-age=3600',
            },
          });
        },
        connect(): never {
          throw new Error('connect not used');
        },
      },
    };

    const crossOriginApi = await app.fetch(
      new Request('https://domon.test/api/dsh/threads', {
        method: 'POST',
        headers: { Origin: 'https://evil.test', 'content-type': 'application/json' },
        body: '{}',
      }),
      envWithDsh,
      {} as ExecutionContext,
    );
    expect(crossOriginApi.status).toBe(403);
    expect(await crossOriginApi.json()).toEqual({ error: 'CROSS_ORIGIN_FORBIDDEN' });

    const crossSiteUi = await app.fetch(
      new Request('https://domon.test/dsh/app', {
        method: 'POST',
        headers: { 'Sec-Fetch-Site': 'cross-site' },
      }),
      envWithDsh,
      {} as ExecutionContext,
    );
    expect(crossSiteUi.status).toBe(403);
    expect(await crossSiteUi.json()).toEqual({ error: 'CROSS_ORIGIN_FORBIDDEN' });

    const directRouterCrossOrigin = await dshRouter.fetch(
      new Request('https://domon.test/api/dsh/threads', {
        method: 'POST',
        headers: { Origin: 'https://evil.test' },
      }),
      envWithDsh,
      {} as ExecutionContext,
    );
    expect(directRouterCrossOrigin.status).toBe(403);
    expect(dshCalls).toBe(0);

    const signUpRes = await app.fetch(
      new Request('https://domon.test/api/auth/sign-up/email', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Origin: 'https://domon.test',
          'CF-Connecting-IP': '198.51.100.218',
        },
        body: JSON.stringify({
          email: `dsh-proxy-guard-${Date.now()}@domon.test`,
          password: 'DshProxyGuardPass!2026',
          name: 'DSH Proxy Guard',
        }),
      }),
      envWithDsh,
      {} as ExecutionContext,
    );
    expect(signUpRes.status).toBe(200);
    const setCookie = signUpRes.headers.get('set-cookie');
    expect(setCookie).toBeTruthy();
    const cookiePair = setCookie!.split(';')[0]!;
    const signUpBody = (await signUpRes.json()) as { user: { id: string } };

    const proxyRes = await app.fetch(
      new Request('https://domon.test/api/dsh/threads', {
        method: 'POST',
        headers: {
          Origin: 'https://domon.test',
          Cookie: cookiePair,
          'x-aiapp-session': 'spoofed-session',
          'x-csrf-token': 'spoofed-csrf',
          'x-domon-admin': '1',
          'x-domon-dsh-user': 'spoofed-user',
          'x-custom-trace': 'keep-me',
        },
        body: '{"title":"hello"}',
      }),
      envWithDsh,
      {} as ExecutionContext,
    );
    expect(proxyRes.status).toBe(200);
    expect(proxyRes.headers.get('cache-control')).toBe('private, no-store');
    expect(proxyRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(dshCalls).toBe(1);
    expect(capturedHeaders).not.toBeNull();
    expect(capturedHeaders!.get('cookie')).toBeNull();
    expect(capturedHeaders!.get('authorization')).toBeNull();
    expect(capturedHeaders!.get('x-aiapp-session')).toBeNull();
    expect(capturedHeaders!.get('x-csrf-token')).toBeNull();
    expect(capturedHeaders!.get('x-domon-admin')).toBeNull();
    expect(capturedHeaders!.get('x-domon-dsh-user')).toBe(signUpBody.user.id);
    expect(capturedHeaders!.get('x-domon-dsh-session')).toBeTruthy();
    expect(capturedHeaders!.get('x-domon-dsh-session-expires-at')).toMatch(/^\d+$/);
    expect(capturedHeaders!.get('x-domon-request-id')).toBeTruthy();
    expect(capturedHeaders!.get('x-custom-trace')).toBe('keep-me');

    const crossRefererApi = await app.fetch(
      new Request('https://domon.test/api/dsh/threads', {
        method: 'POST',
        headers: { Referer: 'https://evil.test/steal', Cookie: cookiePair },
        body: '{}',
      }),
      envWithDsh,
      {} as ExecutionContext,
    );
    expect(crossRefererApi.status).toBe(403);
    expect(await crossRefererApi.json()).toEqual({ error: 'CROSS_ORIGIN_FORBIDDEN' });

    let opaqueCancelled = false;
    const envWithOpaqueDsh = {
      ...env,
      DSH_ENABLED: '1',
      DSH_PLATFORM_SERVICE: {
        async fetch(): Promise<Response> {
          return {
            type: 'opaqueredirect',
            status: 0,
            statusText: '',
            ok: false,
            headers: new Headers(),
            body: new ReadableStream({
              cancel() {
                opaqueCancelled = true;
              },
            }),
          } as unknown as Response;
        },
        connect(): never {
          throw new Error('connect not used');
        },
      },
    };
    const opaqueRes = await app.fetch(
      new Request('https://domon.test/api/dsh/threads', {
        method: 'GET',
        headers: { Cookie: cookiePair },
      }),
      envWithOpaqueDsh,
      {} as ExecutionContext,
    );
    expect(opaqueRes.status).toBe(502);
    expect(opaqueRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(opaqueRes.headers.get('cache-control')).toBe('private, no-store');
    expect(await opaqueRes.json()).toEqual({ error: 'DSH_UNEXPECTED_REDIRECT' });
    expect(opaqueCancelled).toBe(true);
  });

  it('rejects cross-origin POST /api/auth/session and malformed /api/app-identity/revoke identifiers', async () => {
    const app = createDomonAuthApp();
    const crossSession = await app.fetch(
      new Request('https://domon.test/api/auth/session', {
        method: 'POST',
        headers: { Origin: 'https://evil.example' },
      }),
      env,
      {} as ExecutionContext,
    );
    expect(crossSession.status).toBe(403);
    expect(await crossSession.json()).toEqual({ code: 'origin_invalid', message: 'Invalid origin' });

    const testIp = '198.51.100.77';
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'cf-connecting-ip': testIp,
      },
      body: JSON.stringify({
        email: `revoke-guard-${crypto.randomUUID().slice(0, 8)}@domon.test`,
        password: 'RevokeGuardPass123!',
        name: 'Revoke Guard User',
      }),
    });
    expect(signUpRes.status).toBe(200);
    const cookiePair = signUpRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

    for (const badPair of [
      { clientId: 'a'.repeat(129), consentId: 'c1' },
      { clientId: 'c1', consentId: 'bad id\n' },
    ]) {
      const badRevoke = await app.fetch(
        new Request('https://domon.test/api/app-identity/revoke', {
          method: 'POST',
          headers: {
            Origin: 'https://domon.test',
            Cookie: cookiePair,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(badPair),
        }),
        env,
        {} as ExecutionContext,
      );
      expect(badRevoke.status).toBe(400);
      expect(await badRevoke.json()).toEqual({ error: 'INVALID_REQUEST' });
    }
  });
});
