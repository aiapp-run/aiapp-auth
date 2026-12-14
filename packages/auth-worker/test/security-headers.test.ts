import { env, SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { DomonAuthBindings } from '../src/env';
import { createDomonAuthApp } from '../src/index';

function expectSecurityHeaders(headers: Headers) {
  expect(headers.get('x-content-type-options')).toBe('nosniff');
  expect(headers.get('x-frame-options')).toBe('DENY');
  expect(headers.get('referrer-policy')).toBe('no-referrer');
}

describe('domon-auth-worker security headers and HEAD /health', () => {
  it('emits security headers on GET /health and HEAD /health', async () => {
    const getRes = await SELF.fetch('https://domon.test/health');
    expect(getRes.status).toBe(200);
    expectSecurityHeaders(getRes.headers);
    expect(await getRes.json()).toEqual({ ok: true, service: 'aiapp-auth-worker' });

    const headRes = await SELF.fetch('https://domon.test/health', { method: 'HEAD' });
    expect(headRes.status).toBe(200);
    expectSecurityHeaders(headRes.headers);
    expect(await headRes.text()).toBe('');
  });

  it('emits security headers on auth UI HTML, redirect, and keeps immutable cache-control on hashed assets', async () => {
    const redirectRes = await SELF.fetch('https://domon.test/auth?tab=login', {
      redirect: 'manual',
    });
    expect(redirectRes.status).toBe(302);
    expectSecurityHeaders(redirectRes.headers);

    const htmlRes = await SELF.fetch('https://domon.test/auth/login');
    expect(htmlRes.status).toBe(200);
    expectSecurityHeaders(htmlRes.headers);
    expect(htmlRes.headers.get('cache-control')).toBe('private, no-store');
    const csp = htmlRes.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'self'");
    expect(csp).toContain("object-src 'none'");

    const html = await htmlRes.text();
    expect(html).toContain('<div id="app"></div>');
    expect(html).toContain('AI App Auth');
    const match = html.match(/src="(\/auth\/assets\/[^"]+\.js)"/);
    expect(match?.[1]).toBeTruthy();

    const assetRes = await SELF.fetch(`https://domon.test${match![1]!}`);
    expect(assetRes.status).toBe(200);
    expectSecurityHeaders(assetRes.headers);
    expect(assetRes.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
  });

  it('emits security headers and Cache-Control: no-store on /api/auth/* responses', async () => {
    const sessionRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Origin: 'https://domon.test' },
    });
    expect(sessionRes.status).toBe(401);
    expectSecurityHeaders(sessionRes.headers);
    expect(sessionRes.headers.get('cache-control')).toBe('no-store');

    const oauthRes = await SELF.fetch('https://domon.test/api/auth/oauth2/authorize', {
      redirect: 'manual',
    });
    expectSecurityHeaders(oauthRes.headers);
    expect(oauthRes.headers.get('cache-control')).toBe('no-store');
  });

  it('emits security headers and Cache-Control: no-store on /api/app-identity/* responses', async () => {
    const ctxRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    expect(ctxRes.status).toBe(400);
    expectSecurityHeaders(ctxRes.headers);
    expect(ctxRes.headers.get('cache-control')).toBe('no-store');

    const authzRes = await SELF.fetch('https://domon.test/api/app-identity/authorizations');
    expect(authzRes.status).toBe(401);
    expectSecurityHeaders(authzRes.headers);
    expect(authzRes.headers.get('cache-control')).toBe('no-store');
  });

  it('returns 413 with security headers and Cache-Control: no-store for oversized JSON (> 64 KiB)', async () => {
    const oversizedBody = JSON.stringify({ payload: 'x'.repeat(65 * 1024) });
    const endpoints = [
      '/api/app-identity/context',
      '/api/app-identity/revoke',
      '/api/auth/session',
      '/api/auth/sessions/revoke-all',
      '/api/auth/token',
    ] as const;

    for (const path of endpoints) {
      const res = await SELF.fetch(`https://domon.test${path}`, {
        method: 'POST',
        headers: {
          Origin: 'https://domon.test',
          'Content-Type': 'application/json',
        },
        body: oversizedBody,
      });
      expect(res.status, `${path} should reject > 64 KiB body with 413`).toBe(413);
      expectSecurityHeaders(res.headers);
      expect(res.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('sanitizes unexpected errors to HTTP 500 JSON with security headers and no stack/detail leak', async () => {
    const app = createDomonAuthApp();
    app.get('/api/app-identity/_boom', () => {
      throw new Error('sensitive internal detail');
    });
    const workerEnv: DomonAuthBindings = env;
    const res = await app.fetch(new Request('https://domon.test/api/app-identity/_boom'), workerEnv);
    expect(res.status).toBe(500);
    expectSecurityHeaders(res.headers);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const text = await res.text();
    expect(text).not.toContain('sensitive internal detail');
    expect(JSON.parse(text)).toEqual({ error: 'INTERNAL_ERROR' });
  });

  it('rejects prototype-pollution keys with 400 and security headers on JSON endpoints', async () => {
    for (const key of ['__proto__', 'constructor', 'prototype'] as const) {
      const ctxRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
        method: 'POST',
        headers: {
          Origin: 'https://domon.test',
          'Content-Type': 'application/json',
        },
        body: `{"oauthQuery":"a","${key}":{"polluted":true}}`,
      });
      expect(ctxRes.status, `/api/app-identity/context ${key} should return 400`).toBe(400);
      expectSecurityHeaders(ctxRes.headers);
      expect(ctxRes.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('returns 405 with Allow, Cache-Control: no-store, and X-Content-Type-Options: nosniff for unsupported HTTP methods', async () => {
    const cases: ReadonlyArray<{ path: string; method: string; allow: string }> = [
      { path: '/health', method: 'POST', allow: 'GET, HEAD' },
      { path: '/auth/login', method: 'POST', allow: 'GET, HEAD' },
      { path: '/api/app-identity/context', method: 'GET', allow: 'POST' },
      { path: '/api/app-identity/authorizations', method: 'POST', allow: 'GET, HEAD' },
      { path: '/api/app-identity/revoke', method: 'GET', allow: 'POST' },
      { path: '/api/dsh/config-snapshot', method: 'POST', allow: 'GET, HEAD, PUT' },
      { path: '/api/dsh/config-snapshot/theme', method: 'GET', allow: 'DELETE' },
      { path: '/api/auth/session', method: 'PUT', allow: 'GET, HEAD, POST, DELETE' },
      { path: '/api/auth/token', method: 'GET', allow: 'POST' },
      { path: '/api/auth/sessions', method: 'POST', allow: 'GET, HEAD' },
      { path: '/api/auth/sessions/revoke-all', method: 'GET', allow: 'POST' },
    ];

    for (const { path, method, allow } of cases) {
      const res = await SELF.fetch(`https://domon.test${path}`, {
        method,
        headers: { Origin: 'https://domon.test' },
      });
      expect(res.status, `${method} ${path} should return 405`).toBe(405);
      expect(res.headers.get('allow'), `${method} ${path} Allow header`).toBe(allow);
      expect(res.headers.get('cache-control'), `${method} ${path} Cache-Control`).toBe('no-store');
      expect(res.headers.get('x-content-type-options'), `${method} ${path} nosniff`).toBe(
        'nosniff',
      );
      expect(res.headers.get('access-control-allow-origin'), `${method} ${path} zero CORS`).toBeNull();
      expect(res.headers.get('access-control-allow-methods'), `${method} ${path} zero CORS`).toBeNull();
      expect(res.headers.get('access-control-allow-credentials'), `${method} ${path} zero CORS`).toBeNull();
      expectSecurityHeaders(res.headers);
    }
  });

  it('enforces strict Content-Length (400 on malformed/duplicate, 413 on oversized) on POST/PUT routes', async () => {
    const app = createDomonAuthApp();
    const workerEnv: DomonAuthBindings = env;

    for (const [path, method] of [
      ['/api/auth/session', 'POST'],
      ['/api/app-identity/context', 'POST'],
      ['/api/dsh/config-snapshot', 'PUT'],
    ] as const) {
      for (const badLen of ['-1', '1.5', 'abc', '10, 20']) {
        const headers = new Headers({
          Origin: 'https://domon.test',
          'Content-Type': 'application/json',
          'Content-Length': badLen,
        });
        const res = await app.fetch(
          new Request(`https://domon.test${path}`, { method, headers, body: '{}' }),
          workerEnv,
        );
        expect(res.status, `${method} ${path} Content-Length=${badLen} should return 400`).toBe(
          400,
        );
        expectSecurityHeaders(res.headers);
        expect(res.headers.get('cache-control')).toBe('no-store');
      }

      const oversizedHeaders = new Headers({
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
        'Content-Length': String(128 * 1024),
      });
      const res413 = await app.fetch(
        new Request(`https://domon.test${path}`, {
          method,
          headers: oversizedHeaders,
          body: '{}',
        }),
        workerEnv,
      );
      expect(res413.status, `${method} ${path} oversized Content-Length should return 413`).toBe(
        413,
      );
      expectSecurityHeaders(res413.headers);
      expect(res413.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('rejects oversized headers (431), control-char headers (400), and cross-origin OPTIONS/mutations (403, zero CORS)', async () => {
    const app = createDomonAuthApp();
    const workerEnv: DomonAuthBindings = env;

    const manyHeaders = new Headers();
    for (let i = 0; i < 65; i += 1) {
      manyHeaders.set(`x-custom-${i}`, 'v');
    }
    const resCount431 = await app.fetch(
      new Request('https://domon.test/health', { headers: manyHeaders }),
      workerEnv,
    );
    expect(resCount431.status).toBe(431);
    expectSecurityHeaders(resCount431.headers);
    expect(resCount431.headers.get('cache-control')).toBe('no-store');
    expect(resCount431.headers.get('access-control-allow-origin')).toBeNull();
    expect(resCount431.headers.get('access-control-allow-methods')).toBeNull();
    expect(resCount431.headers.get('access-control-allow-credentials')).toBeNull();

    const resVal431 = await app.fetch(
      new Request('https://domon.test/health', {
        headers: { 'x-large': 'a'.repeat(8193) },
      }),
      workerEnv,
    );
    expect(resVal431.status).toBe(431);

    const resCtl400 = await app.fetch(
      new Request('https://domon.test/health', {
        headers: { 'x-bad': 'abc\u0007def' },
      }),
      workerEnv,
    );
    expect(resCtl400.status).toBe(400);
    expectSecurityHeaders(resCtl400.headers);
    expect(resCtl400.headers.get('cache-control')).toBe('no-store');

    for (const path of [
      '/api/auth/session',
      '/api/auth/oauth2/token',
      '/api/app-identity/context',
      '/api/dsh/config-snapshot',
    ]) {
      const optRes = await SELF.fetch(`https://domon.test${path}`, {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://evil.example',
          'Sec-Fetch-Site': 'cross-site',
          'Access-Control-Request-Method': 'POST',
        },
      });
      expect(optRes.status, `OPTIONS ${path} cross-origin must return 403`).toBe(403);
      expectSecurityHeaders(optRes.headers);
      expect(optRes.headers.get('cache-control')).toBe('no-store');
      expect(optRes.headers.get('access-control-allow-origin')).toBeNull();
      expect(optRes.headers.get('access-control-allow-credentials')).toBeNull();
    }

    const crossPutRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        Origin: 'https://evil.example',
        'Sec-Fetch-Site': 'cross-site',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ entries: {} }),
    });
    expect(crossPutRes.status).toBe(403);
    expect(crossPutRes.headers.get('access-control-allow-origin')).toBeNull();
    expect(crossPutRes.headers.get('access-control-allow-credentials')).toBeNull();
  });

  it('rejects malformed or duplicate X-Forwarded-* headers with 400 and enforces HEAD empty-body parity', async () => {
    const app = createDomonAuthApp();
    const workerEnv: DomonAuthBindings = env;

    const badHeaderCases: ReadonlyArray<Record<string, string>> = [
      { 'x-forwarded-proto': 'ftp' },
      { 'x-forwarded-proto': 'http, https' },
      { 'x-forwarded-proto': '' },
      { 'x-forwarded-port': '0' },
      { 'x-forwarded-port': '65536' },
      { 'x-forwarded-port': 'abc' },
      { 'x-forwarded-port': '443, 80' },
      { 'x-forwarded-host': 'evil.com, good.com' },
      { 'x-forwarded-host': 'evil.com/path' },
      { 'x-forwarded-host': 'bad host' },
      { 'x-forwarded-host': '' },
    ];
    for (const headers of badHeaderCases) {
      const res = await app.fetch(new Request('https://domon.test/health', { headers }), workerEnv);
      expect(res.status, `headers=${JSON.stringify(headers)} should return 400`).toBe(400);
      expectSecurityHeaders(res.headers);
      expect(res.headers.get('cache-control')).toBe('no-store');
    }

    const validForwarded = await app.fetch(
      new Request('https://domon.test/health', {
        headers: {
          'x-forwarded-proto': 'https',
          'x-forwarded-port': '443',
          'x-forwarded-host': 'auth.domon.test:443',
        },
      }),
      workerEnv,
    );
    expect(validForwarded.status).toBe(200);
    expect(validForwarded.headers.get('cache-control')).toBe('no-store');

    for (const path of ['/health', '/api/usage/ai-policy', '/api/dsh/config-snapshot', '/api/auth/sessions']) {
      const headRes = await SELF.fetch(`https://domon.test${path}`, { method: 'HEAD' });
      expect([200, 401]).toContain(headRes.status);
      expectSecurityHeaders(headRes.headers);
      expect(await headRes.text()).toBe('');
    }
  });

  it('enforces 405 + Allow and 415 Content-Type on /api/auth/oauth2/token, /revoke, /api/auth/token, and /api/auth/sessions/:id', async () => {
    const methodCases: ReadonlyArray<{ path: string; method: string; allow: string }> = [
      { path: '/api/auth/oauth2/token', method: 'GET', allow: 'POST' },
      { path: '/api/auth/oauth2/token', method: 'PUT', allow: 'POST' },
      { path: '/api/auth/oauth2/revoke', method: 'GET', allow: 'POST' },
      { path: '/api/auth/oauth2/revoke', method: 'DELETE', allow: 'POST' },
      { path: '/api/auth/sessions/test-session-id', method: 'GET', allow: 'DELETE' },
      { path: '/api/auth/sessions/test-session-id', method: 'POST', allow: 'DELETE' },
    ];
    for (const { path, method, allow } of methodCases) {
      const res = await SELF.fetch(`https://domon.test${path}`, {
        method,
        headers: { Origin: 'https://domon.test' },
      });
      expect(res.status, `${method} ${path} should return 405`).toBe(405);
      expect(res.headers.get('allow')).toBe(allow);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    }

    for (const oauthPostPath of ['/api/auth/oauth2/token', '/api/auth/oauth2/revoke']) {
      for (const badType of ['text/plain', undefined]) {
        const headers = new Headers({ Origin: 'https://domon.test' });
        if (badType !== undefined) headers.set('Content-Type', badType);
        const res415 = await SELF.fetch(`https://domon.test${oauthPostPath}`, {
          method: 'POST',
          headers,
          body: 'grant_type=authorization_code',
        });
        expect(res415.status, `POST ${oauthPostPath} Content-Type=${String(badType)} -> 415`).toBe(415);
        expectSecurityHeaders(res415.headers);
        expect(res415.headers.get('cache-control')).toBe('no-store');
        expect(res415.headers.get('access-control-allow-origin')).toBeNull();
        expect(res415.headers.get('access-control-allow-credentials')).toBeNull();
      }
    }

    const token415 = await SELF.fetch('https://domon.test/api/auth/token', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'text/plain',
      },
      body: 'workspace_id=123',
    });
    expect(token415.status).toBe(415);
    expectSecurityHeaders(token415.headers);
    expect(token415.headers.get('access-control-allow-origin')).toBeNull();
    expect(token415.headers.get('access-control-allow-credentials')).toBeNull();
    expect(token415.headers.get('cache-control')).toBe('no-store');
  });

  it('rejects duplicate or invalid limit/offset query params (400), oversized DELETE/PATCH (413), and sets no-store/nosniff on 404', async () => {
    for (const badQuery of [
      '?limit=-1',
      '?limit=NaN',
      '?limit=1.5',
      '?limit=101',
      '?offset=-1',
      '?foo=1&foo=2',
    ]) {
      for (const path of ['/api/dsh/config-snapshot', '/api/app-identity/authorizations', '/api/auth/sessions']) {
        const res = await SELF.fetch(`https://domon.test${path}${badQuery}`);
        expect(res.status, `${path}${badQuery} should return 400`).toBe(400);
        expectSecurityHeaders(res.headers);
        expect(res.headers.get('cache-control')).toBe('no-store');
      }
    }

    const app = createDomonAuthApp();
    const workerEnv: DomonAuthBindings = env;
    for (const [method, path] of [
      ['DELETE', '/api/auth/session'],
      ['DELETE', '/api/dsh/config-snapshot/k'],
      ['PATCH', '/api/dsh/config-snapshot'],
    ] as const) {
      const res413 = await app.fetch(
        new Request(`https://domon.test${path}`, {
          method,
          headers: {
            Origin: 'https://domon.test',
            'Content-Length': String(128 * 1024),
          },
        }),
        workerEnv,
      );
      expect(res413.status, `${method} ${path} oversized Content-Length -> 413`).toBe(413);
      expectSecurityHeaders(res413.headers);
      expect(res413.headers.get('cache-control')).toBe('no-store');
    }

    for (const path of ['/api/nonexistent', '/nonexistent']) {
      const res404 = await SELF.fetch(`https://domon.test${path}`);
      expect(res404.status).toBe(404);
      expectSecurityHeaders(res404.headers);
      expect(res404.headers.get('cache-control')).toBe('no-store');
    }
  });

  it('accepts case-insensitive Application/JSON; charset=utf-8, rejects malformed charset/multipart with 415, and enforces same-origin OPTIONS 405', async () => {
    const validCaseRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'Application/JSON; charset=UTF-8',
      },
      body: JSON.stringify({}),
    });
    expect(validCaseRes.status).toBe(400);

    for (const badType of [
      'application/json; charset=latin1',
      'application/json; charset=',
      'multipart/form-data; boundary=abc',
    ]) {
      const res415 = await SELF.fetch('https://domon.test/api/auth/token', {
        method: 'POST',
        headers: {
          Origin: 'https://domon.test',
          'Content-Type': badType,
        },
        body: '{}',
      });
      expect(res415.status, `Content-Type=${badType} -> 415`).toBe(415);
      expectSecurityHeaders(res415.headers);
      expect(res415.headers.get('cache-control')).toBe('no-store');
    }

    for (const [path, allow] of [
      ['/api/dsh/config-snapshot', 'GET, HEAD, PUT'],
      ['/api/auth/oauth2/token', 'POST'],
      ['/api/app-identity/context', 'POST'],
      ['/api/app-identity/authorizations', 'GET, HEAD'],
      ['/api/auth/sessions/revoke-all', 'POST'],
    ] as const) {
      const optRes = await SELF.fetch(`https://domon.test${path}`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://domon.test' },
      });
      expect(optRes.status, `same-origin OPTIONS ${path} -> 405`).toBe(405);
      expect(optRes.headers.get('allow')).toBe(allow);
      expectSecurityHeaders(optRes.headers);
      expect(optRes.headers.get('cache-control')).toBe('no-store');
      expect(optRes.headers.get('access-control-allow-origin')).toBeNull();
      expect(optRes.headers.get('access-control-allow-methods')).toBeNull();
      expect(optRes.headers.get('access-control-allow-credentials')).toBeNull();
    }

    const headOnPostOnly = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'HEAD',
    });
    expect(headOnPostOnly.status).toBe(405);
    expect(headOnPostOnly.headers.get('allow')).toBe('POST');
    expect(headOnPostOnly.headers.get('access-control-allow-origin')).toBeNull();
    expect(headOnPostOnly.headers.get('access-control-allow-methods')).toBeNull();
    expect(headOnPostOnly.headers.get('access-control-allow-credentials')).toBeNull();
    expect(headOnPostOnly.headers.get('cache-control')).toBe('no-store');
    expect(await headOnPostOnly.text()).toBe('');
  });

  it('enforces RFC 9110 Accept (q=0 -> 406), non-UTF-8 form/json charset 415, and query parameter bounds', async () => {
    for (const [path, method, accept] of [
      ['/health', 'GET', 'application/json;q=0'],
      ['/health', 'HEAD', '*/*;q=0'],
      ['/api/usage/ai-policy', 'GET', '*/*, application/json;q=0'],
      ['/api/usage/ai-policy', 'GET', 'text/html'],
      ['/auth/login', 'GET', 'text/html;q=0'],
      ['/auth/login', 'GET', 'application/json'],
    ] as const) {
      const res = await SELF.fetch(`https://domon.test${path}`, {
        method,
        headers: { Accept: accept },
      });
      expect(res.status, `${method} ${path} Accept: ${accept} -> 406`).toBe(406);
      expectSecurityHeaders(res.headers);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('access-control-allow-origin')).toBeNull();
      if (method === 'HEAD') {
        expect(await res.text()).toBe('');
      }
    }

    const okAccept = await SELF.fetch('https://domon.test/health', {
      headers: { Accept: 'application/json;q=0.5, */*;q=0' },
    });
    expect(okAccept.status).toBe(200);

    const form415 = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=iso-8859-1' },
      body: 'grant_type=authorization_code',
    });
    expect(form415.status).toBe(415);
    expectSecurityHeaders(form415.headers);

    const appIdentity415 = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'application/json; charset=iso-8859-1',
      },
      body: JSON.stringify({ oauthQuery: 'state=x' }),
    });
    expect(appIdentity415.status).toBe(415);
    expectSecurityHeaders(appIdentity415.headers);

    for (const badQuery of [
      '/health?a=1&a=2',
      '/api/usage/ai-policy?__proto__=1',
      `/api/usage/ai-policy?${'a'.repeat(201)}=1`,
      `/api/usage/ai-policy?k=${'v'.repeat(201)}`,
      `/api/usage/ai-policy?${Array.from({ length: 65 }, (_, i) => `k${i}=1`).join('&')}`,
    ]) {
      const res400 = await SELF.fetch(`https://domon.test${badQuery}`);
      expect(res400.status, `GET ${badQuery.slice(0, 40)} -> 400`).toBe(400);
      expectSecurityHeaders(res400.headers);
    }
  });
});
