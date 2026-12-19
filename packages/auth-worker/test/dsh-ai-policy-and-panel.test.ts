import { SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { ACCOUNT_PANELS, parseAccountPanel } from '../src/routes/auth-ui';

function expectSecurityHeaders(headers: Headers) {
  expect(headers.get('x-content-type-options')).toBe('nosniff');
  expect(headers.get('x-frame-options')).toBe('DENY');
  expect(headers.get('referrer-policy')).toBe('no-referrer');
}

describe('GET /api/usage/ai-policy', () => {
  it('returns public read-only BYOK inference policy with data boundary, model ownership, weak ETag, and security headers', async () => {
    const res = await SELF.fetch('https://domon.test/api/usage/ai-policy');
    expect(res.status).toBe(200);
    expectSecurityHeaders(res.headers);
    expect(res.headers.get('content-type')).toContain('application/json');
    expect(res.headers.get('cache-control')).toBe('public, max-age=300, must-revalidate');

    const etag = res.headers.get('etag');
    expect(etag).toMatch(/^W\/"[0-9a-f]{64}"$/);

    const body: unknown = await res.json();
    expect(body).toEqual({
      version: 'domon-ai-policy/v1',
      byokInferenceEnabled: true,
      dataBoundary: {
        customerDataTrainingAllowed: false,
        serverSidePromptRetention: 'none',
        executionMode: 'byok-client-or-user-bound',
      },
      modelOwnership: {
        providerKeyOwner: 'user',
        modelAccessScope: 'user-configured-providers',
        platformHostedModels: false,
      },
    });
  });

  it('emits deterministic weak ETag and serves 304 Not Modified on matching If-None-Match', async () => {
    const first = await SELF.fetch('https://domon.test/api/usage/ai-policy');
    expect(first.status).toBe(200);
    const etag1 = first.headers.get('etag');
    expect(etag1).toBeTruthy();

    const second = await SELF.fetch('https://domon.test/api/usage/ai-policy');
    expect(second.status).toBe(200);
    expect(second.headers.get('etag')).toBe(etag1);

    const notModified = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      headers: { 'If-None-Match': etag1! },
    });
    expect(notModified.status).toBe(304);
    expectSecurityHeaders(notModified.headers);
    expect(notModified.headers.get('etag')).toBe(etag1);
    expect(notModified.headers.get('cache-control')).toBe('public, max-age=300, must-revalidate');
    expect(await notModified.text()).toBe('');

    const listMatch = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      headers: { 'If-None-Match': `W/"other", ${etag1!}` },
    });
    expect(listMatch.status).toBe(304);

    const stale = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      headers: { 'If-None-Match': 'W/"stale-etag"' },
    });
    expect(stale.status).toBe(200);
  });

  it('supports HEAD /api/usage/ai-policy with security headers and empty body, and rejects writes', async () => {
    const headRes = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      method: 'HEAD',
    });
    expect(headRes.status).toBe(200);
    expectSecurityHeaders(headRes.headers);
    expect(headRes.headers.get('etag')).toMatch(/^W\/"[0-9a-f]{64}"$/);
    expect(await headRes.text()).toBe('');

    const postRes = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ byokInferenceEnabled: false }),
    });
    expect(postRes.status).toBe(404);

    for (const method of ['PUT', 'DELETE'] as const) {
      const writeRes = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
        method,
        headers: {
          'Content-Type': 'application/json',
          Cookie: 'better-auth.session_token=forged-invalid-token',
        },
        body: JSON.stringify({ byokInferenceEnabled: false }),
      });
      expect(writeRes.status).toBe(404);
      expectSecurityHeaders(writeRes.headers);
    }

    const forgedCookieGet = await SELF.fetch('https://domon.test/api/usage/ai-policy', {
      headers: { Cookie: 'better-auth.session_token=forged-invalid-token' },
    });
    expect(forgedCookieGet.status).toBe(200);
    expectSecurityHeaders(forgedCookieGet.headers);
    expect(forgedCookieGet.headers.get('etag')).toBe(headRes.headers.get('etag'));
  });
});

describe('parseAccountPanel and auth-ui fail-closed panel routing', () => {
  it('accepts only the five exact account panel enum values', () => {
    expect(ACCOUNT_PANELS).toEqual([
      'connections',
      'app-permissions',
      'profile',
      'bots',
      'publisher',
    ]);

    for (const panel of ACCOUNT_PANELS) {
      expect(parseAccountPanel(panel)).toBe(panel);
    }

    const rejectedValues: readonly unknown[] = [
      '',
      'unknown',
      'Connections',
      'connections ',
      ' profile',
      'settings',
      '<script>alert(1)</script>',
      'javascript:alert(1)',
      '" onerror="alert(1)',
      'https://evil.com',
      '//evil.com',
      '../etc/passwd',
      'connections/../../evil',
      null,
      undefined,
      123,
      true,
      ['connections'],
      { panel: 'connections' },
    ];

    for (const value of rejectedValues) {
      expect(parseAccountPanel(value)).toBeNull();
    }
  });

  it('redirects / and /login to /auth/ and /auth/login while preserving query strings and rejecting POST with 405', async () => {
    const rootZh = await SELF.fetch('https://domon.test/?lang=zh-CN', { redirect: 'manual' });
    expect(rootZh.status).toBe(302);
    expect(rootZh.headers.get('location')).toBe('/auth/?lang=zh-CN');

    const loginZh = await SELF.fetch('https://domon.test/login?lang=zh-CN', { redirect: 'manual' });
    expect(loginZh.status).toBe(302);
    expect(loginZh.headers.get('location')).toBe('/auth/login?lang=zh-CN');

    const rootPost = await SELF.fetch('https://domon.test/', { method: 'POST' });
    expect(rootPost.status).toBe(405);
    expect(rootPost.headers.get('allow')).toBe('GET, HEAD');
  });

  it('redirects valid /?panel= requests to /auth/?panel= and fails closed on invalid values', async () => {
    for (const panel of ACCOUNT_PANELS) {
      const res = await SELF.fetch(`https://domon.test/?panel=${panel}`, {
        redirect: 'manual',
      });
      expect(res.status, `panel=${panel} should redirect`).toBe(302);
      expect(res.headers.get('location')).toBe(`/auth/?panel=${panel}`);
      expectSecurityHeaders(res.headers);
      expect(res.headers.get('cache-control')).toBe('private, no-store');
    }

    const maliciousPayloads = [
      'unknown-panel',
      '<script>alert(1)</script>',
      'javascript:alert(1)',
      'https://evil.com/steal',
      '//evil.com',
      'connections/../../evil',
    ];

    for (const payload of maliciousPayloads) {
      const res = await SELF.fetch(
        `https://domon.test/?panel=${encodeURIComponent(payload)}`,
        { redirect: 'manual' },
      );
      expect(res.status, `malicious panel=${payload} should return 400`).toBe(400);
      expectSecurityHeaders(res.headers);
      expect(res.headers.get('cache-control')).toBe('private, no-store');
      expect(await res.json()).toEqual({ error: 'INVALID_ACCOUNT_PANEL' });
    }

    const duplicateParamRes = await SELF.fetch(
      'https://domon.test/?panel=connections&panel=evil',
      { redirect: 'manual' },
    );
    expect(duplicateParamRes.status).toBe(400);
    expect(await duplicateParamRes.json()).toEqual({ error: 'INVALID_ACCOUNT_PANEL' });
  });

  it('validates panel on /auth, /auth/, /auth/apps, and compatible /account redirect paths fail-closed', async () => {
    const badAuthRedirect = await SELF.fetch(
      `https://domon.test/auth?panel=${encodeURIComponent('https://evil.com')}`,
      { redirect: 'manual' },
    );
    expect(badAuthRedirect.status).toBe(400);
    expectSecurityHeaders(badAuthRedirect.headers);

    const badSpaRoot = await SELF.fetch(
      `https://domon.test/auth/?panel=${encodeURIComponent('<script>alert(1)</script>')}`,
    );
    expect(badSpaRoot.status).toBe(400);
    expectSecurityHeaders(badSpaRoot.headers);

    const badSpaApps = await SELF.fetch('https://domon.test/auth/apps?panel=unknown');
    expect(badSpaApps.status).toBe(400);

    const validSpaRoot = await SELF.fetch('https://domon.test/auth/?panel=connections');
    expect(validSpaRoot.status).toBe(200);
    expectSecurityHeaders(validSpaRoot.headers);

    const validAccountCompat = await SELF.fetch('https://domon.test/account/app-permissions', {
      redirect: 'manual',
    });
    expect(validAccountCompat.status).toBe(302);
    expect(validAccountCompat.headers.get('location')).toBe('/auth/?panel=app-permissions');
    expectSecurityHeaders(validAccountCompat.headers);

    const validAuthAccountCompat = await SELF.fetch('https://domon.test/auth/account/publisher', {
      redirect: 'manual',
    });
    expect(validAuthAccountCompat.status).toBe(302);
    expect(validAuthAccountCompat.headers.get('location')).toBe('/auth/?panel=publisher');

    const validAccountQuery = await SELF.fetch('https://domon.test/account?panel=bots', {
      redirect: 'manual',
    });
    expect(validAccountQuery.status).toBe(302);
    expect(validAccountQuery.headers.get('location')).toBe('/auth/?panel=bots');

    const invalidAccountCompat = await SELF.fetch(
      `https://domon.test/account/${encodeURIComponent('https://evil.com')}`,
      { redirect: 'manual' },
    );
    expect(invalidAccountCompat.status).toBe(400);
    expectSecurityHeaders(invalidAccountCompat.headers);

    const invalidAuthAccountCompat = await SELF.fetch('https://domon.test/auth/account/unknown', {
      redirect: 'manual',
    });
    expect(invalidAuthAccountCompat.status).toBe(400);
  });
});
