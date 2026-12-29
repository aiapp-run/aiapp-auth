import { createExecutionContext, env, SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import worker from '../src/index';
import {
  ACCOUNT_PANELS,
  parseAccountPanel,
  parseAiPolicy,
} from '../../auth-ui/src/lib/account-panel';

const UI_ROUTES = [
  '/auth/',
  '/auth/login',
  '/auth/app-login',
  '/auth/app-consent',
  '/auth/apps',
  '/auth/recovery',
] as const;

describe('domon-auth-worker built auth-ui serving', () => {
  it('redirects /auth to /auth/ while preserving query parameters', async () => {
    const res = await SELF.fetch('https://domon.test/auth?tab=register', {
      redirect: 'manual',
    });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/auth/?tab=register');
  });

  it('serves built SPA index.html and hashed JS bundle for all auth UI routes', async () => {
    let scriptPath: string | null = null;

    for (const route of UI_ROUTES) {
      const res = await SELF.fetch(`https://domon.test${route}`);
      expect(res.status, `route ${route} should return 200`).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/html');
      expect(res.headers.get('cache-control')).toBe('private, no-store');
      expect(res.headers.get('x-frame-options')).toBe('DENY');
      expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");

      const html = await res.text();
      expect(html).toContain('<div id="app"></div>');
      expect(html).toContain('AI App Auth');

      const match = html.match(/src="(\/auth\/assets\/[^"]+\.js)"/);
      expect(match?.[1], `route ${route} should reference built /auth/assets/*.js`).toBeTruthy();
      scriptPath = match![1]!;
    }

    const assetRes = await SELF.fetch(`https://domon.test${scriptPath}`);
    expect(assetRes.status).toBe(200);
    expect(assetRes.headers.get('content-type')).toMatch(/javascript/);
    expect(assetRes.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    const js = await assetRes.text();
    expect(js.length).toBeGreaterThan(1000);
    expect(js).not.toContain('<!doctype html>');
    expect(js).toContain('/api/auth/sessions/revoke-all');
    expect(js).toContain('/api/auth/sessions');
    expect(js).toContain('Active Sessions');
    expect(js).toContain('DELETE');
    expect(js).toContain('/api/usage/ai-policy');
    expect(js).toContain('app-permissions');
  });

  it('validates account panel whitelist and AI policy payloads fail-closed', () => {
    for (const panel of ACCOUNT_PANELS) {
      expect(parseAccountPanel(panel)).toBe(panel);
    }
    expect(parseAccountPanel('connections')).toBe('connections');
    expect(parseAccountPanel('app-permissions')).toBe('app-permissions');
    expect(parseAccountPanel('https://evil.test')).toBeNull();
    expect(parseAccountPanel('<script>alert(1)</script>')).toBeNull();
    expect(parseAccountPanel(null)).toBeNull();

    expect(
      parseAiPolicy({
        byokInferenceEnabled: true,
        dataBoundary: 'user-scoped',
        modelOwnership: 'byok',
      }),
    ).toEqual({
      byokInferenceEnabled: true,
      dataBoundary: 'user-scoped',
      modelOwnership: 'byok',
    });
    expect(parseAiPolicy({ byokInferenceEnabled: 'yes' })).toBeNull();
    expect(parseAiPolicy(null)).toBeNull();
  });

  it('redirects /account/recovery and /auth/account/recovery safely to /auth/recovery', async () => {
    const res = await SELF.fetch(
      'https://domon.test/account/recovery?mode=reset&token=tok_1&ctx=flow_ctx_123456&return_to=https://evil.test&evil=1',
      { redirect: 'manual' },
    );
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/auth/recovery?mode=reset&token=tok_1&ctx=flow_ctx_123456');
    expect(res.headers.get('cache-control')).toBe('private, no-store');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');

    const unsafeRes = await SELF.fetch(
      'https://domon.test/auth/account/recovery?mode=evil&token=bad/token&ctx=bad/ctx&error=expired',
      { redirect: 'manual' },
    );
    expect(unsafeRes.status).toBe(302);
    expect(unsafeRes.headers.get('location')).toBe('/auth/recovery?error=expired');

    const trailingGet = await SELF.fetch(
      'https://domon.test/account/recovery/?mode=reset&token=tok_2',
      { redirect: 'manual' },
    );
    expect(trailingGet.status).toBe(302);
    expect(trailingGet.headers.get('location')).toBe('/auth/recovery?mode=reset&token=tok_2');

    const headRes = await SELF.fetch(
      'https://domon.test/account/recovery?mode=reset&token=tok_2',
      { method: 'HEAD', redirect: 'manual' },
    );
    expect(headRes.status).toBe(302);
    expect(headRes.headers.get('location')).toBe('/auth/recovery?mode=reset&token=tok_2');
    expect(await headRes.text()).toBe('');

    const postRes = await SELF.fetch('https://domon.test/account/recovery', { method: 'POST' });
    expect(postRes.status).toBe(405);
  });

  it('rejects unknown UI subpaths and non-GET/HEAD methods', async () => {
    const missing = await SELF.fetch('https://domon.test/auth/does-not-exist');
    expect(missing.status).toBe(404);

    const missingAsset = await SELF.fetch('https://domon.test/auth/assets/missing-bundle.js');
    expect(missingAsset.status).toBe(404);

    const methodNotAllowed = await SELF.fetch('https://domon.test/auth/login', {
      method: 'POST',
    });
    expect(methodNotAllowed.status).toBe(405);
  });

  it('serves /sitemap.xml and wires COMPLIANCE_HUB_ORIGIN & AUTH_OPERATOR_* on /terms and /privacy', async () => {
    const sitemapRes = await SELF.fetch('https://domon.test/sitemap.xml');
    expect(sitemapRes.status).toBe(200);
    expect(sitemapRes.headers.get('content-type')).toContain('application/xml');
    const sitemapXml = await sitemapRes.text();
    expect(sitemapXml).toContain('<loc>https://domon.test/terms</loc>');
    expect(sitemapXml).toContain('<loc>https://domon.test/privacy</loc>');

    const hubRes = await worker.fetch(
      new Request('https://domon.test/terms?lang=en'),
      {
        ...env,
        COMPLIANCE_HUB_ORIGIN: 'https://hub.example.test',
        AUTH_OPERATOR_NAME: 'Acme Identity Inc.',
        AUTH_OPERATOR_ADDRESS: '200 Market St',
        AUTH_SUPPORT_EMAIL: 'id-support@example.test',
      },
      createExecutionContext(),
    );
    expect(hubRes.status).toBe(200);
    const hubHtml = await hubRes.text();
    expect(hubHtml).toContain('https://hub.example.test/terms?lang=en');
    expect(hubHtml).toContain('Acme Identity Inc.');
    expect(hubHtml).toContain('id-support@example.test');
    expect(hubHtml).toContain('hreflang="zh-CN"');

    const unsafeRes = await worker.fetch(
      new Request('https://domon.test/privacy?lang=zh-CN'),
      {
        ...env,
        COMPLIANCE_HUB_ORIGIN: 'javascript:alert(1)',
      },
      createExecutionContext(),
    );
    expect(unsafeRes.status).toBe(200);
    const unsafeHtml = await unsafeRes.text();
    expect(unsafeHtml).not.toContain('javascript:');
    expect(unsafeHtml).not.toContain('<p class="hub-banner">');
  });
});
