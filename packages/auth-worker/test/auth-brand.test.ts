import { env } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import worker from '../src/index';
import {
  normalizeAuthLegalLocale,
  resolveAuthLegalCanonicalUrl,
  stampAuthUiBrandHtml,
} from '../src/lib/brand';

const ctx = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

describe('GET /api/auth/brand white-label configuration', () => {
  it('returns brand-neutral defaults when AUTH_BRAND_* vars are unset', async () => {
    const res = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', { headers: { Accept: 'application/json' } }),
      env,
      ctx,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('public, max-age=300');
    const body = (await res.json()) as { name: string; subtitle: string; accentColor: string };
    expect(body).toEqual({
      name: 'AI App Auth',
      subtitle: 'Open AI App Identity & OAuth2',
      accentColor: '#2563eb',
    });
  });

  it('applies custom AUTH_BRAND_* white-label overrides and rejects invalid accent hex', async () => {
    const customEnv = {
      ...env,
      AUTH_BRAND_NAME: 'Domon AI',
      AUTH_BRAND_SUBTITLE: 'Domon Identity & OAuth2',
      AUTH_BRAND_ACCENT: '#243B5A',
    };
    const res = await worker.fetch(
      new Request('https://auth.domon.ai/api/auth/brand', { headers: { Accept: 'application/json' } }),
      customEnv,
      ctx,
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      name: 'Domon AI',
      subtitle: 'Domon Identity & OAuth2',
      accentColor: '#243B5A',
    });

    const invalidAccentEnv = {
      ...env,
      AUTH_BRAND_NAME: 'Custom Host',
      AUTH_BRAND_ACCENT: 'javascript:alert(1)',
    };
    const fallbackRes = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', { headers: { Accept: 'application/json' } }),
      invalidAccentEnv,
      ctx,
    );
    expect(fallbackRes.status).toBe(200);
    expect(await fallbackRes.json()).toEqual({
      name: 'Custom Host',
      subtitle: 'Open AI App Identity & OAuth2',
      accentColor: '#2563eb',
    });
  });

  it('rejects POST with 405 Method Not Allowed', async () => {
    const res = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', {
        method: 'POST',
        headers: { Accept: 'application/json' },
      }),
      env,
      ctx,
    );
    expect(res.status).toBe(405);
  });

  it('validates AUTH_BRAND_TERMS_URL and AUTH_BRAND_PRIVACY_URL and serves bilingual /terms & /privacy', async () => {
    const customEnv = {
      ...env,
      AUTH_BRAND_NAME: 'Acme Identity',
      AUTH_BRAND_TERMS_URL: 'https://acme.example/terms',
      AUTH_BRAND_PRIVACY_URL: 'javascript:alert(1)',
    };
    const brandRes = await worker.fetch(
      new Request('https://auth.example/api/auth/brand', { headers: { Accept: 'application/json' } }),
      customEnv,
      ctx,
    );
    expect(brandRes.status).toBe(200);
    expect(await brandRes.json()).toEqual({
      name: 'Acme Identity',
      subtitle: 'Open AI App Identity & OAuth2',
      accentColor: '#2563eb',
      termsUrl: 'https://acme.example/terms',
    });

    for (const path of ['/terms', '/privacy'] as const) {
      const zhRes = await worker.fetch(
        new Request(`https://auth.example${path}`, {
          headers: { 'Accept-Language': 'zh-CN,zh;q=0.9' },
        }),
        customEnv,
        ctx,
      );
      expect(zhRes.status).toBe(200);
      expect(zhRes.headers.get('vary')).toBe('Accept-Language, Cookie');
      expect(zhRes.headers.get('cache-control')).toBe('public, max-age=300');
      expect(zhRes.headers.get('link')).toBe(`<https://domon.test${path}>; rel="canonical"`);

      const cookieZhRes = await worker.fetch(
        new Request(`https://auth.example${path}`, {
          headers: {
            'Accept-Language': 'en-US,en;q=0.9',
            Cookie: 'aiapp_locale=zh-CN',
          },
        }),
        customEnv,
        ctx,
      );
      expect(cookieZhRes.status).toBe(200);
      expect(cookieZhRes.headers.get('cache-control')).toBe('private, no-store');
      expect(await cookieZhRes.text()).toContain('<html lang="zh-CN">');

      const queryOverrideRes = await worker.fetch(
        new Request(`https://auth.example${path}?lang=en`, {
          headers: {
            'Accept-Language': 'zh-CN,zh;q=0.9',
            Cookie: 'aiapp_locale=zh-CN',
          },
        }),
        customEnv,
        ctx,
      );
      expect(queryOverrideRes.status).toBe(200);
      expect(queryOverrideRes.headers.get('link')).toBe(`<https://domon.test${path}?lang=en>; rel="canonical"`);
      const queryOverrideHtml = await queryOverrideRes.text();
      expect(queryOverrideHtml).toContain('<html lang="en">');
      expect(queryOverrideHtml).toContain(`<link rel="canonical" href="https://domon.test${path}?lang=en" />`);
      expect(queryOverrideHtml).toContain(`<meta property="og:url" content="https://domon.test${path}?lang=en" />`);
      expect(queryOverrideHtml).toContain(`<link rel="alternate" hreflang="en" href="https://domon.test${path}?lang=en" />`);
      expect(queryOverrideHtml).toContain(`<link rel="alternate" hreflang="zh-CN" href="https://domon.test${path}?lang=zh-CN" />`);
      expect(queryOverrideHtml).toContain(`<link rel="alternate" hreflang="x-default" href="https://domon.test${path}" />`);
      expect(zhRes.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
      const zhHtml = await zhRes.text();
      expect(zhHtml).toContain('<html lang="zh-CN">');
      expect(zhHtml).toContain(`<link rel="canonical" href="https://domon.test${path}" />`);
      expect(zhHtml).toContain(`<link rel="alternate" hreflang="en" href="https://domon.test${path}?lang=en" />`);
      expect(zhHtml).toContain(`<link rel="alternate" hreflang="zh-CN" href="https://domon.test${path}?lang=zh-CN" />`);
      expect(zhHtml).toContain(`<link rel="alternate" hreflang="x-default" href="https://domon.test${path}" />`);
      expect(zhHtml).toContain('<meta name="description"');
      expect(zhHtml).toContain('<meta property="og:title"');
      expect(zhHtml).toContain('<meta property="og:description"');
      expect(zhHtml).toContain(`<meta property="og:url" content="https://domon.test${path}" />`);
      expect(zhHtml).toContain('<meta name="twitter:card" content="summary" />');
      expect(zhHtml).toContain('Acme Identity');
      expect(zhHtml).toContain('href="/auth?lang=zh-CN"');
      expect(zhHtml).toContain('href="/auth/apps?lang=zh-CN"');
      expect(zhHtml).toContain(`href="${path === '/terms' ? '/privacy' : '/terms'}?lang=zh-CN"`);
      expect(zhHtml).toContain(`href="${path}?lang=en"`);

      // Explicit ?lang=zh-CN / ?lang=zh emit self-referencing localized canonicals and strip arbitrary params
      for (const rawQuery of ['?lang=zh-CN', '?lang=zh', '?lang=zh-CN&utm_source=partner&ref=123', '?locale=zh-Hans']) {
        const explicitZhRes = await worker.fetch(
          new Request(`https://auth.example${path}${rawQuery}`),
          customEnv,
          ctx,
        );
        expect(explicitZhRes.status).toBe(200);
        expect(explicitZhRes.headers.get('link')).toBe(`<https://domon.test${path}?lang=zh-CN>; rel="canonical"`);
        const explicitZhHtml = await explicitZhRes.text();
        expect(explicitZhHtml).toContain('<html lang="zh-CN">');
        expect(explicitZhHtml).toContain(`<link rel="canonical" href="https://domon.test${path}?lang=zh-CN" />`);
        expect(explicitZhHtml).toContain(`<meta property="og:url" content="https://domon.test${path}?lang=zh-CN" />`);
        expect(explicitZhHtml).toContain(`<link rel="alternate" hreflang="en" href="https://domon.test${path}?lang=en" />`);
        expect(explicitZhHtml).toContain(`<link rel="alternate" hreflang="zh-CN" href="https://domon.test${path}?lang=zh-CN" />`);
        expect(explicitZhHtml).toContain(`<link rel="alternate" hreflang="x-default" href="https://domon.test${path}" />`);
        expect(explicitZhHtml).not.toContain('utm_source');
        expect(explicitZhHtml).not.toContain('ref=123');
        expect(explicitZhHtml).toContain('href="/auth?lang=zh-CN"');
        expect(explicitZhHtml).toContain('href="/auth/apps?lang=zh-CN"');
        expect(explicitZhHtml).toContain(`href="${path === '/terms' ? '/privacy' : '/terms'}?lang=zh-CN"`);
        if (path === '/terms') {
          expect(explicitZhHtml).toContain('13 周岁');
        }
      }

      const explicitZhHeadRes = await worker.fetch(
        new Request(`https://auth.example${path}?lang=zh&utm_campaign=audit`, { method: 'HEAD' }),
        customEnv,
        ctx,
      );
      expect(explicitZhHeadRes.status).toBe(200);
      expect(explicitZhHeadRes.headers.get('link')).toBe(`<https://domon.test${path}?lang=zh-CN>; rel="canonical"`);

      // Non-language or invalid lang query params never leak into canonicals
      const noiseRes = await worker.fetch(
        new Request(`https://auth.example${path}?utm_source=partner&lang=fr&foo=bar`),
        customEnv,
        ctx,
      );
      expect(noiseRes.status).toBe(200);
      expect(noiseRes.headers.get('link')).toBe(`<https://domon.test${path}>; rel="canonical"`);
      const noiseHtml = await noiseRes.text();
      expect(noiseHtml).toContain(`<link rel="canonical" href="https://domon.test${path}" />`);
      expect(noiseHtml).not.toContain('utm_source');
      expect(noiseHtml).not.toContain('lang=fr');

      const customOriginRes = await worker.fetch(
        new Request(`https://auth.example${path}`),
        { ...customEnv, PUBLIC_BASE_URL: 'https://id.acme.example/' },
        ctx,
      );
      expect(customOriginRes.status).toBe(200);
      expect(customOriginRes.headers.get('link')).toBe(`<https://id.acme.example${path}>; rel="canonical"`);

      const fallbackOriginRes = await worker.fetch(
        new Request(`https://auth.example${path}`, { method: 'HEAD' }),
        { ...customEnv, PUBLIC_BASE_URL: '' },
        ctx,
      );
      expect(fallbackOriginRes.status).toBe(200);
      expect(fallbackOriginRes.headers.get('link')).toBe(`<https://auth.example${path}>; rel="canonical"`);

      const enRes = await worker.fetch(
        new Request(`https://auth.example${path}?lang=en`),
        customEnv,
        ctx,
      );
      expect(enRes.status).toBe(200);
      expect(enRes.headers.get('link')).toBe(`<https://domon.test${path}?lang=en>; rel="canonical"`);
      const enHtml = await enRes.text();
      expect(enHtml).toContain('<html lang="en">');
      expect(enHtml).toContain(`<link rel="canonical" href="https://domon.test${path}?lang=en" />`);
      expect(enHtml).toContain(`<meta property="og:url" content="https://domon.test${path}?lang=en" />`);
      expect(enHtml).toContain('href="/auth?lang=en"');
      expect(enHtml).toContain('href="/auth/apps?lang=en"');
      expect(enHtml).toContain(`href="${path === '/terms' ? '/privacy' : '/terms'}?lang=en"`);
      expect(enHtml).toContain(`href="${path}?lang=zh-CN"`);
      if (path === '/terms') {
        expect(enHtml).toContain('at least 13 years old');
      }

      const postRes = await worker.fetch(
        new Request(`https://auth.example${path}`, { method: 'POST' }),
        customEnv,
        ctx,
      );
      expect(postRes.status).toBe(405);
    }
  });

  it('serves /robots.txt allowing legal pages and disallowing /api/ and /auth/', async () => {
    const getRes = await worker.fetch(new Request('https://auth.example/robots.txt'), env, ctx);
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get('content-type')).toContain('text/plain');
    const text = await getRes.text();
    expect(text).toContain('Disallow: /api/');
    expect(text).toContain('Disallow: /auth/');
    expect(text).toContain('Allow: /terms');
    expect(text).toContain('Allow: /privacy');

    const headRes = await worker.fetch(new Request('https://auth.example/robots.txt', { method: 'HEAD' }), env, ctx);
    expect(headRes.status).toBe(200);
    expect(await headRes.text()).toBe('');

    const postRes = await worker.fetch(new Request('https://auth.example/robots.txt', { method: 'POST' }), env, ctx);
    expect(postRes.status).toBe(405);
  });

  it('stampAuthUiBrandHtml updates <title> safely, injects meta, and is idempotent', () => {
    const baseHtml = '<!doctype html><html><head><title>AI App Auth</title></head><body></body></html>';
    const brand = {
      name: 'Domon $& <AI>',
      subtitle: 'DomonAI Account & OAuth2',
      accentColor: '#243B5A',
      termsUrl: 'https://domon.ai/terms',
    };
    const once = stampAuthUiBrandHtml(baseHtml, brand, 'https://auth.domon.ai/auth/login');
    expect(once).toContain('<title>Domon $&amp; &lt;AI&gt;</title>');
    expect(once).toContain('<meta name="aiapp-auth-brand" content="{&quot;name&quot;:&quot;Domon $&amp; &lt;AI&gt;&quot;');
    expect(once).toContain('<meta name="description" content="Domon $&amp; &lt;AI&gt; — DomonAI Account &amp; OAuth2" />');
    expect(once).toContain('<meta name="robots" content="noindex, nofollow" />');
    expect(once).toContain('<link rel="canonical" href="https://auth.domon.ai/auth/login" />');
    expect(once).not.toContain('<title>AI App Auth</title>');

    const twice = stampAuthUiBrandHtml(once, brand, 'https://auth.domon.ai/auth/login');
    expect(twice).toBe(once);
  });

  it('stamps /auth/login HTML with configured AUTH_BRAND_* metadata and strips stale length/etag on GET & HEAD', async () => {
    const customEnv = {
      ...env,
      AUTH_BRAND_NAME: 'Domon AI',
      AUTH_BRAND_SUBTITLE: 'DomonAI Account & OAuth2',
      AUTH_BRAND_ACCENT: '#243B5A',
      AUTH_BRAND_TERMS_URL: 'https://domon.ai/terms',
      AUTH_BRAND_PRIVACY_URL: 'https://domon.ai/privacy',
    };

    const getRes = await worker.fetch(
      new Request('https://auth.domon.ai/auth/login', {
        headers: { Accept: 'text/html' },
      }),
      customEnv,
      ctx,
    );
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get('content-length')).toBeNull();
    expect(getRes.headers.get('etag')).toBeNull();
    expect(getRes.headers.get('link')).toBe('<https://domon.test/auth/login>; rel="canonical"');
    const html = await getRes.text();
    expect(html).toContain('<title>Domon AI</title>');
    expect(html).toContain('<meta name="aiapp-auth-brand" content="');
    expect(html).toContain('&quot;name&quot;:&quot;Domon AI&quot;');
    expect(html).toContain('&quot;subtitle&quot;:&quot;DomonAI Account &amp; OAuth2&quot;');
    expect(html).toContain('<meta name="description" content="Domon AI — DomonAI Account &amp; OAuth2" />');
    expect(html).toContain('<meta name="robots" content="noindex, nofollow" />');
    expect(html).toContain('<link rel="canonical" href="https://domon.test/auth/login" />');

    const headRes = await worker.fetch(
      new Request('https://auth.domon.ai/auth/login', {
        method: 'HEAD',
        headers: { Accept: 'text/html' },
      }),
      customEnv,
      ctx,
    );
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get('content-length')).toBeNull();
    expect(headRes.headers.get('etag')).toBeNull();
    expect(headRes.headers.get('link')).toBe('<https://domon.test/auth/login>; rel="canonical"');
    expect(await headRes.text()).toBe('');
  });

  it('sanitizes ASSETS requests, bounds SPA HTML size, strips Content-Encoding, and preserves 304 on static assets', async () => {
    let seenSpaHeaders: Headers | null = null;
    let oversizedCancelled = false;
    let pulled = 0;
    const chunk = new TextEncoder().encode('x'.repeat(256 * 1024));

    const oversizedAssets = {
      fetch: async (req: Request) => {
        seenSpaHeaders = new Headers(req.headers);
        return new Response(
          new ReadableStream<Uint8Array>({
            pull(controller) {
              pulled += 1;
              controller.enqueue(chunk);
              if (pulled >= 16) controller.close();
            },
            cancel() {
              oversizedCancelled = true;
            },
          }),
          {
            status: 200,
            headers: {
              'content-type': 'text/html; charset=utf-8',
              'content-encoding': 'gzip',
            },
          },
        );
      },
    } as unknown as Fetcher;

    const oversizedRes = await worker.fetch(
      new Request('https://auth.domon.ai/auth/login', {
        headers: {
          Accept: 'text/html',
          Cookie: 'domon_session=secret',
          Authorization: 'Bearer topsecret',
          'If-None-Match': '"stale-etag"',
          'If-Modified-Since': 'Wed, 21 Oct 2015 07:28:00 GMT',
        },
      }),
      { ...env, ASSETS: oversizedAssets },
      ctx,
    );
    expect(oversizedRes.status).toBe(502);
    expect(await oversizedRes.json()).toEqual({ error: 'AUTH_UI_INDEX_UNAVAILABLE' });
    expect(oversizedCancelled).toBe(true);
    expect(seenSpaHeaders!.get('cookie')).toBeNull();
    expect(seenSpaHeaders!.get('authorization')).toBeNull();
    expect(seenSpaHeaders!.get('if-none-match')).toBeNull();
    expect(seenSpaHeaders!.get('if-modified-since')).toBeNull();

    const encodedSpaAssets = {
      fetch: async () =>
        new Response('<!doctype html><html><head><title>AI App Auth</title></head><body></body></html>', {
          status: 200,
          headers: {
            'content-type': 'text/html; charset=utf-8',
            'content-encoding': 'gzip',
          },
        }),
    } as unknown as Fetcher;

    const spaRes = await worker.fetch(
      new Request('https://auth.domon.ai/auth/login', { headers: { Accept: 'text/html' } }),
      { ...env, AUTH_BRAND_NAME: 'Domon AI', ASSETS: encodedSpaAssets },
      ctx,
    );
    expect(spaRes.status).toBe(200);
    expect(spaRes.headers.get('content-encoding')).toBeNull();
    expect(await spaRes.text()).toContain('<title>Domon AI</title>');

    let seenStaticHeaders: Headers | null = null;
    const static304Assets = {
      fetch: async (req: Request) => {
        seenStaticHeaders = new Headers(req.headers);
        return new Response(null, { status: 304, headers: { etag: '"asset-v1"' } });
      },
    } as unknown as Fetcher;

    const static304Res = await worker.fetch(
      new Request('https://auth.domon.ai/auth/assets/app.js', {
        headers: {
          Cookie: 'domon_session=secret',
          Authorization: 'Bearer topsecret',
          'If-None-Match': '"asset-v1"',
        },
      }),
      { ...env, ASSETS: static304Assets },
      ctx,
    );
    expect(static304Res.status).toBe(304);
    expect(static304Res.headers.get('etag')).toBe('"asset-v1"');
    expect(seenStaticHeaders!.get('cookie')).toBeNull();
    expect(seenStaticHeaders!.get('authorization')).toBeNull();
    expect(seenStaticHeaders!.get('if-none-match')).toBe('"asset-v1"');
  });

  it('resolves loopback *.localhost X-Forwarded-Host canonical origins locally while keeping non-loopback PUBLIC_BASE_URL authoritative', async () => {
    const localEnv = {
      ...env,
      PUBLIC_BASE_URL: 'http://127.0.0.1:20782',
      ASSETS: {
        fetch: async () =>
          new Response('<!doctype html><html><head><title>AI App Auth</title></head><body></body></html>', {
            status: 200,
            headers: { 'content-type': 'text/html; charset=utf-8' },
          }),
      } as unknown as Fetcher,
    };

    const forwardedHeaders = {
      Accept: 'text/html',
      'X-Forwarded-Host': 'auth.aiapp.localhost:20789',
    };

    const termsRes = await worker.fetch(
      new Request('http://127.0.0.1:20782/terms', { headers: forwardedHeaders }),
      localEnv,
      ctx,
    );
    expect(termsRes.status).toBe(200);
    expect(termsRes.headers.get('link')).toBe('<http://auth.aiapp.localhost:20789/terms>; rel="canonical"');
    const termsHtml = await termsRes.text();
    expect(termsHtml).toContain('<link rel="canonical" href="http://auth.aiapp.localhost:20789/terms" />');
    expect(termsHtml).toContain('<meta property="og:url" content="http://auth.aiapp.localhost:20789/terms" />');

    const sitemapRes = await worker.fetch(
      new Request('http://127.0.0.1:20782/sitemap.xml', { headers: forwardedHeaders }),
      localEnv,
      ctx,
    );
    expect(sitemapRes.status).toBe(200);
    const sitemapXml = await sitemapRes.text();
    expect(sitemapXml).toContain('<loc>http://auth.aiapp.localhost:20789/terms</loc>');
    expect(sitemapXml).toContain('<loc>http://auth.aiapp.localhost:20789/privacy</loc>');

    const robotsRes = await worker.fetch(
      new Request('http://127.0.0.1:20782/robots.txt', { headers: forwardedHeaders }),
      localEnv,
      ctx,
    );
    expect(await robotsRes.text()).toContain('Sitemap: http://auth.aiapp.localhost:20789/sitemap.xml');

    const loginRes = await worker.fetch(
      new Request('http://127.0.0.1:20782/auth/login', { headers: forwardedHeaders }),
      localEnv,
      ctx,
    );
    expect(loginRes.status).toBe(200);
    expect(loginRes.headers.get('link')).toBe('<http://auth.aiapp.localhost:20789/auth/login>; rel="canonical"');
    expect(await loginRes.text()).toContain('<link rel="canonical" href="http://auth.aiapp.localhost:20789/auth/login" />');

    // Non-localhost X-Forwarded-Host must never override loopback PUBLIC_BASE_URL
    const spoofedLocalRes = await worker.fetch(
      new Request('http://127.0.0.1:20782/sitemap.xml', {
        headers: { 'X-Forwarded-Host': 'evil.example:443' },
      }),
      localEnv,
      ctx,
    );
    expect(await spoofedLocalRes.text()).toContain('<loc>http://127.0.0.1:20782/terms</loc>');

    // Non-loopback production PUBLIC_BASE_URL must ignore any X-Forwarded-Host (even *.localhost)
    const prodEnv = {
      ...env,
      PUBLIC_BASE_URL: 'https://auth.domon.ai',
    };
    const spoofedProdRes = await worker.fetch(
      new Request('https://auth.domon.ai/sitemap.xml', {
        headers: { 'X-Forwarded-Host': 'auth.aiapp.localhost:20789' },
      }),
      prodEnv,
      ctx,
    );
    expect(await spoofedProdRes.text()).toContain('<loc>https://auth.domon.ai/terms</loc>');
  });

  it('normalizes explicit legal locale parameters and strips arbitrary query noise from canonicals', () => {
    expect(normalizeAuthLegalLocale('zh')).toBe('zh-CN');
    expect(normalizeAuthLegalLocale('zh-CN')).toBe('zh-CN');
    expect(normalizeAuthLegalLocale('zh_Hans')).toBe('zh-CN');
    expect(normalizeAuthLegalLocale('en')).toBe('en');
    expect(normalizeAuthLegalLocale('en-US')).toBe('en');
    expect(normalizeAuthLegalLocale('english')).toBeNull();
    expect(normalizeAuthLegalLocale('fr')).toBeNull();
    expect(normalizeAuthLegalLocale('zh\u0000')).toBeNull();

    expect(
      resolveAuthLegalCanonicalUrl('https://auth.example', 'terms', new URL('https://auth.example/terms')),
    ).toEqual({
      baseUrl: 'https://auth.example/terms',
      canonicalUrl: 'https://auth.example/terms',
      explicitLocale: null,
    });
    expect(
      resolveAuthLegalCanonicalUrl(
        'https://auth.example',
        'terms',
        new URL('https://auth.example/terms?lang=zh&utm_source=x'),
      ),
    ).toEqual({
      baseUrl: 'https://auth.example/terms',
      canonicalUrl: 'https://auth.example/terms?lang=zh-CN',
      explicitLocale: 'zh-CN',
    });
    expect(
      resolveAuthLegalCanonicalUrl(
        'https://auth.example',
        'privacy',
        new URL('https://auth.example/privacy?lang=en-US&foo=bar'),
      ),
    ).toEqual({
      baseUrl: 'https://auth.example/privacy',
      canonicalUrl: 'https://auth.example/privacy?lang=en',
      explicitLocale: 'en',
    });
  });

  it('renders real clickable mailto and compliance hub support links when configured, and honest non-dangling copy when unconfigured', async () => {
    const {
      COMPLIANCE_HUB_ORIGIN: _hub,
      AUTH_SUPPORT_EMAIL: _email,
      AUTH_OPERATOR_NAME: _op,
      ...unconfiguredEnv
    } = env;
    // 1) Unconfigured OSS default: zero dangling "contact the channel below" promise; explains env config honestly
    for (const lang of ['en', 'zh-CN'] as const) {
      const unconfiguredRes = await worker.fetch(
        new Request(`https://auth.example/privacy?lang=${lang}`),
        unconfiguredEnv,
        ctx,
      );
      expect(unconfiguredRes.status).toBe(200);
      const html = await unconfiguredRes.text();
      expect(html).not.toContain('mailto:');
      expect(html).not.toContain('<p class="hub-banner">');
      expect(html).toContain('AUTH_SUPPORT_EMAIL');
      expect(html).toContain('COMPLIANCE_HUB_ORIGIN');
      if (lang === 'en') {
        expect(html).not.toContain('contact the channel below');
        expect(html).not.toContain('use the contact channel below');
      } else {
        expect(html).not.toContain('请通过下方联系方式提交请求');
      }
    }

    // 2) Configured HTTPS hub + support email: renders clickable mailto: and hub /support links
    //    plus concise bilingual anchor labels (never bare raw URLs) and safe 320px wrapping CSS.
    const configuredEnv = {
      ...env,
      COMPLIANCE_HUB_ORIGIN: 'https://hub.example.test',
      AUTH_SUPPORT_EMAIL: 'privacy@example.test',
      AUTH_OPERATOR_NAME: 'Example Identity Org',
    };
    const enPrivacyRes = await worker.fetch(
      new Request('https://auth.example/privacy?lang=en'),
      configuredEnv,
      ctx,
    );
    expect(enPrivacyRes.status).toBe(200);
    const enPrivacyHtml = await enPrivacyRes.text();
    expect(enPrivacyHtml).toContain('href="mailto:privacy@example.test"');
    expect(enPrivacyHtml).toContain('href="https://hub.example.test/support?lang=en"');
    expect(enPrivacyHtml).toContain('Support &amp; Compliance Center');
    expect(enPrivacyHtml).toContain(
      '<a href="https://hub.example.test/privacy?lang=en">View Platform Privacy Policy</a>',
    );
    expect(enPrivacyHtml).not.toContain('>https://hub.example.test/privacy<');
    expect(enPrivacyHtml).toContain('Example Identity Org');
    expect(enPrivacyHtml).toContain('overflow-wrap: anywhere; word-break: break-word; max-width: 100%;');
    expect(enPrivacyHtml).toMatch(/\.hub-banner\s*\{[^}]*overflow-wrap:\s*anywhere[^}]*word-break:\s*break-word[^}]*max-width:\s*100%/);
    expect(enPrivacyHtml).toMatch(/main\s*\{[^}]*max-width:\s*100%[^}]*overflow-wrap:\s*anywhere[^}]*word-break:\s*break-word/);
    expect(enPrivacyHtml).toMatch(/\.card\s*\{[^}]*overflow-wrap:\s*anywhere[^}]*word-break:\s*break-word[^}]*max-width:\s*100%/);
    expect(enPrivacyHtml).not.toMatch(/overflow\s*:\s*hidden/i);

    const enTermsRes = await worker.fetch(
      new Request('https://auth.example/terms?lang=en'),
      configuredEnv,
      ctx,
    );
    expect(enTermsRes.status).toBe(200);
    const enTermsHtml = await enTermsRes.text();
    expect(enTermsHtml).toContain('<a href="https://hub.example.test/terms?lang=en">View Platform Terms</a>');
    expect(enTermsHtml).not.toContain('>https://hub.example.test/terms<');

    // 3) Sandbox *.localhost loopback hub origin is accepted safely while non-HTTPS non-loopback is rejected
    const sandboxEnv = {
      ...env,
      COMPLIANCE_HUB_ORIGIN: 'http://domon.aiapp.localhost:21909',
      AUTH_SUPPORT_EMAIL: 'sandbox-support@domon.local',
    };
    const zhPrivacyRes = await worker.fetch(
      new Request('http://auth.aiapp.localhost:21909/privacy?lang=zh-CN'),
      sandboxEnv,
      ctx,
    );
    expect(zhPrivacyRes.status).toBe(200);
    const zhPrivacyHtml = await zhPrivacyRes.text();
    expect(zhPrivacyHtml).not.toContain('mailto:');
    expect(zhPrivacyHtml).toContain('sandbox-support@domon.local（沙箱示例，不接收邮件');
    expect(zhPrivacyHtml).toContain('href="http://domon.aiapp.localhost:21909/support?lang=zh"');
    expect(zhPrivacyHtml).toContain('支持与合规中心');
    expect(zhPrivacyHtml).toContain(
      '<a href="http://domon.aiapp.localhost:21909/privacy?lang=zh">查看平台隐私政策</a>',
    );
    expect(zhPrivacyHtml).not.toContain('>http://domon.aiapp.localhost:21909/privacy<');

    const zhTermsRes = await worker.fetch(
      new Request('http://auth.aiapp.localhost:21909/terms?lang=zh-CN'),
      sandboxEnv,
      ctx,
    );
    expect(zhTermsRes.status).toBe(200);
    const zhTermsHtml = await zhTermsRes.text();
    expect(zhTermsHtml).toContain(
      '<a href="http://domon.aiapp.localhost:21909/terms?lang=zh">查看平台服务条款</a>',
    );
    expect(zhTermsHtml).not.toContain('>http://domon.aiapp.localhost:21909/terms<');

    const unsafeEnv = {
      ...env,
      COMPLIANCE_HUB_ORIGIN: 'http://evil.example.test',
      AUTH_SUPPORT_EMAIL: 'not-an-email',
    };
    const unsafeRes = await worker.fetch(
      new Request('https://auth.example/privacy?lang=en'),
      unsafeEnv,
      ctx,
    );
    const unsafeHtml = await unsafeRes.text();
    expect(unsafeHtml).not.toContain('evil.example.test');
    expect(unsafeHtml).not.toContain('mailto:');
    expect(unsafeHtml).not.toContain('contact the channel below');
  });
});
