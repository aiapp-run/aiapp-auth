import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_AUTH_BRAND,
  fetchAuthBrand,
  localizeAuthBrandSubtitle,
  localizedBrandLegalUrl,
  parseAuthBrandPayload,
  readInitialAuthBrand,
} from '../src/lib/brand.ts';

const AUTH_UI_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

test('parseAuthBrandPayload validates white-label payloads and rejects unsafe/bidi/invalid accent values', () => {
  assert.deepEqual(
    parseAuthBrandPayload({
      name: 'Domon AI',
      subtitle: 'Domon Identity',
      accentColor: '#243B5A',
      termsUrl: '/terms',
      privacyUrl: 'https://domon.ai/privacy',
    }),
    {
      name: 'Domon AI',
      subtitle: 'Domon Identity',
      accentColor: '#243B5A',
      termsUrl: '/terms',
      privacyUrl: 'https://domon.ai/privacy',
    },
  );

  assert.deepEqual(
    parseAuthBrandPayload({
      name: 'Evil\u202EBrand',
      subtitle: '',
      accentColor: 'javascript:alert(1)',
      termsUrl: '//evil.example/terms',
      privacyUrl: 'javascript:alert(1)',
    }),
    DEFAULT_AUTH_BRAND,
  );
  assert.deepEqual(parseAuthBrandPayload(null), DEFAULT_AUTH_BRAND);
});

test('fetchAuthBrand reads /api/auth/brand and cancels non-OK bodies before falling back', async () => {
  const loaded = await fetchAuthBrand(async () =>
    Response.json({ name: 'Custom Org', subtitle: 'SSO', accentColor: '#123456' }),
  );
  assert.deepEqual(loaded, { name: 'Custom Org', subtitle: 'SSO', accentColor: '#123456' });

  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('server error'));
    },
    cancel() {
      cancelled = true;
    },
  });
  const fallback = await fetchAuthBrand(async () => new Response(body, { status: 503 }));
  assert.deepEqual(fallback, DEFAULT_AUTH_BRAND);
  assert.equal(cancelled, true);
});

test('auth-ui index/dist and auth views include styled .domon-auth-legal footer links', () => {
  const indexHtml = readFileSync(join(AUTH_UI_ROOT, 'index.html'), 'utf8');
  const distHtml = readFileSync(join(AUTH_UI_ROOT, 'dist', 'index.html'), 'utf8');
  assert.match(indexHtml, /\.domon-auth-legal\s*\{/);
  assert.match(distHtml, /\.domon-auth-legal\s*\{/);

  for (const viewFile of ['AuthView.vue', 'AppAuthorizationView.vue', 'RecoveryView.vue', 'AppConnectionsView.vue']) {
    const src = readFileSync(join(AUTH_UI_ROOT, 'src', 'components', viewFile), 'utf8');
    assert.match(src, /class="domon-auth-legal"\s+:aria-label="t\('auth\.legalNavLabel'\)"/, `${viewFile} missing localized .domon-auth-legal`);
    assert.match(src, /brand\.termsUrl \?\? '\/terms'/, `${viewFile} missing termsUrl link`);
    assert.match(src, /brand\.privacyUrl \?\? '\/privacy'/, `${viewFile} missing privacyUrl link`);
  }

  const authViewSrc = readFileSync(join(AUTH_UI_ROOT, 'src', 'components', 'AuthView.vue'), 'utf8');
  assert.match(authViewSrc, /<EmailPasswordAuthForm/);
  assert.match(authViewSrc, /:recovery-to="localizedBrandLegalUrl\('\/recovery', authLocale\)"/);
  const sharedFormSrc = readFileSync(join(AUTH_UI_ROOT, 'src', 'components', 'EmailPasswordAuthForm.vue'), 'utf8');
  assert.match(sharedFormSrc, /:autocomplete="mode === 'register' \? 'new-password' : 'current-password'"/);
  assert.match(sharedFormSrc, /signIn\.email/);
  assert.match(sharedFormSrc, /signUp\.email/);
  const recoverySrc = readFileSync(join(AUTH_UI_ROOT, 'src', 'components', 'RecoveryView.vue'), 'utf8');
  assert.match(recoverySrc, /:to="localizedBrandLegalUrl\('\/login', authLocale\)"/);
  const appAuthSrc = readFileSync(join(AUTH_UI_ROOT, 'src', 'components', 'AppAuthorizationView.vue'), 'utf8');
  assert.match(appAuthSrc, /<EmailPasswordAuthForm/);
  assert.match(appAuthSrc, /:href="localizedBrandLegalUrl\('\/auth\/apps', authLocale\)"/);
  assert.match(appAuthSrc, /domon-auth-brand-row/);
  assert.match(appAuthSrc, /domon-auth-account-card/);
  assert.match(appAuthSrc, /useAnotherAccount/);
  assert.match(indexHtml, /\.domon-auth-account-card\s*\{/);
  assert.match(distHtml, /\.domon-auth-account-card\s*\{/);
});

test('localizedBrandLegalUrl preserves ?lang=zh-CN for same-origin legal links only', () => {
  assert.equal(localizedBrandLegalUrl('/terms', 'zh-CN'), '/terms?lang=zh-CN');
  assert.equal(localizedBrandLegalUrl('/terms', 'zh'), '/terms?lang=zh-CN');
  assert.equal(localizedBrandLegalUrl('/privacy', 'zh-Hans'), '/privacy?lang=zh-CN');
  assert.equal(localizedBrandLegalUrl('/terms#sec-1', 'zh-CN'), '/terms?lang=zh-CN#sec-1');
  assert.equal(localizedBrandLegalUrl('/terms?foo=1', 'zh-CN'), '/terms?foo=1&lang=zh-CN');
  assert.equal(localizedBrandLegalUrl('/terms?lang=en', 'zh-CN'), '/terms?lang=en');
  assert.equal(localizedBrandLegalUrl('/terms', 'en'), '/terms');
  assert.equal(localizedBrandLegalUrl('https://domon.ai/privacy', 'zh-CN'), 'https://domon.ai/privacy');
});

test('readInitialAuthBrand reads SSR-stamped meta synchronously and all views initialize from it', () => {
  assert.deepEqual(readInitialAuthBrand(), DEFAULT_AUTH_BRAND);

  const originalDocument = globalThis.document;
  try {
    const stamped = {
      name: 'DomonAI',
      subtitle: 'DomonAI Account & OAuth2',
      accentColor: '#243B5A',
      termsUrl: 'https://domon.ai/terms',
    };
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: {
        querySelector(selector: string) {
          if (selector !== 'meta[name="aiapp-auth-brand"]') return null;
          return {
            getAttribute(name: string) {
              return name === 'content' ? JSON.stringify(stamped) : null;
            },
          };
        },
      },
    });
    assert.deepEqual(readInitialAuthBrand(), stamped);

    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: {
        querySelector() {
          return {
            getAttribute() {
              return '{invalid-json';
            },
          };
        },
      },
    });
    assert.deepEqual(readInitialAuthBrand(), DEFAULT_AUTH_BRAND);
  } finally {
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: originalDocument,
    });
  }

  for (const viewFile of ['AuthView.vue', 'AppAuthorizationView.vue', 'RecoveryView.vue', 'AppConnectionsView.vue']) {
    const src = readFileSync(join(AUTH_UI_ROOT, 'src', 'components', viewFile), 'utf8');
    assert.match(src, /readInitialAuthBrand\(\)/, `${viewFile} should initialize brand state via readInitialAuthBrand()`);
  }
});

test('fetchAuthBrand preserves SSR-stamped brand fallback when /api/auth/brand fails', async () => {
  const originalDocument = globalThis.document;
  const stamped = {
    name: 'DomonAI',
    subtitle: 'DomonAI Account & OAuth2',
    accentColor: '#243B5A',
  };
  try {
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: {
        querySelector() {
          return {
            getAttribute() {
              return JSON.stringify(stamped);
            },
          };
        },
      },
    });
    const preserved = await fetchAuthBrand(async () => new Response('down', { status: 503 }));
    assert.deepEqual(preserved, stamped);

    const preservedOnThrow = await fetchAuthBrand(async () => {
      throw new Error('network');
    });
    assert.deepEqual(preservedOnThrow, stamped);
  } finally {
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      writable: true,
      value: originalDocument,
    });
  }
});

test('localizeAuthBrandSubtitle translates default and DomonAI OAuth2 subtitles for zh locales', () => {
  assert.equal(localizeAuthBrandSubtitle('Open AI App Identity & OAuth2', 'zh-CN'), '开放 AI 应用身份认证与 OAuth2');
  assert.equal(localizeAuthBrandSubtitle('DomonAI Account & OAuth2', 'zh-CN'), 'DomonAI 账号与 OAuth2 认证');
  assert.equal(localizeAuthBrandSubtitle('DomonAI Account & OAuth2', 'en'), 'DomonAI Account & OAuth2');
  assert.equal(localizeAuthBrandSubtitle('Custom Org Auth', 'zh-CN'), 'Custom Org Auth');
});
