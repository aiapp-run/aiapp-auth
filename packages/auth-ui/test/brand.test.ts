import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { DEFAULT_AUTH_BRAND, fetchAuthBrand, parseAuthBrandPayload } from '../src/lib/brand.ts';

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
    assert.match(src, /class="domon-auth-legal"/, `${viewFile} missing .domon-auth-legal`);
    assert.match(src, /brand\.termsUrl \?\? '\/terms'/, `${viewFile} missing termsUrl link`);
    assert.match(src, /brand\.privacyUrl \?\? '\/privacy'/, `${viewFile} missing privacyUrl link`);
  }
});
