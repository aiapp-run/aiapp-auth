import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AUTH_MESSAGES,
  normalizeAuthLocale,
  persistAuthLocale,
  resolveInitialAuthLocale,
} from '../src/lib/i18n.ts';

const AUTH_UI_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

describe('auth-ui i18n', () => {
  it('maintains 1:1 key and placeholder parity between en and zh-CN', () => {
    const enKeys = Object.keys(AUTH_MESSAGES.en).sort();
    const zhKeys = Object.keys(AUTH_MESSAGES['zh-CN']).sort();
    assert.deepEqual(zhKeys, enKeys);

    const placeholders = (text: string) =>
      [...text.matchAll(/\{[^}]+\}/g)].map((m) => m[0]).sort();

    for (const key of enKeys) {
      const k = key as keyof (typeof AUTH_MESSAGES)['en'];
      assert.deepEqual(
        placeholders(AUTH_MESSAGES['zh-CN'][k]),
        placeholders(AUTH_MESSAGES.en[k]),
      );
    }
  });

  it('normalizes BCP-47 tags cleanly', () => {
    assert.equal(normalizeAuthLocale('zh'), 'zh-CN');
    assert.equal(normalizeAuthLocale('zh-CN'), 'zh-CN');
    assert.equal(normalizeAuthLocale('zh-TW'), 'zh-CN');
    assert.equal(normalizeAuthLocale('en-US'), 'en');
    assert.equal(normalizeAuthLocale(''), null);
  });

  it('resolves locale in priority order: query -> cookie -> storage -> navigator -> en', () => {
    assert.equal(
      resolveInitialAuthLocale({
        search: '?lang=zh-CN',
        cookie: 'aiapp_locale=en',
        languages: ['en-US'],
      }),
      'zh-CN',
    );

    assert.equal(
      resolveInitialAuthLocale({
        search: '',
        cookie: 'foo=1; aiapp_locale=zh-CN',
        languages: ['en-US'],
      }),
      'zh-CN',
    );

    assert.equal(
      resolveInitialAuthLocale({
        search: '',
        cookie: '',
        storage: { getItem: (k) => (k === 'domon:locale' ? 'zh' : null) },
        languages: ['en-US'],
      }),
      'zh-CN',
    );

    assert.equal(
      resolveInitialAuthLocale({
        search: '',
        cookie: '',
        storage: { getItem: () => null },
        languages: ['zh-CN', 'en'],
      }),
      'zh-CN',
    );

    assert.equal(
      resolveInitialAuthLocale({
        search: '?ui_locales=zh-CN+en',
        cookie: 'aiapp_locale=en',
        languages: ['en-US'],
      }),
      'zh-CN',
    );

    assert.equal(
      resolveInitialAuthLocale({
        search: '?lang=en&ui_locales=zh-CN',
        cookie: 'aiapp_locale=zh-CN',
        languages: ['zh-CN'],
      }),
      'en',
    );

    assert.equal(
      resolveInitialAuthLocale({
        search: '',
        cookie: '',
        storage: { getItem: () => null },
        languages: [],
      }),
      'en',
    );
  });

  it('built dist bundle includes OIDC ui_locales query parsing', () => {
    const distHtmlPath = join(AUTH_UI_ROOT, 'dist', 'index.html');
    if (!existsSync(distHtmlPath)) return;
    const distHtml = readFileSync(distHtmlPath, 'utf8');
    const match = /src="[^"]*\/(assets\/[^"]+\.js)"/.exec(distHtml);
    assert.ok(match && match[1], 'expected entry script tag in dist/index.html');
    const jsBundle = readFileSync(join(AUTH_UI_ROOT, 'dist', match[1]), 'utf8');
    assert.match(jsBundle, /ui_locales/);
  });

  it('persistAuthLocale updates an existing lang/locale query param without dropping other params', () => {
    const originalWindow = globalThis.window;
    const replacedUrls: string[] = [];
    try {
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        writable: true,
        value: {
          location: {
            href: 'https://auth.example/auth/login?tab=register&lang=zh-CN#form',
            hostname: 'auth.example',
            protocol: 'https:',
          },
          history: {
            state: { idx: 1 },
            replaceState(_state: unknown, _title: string, url: string) {
              replacedUrls.push(url);
            },
          },
          localStorage: {
            setItem() {},
          },
        },
      });
      persistAuthLocale('en');
      assert.deepEqual(replacedUrls, ['/auth/login?tab=register&lang=en#form']);

      // URLs without lang/locale remain untouched
      (globalThis.window as unknown as { location: { href: string } }).location.href =
        'https://auth.example/auth/login?tab=register';
      persistAuthLocale('zh-CN');
      assert.deepEqual(replacedUrls, ['/auth/login?tab=register&lang=en#form']);
    } finally {
      Object.defineProperty(globalThis, 'window', {
        configurable: true,
        writable: true,
        value: originalWindow,
      });
    }
  });
});
