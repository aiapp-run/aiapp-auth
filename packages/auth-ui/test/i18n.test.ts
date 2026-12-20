import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  AUTH_MESSAGES,
  normalizeAuthLocale,
  resolveInitialAuthLocale,
} from '../src/lib/i18n.ts';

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
});
