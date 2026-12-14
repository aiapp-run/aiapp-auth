import { describe, expect, it } from 'vitest';
import {
  validateContentLength,
  validateQueryParams,
  validateRequestHeaders,
} from '../src/lib/request-guards.js';
import { appOAuthEnabled } from '../src/lib/oauth-provider.js';

describe('domon-auth-worker origin & decimal port/length adversarial boundaries', () => {
  it('rejects non-bare origins in appOAuthEnabled', () => {
    const env = {
      APP_SSO_ENABLED: '1',
      BETTER_AUTH_SECRET: 'test-secret-0123456789abcdef',
      PUBLIC_BASE_URL: 'https://auth.example.com/evil',
    };
    expect(appOAuthEnabled(env, 'https://auth.example.com/evil')).toBe(false);
    expect(appOAuthEnabled({ ...env, PUBLIC_BASE_URL: 'https://user@auth.example.com' }, 'https://user@auth.example.com')).toBe(false);
    expect(appOAuthEnabled({ ...env, PUBLIC_BASE_URL: 'https://auth.example.com' }, 'https://auth.example.com')).toBe(true);
  });

  it('rejects hex, scientific, float, and out-of-range x-forwarded-port headers', () => {
    for (const badPort of ['0x1bb', '1e2', '443.0', '0', '65536', '-1', '']) {
      const headers = new Headers({ 'x-forwarded-port': badPort });
      expect(validateRequestHeaders(headers)).toBe('invalid');
    }
    expect(validateRequestHeaders(new Headers({ 'x-forwarded-port': '443' }))).toBe('ok');
  });

  it('rejects hex, scientific, negative, and unsafe-integer Content-Length and query params', () => {
    for (const badCl of ['0x10', '1e2', '-1', '9007199254740992']) {
      expect(validateContentLength(badCl, 1024)).toBe('invalid');
    }
    expect(validateContentLength('1025', 1024)).toBe('too_large');
    expect(validateContentLength('512', 1024)).toBe('ok');

    expect(validateQueryParams(new URL('https://auth.example.com/x?limit=0x10'))).toBe(false);
    expect(validateQueryParams(new URL('https://auth.example.com/x?offset=1e2'))).toBe(false);
    expect(validateQueryParams(new URL('https://auth.example.com/x?limit=10&offset=0'))).toBe(true);
  });

  it('rejects malformed or spoofed RFC 7239 Forwarded headers while accepting valid ones', () => {
    for (const badForwarded of [
      '',
      '   ',
      'no-equals',
      'proto=javascript',
      'host=evil.com@good.com',
      'host=evil.com/path',
      'for="unclosed',
    ]) {
      expect(validateRequestHeaders(new Headers({ forwarded: badForwarded }))).toBe('invalid');
    }
    expect(
      validateRequestHeaders(new Headers({ forwarded: 'for=203.0.113.5;proto=https;host=auth.domon.test:443' })),
    ).toBe('ok');
  });
});
