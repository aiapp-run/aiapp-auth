import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  entryRedirectTarget,
  navigateToTarget,
  redirectFromLocation,
  safeRedirectTarget,
} from '../src/lib/redirect.ts';

function withMockWindow(
  initialHref: string,
  fn: (win: { location: { search: string; href: string } }) => void,
): void {
  const parsed = new URL(initialHref);
  const mockWin = {
    location: {
      search: parsed.search,
      href: parsed.href,
    },
  };
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    value: mockWin,
    configurable: true,
    writable: true,
  });
  try {
    fn(mockWin);
  } finally {
    if (previous) {
      Object.defineProperty(globalThis, 'window', previous);
    } else {
      Reflect.deleteProperty(globalThis, 'window');
    }
  }
}

describe('safeRedirectTarget', () => {
  it('allows valid relative paths with query and hash', () => {
    assert.equal(safeRedirectTarget('/'), '/');
    assert.equal(safeRedirectTarget('/dashboard'), '/dashboard');
    assert.equal(safeRedirectTarget('/auth/apps?panel=connections#top'), '/auth/apps?panel=connections#top');
  });

  it('rejects non-string inputs', () => {
    assert.equal(safeRedirectTarget(null), '/');
    assert.equal(safeRedirectTarget(undefined), '/');
    assert.equal(safeRedirectTarget(123), '/');
    assert.equal(safeRedirectTarget(['/a']), '/');
    assert.equal(safeRedirectTarget({}), '/');
  });

  it('rejects protocol-relative and backslash open-redirect bypasses', () => {
    assert.equal(safeRedirectTarget('//evil.com'), '/');
    assert.equal(safeRedirectTarget('///evil.com'), '/');
    assert.equal(safeRedirectTarget('/\\evil.com'), '/');
    assert.equal(safeRedirectTarget('/\\\\evil.com'), '/');
    assert.equal(safeRedirectTarget('\\\\evil.com'), '/');
    assert.equal(safeRedirectTarget('\\evil.com'), '/');
  });

  it('rejects absolute cross-origin URLs and dangerous schemes', () => {
    assert.equal(safeRedirectTarget('https://evil.com/phish'), '/');
    assert.equal(safeRedirectTarget('http://evil.com'), '/');
    assert.equal(safeRedirectTarget('javascript:alert(1)'), '/');
    assert.equal(safeRedirectTarget('data:text/html,<script>alert(1)</script>'), '/');
    assert.equal(safeRedirectTarget('vbscript:msgbox(1)'), '/');
    assert.equal(safeRedirectTarget(' //evil.com'), '/');
  });

  it('rejects control characters and embedded credentials', () => {
    assert.equal(safeRedirectTarget('/ok\u0000evil'), '/');
    assert.equal(safeRedirectTarget('/ok\nevil'), '/');
    assert.equal(safeRedirectTarget('/ok\revil'), '/');
    assert.equal(safeRedirectTarget('/ok\tevil'), '/');
    assert.equal(safeRedirectTarget('/ok\u007fevil'), '/');
    assert.equal(safeRedirectTarget('//user:pass@evil.com/'), '/');
  });
});

describe('entryRedirectTarget', () => {
  it('prevents redirect loops back to auth entry routes', () => {
    assert.equal(entryRedirectTarget('/auth'), '/');
    assert.equal(entryRedirectTarget('/auth/'), '/');
    assert.equal(entryRedirectTarget('/auth/login'), '/');
    assert.equal(entryRedirectTarget('/auth/login?foo=1'), '/');
    assert.equal(entryRedirectTarget('/auth/../auth/login'), '/');
  });

  it('preserves non-auth relative targets and sanitizes unsafe ones', () => {
    assert.equal(entryRedirectTarget('/auth/apps'), '/auth/apps');
    assert.equal(entryRedirectTarget('/workspace?tab=1'), '/workspace?tab=1');
    assert.equal(entryRedirectTarget('//evil.com'), '/');
  });
});

describe('redirectFromLocation', () => {
  it('returns single valid redirect param and falls back on missing or duplicate params', () => {
    withMockWindow('https://domon.example/auth/?redirect=%2Fapps', () => {
      assert.equal(redirectFromLocation(), '/apps');
    });
    withMockWindow('https://domon.example/auth/', () => {
      assert.equal(redirectFromLocation(), '/');
    });
    withMockWindow('https://domon.example/auth/?redirect=%2Fa&redirect=%2Fb', () => {
      assert.equal(redirectFromLocation(), '/');
    });
    withMockWindow('https://domon.example/auth/?redirect=%2F%2Fevil.com', () => {
      assert.equal(redirectFromLocation(), '/');
    });
  });
});

describe('navigateToTarget', () => {
  it('assigns sanitized target to window.location.href', () => {
    withMockWindow('https://domon.example/auth/', (win) => {
      navigateToTarget('/auth/apps');
      assert.equal(win.location.href, '/auth/apps');

      navigateToTarget('//evil.com');
      assert.equal(win.location.href, '/');

      assert.equal(safeRedirectTarget('/foo\\evil.com'), '/');
      assert.equal(safeRedirectTarget(`/${'a'.repeat(2050)}`), '/');
      assert.equal(safeRedirectTarget('/\t/evil.com'), '/');
    });
  });

  it('Wave 179B: rejects Bidi and zero-width spoofing chars in redirect targets', () => {
    assert.equal(safeRedirectTarget('/auth\u202e/apps'), '/');
    assert.equal(safeRedirectTarget('/auth\u200b/apps'), '/');
    assert.equal(safeRedirectTarget('/\ufeffapps'), '/');
    assert.equal(safeRedirectTarget('/apps\u2066\u2069'), '/');
  });

  it('Wave 185B: enforces session-restore redirect loop and scheme/backslash boundaries', () => {
    assert.equal(entryRedirectTarget('/auth'), '/');
    assert.equal(entryRedirectTarget('/auth/'), '/');
    assert.equal(entryRedirectTarget('/auth/login'), '/');
    assert.equal(entryRedirectTarget('/auth/apps?tab=connections'), '/auth/apps?tab=connections');
    assert.equal(entryRedirectTarget('///evil.com'), '/');
    assert.equal(entryRedirectTarget('data:text/html,<script>alert(1)</script>'), '/');
    assert.equal(entryRedirectTarget('/\\evil.com'), '/');
  });
});
