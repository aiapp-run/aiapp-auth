import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  appAuthorizationCallback,
  navigateAppAuthorization,
  parseAppLoginContext,
  type AppLoginContext,
} from '../src/lib/app-authorization.ts';

const AUTH_ORIGIN = 'https://auth.domon.example';
const APP_ORIGIN = 'https://store.domon.example';
const CODE_CHALLENGE = 'A'.repeat(43);

function withMockWindow(fn: (assigned: string[]) => void): void {
  const assigned: string[] = [];
  const mockWin = {
    location: {
      origin: AUTH_ORIGIN,
      assign(url: string) {
        assigned.push(url);
      },
    },
  };
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', {
    value: mockWin,
    configurable: true,
    writable: true,
  });
  try {
    fn(assigned);
  } finally {
    if (previous) {
      Object.defineProperty(globalThis, 'window', previous);
    } else {
      Reflect.deleteProperty(globalThis, 'window');
    }
  }
}

function makeValidQuery(overrides: Record<string, string> = {}): string {
  const params = new URLSearchParams({
    client_id: 'store_rel1',
    redirect_uri: `${APP_ORIGIN}/callback`,
    response_type: 'code',
    scope: 'app:identity',
    code_challenge: CODE_CHALLENGE,
    code_challenge_method: 'S256',
    state: 'state_123',
    ...overrides,
  });
  return params.toString();
}

function makeValidContext(query: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    appName: 'store',
    appOrigin: APP_ORIGIN,
    releaseId: 'rel1',
    state: 'state_123',
    authorizePath: `/api/auth/oauth2/authorize?${query}`,
    expiresAt: Date.now() + 60_000,
    ...overrides,
  };
}

describe('parseAppLoginContext', () => {
  it('parses a valid login context matching the OAuth query', () => {
    withMockWindow(() => {
      const query = makeValidQuery();
      const ctx = parseAppLoginContext(makeValidContext(query), query);
      assert.equal(ctx.appName, 'store');
      assert.equal(ctx.appOrigin, APP_ORIGIN);
      assert.equal(ctx.releaseId, 'rel1');
      assert.equal(ctx.state, 'state_123');
      assert.equal(ctx.authorizePath, `/api/auth/oauth2/authorize?${query}`);
    });
  });

  it('rejects null origin and non-http(s) redirect_uri smuggling', () => {
    withMockWindow(() => {
      const query = makeValidQuery({ redirect_uri: 'javascript:alert(1)' });
      assert.throws(
        () => parseAppLoginContext(makeValidContext(query, { appOrigin: 'null' }), query),
        /Invalid/,
      );
    });
  });

  it('rejects duplicate query parameters in the incoming OAuth query', () => {
    withMockWindow(() => {
      const baseQuery = makeValidQuery();
      const smuggledQuery = `${baseQuery}&client_id=store_evil`;
      assert.throws(
        () => parseAppLoginContext(makeValidContext(baseQuery), smuggledQuery),
        /Invalid/,
      );
    });
  });

  it('rejects cross-origin authorizePath, expired context, and mismatched client_id', () => {
    withMockWindow(() => {
      const query = makeValidQuery();
      assert.throws(
        () =>
          parseAppLoginContext(
            makeValidContext(query, { authorizePath: `https://evil.com/api/auth/oauth2/authorize?${query}` }),
            query,
          ),
        /Invalid/,
      );
      assert.throws(
        () => parseAppLoginContext(makeValidContext(query, { expiresAt: Date.now() - 1 }), query),
        /Invalid/,
      );
      assert.throws(
        () => parseAppLoginContext(makeValidContext(query, { releaseId: 'other' }), query),
        /Invalid/,
      );
    });
  });
});

describe('appAuthorizationCallback', () => {
  const context: AppLoginContext = {
    appName: 'store',
    appOrigin: APP_ORIGIN,
    releaseId: 'rel1',
    state: 'state_123',
    authorizePath: `/api/auth/oauth2/authorize?${makeValidQuery()}`,
    expiresAt: Date.now() + 60_000,
  };

  it('accepts valid code and access_denied callbacks for the expected origin', () => {
    withMockWindow(() => {
      const okUrl = `${APP_ORIGIN}/callback?code=authcode&state=state_123&iss=${encodeURIComponent(`${AUTH_ORIGIN}/api/auth`)}`;
      assert.equal(appAuthorizationCallback(okUrl, context), okUrl);

      const deniedUrl = `${APP_ORIGIN}/callback?error=access_denied&error_description=User%20denied&state=state_123&iss=${encodeURIComponent(`${AUTH_ORIGIN}/api/auth`)}`;
      assert.equal(appAuthorizationCallback(deniedUrl, context), deniedUrl);
    });
  });

  it('rejects cross-origin, credential-bearing, hash-bearing, and javascript: callbacks', () => {
    withMockWindow(() => {
      const iss = encodeURIComponent(`${AUTH_ORIGIN}/api/auth`);
      assert.throws(
        () => appAuthorizationCallback(`https://evil.com/cb?code=1&state=state_123&iss=${iss}`, context),
        /Invalid callback/,
      );
      assert.throws(
        () => appAuthorizationCallback(`${APP_ORIGIN}/cb?code=1&state=state_123&iss=${iss}#frag`, context),
        /Invalid callback/,
      );
      assert.throws(
        () => appAuthorizationCallback(`https://user:pass@store.domon.example/cb?code=1&state=state_123&iss=${iss}`, context),
        /Invalid callback/,
      );

      const nullOriginCtx: AppLoginContext = { ...context, appOrigin: 'null' };
      assert.throws(
        () =>
          appAuthorizationCallback(
            `javascript:alert(1)//?code=1&state=state_123&iss=${iss}`,
            nullOriginCtx,
          ),
        /Invalid callback/,
      );
    });
  });
});

describe('navigateAppAuthorization', () => {
  it('assigns callback URL to window.location', () => {
    withMockWindow((assigned) => {
      navigateAppAuthorization(`${APP_ORIGIN}/callback?code=1`);
      assert.deepEqual(assigned, [`${APP_ORIGIN}/callback?code=1`]);
    });
  });
});

describe('parseAppLoginContext error edges', () => {
  it('rejects unknown app families and non-safe-integer or non-numeric expiry', () => {
    withMockWindow(() => {
      const query = makeValidQuery();
      assert.throws(() => parseAppLoginContext(makeValidContext(query, { appName: 'unknownapp' }), query));
      assert.throws(() => parseAppLoginContext(makeValidContext(query, { expiresAt: 'soon' }), query));
      assert.throws(() =>
        parseAppLoginContext(makeValidContext(query, { expiresAt: Number.MAX_SAFE_INTEGER + 1 }), query));
    });
  });

  it('rejects state values with control or non-printable characters', () => {
    withMockWindow(() => {
      const badState = 'state\n123';
      const query = makeValidQuery({ state: badState });
      assert.throws(() => parseAppLoginContext(makeValidContext(query, { state: badState }), query));
    });
  });
});

describe('appAuthorizationCallback error edges', () => {
  it('rejects oversized callbacks, duplicate keys, and code-less success callbacks', () => {
    withMockWindow(() => {
      const query = makeValidQuery();
      const context = parseAppLoginContext(makeValidContext(query), query);
      assert.throws(() => appAuthorizationCallback(`${APP_ORIGIN}/callback?code=1&pad=${'x'.repeat(5000)}`, context));
      assert.throws(() =>
        appAuthorizationCallback(
          `${APP_ORIGIN}/callback?code=1&state=state_123&iss=${encodeURIComponent(`${AUTH_ORIGIN}/api/auth`)}&iss=dup`,
          context,
        ));
      assert.throws(() =>
        appAuthorizationCallback(
          `${APP_ORIGIN}/callback?state=state_123&iss=${encodeURIComponent(`${AUTH_ORIGIN}/api/auth`)}`,
          context,
        ));
    });
  });

  it('Wave 112: rejects control chars in callback URL and percent-encoded control chars in redirect_uri', () => {
    withMockWindow(() => {
      const query = makeValidQuery();
      const context = parseAppLoginContext(makeValidContext(query), query);
      const iss = encodeURIComponent(`${AUTH_ORIGIN}/api/auth`);
      assert.throws(() =>
        appAuthorizationCallback(`${APP_ORIGIN}/callback\n?code=1&state=state_123&iss=${iss}`, context),
      );
      assert.throws(() =>
        appAuthorizationCallback(`${APP_ORIGIN}/callback\t?code=1&state=state_123&iss=${iss}`, context),
      );

      const encodedCtrlQuery = makeValidQuery({ redirect_uri: `${APP_ORIGIN}/cb\n` });
      assert.throws(() =>
        parseAppLoginContext(makeValidContext(encodedCtrlQuery), encodedCtrlQuery),
      );
    });
  });

  it('Wave 175B: rejects prototype pollution, invalid OAuth scope/PKCE/response_type, state mismatch, and unsafe navigation targets', () => {
    withMockWindow(() => {
      const validQuery = makeValidQuery();
      const validCtxObj = makeValidContext(validQuery);
      const polluted = JSON.parse(JSON.stringify(validCtxObj));
      Object.defineProperty(polluted, '__proto__', { value: { p: 1 }, enumerable: true });
      assert.throws(() => parseAppLoginContext(polluted, validQuery));

      const badScope = makeValidQuery({ scope: 'admin:all' });
      assert.throws(() => parseAppLoginContext(makeValidContext(badScope), badScope));

      const plainPkce = makeValidQuery({ code_challenge_method: 'plain' });
      assert.throws(() => parseAppLoginContext(makeValidContext(plainPkce), plainPkce));

      const badType = makeValidQuery({ response_type: 'token' });
      assert.throws(() => parseAppLoginContext(makeValidContext(badType), badType));

      const ctx = parseAppLoginContext(validCtxObj, validQuery);
      const iss = encodeURIComponent(`${AUTH_ORIGIN}/api/auth`);
      assert.throws(() =>
        appAuthorizationCallback(`${APP_ORIGIN}/callback?code=1&state=wrong_state&iss=${iss}`, ctx),
      );

      assert.throws(() => navigateAppAuthorization('javascript:alert(1)'));
      assert.throws(() => navigateAppAuthorization(`${APP_ORIGIN}/cb\n?code=1`));
    });
  });

  it('Wave 179B: rejects Bidi and zero-width spoofing chars across appOrigin, authorizePath, callback, and navigation', () => {
    withMockWindow(() => {
      const validQuery = makeValidQuery();
      const ctx = parseAppLoginContext(makeValidContext(validQuery), validQuery);
      const iss = encodeURIComponent(`${AUTH_ORIGIN}/api/auth`);
      for (const ch of ['\u202e', '\u200b', '\ufeff', '\u2066']) {
        assert.throws(() =>
          parseAppLoginContext({ ...makeValidContext(validQuery), appOrigin: `${APP_ORIGIN}${ch}` }, validQuery),
        );
        assert.throws(() =>
          parseAppLoginContext({ ...makeValidContext(validQuery), authorizePath: `${makeValidContext(validQuery).authorizePath}${ch}` }, validQuery),
        );
        assert.throws(() =>
          appAuthorizationCallback(`${APP_ORIGIN}/callback${ch}?code=1&state=state_123&iss=${iss}`, ctx),
        );
        assert.throws(() => navigateAppAuthorization(`${APP_ORIGIN}/cb${ch}?code=1`));
      }
    });
  });

  it('Wave 185B: rejects OAuth PKCE length/charset violations, boundary expiry, extra params, and malformed access_denied callbacks', () => {
    withMockWindow(() => {
      const iss = encodeURIComponent(`${AUTH_ORIGIN}/api/auth`);
      for (const badChallenge of ['short', 'a'.repeat(42), 'a'.repeat(44), `${'a'.repeat(42)}+`, `${'a'.repeat(42)}=`]) {
        const q = makeValidQuery({ code_challenge: badChallenge });
        assert.throws(() => parseAppLoginContext(makeValidContext(q), q));
      }

      const expiredExact = makeValidQuery();
      assert.throws(() =>
        parseAppLoginContext({ ...makeValidContext(expiredExact), expiresAt: Date.now() - 1 }, expiredExact),
      );
      assert.throws(() =>
        parseAppLoginContext({ ...makeValidContext(expiredExact), expiresAt: Number.POSITIVE_INFINITY }, expiredExact),
      );

      const extraParamQuery = `${makeValidQuery()}&extra=1`;
      assert.throws(() => parseAppLoginContext(makeValidContext(extraParamQuery), extraParamQuery));

      const wrongOriginPortQuery = makeValidQuery({ redirect_uri: `${APP_ORIGIN}:8443/callback` });
      assert.throws(() => parseAppLoginContext(makeValidContext(wrongOriginPortQuery), wrongOriginPortQuery));

      const ctx = parseAppLoginContext(makeValidContext(expiredExact), expiredExact);
      assert.throws(() =>
        appAuthorizationCallback(`${APP_ORIGIN}/callback?error=server_error&state=state_123&iss=${iss}`, ctx),
      );
      assert.throws(() =>
        appAuthorizationCallback(`${APP_ORIGIN}/callback?error=access_denied&extra=1&state=state_123&iss=${iss}`, ctx),
      );
      assert.throws(() =>
        appAuthorizationCallback(`${APP_ORIGIN}/callback?code=1&code=2&state=state_123&iss=${iss}`, ctx),
      );
      assert.throws(() => navigateAppAuthorization(`https://trusted.example@${new URL(APP_ORIGIN).host}/callback?code=1`));
      assert.throws(() => navigateAppAuthorization(`https://user:pass@${new URL(APP_ORIGIN).host}/callback?code=1`));
    });
  });
});
