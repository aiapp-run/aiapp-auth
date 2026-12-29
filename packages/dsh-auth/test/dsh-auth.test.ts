import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { apply, createAiappAuthService, AIAPP_AUTH_SERVICE_KEY, resolveEffectiveAuthMode } from '../src/host.ts';

test('@aiapp-run/dsh-auth completes OAuth2 PKCE S256 login, mints downscoped service tokens without leaking refresh token, and revokes on logout', async () => {
  const oauthOrigin = 'https://auth.example';
  const issuedCodes = new Map<string, { codeChallenge: string; scope: string; sub: string }>();
  const activeTokens = new Map<string, { sub: string; scope: string }>();
  let seq = 0;

  const oauthFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    if (url.pathname === '/api/oauth/authorize') {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>;
      assert.equal(body.code_challenge_method, 'S256');
      seq += 1;
      const code = `code_${seq}`;
      issuedCodes.set(code, {
        codeChallenge: body.code_challenge ?? '',
        scope: body.scope ?? '',
        sub: 'user-dsh-1',
      });
      return Response.json({ code });
    }
    if (url.pathname === '/api/oauth/token') {
      const params = new URLSearchParams(String(init?.body ?? ''));
      const grantType = params.get('grant_type');
      if (grantType === 'authorization_code') {
        const entry = issuedCodes.get(params.get('code') ?? '');
        assert.ok(entry);
        const verifier = params.get('code_verifier') ?? '';
        const digest = createHash('sha256').update(verifier).digest('base64url');
        assert.equal(digest, entry.codeChallenge);
        issuedCodes.delete(params.get('code') ?? '');
        const accessToken = 'dmo_at_initial';
        const refreshToken = 'dmo_rt_initial';
        activeTokens.set(accessToken, { sub: entry.sub, scope: entry.scope });
        activeTokens.set(refreshToken, { sub: entry.sub, scope: entry.scope });
        return Response.json({
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: 'Bearer',
          expires_in: 3600,
          scope: entry.scope,
        });
      }
      if (grantType === 'refresh_token') {
        const rt = activeTokens.get(params.get('refresh_token') ?? '');
        assert.ok(rt);
        const requestedScope = params.get('scope') ?? rt.scope;
        const accessToken = `dmo_at_downscoped_${++seq}`;
        activeTokens.set(accessToken, { sub: rt.sub, scope: requestedScope });
        return Response.json({
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: 600,
          scope: requestedScope,
        });
      }
    }
    if (url.pathname === '/api/oauth/userinfo') {
      const authHeader = new Headers(init?.headers).get('authorization') ?? '';
      const token = authHeader.replace(/^Bearer\s+/i, '');
      const tok = activeTokens.get(token);
      if (!tok) return new Response('unauthorized', { status: 401 });
      return Response.json({ sub: tok.sub, scope: tok.scope });
    }
    if (url.pathname === '/api/oauth/revoke') {
      const params = new URLSearchParams(String(init?.body ?? ''));
      activeTokens.delete(params.get('token') ?? '');
      return Response.json({ ok: true });
    }
    return new Response('not found', { status: 404 });
  };

  const authService = createAiappAuthService({
    authOrigin: oauthOrigin,
    clientId: 'dsh-auth',
    redirectUri: 'http://127.0.0.1:4321/cb',
    mode: 'oauth-pkce',
    fetchImpl: oauthFetch,
  });

  const { authorizeUrl, state } = await authService.beginPkceLogin({
    scopes: ['profile', 'offline_access', 'service:comfyui:read', 'service:comfyui:run'],
  });
  const parsedAuthUrl = new URL(authorizeUrl);
  const approveRes = await oauthFetch(`${oauthOrigin}/api/oauth/authorize`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_id: parsedAuthUrl.searchParams.get('client_id'),
      redirect_uri: parsedAuthUrl.searchParams.get('redirect_uri'),
      response_type: 'code',
      scope: parsedAuthUrl.searchParams.get('scope'),
      code_challenge: parsedAuthUrl.searchParams.get('code_challenge'),
      code_challenge_method: 'S256',
      state,
      decision: 'approve',
    }),
  });
  assert.equal(approveRes.status, 200);
  const { code } = (await approveRes.json()) as { code: string };

  const status = await authService.completePkceLogin({ code, state });
  assert.equal(status.authenticated, true);
  assert.equal(status.mode, 'oauth-pkce');

  const comfyAuth = await authService.getServiceAuth({
    serviceAlias: 'comfyui',
    scopes: ['service:comfyui:read'],
  });
  assert.equal(comfyAuth.mode, 'bearer');
  if (comfyAuth.mode !== 'bearer') throw new Error('expected bearer');
  assert.ok(comfyAuth.token.startsWith('dmo_at_'));
  assert.equal(comfyAuth.token.startsWith('dmo_rt_'), false);

  const userinfoRes = await oauthFetch(`${oauthOrigin}/api/oauth/userinfo`, {
    headers: { authorization: `Bearer ${comfyAuth.token}` },
  });
  assert.equal(userinfoRes.status, 200);
  const userinfo = (await userinfoRes.json()) as { sub: string; scope: string };
  assert.equal(userinfo.sub, 'user-dsh-1');
  assert.equal(userinfo.scope, 'service:comfyui:read');

  await assert.rejects(
    () => authService.getServiceAuth({ serviceAlias: 'gitcell', scopes: ['service:gitcell:write'] }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_scope_not_granted',
  );

  await authService.logout();
  assert.equal(authService.getStatus().authenticated, false);
  const userinfoAfterLogout = await oauthFetch(`${oauthOrigin}/api/oauth/userinfo`, {
    headers: { authorization: `Bearer ${comfyAuth.token}` },
  });
  assert.equal(userinfoAfterLogout.status, 401);
});

test('@aiapp-run/dsh-auth apply() provides aiappAuth service and registers status tool with pure YAML config', async () => {
  const provided = new Map<string, unknown>();
  const tools: string[] = [];
  const dispose = apply(
    {
      provide: (key, value) => provided.set(key, value),
      tools: {
        register: (tool) => {
          tools.push(tool.name);
          return () => {};
        },
      },
    },
    { mode: 'sso', authOrigin: 'https://auth.example' },
  );
  assert.equal(provided.has(AIAPP_AUTH_SERVICE_KEY), true);
  assert.deepEqual(tools, ['@aiapp-run/dsh-auth:status']);
  assert.equal(resolveEffectiveAuthMode('auto', 'https://auth.example', 'https://auth.example'), 'sso');
  assert.equal(resolveEffectiveAuthMode('auto', 'https://auth.example', 'http://127.0.0.1:4321'), 'oauth-pkce');
  assert.equal(resolveEffectiveAuthMode(undefined, 'https://auth.example', undefined), 'oauth-pkce');
  dispose();
});

test('@aiapp-run/dsh-auth buildLoginHref preserves embedded store panel context across SSO redirect', () => {
  const testDir = dirname(fileURLToPath(import.meta.url));
  const clientCode = readFileSync(join(testDir, '..', 'lib', 'client.js'), 'utf8');
  let loadedExports: { buildLoginHref?: (loginUrl: string) => string } = {};
  const fakeLoaderWindow: {
    location: { pathname: string; search: string };
    __ModuleLoader__: {
      load(spec: { id: string; factory: (req: (id: string) => unknown) => Record<string, unknown> }): void;
    };
  } = {
    location: { pathname: '/', search: '?lang=en' },
    __ModuleLoader__: {
      load(spec) {
        loadedExports = spec.factory((id) => {
          if (id === 'react') {
            return { createElement: () => ({}), useState: () => [{}, () => {}], useEffect: () => {} };
          }
          throw new Error(`Unexpected require(${id})`);
        }) as typeof loadedExports;
      },
    },
  };
  const runBundle = new Function('window', clientCode) as (w: typeof fakeLoaderWindow) => void;
  runBundle(fakeLoaderWindow);
  assert.equal(typeof loadedExports.buildLoginHref, 'function');

  const prevDocument = globalThis.document;
  try {
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: {
        documentElement: { lang: 'en' },
        querySelector: (selector: string) => (selector === '[data-store-panel]' ? {} : null),
      },
    });
    const storeHref = loadedExports.buildLoginHref!('/auth/login');
    const parsedStore = new URL(storeHref, 'https://dsh.example');
    assert.equal(parsedStore.pathname, '/auth/login');
    assert.equal(parsedStore.searchParams.get('return_to'), '/?lang=en&panel=store');

    // When store panel is NOT active, return_to stays clean.
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: {
        documentElement: { lang: 'en' },
        querySelector: () => null,
      },
    });
    const plainHref = loadedExports.buildLoginHref!('/auth/login');
    const parsedPlain = new URL(plainHref, 'https://dsh.example');
    assert.equal(parsedPlain.searchParams.get('return_to'), '/?lang=en');

    // When URL already has an explicit panel, do not overwrite it.
    fakeLoaderWindow.location = { pathname: '/', search: '?panel=domon-store&app=demo-echo' };
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: {
        documentElement: { lang: 'en' },
        querySelector: (selector: string) => (selector === '[data-store-panel]' ? {} : null),
      },
    });
    const existingHref = loadedExports.buildLoginHref!('/auth/login');
    const parsedExisting = new URL(existingHref, 'https://dsh.example');
    assert.equal(parsedExisting.searchParams.get('return_to'), '/?panel=domon-store&app=demo-echo');
  } finally {
    if (prevDocument === undefined) {
      Reflect.deleteProperty(globalThis, 'document');
    } else {
      Object.defineProperty(globalThis, 'document', { configurable: true, value: prevDocument });
    }
  }
});

test('@aiapp-run/dsh-auth client bundle loads via __ModuleLoader__ and registers sidebar.footer.action SSO slot', () => {
  const testDir = dirname(fileURLToPath(import.meta.url));
  const clientCode = readFileSync(join(testDir, '..', 'lib', 'client.js'), 'utf8');
  let loadedId = '';
  let loadedExports: { apply?: (ctx: unknown) => void; DshSsoSidebarFooterAction?: unknown } = {};
  const fakeWindow = {
    __ModuleLoader__: {
      load(spec: { id: string; factory: (req: (id: string) => unknown) => Record<string, unknown> }) {
        loadedId = spec.id;
        loadedExports = spec.factory((id) => {
          if (id === 'react') {
            return { createElement: () => ({}), useState: () => [{}, () => {}], useEffect: () => {} };
          }
          throw new Error(`Unexpected require(${id})`);
        }) as typeof loadedExports;
      },
    },
  };
  const runBundle = new Function('window', clientCode) as (w: typeof fakeWindow) => void;
  runBundle(fakeWindow);

  assert.equal(loadedId, '@aiapp-run/dsh-auth');
  assert.equal(typeof loadedExports.apply, 'function');

  const injected: Array<{ slotName: string; factory: () => unknown }> = [];
  const registered: Array<{ meta: Record<string, unknown>; component: unknown }> = [];
  let disposed = false;
  let effectCleanup: (() => void) | void;

  loadedExports.apply!({
    effect(fn: () => (() => void) | void) {
      effectCleanup = fn();
    },
    slots: {
      inject(slotName: string, factory: () => unknown) {
        injected.push({ slotName, factory });
        return () => {
          disposed = true;
        };
      },
      register(meta: Record<string, unknown>, component: unknown) {
        registered.push({ meta, component });
        return { meta, component };
      },
    },
  });

  assert.equal(injected.length, 1);
  assert.equal(injected[0]?.slotName, 'sidebar.footer.action');
  injected[0]?.factory();
  assert.equal(registered.length, 1);
  assert.equal(registered[0]?.meta.name, 'sidebar.footer.action');
  assert.equal(registered[0]?.meta.id, 'aiapp-dsh-auth-sso');
  assert.equal(registered[0]?.component, loadedExports.DshSsoSidebarFooterAction);
  if (typeof effectCleanup === 'function') effectCleanup();
  assert.equal(disposed, true);
  assert.ok(clientCode.includes('dsh-sso-legal-links'));
  assert.ok(clientCode.includes('/terms?lang='));
  assert.ok(clientCode.includes('/privacy?lang='));
  assert.ok(clientCode.includes('redirect: "manual"') || clientCode.includes("redirect: 'manual'"));
  assert.ok(clientCode.includes('cache: "no-store"') || clientCode.includes("cache: 'no-store'"));
});

test('@aiapp-run/dsh-auth host OAuth requests enforce redirect:manual, timeout signal, body cancellation, and token/expires_in guards', async () => {
  const oauthOrigin = 'https://auth.example';
  const fetchCalls: Array<{ url: string; redirect: string | undefined; hasSignal: boolean }> = [];
  let tokenBehavior: 'ok-zero-expiry' | 'ok-with-refresh' | 'redirect' | 'bad-token' = 'ok-zero-expiry';
  let refreshBehavior: 'ok' | 'redirect' | 'bad-token' = 'ok';
  let canceledBodies = 0;

  const trackBodyCancel = (bodyText: string): Response => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(bodyText));
        controller.close();
      },
      cancel() {
        canceledBodies += 1;
      },
    });
    return new Response(stream, {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const makeRedirectResponse = (status = 307): Response => {
    const res = trackBodyCancel('redirect-body');
    return new Response(res.body, { status, headers: { location: 'https://evil.example/steal' } });
  };

  const mockFetch: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    fetchCalls.push({
      url: url.pathname,
      redirect: init?.redirect,
      hasSignal: init?.signal !== undefined && init?.signal !== null,
    });
    if (url.pathname === '/api/oauth/token') {
      const params = new URLSearchParams(String(init?.body ?? ''));
      const grantType = params.get('grant_type');
      if (grantType === 'authorization_code') {
        if (tokenBehavior === 'redirect') return makeRedirectResponse(307);
        if (tokenBehavior === 'bad-token') {
          return Response.json({ access_token: 'bad token\n', expires_in: 3600 });
        }
        if (tokenBehavior === 'ok-zero-expiry') {
          return Response.json({
            access_token: 'dmo_at_valid_1',
            refresh_token: 'bad refresh\t',
            expires_in: 0,
            scope: 'service:comfyui:read service:comfyui:run',
          });
        }
        return Response.json({
          access_token: 'dmo_at_valid_2',
          refresh_token: 'dmo_rt_valid_2',
          expires_in: 1200,
          scope: 'service:comfyui:read service:comfyui:run',
        });
      }
      if (grantType === 'refresh_token') {
        if (refreshBehavior === 'redirect') return makeRedirectResponse(302);
        if (refreshBehavior === 'bad-token') {
          return Response.json({ access_token: '  ', expires_in: 600 });
        }
        return Response.json({
          access_token: 'dmo_at_refreshed',
          expires_in: -10,
        });
      }
    }
    if (url.pathname === '/api/oauth/revoke') {
      return trackBodyCancel('{"ok":true}');
    }
    return new Response('not found', { status: 404 });
  };

  let fixedNow = 1_000_000;
  const authService = createAiappAuthService({
    authOrigin: oauthOrigin,
    clientId: 'dsh-auth',
    redirectUri: 'http://127.0.0.1:4321/cb',
    mode: 'oauth-pkce',
    fetchImpl: mockFetch,
    nowMs: () => fixedNow,
  });

  // 1. Token exchange with expires_in <= 0 falls back to 3600s and drops malformed refresh_token.
  const first = await authService.beginPkceLogin({ scopes: ['service:comfyui:read'] });
  const status1 = await authService.completePkceLogin({ code: 'c1', state: first.state });
  assert.equal(status1.authenticated, true);
  fixedNow += 3500 * 1000;
  assert.equal(authService.getStatus().authenticated, true);

  // 2. Redirect on token exchange fails closed and cancels body.
  tokenBehavior = 'redirect';
  const second = await authService.beginPkceLogin({ scopes: ['service:comfyui:read'] });
  await assert.rejects(
    () => authService.completePkceLogin({ code: 'c2', state: second.state }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_token_exchange_failed',
  );
  assert.equal(canceledBodies, 1);

  // 3. Whitespace/control-char access_token is rejected.
  tokenBehavior = 'bad-token';
  const third = await authService.beginPkceLogin({ scopes: ['service:comfyui:read'] });
  await assert.rejects(
    () => authService.completePkceLogin({ code: 'c3', state: third.state }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_token_exchange_failed',
  );

  // 4. Valid login with refresh token, then redirect & bad-token on refresh, then valid refresh + logout cancel.
  tokenBehavior = 'ok-with-refresh';
  const fourth = await authService.beginPkceLogin({
    scopes: ['service:comfyui:read', 'service:comfyui:run'],
  });
  await authService.completePkceLogin({ code: 'c4', state: fourth.state });

  refreshBehavior = 'redirect';
  await assert.rejects(
    () => authService.getServiceAuth({ serviceAlias: 'comfyui', scopes: ['service:comfyui:read'] }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_refresh_failed',
  );
  assert.equal(canceledBodies, 2);

  refreshBehavior = 'bad-token';
  await assert.rejects(
    () => authService.getServiceAuth({ serviceAlias: 'comfyui', scopes: ['service:comfyui:read'] }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_refresh_failed',
  );

  refreshBehavior = 'ok';
  const downscoped = await authService.getServiceAuth({
    serviceAlias: 'comfyui',
    scopes: ['service:comfyui:read'],
  });
  assert.equal(downscoped.mode, 'bearer');
  if (downscoped.mode === 'bearer') {
    assert.equal(downscoped.token, 'dmo_at_refreshed');
  }

  await authService.logout();
  assert.equal(canceledBodies >= 4, true);
  assert.ok(fetchCalls.length > 0);
  for (const call of fetchCalls) {
    assert.equal(call.redirect, 'manual', `${call.url} must pass redirect: 'manual'`);
    assert.equal(call.hasSignal, true, `${call.url} must pass timeout AbortSignal`);
  }
});

test('@aiapp-run/dsh-auth client sanitizeSameOriginPath and buildLoginHref block open-redirect and backslash paths', () => {
  const testDir = dirname(fileURLToPath(import.meta.url));
  const clientCode = readFileSync(join(testDir, '..', 'lib', 'client.js'), 'utf8');
  let loadedExports: {
    sanitizeSameOriginPath?: (raw: unknown, fallback: string) => string;
    buildLoginHref?: (loginUrl: string) => string;
  } = {};
  const fakeWindow = {
    location: { pathname: '/chat', search: '?id=1' },
    __ModuleLoader__: {
      load(spec: { factory: (req: (id: string) => unknown) => Record<string, unknown> }) {
        loadedExports = spec.factory((id) => {
          if (id === 'react') {
            return { createElement: () => ({}), useState: () => [{}, () => {}], useEffect: () => {} };
          }
          throw new Error(`Unexpected require(${id})`);
        }) as typeof loadedExports;
      },
    },
  };
  const runBundle = new Function('window', clientCode) as (w: typeof fakeWindow) => void;
  runBundle(fakeWindow);

  assert.equal(typeof loadedExports.sanitizeSameOriginPath, 'function');
  assert.equal(typeof loadedExports.buildLoginHref, 'function');
  const sanitize = loadedExports.sanitizeSameOriginPath!;
  const buildLoginHref = loadedExports.buildLoginHref!;

  assert.equal(sanitize('/auth/login', '/fallback'), '/auth/login');
  assert.equal(sanitize('  /auth/logout?next=1  ', '/fallback'), '/auth/logout?next=1');
  assert.equal(sanitize('//evil.example/login', '/auth/login'), '/auth/login');
  assert.equal(sanitize('/\\evil.example/login', '/auth/login'), '/auth/login');
  assert.equal(sanitize('https://evil.example/logout', '/auth/logout'), '/auth/logout');
  assert.equal(sanitize('/auth/login\r\nX-Injected: 1', '/auth/login'), '/auth/login');
  assert.equal(sanitize('', '/auth/login'), '/auth/login');
  assert.equal(sanitize(null, '/auth/logout'), '/auth/logout');

  assert.equal(buildLoginHref('//evil.example/phish'), '/auth/login?return_to=%2Fchat%3Fid%3D1&lang=en');
  assert.equal(buildLoginHref('/auth/sso?provider=domon'), '/auth/sso?provider=domon&return_to=%2Fchat%3Fid%3D1&lang=en');
});

test('@aiapp-run/dsh-auth host bounds pending PKCE states, expires stale state, deduplicates scopes, and sets cache:no-store', async () => {
  let now = 1_000_000;
  const cacheModes: Array<RequestCache | undefined> = [];
  let refreshCalls = 0;

  const mockFetch: typeof fetch = async (input, init) => {
    cacheModes.push(init?.cache);
    const url = new URL(String(input));
    if (url.pathname === '/api/oauth/token') {
      const params = new URLSearchParams(String(init?.body ?? ''));
      if (params.get('grant_type') === 'refresh_token') {
        refreshCalls += 1;
      }
      return Response.json({
        access_token: 'dmo_at_dedup',
        refresh_token: 'dmo_rt_dedup',
        expires_in: 3600,
        scope: 'service:comfyui:read service:comfyui:read',
      });
    }
    return Response.json({ ok: true });
  };

  const authService = createAiappAuthService({
    authOrigin: 'https://auth.example',
    clientId: 'dsh-auth',
    redirectUri: 'http://127.0.0.1:4321/cb',
    mode: 'oauth-pkce',
    fetchImpl: mockFetch,
    nowMs: () => now,
  });

  // Expired PKCE state (>10 min) must be rejected.
  const stale = await authService.beginPkceLogin({ scopes: ['service:comfyui:read'] });
  now += 10 * 60_000 + 1;
  await assert.rejects(
    () => authService.completePkceLogin({ code: 'c_stale', state: stale.state }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_invalid_state',
  );

  // Bounded pending PKCE map evicts oldest beyond 32 entries.
  const first = await authService.beginPkceLogin({ scopes: ['service:comfyui:read'] });
  let latestState = first.state;
  for (let i = 0; i < 32; i += 1) {
    latestState = (await authService.beginPkceLogin({ scopes: ['service:comfyui:read'] })).state;
  }
  await assert.rejects(
    () => authService.completePkceLogin({ code: 'c_evicted', state: first.state }),
    (err: Error & { code?: string }) => err.code === 'aiapp_auth_invalid_state',
  );

  // Duplicate scopes in token response are deduplicated so getServiceAuth reuses masterAccessToken without downscope refresh.
  const status = await authService.completePkceLogin({ code: 'c_ok', state: latestState });
  assert.deepEqual(status.grantedScopes, ['service:comfyui:read']);
  const serviceAuth = await authService.getServiceAuth({
    serviceAlias: 'comfyui',
    scopes: ['service:comfyui:read'],
  });
  assert.equal(serviceAuth.mode, 'bearer');
  if (serviceAuth.mode === 'bearer') {
    assert.equal(serviceAuth.token, 'dmo_at_dedup');
  }
  assert.equal(refreshCalls, 0);

  await authService.logout();
  assert.ok(cacheModes.length >= 2);
  for (const mode of cacheModes) {
    assert.equal(mode, 'no-store');
  }
});

test('@aiapp-run/dsh-auth client parseSessionPayload & built bundle enforce bounded JSON, Bidi guards, and logout failure handling', () => {
  const testDir = dirname(fileURLToPath(import.meta.url));
  const clientCode = readFileSync(join(testDir, '..', 'lib', 'client.js'), 'utf8');
  let loadedExports: {
    sanitizeSameOriginPath?: (raw: unknown, fallback: string) => string;
    parseSessionPayload?: (raw: unknown) => {
      loading: boolean;
      authenticated: boolean;
      displayName?: string;
      userId?: string;
      loginUrl: string;
      logoutUrl: string;
    };
  } = {};
  const fakeWindow = {
    location: { pathname: '/chat', search: '' },
    __ModuleLoader__: {
      load(spec: { factory: (req: (id: string) => unknown) => Record<string, unknown> }) {
        loadedExports = spec.factory((id) => {
          if (id === 'react') {
            return {
              createElement: () => ({}),
              useState: () => [{}, () => {}],
              useEffect: () => {},
              useRef: (v: unknown) => ({ current: v }),
            };
          }
          throw new Error(`Unexpected require(${id})`);
        }) as typeof loadedExports;
      },
    },
  };
  const runBundle = new Function('window', clientCode) as (w: typeof fakeWindow) => void;
  runBundle(fakeWindow);

  const sanitize = loadedExports.sanitizeSameOriginPath!;
  const parseSession = loadedExports.parseSessionPayload!;

  assert.equal(sanitize('/auth/\u202Elogin', '/auth/login'), '/auth/login');
  assert.equal(sanitize(`/${'a'.repeat(2050)}`, '/auth/login'), '/auth/login');

  assert.deepEqual(parseSession(null), {
    loading: false,
    authenticated: false,
    loginUrl: '/auth/login',
    logoutUrl: '/auth/logout',
  });
  assert.deepEqual(
    parseSession({
      authenticated: true,
      user: { id: 'u1', displayName: 'Alice\u202EAdmin' },
      logoutUrl: 'https://evil.example/logout',
    }),
    {
      loading: false,
      authenticated: true,
      userId: 'u1',
      loginUrl: '/auth/login',
      logoutUrl: '/auth/logout',
    },
  );
  assert.equal(clientCode.includes('readBoundedJsonResponse'), true);
  assert.equal(clientCode.includes('res.json()'), false);
  assert.equal(clientCode.includes('AbortController'), true);
  assert.equal(clientCode.includes('dsh-sso-logout-error'), true);
});
