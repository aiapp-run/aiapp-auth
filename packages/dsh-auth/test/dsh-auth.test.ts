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
});
