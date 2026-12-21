import { env, SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import type { IncomingMessage } from 'node:http';
import {
  createAiappSessionVerifier,
  ensureManagedOAuthClient,
  managedClientRegistrationSecret,
  type DomonAuthBindings,
} from '../src/index';
import { appOAuthAuthResponse } from '../src/lib/oauth-provider';

const workerEnv: DomonAuthBindings = env;

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
}

describe('domon-auth-worker real Worker auth, OAuth2/PKCE, and ZA01 verifySession', () => {
  it('serves health and OAuth2 authorization server discovery', async () => {
    const health = await SELF.fetch('https://domon.test/health');
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true, service: 'aiapp-auth-worker' });

    const disc = await SELF.fetch('https://domon.test/.well-known/oauth-authorization-server');
    expect(disc.status).toBe(200);
    const meta = (await disc.json()) as Record<string, unknown>;
    expect(meta['issuer']).toBe('https://domon.test/api/auth');
    expect(meta['authorization_endpoint']).toBe('https://domon.test/api/auth/oauth2/authorize');
    expect(meta['token_endpoint']).toBe('https://domon.test/api/auth/oauth2/token');
    expect(meta['introspection_endpoint']).toBe('https://domon.test/api/auth/oauth2/introspect');
  });

  it('supports registration, login, session token minting, and immediate-revocation logout', async () => {
    const email = `alice-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonTestPassword123!';

    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password, name: 'Alice Domon' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());
    expect(cookie).toContain('better-auth.session_token=');

    const sessionOk = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(sessionOk.status).toBe(200);

    const tokenRes = await SELF.fetch('https://domon.test/api/auth/token', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(tokenRes.status).toBe(200);
    const tokenBody = (await tokenRes.json()) as { token: string };
    expect(tokenBody.token.startsWith('eyJ')).toBe(true);

    const logoutRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'DELETE',
      headers: {
        Cookie: cookie,
        Authorization: `Bearer ${tokenBody.token}`,
        Origin: 'https://domon.test',
      },
    });
    expect(logoutRes.status).toBe(200);

    const afterCookie = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(afterCookie.status).toBe(401);

    const afterBearer = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenBody.token}`, Origin: 'https://domon.test' },
    });
    expect(afterBearer.status).toBe(401);
  });

  it('enforces controlled OAuth client registration and fail-closed defaults for gitcell/comfyui', async () => {
    const storeClient = await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    expect(storeClient.clientId).toBe('store_domon-store');
    expect(storeClient.callbacks).toContain('https://store.domon.test/auth/callback');

    const dshClient = await ensureManagedOAuthClient(workerEnv, 'dsh', 'domon-dsh');
    expect(dshClient.clientId).toBe('dsh_domon-dsh');

    const unconfiguredEnv: DomonAuthBindings = {
      ...workerEnv,
      GITCELL_OAUTH_CLIENT_SOURCES: '',
      GITCELL_OAUTH_CALLBACKS: '',
      COMFYUI_OAUTH_CLIENT_SOURCES: '',
      COMFYUI_OAUTH_CALLBACKS: '',
    };
    await expect(ensureManagedOAuthClient(unconfiguredEnv, 'gitcell', 'domon-git')).rejects.toThrow();
    await expect(ensureManagedOAuthClient(unconfiguredEnv, 'comfyui', 'domon-comfy')).rejects.toThrow();
    await expect(
      ensureManagedOAuthClient({ ...workerEnv, GITCELL_OAUTH_CALLBACKS: '' }, 'gitcell', 'domon-git'),
    ).rejects.toThrow();
    await expect(
      ensureManagedOAuthClient({ ...workerEnv, COMFYUI_OAUTH_CALLBACKS: '' }, 'comfyui', 'domon-comfy'),
    ).rejects.toThrow();
    await expect(ensureManagedOAuthClient(workerEnv, 'gitcell', 'unlisted-git')).rejects.toThrow();
    await expect(ensureManagedOAuthClient(workerEnv, 'comfyui', 'unlisted-comfy')).rejects.toThrow();

    const gitClient = await ensureManagedOAuthClient(workerEnv, 'gitcell', 'domon-git');
    expect(gitClient.clientId).toBe('gitcell_domon-git');
    expect(gitClient.callback).toBe('https://git.domon.test/user/oauth2/domon-git/callback');

    const comfyClient = await ensureManagedOAuthClient(workerEnv, 'comfyui', 'domon-comfy');
    expect(comfyClient.clientId).toBe('comfyui_domon-comfy');
    expect(comfyClient.callback).toBe('https://comfyui.domon.test/auth/callback');
  });

  it('completes OAuth2/PKCE flow and verifies tokens through ZA01 createAiappSessionVerifier', async () => {
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const clientSecret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');

    const email = `bob-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const password = 'DomonTestPassword123!';
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password, name: 'Bob Domon' }),
    });
    expect(signUpRes.status).toBe(200);
    const signUpData = (await signUpRes.json()) as { user: { id: string } };
    const userId = signUpData.user.id;
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const verifier = 'domon-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz';
    const challenge = await pkceChallenge(verifier);
    const state = 'domon-state-1234567890';
    const redirectUri = 'https://store.domon.test/auth/callback';

    const authorizeUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
    authorizeUrl.searchParams.set('client_id', 'store_domon-store');
    authorizeUrl.searchParams.set('redirect_uri', redirectUri);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('scope', 'app:identity');
    authorizeUrl.searchParams.set('code_challenge', challenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    authorizeUrl.searchParams.set('state', state);

    const authzRes = await SELF.fetch(authorizeUrl.toString(), {
      method: 'GET',
      headers: { Cookie: cookie },
      redirect: 'manual',
    });
    expect(authzRes.status).toBe(302);
    const location = authzRes.headers.get('Location');
    expect(location).toBeTruthy();
    const callbackUrl = new URL(location!);
    expect(callbackUrl.origin + callbackUrl.pathname).toBe(redirectUri);
    expect(callbackUrl.searchParams.get('state')).toBe(state);
    const code = callbackUrl.searchParams.get('code');
    expect(code).toBeTruthy();

    const tokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as { access_token: string; token_type: string };
    expect(tokenJson.access_token).toBeTruthy();

    const verifySession = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      clientId: 'store_domon-store',
      clientSecret,
      fetch: (input, init) => SELF.fetch(input, init),
    });

    const guestResult = await verifySession({ headers: {} } as IncomingMessage);
    expect(guestResult).toBeNull();

    const bearerResult = await verifySession({
      headers: { authorization: `Bearer ${tokenJson.access_token}` },
    } as IncomingMessage);
    expect(bearerResult).toEqual({ id: userId, scopes: ['app:identity'] });

    const cookieResult = await verifySession({
      headers: { cookie },
    } as IncomingMessage);
    expect(cookieResult).toEqual({ id: userId, scopes: ['app:identity'] });

    const badBearerResult = await verifySession({
      headers: { authorization: 'Bearer invalid-token-value' },
    } as IncomingMessage);
    expect(badBearerResult).toBeNull();
  });

  it('completes OAuth2/PKCE, ZA01 verifySession, and immediate-revocation logout for gitcell and comfyui', async () => {
    const cases = [
      {
        family: 'gitcell' as const,
        sourceId: 'domon-git',
        redirectUri: 'https://git.domon.test/user/oauth2/domon-git/callback',
      },
      {
        family: 'comfyui' as const,
        sourceId: 'domon-comfy',
        redirectUri: 'https://comfyui.domon.test/auth/callback',
      },
    ];

    for (const [index, entry] of cases.entries()) {
      const managed = await ensureManagedOAuthClient(workerEnv, entry.family, entry.sourceId);
      const clientSecret = await managedClientRegistrationSecret(
        workerEnv,
        entry.family,
        entry.sourceId,
      );

      const email = `${entry.family}-${crypto.randomUUID().slice(0, 8)}@domon.test`;
      const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://domon.test',
          'CF-Connecting-IP': `198.51.100.${index + 10}`,
        },
        body: JSON.stringify({
          email,
          password: 'DomonTestPassword123!',
          name: `User ${entry.family}`,
        }),
      });
      expect(signUpRes.status).toBe(200);
      const signUpData = (await signUpRes.json()) as { user: { id: string } };
      const userId = signUpData.user.id;
      const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

      const verifier = `${entry.family}-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz`;
      const challenge = await pkceChallenge(verifier);
      const state = `${entry.family}-state-1234567890`;

      const unlistedUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
      unlistedUrl.searchParams.set('client_id', `${entry.family}_unlisted`);
      unlistedUrl.searchParams.set('redirect_uri', entry.redirectUri);
      unlistedUrl.searchParams.set('response_type', 'code');
      unlistedUrl.searchParams.set('scope', 'app:identity');
      unlistedUrl.searchParams.set('code_challenge', challenge);
      unlistedUrl.searchParams.set('code_challenge_method', 'S256');
      unlistedUrl.searchParams.set('state', state);
      const unlistedRes = await SELF.fetch(unlistedUrl.toString(), {
        method: 'GET',
        headers: { Cookie: cookie },
        redirect: 'manual',
      });
      expect(unlistedRes.status).toBe(401);

      const authorizeUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
      authorizeUrl.searchParams.set('client_id', managed.clientId);
      authorizeUrl.searchParams.set('redirect_uri', entry.redirectUri);
      authorizeUrl.searchParams.set('response_type', 'code');
      authorizeUrl.searchParams.set('scope', 'app:identity');
      authorizeUrl.searchParams.set('code_challenge', challenge);
      authorizeUrl.searchParams.set('code_challenge_method', 'S256');
      authorizeUrl.searchParams.set('state', state);

      const authzRes = await SELF.fetch(authorizeUrl.toString(), {
        method: 'GET',
        headers: { Cookie: cookie },
        redirect: 'manual',
      });
      expect(authzRes.status).toBe(302);
      const callbackUrl = new URL(authzRes.headers.get('Location')!);
      expect(callbackUrl.origin + callbackUrl.pathname).toBe(entry.redirectUri);
      expect(callbackUrl.searchParams.get('state')).toBe(state);
      const code = callbackUrl.searchParams.get('code');
      expect(code).toBeTruthy();

      const tokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: code!,
          redirect_uri: entry.redirectUri,
          client_id: managed.clientId,
          client_secret: clientSecret,
          code_verifier: verifier,
        }).toString(),
      });
      expect(tokenRes.status).toBe(200);
      const tokenJson = (await tokenRes.json()) as { access_token: string };
      expect(tokenJson.access_token).toBeTruthy();

      const verifySession = createAiappSessionVerifier({
        issuerOrigin: 'https://domon.test',
        clientId: managed.clientId,
        clientSecret,
        fetch: (input, init) => SELF.fetch(input, init),
      });

      expect(
        await verifySession({
          headers: { authorization: `Bearer ${tokenJson.access_token}` },
        } as IncomingMessage),
      ).toEqual({ id: userId, scopes: ['app:identity'] });
      expect(
        await verifySession({
          headers: { cookie },
        } as IncomingMessage),
      ).toEqual({ id: userId, scopes: ['app:identity'] });

      const logoutRes = await SELF.fetch('https://domon.test/api/auth/session', {
        method: 'DELETE',
        headers: { Cookie: cookie, Origin: 'https://domon.test' },
      });
      expect(logoutRes.status).toBe(200);

      expect(
        await verifySession({
          headers: { authorization: `Bearer ${tokenJson.access_token}` },
        } as IncomingMessage),
      ).toBeNull();
      expect(
        await verifySession({
          headers: { cookie },
        } as IncomingMessage),
      ).toBeNull();
    }
  });

  it('persists DSH config-snapshot entries with LWW semantics and rejects reserved keys', async () => {
    const email = `carol-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'Carol' }),
    });
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());
    const t1 = Date.now();

    const putRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        entries: {
          'dsh-draft-1': { value: { text: 'hello' }, updated_at: t1 },
        },
      }),
    });
    expect(putRes.status).toBe(200);

    const getRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'GET',
      headers: { Cookie: cookie },
    });
    expect(getRes.status).toBe(200);
    const snap = (await getRes.json()) as { entries: Record<string, { value: unknown; updated_at: number }> };
    expect(snap.entries['dsh-draft-1']).toEqual({ value: { text: 'hello' }, updated_at: t1 });

    const reservedRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        entries: {
          'dsh-settings-overrides': { value: {}, updated_at: t1 + 10 },
        },
      }),
    });
    expect(reservedRes.status).toBe(400);
  });

  it('validates complete 4-downstream-client OAuth2 matrix and fail-closed non-HTTPS/missing-secret rules', async () => {
    const matrix = [
      {
        family: 'store' as const,
        sourceId: 'domon-store',
        redirectUri: 'https://store.domon.test/auth/callback',
      },
      {
        family: 'dsh' as const,
        sourceId: 'domon-dsh',
        redirectUri: 'https://dsh.domon.test/auth/callback',
      },
      {
        family: 'gitcell' as const,
        sourceId: 'domon-git',
        redirectUri: 'https://git.domon.test/user/oauth2/domon-git/callback',
      },
      {
        family: 'comfyui' as const,
        sourceId: 'domon-comfy',
        redirectUri: 'https://comfyui.domon.test/auth/callback',
      },
    ];

    for (const entry of matrix) {
      const managed = await ensureManagedOAuthClient(workerEnv, entry.family, entry.sourceId);
      expect(managed.clientId).toBe(`${entry.family}_${entry.sourceId}`);
      expect(managed.callbacks).toContain(entry.redirectUri);

      const secret = await managedClientRegistrationSecret(workerEnv, entry.family, entry.sourceId);
      expect(secret.length).toBeGreaterThanOrEqual(32);

      await expect(
        ensureManagedOAuthClient(
          { ...workerEnv, BETTER_AUTH_SECRET: '' },
          entry.family,
          entry.sourceId,
        ),
      ).rejects.toThrow();

      await expect(
        ensureManagedOAuthClient(
          { ...workerEnv, PUBLIC_BASE_URL: 'http://auth.staging.domon.ai' },
          entry.family,
          entry.sourceId,
        ),
      ).rejects.toThrow();

      const callbackEnvKey = `${entry.family.toUpperCase()}_OAUTH_CALLBACKS` as const;
      await expect(
        ensureManagedOAuthClient(
          {
            ...workerEnv,
            [callbackEnvKey]: `http://${entry.family}.staging.domon.ai/auth/callback`,
          },
          entry.family,
          entry.sourceId,
        ),
      ).rejects.toThrow();

      await expect(
        ensureManagedOAuthClient(
          {
            ...workerEnv,
            [callbackEnvKey]: `https://*.staging.domon.ai/auth/callback`,
          },
          entry.family,
          entry.sourceId,
        ),
      ).rejects.toThrow();
    }
  });

  it('registers exact 6-repo staging topology families and dual dsh callbacks under staging-auth.aiapp.run', async () => {
    await workerEnv.DATABASE.prepare(
      "DELETE FROM app_oauth_clients WHERE client_id IN ('store_domon-store', 'dsh_domon-dsh', 'gitcell_domon-git', 'comfyui_domon-comfyui')",
    ).run();

    const stagingEnv: DomonAuthBindings = {
      ...workerEnv,
      PUBLIC_BASE_URL: 'https://staging-auth.aiapp.run',
      STORE_OAUTH_CLIENT_SOURCES: 'domon-store',
      STORE_OAUTH_CALLBACKS: 'https://staging-store.aiapp.run/auth/callback',
      DSH_OAUTH_CLIENT_SOURCES: 'domon-dsh',
      DSH_OAUTH_CALLBACKS:
        'https://staging-dsh.aiapp.run/auth/callback,https://staging-domon.aiapp.run/auth/callback',
      GITCELL_OAUTH_CLIENT_SOURCES: 'domon-git',
      GITCELL_OAUTH_CALLBACKS: 'https://staging-git.aiapp.run/user/oauth2/domon-git/callback',
      COMFYUI_OAUTH_CLIENT_SOURCES: 'domon-comfyui',
      COMFYUI_OAUTH_CALLBACKS: 'https://staging-comfyui.aiapp.run/auth/callback',
    };

    const store = await ensureManagedOAuthClient(stagingEnv, 'store', 'domon-store');
    expect(store.clientId).toBe('store_domon-store');
    expect(store.callbacks).toEqual(['https://staging-store.aiapp.run/auth/callback']);

    const dsh = await ensureManagedOAuthClient(stagingEnv, 'dsh', 'domon-dsh');
    expect(dsh.clientId).toBe('dsh_domon-dsh');
    expect(dsh.callbacks).toEqual([
      'https://staging-dsh.aiapp.run/auth/callback',
      'https://staging-domon.aiapp.run/auth/callback',
    ]);

    const gitcell = await ensureManagedOAuthClient(stagingEnv, 'gitcell', 'domon-git');
    expect(gitcell.clientId).toBe('gitcell_domon-git');
    expect(gitcell.callbacks).toEqual(['https://staging-git.aiapp.run/user/oauth2/domon-git/callback']);

    const comfyui = await ensureManagedOAuthClient(stagingEnv, 'comfyui', 'domon-comfyui');
    expect(comfyui.clientId).toBe('comfyui_domon-comfyui');
    expect(comfyui.callbacks).toEqual(['https://staging-comfyui.aiapp.run/auth/callback']);
  });

  it('enforces OAuth2/PKCE negative boundary matrix and duplicate Cookie fail-closed', async () => {
    await workerEnv.DATABASE.prepare(
      "DELETE FROM app_oauth_clients WHERE client_id = 'store_domon-store'",
    ).run();
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const clientSecret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');

    const email = `oauth-neg-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.77',
      },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'OAuth Neg' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const dupCookie = `${cookie}; ${cookie}`;
    for (const path of ['/api/auth/get-session', '/api/dsh/config-snapshot']) {
      const dupRes = await SELF.fetch(`https://domon.test${path}`, {
        headers: { Cookie: dupCookie },
      });
      expect([400, 401]).toContain(dupRes.status);
    }
    const dupSessionPost = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Cookie: dupCookie, Origin: 'https://domon.test' },
    });
    expect([400, 401]).toContain(dupSessionPost.status);

    const verifySession = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      clientId: 'store_domon-store',
      clientSecret,
      fetch: (input, init) => SELF.fetch(input, init),
    });
    const dupVerified = await verifySession({
      headers: { cookie: dupCookie },
    } as IncomingMessage);
    expect(dupVerified).toBeNull();

    const verifier = 'domon-neg-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz';
    const challenge = await pkceChallenge(verifier);
    const redirectUri = 'https://store.domon.test/auth/callback';

    const wrongRedirectAuthz = new URL('https://domon.test/api/auth/oauth2/authorize');
    wrongRedirectAuthz.searchParams.set('client_id', 'store_domon-store');
    wrongRedirectAuthz.searchParams.set('redirect_uri', 'https://evil.domon.test/auth/callback');
    wrongRedirectAuthz.searchParams.set('response_type', 'code');
    wrongRedirectAuthz.searchParams.set('scope', 'app:identity');
    wrongRedirectAuthz.searchParams.set('code_challenge', challenge);
    wrongRedirectAuthz.searchParams.set('code_challenge_method', 'S256');
    wrongRedirectAuthz.searchParams.set('state', 'neg-state-1');
    const wrongRedirectRes = await SELF.fetch(wrongRedirectAuthz.toString(), {
      headers: { Cookie: cookie },
      redirect: 'manual',
    });
    expect([400, 401]).toContain(wrongRedirectRes.status);

    const issueCode = async (state: string): Promise<string> => {
      const authorizeUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
      authorizeUrl.searchParams.set('client_id', 'store_domon-store');
      authorizeUrl.searchParams.set('redirect_uri', redirectUri);
      authorizeUrl.searchParams.set('response_type', 'code');
      authorizeUrl.searchParams.set('scope', 'app:identity');
      authorizeUrl.searchParams.set('code_challenge', challenge);
      authorizeUrl.searchParams.set('code_challenge_method', 'S256');
      authorizeUrl.searchParams.set('state', state);
      const authzRes = await SELF.fetch(authorizeUrl.toString(), {
        headers: { Cookie: cookie },
        redirect: 'manual',
      });
      expect(authzRes.status).toBe(302);
      const issued = new URL(authzRes.headers.get('Location')!).searchParams.get('code')!;
      expect(issued).toBeTruthy();
      return issued;
    };

    const code1 = await issueCode('neg-state-2');
    const wrongVerifierRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code1,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: 'wrong-verifier-0123456789abcdefghijklmnopqrstuvwxyz',
      }).toString(),
    });
    expect(wrongVerifierRes.status).toBe(400);

    const code2 = await issueCode('neg-state-3');
    const wrongRedirectTokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code2,
        redirect_uri: 'https://evil.domon.test/auth/callback',
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect([400, 401]).toContain(wrongRedirectTokenRes.status);

    const code3 = await issueCode('neg-state-4');
    const firstTokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code3,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(firstTokenRes.status).toBe(200);

    const replayTokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code3,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(replayTokenRes.status).toBe(400);

    const expiredContextRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: { Origin: 'https://domon.test', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        oauthQuery: new URLSearchParams({
          client_id: 'store_domon-store',
          redirect_uri: redirectUri,
          response_type: 'code',
          scope: 'app:identity',
          code_challenge: challenge,
          code_challenge_method: 'S256',
          state: 'expired-state',
          exp: String(Date.now() - 60_000),
        }).toString(),
      }),
    });
    expect(expiredContextRes.status).toBe(400);
  });

  it('rejects expired/revoked/forged/empty Authorization without Cookie fallback and secures introspect errors', async () => {
    await workerEnv.DATABASE.prepare(
      "DELETE FROM app_oauth_clients WHERE client_id = 'store_domon-store'",
    ).run();
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const clientSecret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');

    const email = `auth-nofallback-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'CF-Connecting-IP': '198.51.100.88',
      },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'No Fallback' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const verifySession = createAiappSessionVerifier({
      issuerOrigin: 'https://domon.test',
      clientId: 'store_domon-store',
      clientSecret,
      fetch: (input, init) => SELF.fetch(input, init),
    });

    for (const badAuth of ['Bearer forged-token', 'Bearer ', 'Basic dXNlcjpwYXNz']) {
      const sessRes = await SELF.fetch('https://domon.test/api/auth/session', {
        method: 'POST',
        headers: { Cookie: cookie, Authorization: badAuth, Origin: 'https://domon.test' },
      });
      expect(sessRes.status, `POST /api/auth/session with ${badAuth} must not fall back to Cookie`).toBe(401);

      const snapRes = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        headers: { Cookie: cookie, Authorization: badAuth },
      });
      expect(snapRes.status, `GET /api/dsh/config-snapshot with ${badAuth} must not fall back to Cookie`).toBe(401);

      const verified = await verifySession({
        headers: { cookie, authorization: badAuth },
      } as IncomingMessage);
      expect(verified, `verifySession with ${badAuth} must return null`).toBeNull();
    }

    const badIntrospect = await SELF.fetch('https://domon.test/api/auth/oauth2/introspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        token: 'forged',
        client_id: 'store_domon-store',
        client_secret: 'wrong-secret',
      }).toString(),
    });
    expect([400, 401]).toContain(badIntrospect.status);
    expect(badIntrospect.headers.get('cache-control')).toBe('no-store');
    expect(badIntrospect.headers.get('x-content-type-options')).toBe('nosniff');

    const tokenRes = await SELF.fetch('https://domon.test/api/auth/token', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://domon.test' },
    });
    expect(tokenRes.status).toBe(200);
    const { token } = (await tokenRes.json()) as { token: string };

    const [logoutRes] = await Promise.all([
      SELF.fetch('https://domon.test/api/auth/session', {
        method: 'DELETE',
        headers: { Cookie: cookie, Authorization: `Bearer ${token}`, Origin: 'https://domon.test' },
      }),
    ]);
    expect(logoutRes.status).toBe(200);

    const [afterSession, afterSnap, afterVerify] = await Promise.all([
      SELF.fetch('https://domon.test/api/auth/session', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://domon.test' },
      }),
      SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
        headers: { Authorization: `Bearer ${token}` },
      }),
      verifySession({ headers: { authorization: `Bearer ${token}` } } as IncomingMessage),
    ]);
    expect(afterSession.status).toBe(401);
    expect(afterSnap.status).toBe(401);
    expect(afterVerify).toBeNull();
  });

  it('enforces fail-closed token exchange/refresh/revoke/userinfo boundaries and no-store headers', async () => {
    await workerEnv.DATABASE.prepare(
      "DELETE FROM app_oauth_clients WHERE client_id = 'store_domon-store'",
    ).run();
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const clientSecret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');

    const email = `wave47-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.89',
      },
      body: JSON.stringify({ email, password: 'correct-horse-battery-staple', name: 'Wave 47' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const redirectUri = 'https://store.domon.test/auth/callback';
    const verifier = 'wave47_verifier_0123456789abcdefghijklmnopqrstuvwxyz';
    const challengeDigest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(verifier),
    );
    const challenge = btoa(String.fromCharCode(...new Uint8Array(challengeDigest)))
      .replaceAll('+', '-')
      .replaceAll('/', '_')
      .replace(/=+$/, '');

    const issueAuthCode = async (state: string): Promise<string> => {
      const authUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
      authUrl.searchParams.set('client_id', 'store_domon-store');
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'app:identity');
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', state);
      const res = await SELF.fetch(authUrl, { headers: { Cookie: cookie }, redirect: 'manual' });
      expect(res.status).toBe(302);
      const loc = new URL(res.headers.get('location') ?? '');
      const code = loc.searchParams.get('code');
      if (!code) throw new Error('missing authorization code');
      return code;
    };

    const code1 = await issueAuthCode('wave47-s1');
    const tokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code1,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.headers.get('cache-control')).toBe('no-store');
    expect(tokenRes.headers.get('pragma')).toBe('no-cache');
    expect(tokenRes.headers.get('referrer-policy')).toBe('no-referrer');
    expect(tokenRes.headers.get('x-content-type-options')).toBe('nosniff');
    const tokenBody = (await tokenRes.json()) as { access_token?: string };
    const accessToken = tokenBody.access_token ?? '';
    expect(accessToken.length).toBeGreaterThan(10);

    const refreshRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: 'nonexistent-refresh-token',
        client_id: 'store_domon-store',
        client_secret: clientSecret,
      }).toString(),
    });
    expect([400, 401]).toContain(refreshRes.status);
    expect(refreshRes.headers.get('cache-control')).toBe('no-store');

    const code2 = await issueAuthCode('wave47-s2');
    await workerEnv.DATABASE.prepare('UPDATE verifications SET expires_at = ?1')
      .bind(Date.now() - 60_000)
      .run();
    const expiredCodeRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code2,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(expiredCodeRes.status).toBe(400);
    expect(expiredCodeRes.headers.get('cache-control')).toBe('no-store');

    const introspectLive = await SELF.fetch('https://domon.test/api/auth/oauth2/introspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        token: accessToken,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
      }).toString(),
    });
    expect(introspectLive.status).toBe(200);
    expect(introspectLive.headers.get('cache-control')).toBe('no-store');
    const introspectPayload = (await introspectLive.json()) as {
      active?: boolean;
      name?: string;
      email?: string;
    };
    expect(introspectPayload.active).toBe(true);
    expect(typeof introspectPayload.name).toBe('string');
    expect((introspectPayload.name ?? '').length).toBeGreaterThan(0);
    expect(typeof introspectPayload.email).toBe('string');
    expect(introspectPayload.email).toContain('@');

    const userinfoInsufficientScope = await SELF.fetch('https://domon.test/api/auth/oauth2/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    expect([400, 403]).toContain(userinfoInsufficientScope.status);
    expect(userinfoInsufficientScope.headers.get('cache-control')).toBe('no-store');

    const revokeRes = await SELF.fetch('https://domon.test/api/auth/oauth2/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        token: accessToken,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
      }).toString(),
    });
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.headers.get('cache-control')).toBe('no-store');

    const userinfoRevoked = await SELF.fetch('https://domon.test/api/auth/oauth2/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    expect(userinfoRevoked.status).toBe(401);
    expect(userinfoRevoked.headers.get('cache-control')).toBe('no-store');

    const introspectRevoked = await SELF.fetch('https://domon.test/api/auth/oauth2/introspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        token: accessToken,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
      }).toString(),
    });
    expect(introspectRevoked.status).toBe(200);
    expect(introspectRevoked.headers.get('cache-control')).toBe('no-store');
    expect(await introspectRevoked.json()).toEqual({ active: false });
  });

  it('rejects wrong PKCE verifier, code replay, malformed Basic auth, oversized >64KiB bodies, and keeps revoke idempotent', async () => {
    await workerEnv.DATABASE.prepare(
      "DELETE FROM app_oauth_clients WHERE client_id = 'store_domon-store'",
    ).run();
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const clientSecret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');

    const email = `wave48-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.90',
      },
      body: JSON.stringify({ email, password: 'correct-horse-battery-staple', name: 'Wave 48' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const redirectUri = 'https://store.domon.test/auth/callback';
    const verifier = 'wave48_verifier_0123456789abcdefghijklmnopqrstuvwxyz';
    const challengeDigest = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(verifier),
    );
    const challenge = btoa(String.fromCharCode(...new Uint8Array(challengeDigest)))
      .replaceAll('+', '-')
      .replaceAll('/', '_')
      .replace(/=+$/, '');

    const issueCode = async (state: string): Promise<string> => {
      const authUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
      authUrl.searchParams.set('client_id', 'store_domon-store');
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('scope', 'app:identity');
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', state);
      const res = await SELF.fetch(authUrl, { headers: { Cookie: cookie }, redirect: 'manual' });
      expect(res.status).toBe(302);
      const loc = new URL(res.headers.get('location') ?? '');
      const code = loc.searchParams.get('code');
      if (!code) throw new Error('missing authorization code');
      return code;
    };

    const code1 = await issueCode('wave48-wrong-verifier');
    const wrongVerifierRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code1,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: 'wrong_verifier_0123456789abcdefghijklmnopqrstuvwxyz',
      }).toString(),
    });
    expect(wrongVerifierRes.status).toBe(400);
    expect(wrongVerifierRes.headers.get('cache-control')).toBe('no-store');

    const code2 = await issueCode('wave48-replay');
    const firstTokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code2,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(firstTokenRes.status).toBe(200);
    expect(firstTokenRes.headers.get('cache-control')).toBe('no-store');
    const accessToken = ((await firstTokenRes.json()) as { access_token?: string }).access_token ?? '';
    expect(accessToken.length).toBeGreaterThan(10);

    const replayRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code2,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(replayRes.status).toBe(400);
    expect(replayRes.headers.get('cache-control')).toBe('no-store');

    const code3 = await issueCode('wave48-revoke');
    const tokenForRevokeRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code3,
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenForRevokeRes.status).toBe(200);
    const revokeTargetToken =
      ((await tokenForRevokeRes.json()) as { access_token?: string }).access_token ?? '';
    expect(revokeTargetToken.length).toBeGreaterThan(10);

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const revokeRes = await SELF.fetch('https://domon.test/api/auth/oauth2/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          token: revokeTargetToken,
          client_id: 'store_domon-store',
          client_secret: clientSecret,
        }).toString(),
      });
      if (attempt === 0) {
        expect(revokeRes.status).toBe(200);
      } else {
        expect([200, 400]).toContain(revokeRes.status);
      }
      expect(revokeRes.headers.get('cache-control')).toBe('no-store');
    }

    const malformedBasicToken = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: 'Basic !!!not-valid-base64!!!',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: 'dummy-code',
        redirect_uri: redirectUri,
        client_id: 'store_domon-store',
        code_verifier: verifier,
      }).toString(),
    });
    expect([400, 401]).toContain(malformedBasicToken.status);
    expect(malformedBasicToken.headers.get('cache-control')).toBe('no-store');

    const malformedBasicRevoke = await SELF.fetch('https://domon.test/api/auth/oauth2/revoke', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: 'Basic !!!not-valid-base64!!!',
      },
      body: new URLSearchParams({ token: accessToken }).toString(),
    });
    expect([400, 401]).toContain(malformedBasicRevoke.status);
    expect(malformedBasicRevoke.headers.get('cache-control')).toBe('no-store');

    const oversizedBody = 'x'.repeat(65 * 1024);
    const oversizedTokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: oversizedBody,
    });
    expect(oversizedTokenRes.status).toBe(413);
    expect(oversizedTokenRes.headers.get('cache-control')).toBe('no-store');

    const oversizedSessionRes = await SELF.fetch('https://domon.test/api/auth/session', {
      method: 'POST',
      headers: { Origin: 'https://domon.test', 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: oversizedBody }),
    });
    expect(oversizedSessionRes.status).toBe(413);
    expect(oversizedSessionRes.headers.get('cache-control')).toBe('no-store');
  });

  it('preserves signed ui_locales across unauthenticated /oauth2/authorize redirect and /api/app-identity/context', async () => {
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');

    const verifier = 'ui-locales-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz';
    const challenge = await pkceChallenge(verifier);
    const state = 'ui-locales-state-1234';
    const redirectUri = 'https://store.domon.test/auth/callback';

    const authorizeUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
    authorizeUrl.searchParams.set('client_id', 'store_domon-store');
    authorizeUrl.searchParams.set('redirect_uri', redirectUri);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('scope', 'app:identity');
    authorizeUrl.searchParams.set('code_challenge', challenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    authorizeUrl.searchParams.set('state', state);
    authorizeUrl.searchParams.set('ui_locales', 'zh-CN');

    const authzRes = await SELF.fetch(authorizeUrl.toString(), {
      method: 'GET',
      redirect: 'manual',
    });
    expect(authzRes.status).toBe(302);
    const location = authzRes.headers.get('Location');
    expect(location).toBeTruthy();

    const loginUrl = new URL(location!, 'https://domon.test');
    expect(loginUrl.pathname).toBe('/auth/app-login');
    expect(loginUrl.searchParams.get('ui_locales')).toBe('zh-CN');
    expect(loginUrl.searchParams.get('sig')).toBeTruthy();
    expect(loginUrl.searchParams.get('exp')).toBeTruthy();

    const oauthQuery = loginUrl.search.slice(1);
    const contextRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ oauthQuery }),
    });
    expect(contextRes.status).toBe(200);
    const contextJson = (await contextRes.json()) as {
      appName: string;
      appOrigin: string;
      state: string;
      authorizePath: string;
    };
    expect(contextJson.appName).toBe('store');
    expect(contextJson.appOrigin).toBe('https://store.domon.test');
    expect(contextJson.state).toBe(state);
    expect(contextJson.authorizePath.startsWith('/api/auth/oauth2/authorize?')).toBe(true);

    const tamperedParams = new URLSearchParams(oauthQuery);
    tamperedParams.set('ui_locales', 'en');
    const tamperedRes = await SELF.fetch('https://domon.test/api/app-identity/context', {
      method: 'POST',
      headers: {
        Origin: 'https://domon.test',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ oauthQuery: tamperedParams.toString() }),
    });
    expect(tamperedRes.status).toBe(400);
    const tamperedJson = (await tamperedRes.json()) as { error: string };
    expect(tamperedJson.error).toBe('INVALID_OR_EXPIRED_LOGIN');
  });

  it('appOAuthAuthResponse bounds >64KiB introspect bodies, cancels stream, and returns 502 no-store', async () => {
    let cancelled = false;
    const chunk = new Uint8Array(32 * 1024).fill(0x61);
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent < 4) {
          sent += 1;
          controller.enqueue(chunk);
        } else {
          controller.close();
        }
      },
      cancel() {
        cancelled = true;
      },
    });
    const res = await appOAuthAuthResponse(
      new Request('https://domon.test/api/auth/oauth2/introspect', { method: 'POST' }),
      async () => new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } }),
      workerEnv.DATABASE,
    );
    expect(res.status).toBe(502);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(cancelled).toBe(true);
    expect(await res.json()).toEqual({ error: 'invalid_introspection_response' });
  });
});
