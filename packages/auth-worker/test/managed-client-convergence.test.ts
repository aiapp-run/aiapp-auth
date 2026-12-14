import { env, SELF } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { symmetricDecrypt } from 'better-auth/crypto';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import {
  assertManagedAppOAuthRequest,
  ensureManagedOAuthClient,
  managedClientRegistrationSecret,
  type DomonAuthBindings,
} from '../src/index';
import { parseBoundedJson } from '../src/lib/request-guards';

const workerEnv: DomonAuthBindings = env;
const STORE_CLIENT_ID = 'store_domon-store';

const WRITE_STATEMENT_RE = /\b(insert|update|delete|replace)\b/i;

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

async function deleteClientRow(clientId: string): Promise<void> {
  await workerEnv.DATABASE.prepare('DELETE FROM app_oauth_clients WHERE client_id=?')
    .bind(clientId)
    .run();
}

async function countClientRows(clientId: string): Promise<number> {
  const row = await workerEnv.DATABASE.prepare(
    'SELECT COUNT(*) AS n FROM app_oauth_clients WHERE client_id=?',
  )
    .bind(clientId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

function recordingDatabaseEnv(base: DomonAuthBindings): {
  bindings: DomonAuthBindings;
  writeStatements: string[];
} {
  const writeStatements: string[] = [];
  const database = new Proxy(base.DATABASE, {
    get(target, prop): unknown {
      if (prop === 'prepare') {
        return (query: string): D1PreparedStatement => {
          writeStatements.push(query);
          return target.prepare(query);
        };
      }
      if (prop === 'batch') return target.batch.bind(target);
      if (prop === 'exec') return target.exec.bind(target);
      if (prop === 'withSession') return target.withSession.bind(target);
      if (prop === 'dump') return target.dump.bind(target);
      return undefined;
    },
  });
  return { bindings: { ...base, DATABASE: database }, writeStatements };
}

function writeCount(statements: string[]): number {
  return statements.filter((s) => WRITE_STATEMENT_RE.test(s)).length;
}

const INVALID_CLIENT_DENY = {
  error: 'invalid_client',
  error_description: 'Managed application authorization unavailable',
};

async function denyBodyOf(promise: Promise<void>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return (error as { body?: unknown }).body ?? null;
  }
  return null;
}

async function runAuthorizePrecheck(clientId: string, redirectUri: string): Promise<void> {
  const challenge = await pkceChallenge('domon-convergence-verifier-0123456789abcdefghij');
  const query = {
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge_method: 'S256',
    code_challenge: challenge,
    state: 'convergence-state',
  };
  await assertManagedAppOAuthRequest(workerEnv, { path: '/oauth2/authorize', query });
}

describe('domon-auth-worker managed client lazy convergence', () => {
  it('authorize precheck lazily converges a missing managed client row from env config', async () => {
    await deleteClientRow(STORE_CLIENT_ID);
    const expectedCallbacks = (workerEnv.STORE_OAUTH_CALLBACKS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    await expect(runAuthorizePrecheck(STORE_CLIENT_ID, expectedCallbacks[0] ?? '')).resolves.toBeUndefined();

    expect(await countClientRows(STORE_CLIENT_ID)).toBe(1);

    const row = await workerEnv.DATABASE.prepare(
      'SELECT * FROM app_oauth_clients WHERE client_id=?',
    )
      .bind(STORE_CLIENT_ID)
      .first<Record<string, unknown>>();
    expect(row).not.toBeNull();
    expect(row?.['disabled']).toBe(0);
    expect(row?.['user_id']).toBeNull();
    expect(row?.['redirect_uris']).toBe(JSON.stringify(expectedCallbacks));
    expect(row?.['scopes']).toBe(JSON.stringify(['app:identity']));
    expect(row?.['grant_types']).toBe(JSON.stringify(['authorization_code']));
    expect(row?.['response_types']).toBe(JSON.stringify(['code']));
    expect(row?.['token_endpoint_auth_method']).toBe('client_secret_post');
    expect(row?.['require_pkce']).toBe(1);
    expect(row?.['skip_consent']).toBe(0);
    expect(row?.['public']).toBe(0);
    const metadata = parseBoundedJson(String(row?.['metadata'] ?? ''), 16_384);
    if (!metadata.ok) throw new Error('converged row metadata is not bounded-parseable JSON');
    const metaRecord = metadata.value as Record<string, unknown>;
    expect(metaRecord['protocol']).toBe('domon-oauth-client/v1');
    expect(metaRecord['officialService']).toBe('store');
    expect(metaRecord['sourceId']).toBe('domon-store');

    const secret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');
    const stored = await symmetricDecrypt({
      key: workerEnv.BETTER_AUTH_SECRET,
      data: String(row?.['client_secret'] ?? ''),
    });
    expect(stored).toBe(secret);
  });

  it('a converged row completes a real browser-less authorize and token exchange', async () => {
    await deleteClientRow(STORE_CLIENT_ID);
    const expectedCallbacks = (workerEnv.STORE_OAUTH_CALLBACKS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const redirectUri = expectedCallbacks[0] ?? '';

    await runAuthorizePrecheck(STORE_CLIENT_ID, redirectUri);

    const email = `converge-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'Converge User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const verifier = 'domon-convergence-verifier-0123456789abcdefghij';
    const challenge = await pkceChallenge(verifier);
    const authorizeUrl = new URL('https://domon.test/api/auth/oauth2/authorize');
    authorizeUrl.searchParams.set('client_id', STORE_CLIENT_ID);
    authorizeUrl.searchParams.set('redirect_uri', redirectUri);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('scope', 'app:identity');
    authorizeUrl.searchParams.set('code_challenge', challenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    authorizeUrl.searchParams.set('state', 'convergence-e2e-state');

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
    const code = callbackUrl.searchParams.get('code');
    expect(code).toBeTruthy();

    const clientSecret = await managedClientRegistrationSecret(workerEnv, 'store', 'domon-store');
    const tokenRes = await SELF.fetch('https://domon.test/api/auth/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code!,
        redirect_uri: redirectUri,
        client_id: STORE_CLIENT_ID,
        client_secret: clientSecret,
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as { access_token: string };
    expect(tokenJson.access_token).toBeTruthy();
  });

  it('concurrent first prechecks converge exactly once with every request admitted', async () => {
    await deleteClientRow(STORE_CLIENT_ID);
    const expectedCallbacks = (workerEnv.STORE_OAUTH_CALLBACKS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const challenge = await pkceChallenge('domon-convergence-verifier-0123456789abcdefghij');
    const redirectTargets = [
      expectedCallbacks[0] ?? '',
      expectedCallbacks[1] ?? '',
      expectedCallbacks[0] ?? '',
      expectedCallbacks[1] ?? '',
      expectedCallbacks[0] ?? '',
    ];
    const requests = redirectTargets.map((redirectUri) => ({
      path: '/oauth2/authorize',
      query: {
        client_id: STORE_CLIENT_ID,
        redirect_uri: redirectUri,
        code_challenge_method: 'S256',
        code_challenge: challenge,
        state: 'concurrent-state',
      },
    }));

    const settled = await Promise.allSettled(
      requests.map((req) => assertManagedAppOAuthRequest(workerEnv, req)),
    );
    expect(settled.map((s) => s.status)).toEqual(requests.map(() => 'fulfilled'));
    expect(await countClientRows(STORE_CLIENT_ID)).toBe(1);

    await expect(
      assertManagedAppOAuthRequest(workerEnv, {
        path: '/oauth2/token',
        body: {
          grant_type: 'authorization_code',
          client_id: STORE_CLIENT_ID,
          redirect_uri: expectedCallbacks[0] ?? '',
        },
      }),
    ).resolves.toBeUndefined();
    expect(await countClientRows(STORE_CLIENT_ID)).toBe(1);
  });

  it('an existing correct row passes the precheck with zero write statements', async () => {
    await deleteClientRow(STORE_CLIENT_ID);
    await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
    const expectedCallbacks = (workerEnv.STORE_OAUTH_CALLBACKS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const { bindings, writeStatements } = recordingDatabaseEnv(workerEnv);
    await expect(
      assertManagedAppOAuthRequest(bindings, {
        path: '/oauth2/authorize',
        query: {
          client_id: STORE_CLIENT_ID,
          redirect_uri: expectedCallbacks[0] ?? '',
          code_challenge_method: 'S256',
          code_challenge: 'a'.repeat(43),
          state: 'pin-state',
        },
      }),
    ).resolves.toBeUndefined();
    expect(writeStatements.length).toBeGreaterThan(0);
    expect(writeCount(writeStatements)).toBe(0);
  });

  it('existing but mismatched rows keep rejecting without repair or writes', async () => {
    const tampers: { label: string; column: string; value: string | number | null }[] = [
      { label: 'redirect_uris', column: 'redirect_uris', value: '["https://evil.example/callback"]' },
      {
        label: 'metadata',
        column: 'metadata',
        value: '{"protocol":"domon-oauth-client/v1","officialService":"gitcell","sourceId":"domon-store"}',
      },
      { label: 'disabled', column: 'disabled', value: 1 },
      { label: 'scopes', column: 'scopes', value: '["openid"]' },
      { label: 'require_pkce', column: 'require_pkce', value: 0 },
      { label: 'client_secret', column: 'client_secret', value: null },
    ];
    const expectedCallbacks = (workerEnv.STORE_OAUTH_CALLBACKS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    for (const tamper of tampers) {
      await deleteClientRow(STORE_CLIENT_ID);
      await ensureManagedOAuthClient(workerEnv, 'store', 'domon-store');
      await workerEnv.DATABASE.prepare(
        `UPDATE app_oauth_clients SET ${tamper.column}=? WHERE client_id=?`,
      )
        .bind(tamper.value, STORE_CLIENT_ID)
        .run();

      const { bindings, writeStatements } = recordingDatabaseEnv(workerEnv);
      expect(
        await denyBodyOf(
          assertManagedAppOAuthRequest(bindings, {
            path: '/oauth2/authorize',
            query: {
              client_id: STORE_CLIENT_ID,
              redirect_uri: expectedCallbacks[0] ?? '',
              code_challenge_method: 'S256',
              code_challenge: 'a'.repeat(43),
              state: `tampered-${tamper.label}`,
            },
          }),
        ),
      ).toEqual(INVALID_CLIENT_DENY);
      expect(writeCount(writeStatements)).toBe(0);

      const after = await workerEnv.DATABASE.prepare(
        `SELECT ${tamper.column} AS v FROM app_oauth_clients WHERE client_id=?`,
      )
        .bind(STORE_CLIENT_ID)
        .first<{ v: string | number | null }>();
      expect(after?.v, `tampered ${tamper.label} must not be repaired`).toBe(tamper.value);
    }
  });

  it('unregistered sources and unknown prefixes stay denied with no row created', async () => {
    await deleteClientRow('gitcell_unlisted');
    await deleteClientRow(STORE_CLIENT_ID);
    const challenge = await pkceChallenge('domon-convergence-verifier-0123456789abcdefghij');

    expect(
      await denyBodyOf(
        assertManagedAppOAuthRequest(workerEnv, {
          path: '/oauth2/authorize',
          query: {
            client_id: 'gitcell_unlisted',
            redirect_uri: 'https://git.domon.test/user/oauth2/domon-git/callback',
            code_challenge_method: 'S256',
            code_challenge: challenge,
            state: 'unlisted',
          },
        }),
      ),
    ).toEqual(INVALID_CLIENT_DENY);
    expect(await countClientRows('gitcell_unlisted')).toBe(0);

    expect(
      await denyBodyOf(
        assertManagedAppOAuthRequest(workerEnv, {
          path: '/oauth2/authorize',
          query: {
            client_id: 'acme_domon-store',
            redirect_uri: 'https://store.domon.test/auth/callback',
            code_challenge_method: 'S256',
            code_challenge: challenge,
            state: 'unknown-prefix',
          },
        }),
      ),
    ).toEqual(INVALID_CLIENT_DENY);
    expect(await countClientRows('acme_domon-store')).toBe(0);
    expect(await countClientRows(STORE_CLIENT_ID)).toBe(0);
  });

  it('SSO disabled and missing BETTER_AUTH_SECRET deny before any write', async () => {
    await deleteClientRow(STORE_CLIENT_ID);
    const expectedCallbacks = (workerEnv.STORE_OAUTH_CALLBACKS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const baseQuery = {
      client_id: STORE_CLIENT_ID,
      redirect_uri: expectedCallbacks[0] ?? '',
      code_challenge_method: 'S256',
      code_challenge: 'a'.repeat(43),
      state: 'closed-door',
    };

    const ssoOffEnv: DomonAuthBindings = { ...workerEnv, APP_SSO_ENABLED: '0' };
    expect(
      await denyBodyOf(
        assertManagedAppOAuthRequest(ssoOffEnv, { path: '/oauth2/authorize', query: baseQuery }),
      ),
    ).toEqual(INVALID_CLIENT_DENY);
    expect(await countClientRows(STORE_CLIENT_ID)).toBe(0);

    const noSecretEnv: DomonAuthBindings = { ...workerEnv, BETTER_AUTH_SECRET: '' };
    const { bindings, writeStatements } = recordingDatabaseEnv(noSecretEnv);
    expect(
      await denyBodyOf(
        assertManagedAppOAuthRequest(bindings, { path: '/oauth2/authorize', query: baseQuery }),
      ),
    ).toEqual(INVALID_CLIENT_DENY);
    expect(writeCount(writeStatements)).toBe(0);
    expect(await countClientRows(STORE_CLIENT_ID)).toBe(0);
  });
});
