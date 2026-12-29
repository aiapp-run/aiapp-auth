import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createMemoryHistory, createRouter } from 'vue-router';
import type { AppLoginContext } from '../src/lib/app-authorization.ts';
import { AUTH_MESSAGES, authLocale, setAuthLocale, t } from '../src/lib/i18n.ts';
import { parseRecoveryArrival, requestPasswordReset, submitPasswordReset } from '../src/lib/recovery.ts';
import {
  buildRecoveryResetRedirectUrl,
  buildRecoveryRouteWithContext,
  clearRecoveryAppContext,
  MAX_RECOVERY_APP_CONTEXT_TTL_MS,
  RECOVERY_APP_CONTEXT_STORAGE_KEY,
  resolveRecoveryAppContext,
  saveRecoveryAppContext,
  validateAppLoginReturnPath,
  type RecoveryAppContextStorage,
} from '../src/lib/recovery-context.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const AUTH_ORIGIN = 'https://auth.example.test';
const STORE_ORIGIN = 'https://store.example.test';
const CODE_CHALLENGE = 'A'.repeat(43);

function createMemoryStorage(): RecoveryAppContextStorage & { readonly map: Map<string, string> } {
  const map = new Map<string, string>();
  return {
    map,
    getItem(key: string): string | null {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string): void {
      map.set(key, value);
    },
    removeItem(key: string): void {
      map.delete(key);
    },
  };
}

function makeSignedOAuthQuery(overrides: Record<string, string> = {}): string {
  const params = new URLSearchParams({
    client_id: 'store_rel1',
    redirect_uri: `${STORE_ORIGIN}/auth/callback`,
    response_type: 'code',
    scope: 'app:identity',
    code_challenge: CODE_CHALLENGE,
    code_challenge_method: 'S256',
    state: 'state_abc123',
    exp: '1900000600',
    sig: 'abc+def/ghi1234567890==',
    ...overrides,
  });
  return params.toString();
}

function makeAppLoginContext(query: string, overrides: Partial<AppLoginContext> = {}): AppLoginContext {
  return {
    appName: 'store',
    appOrigin: STORE_ORIGIN,
    releaseId: 'rel1',
    state: 'state_abc123',
    authorizePath: `/api/auth/oauth2/authorize?${query}`,
    expiresAt: 1_900_000_000_000 + 60_000,
    ...overrides,
  };
}

describe('recovery app-authorization context preservation', () => {
  it('preserves validated app-login context across Forgot Password, Cancel/Back to sign in, and Vue Router navigation', async () => {
    const storage = createMemoryStorage();
    const now = 1_900_000_000_000;
    const oauthQuery = makeSignedOAuthQuery({ exp: String(Math.floor((now + 60_000) / 1000)) });
    const ctx = makeAppLoginContext(oauthQuery, { expiresAt: now + 60_000 });

    const flowId = saveRecoveryAppContext({ context: ctx, oauthQuery, now, storage });
    assert.ok(flowId !== null, 'expected a valid opaque flow ID');

    const recoveryTo = buildRecoveryRouteWithContext(flowId, 'zh-CN');
    assert.equal(recoveryTo, `/recovery?ctx=${flowId}&lang=zh-CN`);

    const resolved = resolveRecoveryAppContext({
      search: `?ctx=${flowId}&lang=zh-CN`,
      now: now + 10_000,
      storage,
    });
    assert.equal(resolved.status, 'active');
    assert.equal(resolved.id, flowId);
    assert.equal(resolved.appName, 'store');
    assert.equal(resolved.appOrigin, STORE_ORIGIN);
    assert.equal(resolved.appHost, 'store.example.test');
    assert.equal(resolved.returnPath, `/auth/app-login?${oauthQuery}`);
    assert.equal(resolved.routerPath, `/app-login?${oauthQuery}`);

    // Verify Vue Router navigation back to /app-login preserves signed query parameters intact
    const router = createRouter({
      history: createMemoryHistory('/auth/'),
      routes: [
        { path: '/app-login', component: {} },
        { path: '/recovery', component: {} },
      ],
    });
    await router.push(recoveryTo);
    await router.push(resolved.routerPath);
    const restoredQuery = router.currentRoute.value.fullPath.split('?')[1] ?? '';
    const originalParams = new URLSearchParams(oauthQuery);
    const restoredParams = new URLSearchParams(restoredQuery);
    assert.equal(router.currentRoute.value.path, '/app-login');
    for (const [k, v] of originalParams.entries()) {
      assert.equal(restoredParams.get(k), v, `query parameter ${k} must survive router navigation intact`);
    }
    assert.equal(restoredParams.has('lang'), false, 'signed /app-login query must not be mutated with lang=');
  });

  it('preserves recovery context across en <-> zh-CN language switching without mutating signed OAuth return path', () => {
    const previousLocale = authLocale.value;
    const storage = createMemoryStorage();
    const now = 1_900_000_000_000;
    const oauthQuery = makeSignedOAuthQuery({ exp: String(Math.floor((now + 120_000) / 1000)) });
    const ctx = makeAppLoginContext(oauthQuery, { expiresAt: now + 120_000 });

    try {
      setAuthLocale('zh-CN');
      const flowId = saveRecoveryAppContext({ context: ctx, oauthQuery, now, storage });
      assert.ok(flowId !== null);

      const zhRoute = buildRecoveryRouteWithContext(flowId, authLocale.value);
      assert.equal(zhRoute, `/recovery?ctx=${flowId}&lang=zh-CN`);

      const resolvedZh = resolveRecoveryAppContext({
        search: `?ctx=${flowId}&lang=zh-CN`,
        now: now + 5_000,
        storage,
      });
      assert.equal(resolvedZh.status, 'active');
      assert.equal(t('appAuth.continueToApp', { app: resolvedZh.appHost }), '继续前往 store.example.test');
      assert.equal(t('recovery.backToAppSignIn', { app: resolvedZh.appHost }), '返回 store.example.test 登录');

      // Switch to English on RecoveryView
      setAuthLocale('en');
      const resolvedEn = resolveRecoveryAppContext({
        search: `?ctx=${flowId}&lang=zh-CN`,
        now: now + 10_000,
        storage,
      });
      assert.equal(resolvedEn.status, 'active');
      assert.equal(resolvedEn.routerPath, `/app-login?${oauthQuery}`);
      assert.equal(t('appAuth.continueToApp', { app: resolvedEn.appHost }), 'Continue to store.example.test');
      assert.equal(t('recovery.backToAppSignIn', { app: resolvedEn.appHost }), 'Back to store.example.test sign in');
      assert.equal(t('recovery.continueToAppSignIn', { app: resolvedEn.appHost }), 'Continue sign in to store.example.test');
    } finally {
      setAuthLocale(previousLocale);
    }
  });

  it('carries ctx through password reset request and completed recovery, transitioning safely if expired', async () => {
    const storage = createMemoryStorage();
    const now = 1_900_000_000_000;
    const oauthQuery = makeSignedOAuthQuery({ exp: String(Math.floor((now + 120_000) / 1000)) });
    const ctx = makeAppLoginContext(oauthQuery, { expiresAt: now + 120_000 });
    const flowId = saveRecoveryAppContext({ context: ctx, oauthQuery, now, storage });
    assert.ok(flowId !== null);

    const redirectTo = buildRecoveryResetRedirectUrl(AUTH_ORIGIN, flowId);
    assert.equal(redirectTo, `${AUTH_ORIGIN}/auth/recovery?mode=reset&ctx=${flowId}`);

    let capturedBody = '';
    const reqRes = await requestPasswordReset('alice@example.com', redirectTo, async (_url, init) => {
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify({ status: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    });
    assert.deepEqual(reqRes, { ok: true });
    assert.deepEqual(JSON.parse(capturedBody), {
      email: 'alice@example.com',
      redirectTo,
    });

    // Arrival from reset email link preserves both token and ctx
    const emailSearch = `?mode=reset&ctx=${flowId}&token=reset_tok_123`;
    const arrival = parseRecoveryArrival(emailSearch);
    assert.deepEqual(arrival, {
      mode: 'reset',
      resetToken: 'reset_tok_123',
      invalidToken: false,
      invalidVerification: false,
    });

    // URL cleanup deletes token/error while keeping mode=reset&ctx=<flowId>
    const cleaned = new URL(`${AUTH_ORIGIN}/auth/recovery${emailSearch}`);
    cleaned.searchParams.delete('token');
    cleaned.searchParams.delete('error');
    assert.equal(cleaned.search, `?mode=reset&ctx=${flowId}`);

    const resetRes = await submitPasswordReset('reset_tok_123', 'NewPassword123!', async () =>
      new Response(JSON.stringify({ status: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    assert.deepEqual(resetRes, { ok: true });

    // Completed within TTL -> returns directly to originating /app-login
    const activeAfterReset = resolveRecoveryAppContext({
      search: cleaned.search,
      now: now + 30_000,
      storage,
    });
    assert.equal(activeAfterReset.status, 'active');
    assert.equal(activeAfterReset.routerPath, `/app-login?${oauthQuery}`);

    // Completed after OAuth exp elapsed (but within 30-min recovery window) -> safe expired state with appOrigin
    const expiredAfterReset = resolveRecoveryAppContext({
      search: cleaned.search,
      now: now + 180_000,
      storage,
    });
    assert.deepEqual(expiredAfterReset, {
      status: 'expired',
      appName: 'store',
      appOrigin: STORE_ORIGIN,
      appHost: 'store.example.test',
    });
  });

  it('handles expired, missing-tab, stale-flow, and standalone contexts cleanly and bounds TTL', () => {
    const storage = createMemoryStorage();
    const now = 1_900_000_000_000;
    const oauthQuery = makeSignedOAuthQuery({ exp: String(Math.floor((now + 60_000) / 1000)) });

    // Already-expired context cannot be saved
    assert.equal(
      saveRecoveryAppContext({
        context: makeAppLoginContext(oauthQuery, { expiresAt: now - 1 }),
        oauthQuery,
        now,
        storage,
      }),
      null,
    );

    // Excessively long expiresAt is clamped to MAX_RECOVERY_APP_CONTEXT_TTL_MS
    const longQuery = makeSignedOAuthQuery({ exp: String(Math.floor((now + 24 * 60 * 60 * 1000) / 1000)) });
    const clampedId = saveRecoveryAppContext({
      context: makeAppLoginContext(longQuery, { expiresAt: now + 24 * 60 * 60 * 1000 }),
      oauthQuery: longQuery,
      now,
      storage,
    });
    assert.ok(clampedId !== null);
    const resolvedClamped = resolveRecoveryAppContext({ search: `?ctx=${clampedId}`, now: now + 1000, storage });
    assert.equal(resolvedClamped.status, 'active');
    assert.equal(resolvedClamped.expiresAt, now + MAX_RECOVERY_APP_CONTEXT_TTL_MS);

    // Standalone recovery without ctx ignores stored app context
    assert.deepEqual(resolveRecoveryAppContext({ search: '', now: now + 1000, storage }), { status: 'none' });
    assert.deepEqual(resolveRecoveryAppContext({ search: '?lang=zh-CN', now: now + 1000, storage }), { status: 'none' });

    // Stale/different ctx ID returns generic expired state
    assert.deepEqual(
      resolveRecoveryAppContext({ search: '?ctx=different_flow_id_1234', now: now + 1000, storage }),
      { status: 'expired', appName: null, appOrigin: null, appHost: null },
    );

    // Past the 30-min hard TTL purges storage and drops appOrigin
    assert.deepEqual(
      resolveRecoveryAppContext({
        search: `?ctx=${clampedId}`,
        now: now + MAX_RECOVERY_APP_CONTEXT_TTL_MS + 1,
        storage,
      }),
      { status: 'expired', appName: null, appOrigin: null, appHost: null },
    );
    assert.equal(storage.getItem(RECOVERY_APP_CONTEXT_STORAGE_KEY), null);

    // Missing storage (e.g., reset link opened in a new tab) degrades safely to generic expired state
    assert.deepEqual(
      resolveRecoveryAppContext({ search: `?ctx=${clampedId}`, now: now + 1000, storage }),
      { status: 'expired', appName: null, appOrigin: null, appHost: null },
    );

    clearRecoveryAppContext(storage);
  });

  it('rejects cross-origin, open-redirect, malformed, tampered, and prototype-polluted contexts fail-closed', () => {
    const storage = createMemoryStorage();
    const now = 1_900_000_000_000;
    const validQuery = makeSignedOAuthQuery({ exp: String(Math.floor((now + 60_000) / 1000)) });

    // Direct returnPath validator rejections
    const invalidPaths: unknown[] = [
      null,
      '',
      'https://evil.example/auth/app-login?' + validQuery,
      '//evil.example/auth/app-login?' + validQuery,
      '/\\evil.example/auth/app-login?' + validQuery,
      '/auth/login?redirect=/apps',
      '/auth/apps?' + validQuery,
      '/auth/app-login/../apps?' + validQuery,
      '/auth/app-login%2f..%2fapps?' + validQuery,
      '/auth/app-login?' + validQuery + '#frag',
      '/auth/app-login?' + makeSignedOAuthQuery({ scope: 'admin:all' }),
      '/auth/app-login?' + makeSignedOAuthQuery({ response_type: 'token' }),
      '/auth/app-login?' + makeSignedOAuthQuery({ code_challenge_method: 'plain' }),
      '/auth/app-login?' + makeSignedOAuthQuery({ code_challenge: 'too_short' }),
      '/auth/app-login?' + makeSignedOAuthQuery({ client_id: 'evil_rel1' }),
      '/auth/app-login?' + makeSignedOAuthQuery({ redirect_uri: 'javascript:alert(1)' }),
      '/auth/app-login?' + makeSignedOAuthQuery({ redirect_uri: 'https://user:pass@store.example.test/cb' }),
      '/auth/app-login?' + validQuery + '&client_id=store_other',
      '/auth/app-login?' + validQuery + '\u202e',
      '/auth/app-login?' + validQuery + '&pad=' + 'x'.repeat(2100),
    ];
    for (const candidate of invalidPaths) {
      assert.equal(validateAppLoginReturnPath(candidate), null, `expected invalid returnPath: ${String(candidate)}`);
    }

    // Untrusted URL query redirect injection must fail closed as invalid
    const untrustedQueries = [
      '?return_to=https://evil.example',
      '?redirect=//evil.example',
      '?redirect_to=/auth/apps',
      '?next=javascript:alert(1)',
      '?continue=https://evil.example',
      '?callback=https://evil.example',
      '?target=/evil',
      '?ctx=short',
      '?ctx=../../../evil_path',
      '?ctx=valid_id_123456&ctx=valid_id_654321',
    ];
    for (const search of untrustedQueries) {
      assert.deepEqual(
        resolveRecoveryAppContext({ search, now, storage }),
        { status: 'invalid' },
        `expected invalid for query ${search}`,
      );
    }

    // Tampered sessionStorage payloads must be rejected AND purged immediately
    const flowId = 'valid_flow_id_12345678';
    const tamperedEntries = [
      '{not-json',
      '{"__proto__":{"polluted":true}}',
      'x'.repeat(9000),
      JSON.stringify({
        id: flowId,
        returnPath: 'https://evil.example/phish',
        appName: 'store',
        appOrigin: 'https://evil.example',
        expiresAt: now + 60_000,
        storedAt: now,
      }),
      JSON.stringify({
        id: flowId,
        returnPath: `/auth/app-login?${validQuery}`,
        appName: 'store',
        appOrigin: 'https://evil.example', // mismatched against redirect_uri origin
        expiresAt: now + 60_000,
        storedAt: now,
      }),
      JSON.stringify({
        id: flowId,
        returnPath: `/auth/app-login?${validQuery}`,
        appName: 'dsh', // mismatched against store_rel1 client_id
        appOrigin: STORE_ORIGIN,
        expiresAt: now + 60_000,
        storedAt: now,
      }),
      JSON.stringify({
        id: flowId,
        returnPath: `/auth/app-login?${validQuery}`,
        appName: 'store',
        appOrigin: STORE_ORIGIN,
        expiresAt: now + MAX_RECOVERY_APP_CONTEXT_TTL_MS + 60_000, // exceeds max TTL
        storedAt: now,
      }),
      JSON.stringify({
        id: flowId,
        returnPath: `/auth/app-login?${validQuery}`,
        appName: 'store',
        appOrigin: STORE_ORIGIN,
        expiresAt: now + 600_000,
        storedAt: now + 300_000, // future-dated tampering
      }),
    ];

    for (const raw of tamperedEntries) {
      storage.setItem(RECOVERY_APP_CONTEXT_STORAGE_KEY, raw);
      assert.deepEqual(
        resolveRecoveryAppContext({ search: `?ctx=${flowId}`, now, storage }),
        { status: 'invalid' },
        `expected invalid for tampered storage: ${raw.slice(0, 80)}`,
      );
      assert.equal(storage.getItem(RECOVERY_APP_CONTEXT_STORAGE_KEY), null, 'tampered storage must be purged');
    }

    assert.equal(buildRecoveryResetRedirectUrl('javascript:alert(1)', flowId), '/auth/recovery?mode=reset');
    assert.equal(buildRecoveryRouteWithContext('../../../evil', 'en'), '/recovery');
  });

  it('wires recovery context preservation across AppAuthorizationView and RecoveryView with localized strings', () => {
    const appAuthSrc = readFileSync(resolve(HERE, '../src/components/AppAuthorizationView.vue'), 'utf8');
    const recoverySrc = readFileSync(resolve(HERE, '../src/components/RecoveryView.vue'), 'utf8');

    assert.ok(appAuthSrc.includes('saveRecoveryAppContext'));
    assert.ok(appAuthSrc.includes('clearRecoveryAppContext'));
    assert.ok(appAuthSrc.includes('buildRecoveryRouteWithContext'));
    assert.ok(appAuthSrc.includes(':recovery-to="recoveryTarget"'));

    assert.ok(recoverySrc.includes('resolveRecoveryAppContext'));
    assert.ok(recoverySrc.includes('buildRecoveryResetRedirectUrl'));
    assert.ok(recoverySrc.includes('handleAppReturnClick'));
    assert.ok(recoverySrc.includes('data-testid="recovery-app-context"'));
    assert.ok(recoverySrc.includes('data-testid="recovery-app-expired"'));
    assert.ok(recoverySrc.includes('data-testid="recovery-app-invalid"'));
    assert.ok(recoverySrc.includes('data-testid="recovery-return-app-login"'));
    assert.ok(recoverySrc.includes('data-testid="recovery-return-app-origin"'));
    assert.equal(recoverySrc.includes('to="/login"'), false, 'all /login links should use localizedBrandLegalUrl');

    // Verify both locales contain all recovery context messages
    for (const key of [
      'recovery.continueToAppSignIn',
      'recovery.backToAppSignIn',
      'recovery.returnToApp',
      'recovery.appContextExpired',
      'recovery.appContextExpiredGeneric',
      'recovery.appContextInvalid',
    ] as const) {
      assert.ok(AUTH_MESSAGES.en[key].length > 0);
      assert.ok(AUTH_MESSAGES['zh-CN'][key].length > 0);
    }
  });
});
