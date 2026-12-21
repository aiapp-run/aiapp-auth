import { createExecutionContext, env, SELF } from 'cloudflare:test';
import { symmetricEncrypt } from 'better-auth/crypto';
import { describe, expect, it } from 'vitest';
import { getDb } from '../src/db/client';
import { appOauthAccessTokens, appOauthClients, users } from '../src/db/schema';
import { parseBasicAuthHeader } from '../src/routes/product-auth';
import {
  createDomonAuthApp,
  managedClientRegistrationSecret,
  type DomonAuthBindings,
} from '../src/index';

const workerEnv: DomonAuthBindings = env;
const REDEEM_SECRET = 'test-embed-ticket-redeem-secret-0123456789abcdef';

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  let bin = '';
  for (const b of new Uint8Array(digest)) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '');
}

describe('POST /api/auth/embed-ticket and /api/auth/embed-ticket/redeem', () => {
  it('issues single-use opaque tickets for cookie sessions, enforces origin & redeem auth, and rejects replays', async () => {
    const email = `embed-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'EmbedTicketPass123!', name: 'Embed User' }),
    });
    expect(signUpRes.status).toBe(200);
    const signUpJson = (await signUpRes.json()) as { user: { id: string } };
    const userId = signUpJson.user.id;
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const app = createDomonAuthApp();
    const envWithSecret: DomonAuthBindings = {
      ...workerEnv,
      EMBED_TICKET_REDEEM_SECRET: REDEEM_SECRET,
    };

    // 0. Polluted query param -> 400
    const pollutedRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket?__proto__=1', {
        method: 'POST',
        headers: { Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(pollutedRes.status).toBe(400);

    // 1. Unauthenticated -> 401
    const unauthRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(unauthRes.status).toBe(401);

    // 2. Cross-origin or missing-Origin cookie request -> 403
    const crossOriginRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://evil.example' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(crossOriginRes.status).toBe(403);

    const missingOriginRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(missingOriginRes.status).toBe(403);

    // 3. Valid same-origin cookie -> 200 ticket
    const issueRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(issueRes.status).toBe(200);
    const issueJson = (await issueRes.json()) as { ok: boolean; ticket: string; expiresIn: number };
    expect(issueJson.ok).toBe(true);
    expect(issueJson.ticket.startsWith('etk_')).toBe(true);
    expect(issueJson.expiresIn).toBe(60);

    // 4. Redeem without secret -> 401
    const noSecretRedeem = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket: issueJson.ticket }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(noSecretRedeem.status).toBe(401);

    // 5. Redeem with valid secret -> 200 sub/userId
    const okRedeem = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-aiapp-embed-redeem-secret': REDEEM_SECRET,
        },
        body: JSON.stringify({ ticket: issueJson.ticket }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(okRedeem.status).toBe(200);
    const redeemJson = (await okRedeem.json()) as { ok: boolean; sub: string; userId: string; scope: string };
    expect(redeemJson).toEqual({
      ok: true,
      sub: userId,
      userId,
      scope: 'app:identity',
    });

    // 6. Replay same ticket -> 401
    const replayRedeem = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-aiapp-embed-redeem-secret': REDEEM_SECRET,
        },
        body: JSON.stringify({ ticket: issueJson.ticket }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(replayRedeem.status).toBe(401);
  });

  it('accepts OAuth2 Bearer access tokens and confidential OAuth client_id/client_secret redemption', async () => {
    const db = getDb(workerEnv);
    const userId = `usr_oauth_${crypto.randomUUID().slice(0, 8)}`;
    const clientId = `comfyui_test_${crypto.randomUUID().slice(0, 8)}`;
    const clientSecret = 'comfy-confidential-secret-0123456789';
    const rawAccessToken = `oat_${crypto.randomUUID()}`;
    const now = new Date();

    await db.insert(users).values({
      id: userId,
      name: 'OAuth Embed User',
      email: `${userId}@domon.test`,
      emailVerified: true,
      createdAt: now,
      updatedAt: now,
    });
    const encryptedSecret = await symmetricEncrypt({
      key: workerEnv.BETTER_AUTH_SECRET,
      data: clientSecret,
    });
    await db.insert(appOauthClients).values({
      id: crypto.randomUUID(),
      clientId,
      clientSecret: encryptedSecret,
      disabled: false,
      redirectUris: JSON.stringify(['https://comfy.domon.test/auth/callback']),
      createdAt: now,
      updatedAt: now,
      name: 'ComfyUI Test Client',
    });
    await db.insert(appOauthAccessTokens).values({
      id: crypto.randomUUID(),
      token: await sha256Base64Url(rawAccessToken),
      clientId,
      userId,
      expiresAt: new Date(now.getTime() + 300_000),
      createdAt: now,
      scopes: JSON.stringify(['app:identity']),
    });

    const app = createDomonAuthApp();
    const issueRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Authorization: `Bearer ${rawAccessToken}` },
      }),
      workerEnv,
      createExecutionContext(),
    );
    expect(issueRes.status).toBe(200);
    const { ticket } = (await issueRes.json()) as { ticket: string };

    // Wrong client_secret -> 401
    const badClientRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket, client_id: clientId, client_secret: 'wrong-secret' }),
      }),
      workerEnv,
      createExecutionContext(),
    );
    expect(badClientRes.status).toBe(401);

    // Valid client_id + client_secret -> 200
    const okClientRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket, client_id: clientId, client_secret: clientSecret }),
      }),
      workerEnv,
      createExecutionContext(),
    );
    expect(okClientRes.status).toBe(200);
    const okJson = (await okClientRes.json()) as { ok: boolean; sub: string };
    expect(okJson.ok).toBe(true);
    expect(okJson.sub).toBe(userId);
  });

  it('parseBasicAuthHeader decodes UTF-8 credentials and rejects invalid UTF-8, control chars, and oversized headers', () => {
    const utf8Bytes = new TextEncoder().encode('client_1:密码_secret');
    let bin = '';
    for (const b of utf8Bytes) bin += String.fromCharCode(b);
    expect(parseBasicAuthHeader(`Basic ${btoa(bin)}`)).toEqual({
      clientId: 'client_1',
      clientSecret: '密码_secret',
    });

    expect(parseBasicAuthHeader(`Basic ${btoa('client_1:\xff')}`)).toBeNull();
    expect(parseBasicAuthHeader(`Basic ${btoa('client_1:sec\x00')}`)).toBeNull();
    expect(parseBasicAuthHeader(`Basic ${'A'.repeat(8200)}`)).toBeNull();
  });

  it('materializes admitted managed OAuth clients on cold-start /api/auth/embed-ticket/redeem', async () => {
    const email = `cold-managed-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'EmbedTicketPass123!', name: 'Cold Managed User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const managedEnv: DomonAuthBindings = {
      ...workerEnv,
      APP_SSO_ENABLED: '1',
      COMFYUI_OAUTH_CLIENT_SOURCES: 'domon-comfyui',
      COMFYUI_OAUTH_CALLBACKS: 'https://comfyui.aiapp.run/auth/callback',
    };
    const app = createDomonAuthApp();

    const issueRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://domon.test' },
      }),
      managedEnv,
      createExecutionContext(),
    );
    expect(issueRes.status).toBe(200);
    const { ticket } = (await issueRes.json()) as { ticket: string };

    const validSecret = await managedClientRegistrationSecret(managedEnv, 'comfyui', 'domon-comfyui');

    // Unadmitted managed client -> 401
    const unadmittedRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ticket,
          client_id: 'comfyui_unadmitted',
          client_secret: validSecret,
        }),
      }),
      managedEnv,
      createExecutionContext(),
    );
    expect(unadmittedRes.status).toBe(401);

    // Wrong secret for admitted managed client -> 401
    const wrongSecretRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ticket,
          client_id: 'comfyui_domon-comfyui',
          client_secret: 'wrong-secret',
        }),
      }),
      managedEnv,
      createExecutionContext(),
    );
    expect(wrongSecretRes.status).toBe(401);

    // Valid admitted managed client on cold D1 -> materializes & redeems 200
    const okRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ticket,
          client_id: 'comfyui_domon-comfyui',
          client_secret: validSecret,
        }),
      }),
      managedEnv,
      createExecutionContext(),
    );
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { ok: boolean; scope: string };
    expect(okJson.ok).toBe(true);
    expect(okJson.scope).toBe('app:identity');
  });

  it('enforces audience binding when issued with audience and rejects mismatched redeemers without consuming', async () => {
    const email = `aud-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'EmbedTicketPass123!', name: 'Audience User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());

    const audEnv: DomonAuthBindings = {
      ...workerEnv,
      APP_SSO_ENABLED: '1',
      EMBED_TICKET_REDEEM_SECRET: REDEEM_SECRET,
      COMFYUI_OAUTH_CLIENT_SOURCES: 'domon-comfyui',
      COMFYUI_OAUTH_CALLBACKS: 'https://comfyui.aiapp.run/auth/callback',
      DSH_OAUTH_CLIENT_SOURCES: 'domon-dsh',
      DSH_OAUTH_CALLBACKS: 'https://dsh.aiapp.run/auth/callback',
    };
    const app = createDomonAuthApp();

    const issueRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://domon.test', 'Content-Type': 'application/json' },
        body: JSON.stringify({ audience: 'comfyui' }),
      }),
      audEnv,
      createExecutionContext(),
    );
    expect(issueRes.status).toBe(200);
    const { ticket, audience } = (await issueRes.json()) as { ticket: string; audience?: string };
    expect(audience).toBe('comfyui');

    // Wrong OAuth client (dsh_domon-dsh) -> 403 audience_mismatch and ticket stays unconsumed
    const dshSecret = await managedClientRegistrationSecret(audEnv, 'dsh', 'domon-dsh');
    const wrongClientRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket, client_id: 'dsh_domon-dsh', client_secret: dshSecret }),
      }),
      audEnv,
      createExecutionContext(),
    );
    expect(wrongClientRes.status).toBe(403);

    // Wrong audience via redeem secret -> 403 audience_mismatch
    const wrongSecretAudRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket, audience: 'vivari' }),
      }),
      audEnv,
      createExecutionContext(),
    );
    expect(wrongSecretAudRes.status).toBe(403);

    // Matching product client (comfyui_domon-comfyui) -> 200
    const comfySecret = await managedClientRegistrationSecret(audEnv, 'comfyui', 'domon-comfyui');
    const okRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ticket, client_id: 'comfyui_domon-comfyui', client_secret: comfySecret }),
      }),
      audEnv,
      createExecutionContext(),
    );
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { ok: boolean; audience?: string };
    expect(okJson.ok).toBe(true);
    expect(okJson.audience).toBe('comfyui');
  });

  it('fails closed instead of caching migrated state if ALTER TABLE fails without adding audience', async () => {
    const app = createDomonAuthApp();
    let pragmaCalls = 0;
    const brokenDb = {
      prepare(sql: string) {
        const stmt = {
          bind() {
            return stmt;
          },
          async all<T = Record<string, unknown>>() {
            if (sql.includes('PRAGMA table_info(embed_tickets)')) {
              pragmaCalls += 1;
              return { results: [{ name: 'ticket_hash' }] as T[], success: true, meta: {} };
            }
            return { results: [] as T[], success: true, meta: {} };
          },
          async first() {
            return null;
          },
          async run() {
            if (sql.includes('ALTER TABLE embed_tickets ADD COLUMN audience')) {
              throw new Error('d1_alter_failed');
            }
            return { success: true, meta: { changes: 0 } };
          },
        };
        return stmt;
      },
    } as unknown as D1Database;

    const brokenEnv: DomonAuthBindings = {
      ...workerEnv,
      DATABASE: brokenDb,
      EMBED_TICKET_REDEEM_SECRET: REDEEM_SECRET,
    };
    const r1 = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket: 'etk_missing_col_123456' }),
      }),
      brokenEnv,
      createExecutionContext(),
    );
    expect(r1.status).toBe(500);
    expect(pragmaCalls).toBe(2);
  });

  it('rejects access tokens of disabled OAuth clients and non-JSON content types on /api/auth/embed-ticket', async () => {
    const db = getDb(workerEnv);
    const now = new Date();
    const userId = `u-dis-${crypto.randomUUID().slice(0, 8)}`;
    const clientId = `cl-dis-${crypto.randomUUID().slice(0, 8)}`;
    const rawAccess = `atk-disabled-${crypto.randomUUID()}`;
    const hashedAccess = await sha256Base64Url(rawAccess);

    await db.insert(users).values({
      id: userId,
      name: 'Disabled Client User',
      email: `${userId}@domon.test`,
      emailVerified: true,
      createdAt: now,
      updatedAt: now,
    });
    await db.insert(appOauthClients).values({
      id: `id-${clientId}`,
      clientId,
      clientSecret: await symmetricEncrypt({ key: workerEnv.BETTER_AUTH_SECRET, data: 'sec-123' }),
      name: 'Disabled Client',
      redirectUris: JSON.stringify(['https://app.test/cb']),
      type: 'confidential',
      disabled: true,
      createdAt: now,
      updatedAt: now,
    });
    await db.insert(appOauthAccessTokens).values({
      id: `tok-${crypto.randomUUID()}`,
      token: hashedAccess,
      clientId,
      userId,
      scopes: JSON.stringify(['profile']),
      expiresAt: new Date(Date.now() + 300_000),
      createdAt: now,
    });

    const app = createDomonAuthApp();
    const envWithSecret: DomonAuthBindings = {
      ...workerEnv,
      EMBED_TICKET_REDEEM_SECRET: REDEEM_SECRET,
    };

    const disabledRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Authorization: `Bearer ${rawAccess}` },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(disabledRes.status).toBe(401);

    const enabledClientId = `cl-en-${crypto.randomUUID().slice(0, 8)}`;
    const rawEnabledAccess = `atk-enabled-${crypto.randomUUID()}`;
    await db.insert(appOauthClients).values({
      id: `id-${enabledClientId}`,
      clientId: enabledClientId,
      clientSecret: await symmetricEncrypt({ key: workerEnv.BETTER_AUTH_SECRET, data: 'sec-456' }),
      name: 'Enabled Client',
      redirectUris: JSON.stringify(['https://app.test/cb']),
      type: 'confidential',
      disabled: false,
      createdAt: now,
      updatedAt: now,
    });
    await db.insert(appOauthAccessTokens).values({
      id: `tok-${crypto.randomUUID()}`,
      token: await sha256Base64Url(rawEnabledAccess),
      clientId: enabledClientId,
      userId,
      scopes: JSON.stringify(['profile']),
      expiresAt: new Date(Date.now() + 300_000),
      createdAt: now,
    });

    const badCtRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Authorization: `Bearer ${rawEnabledAccess}`, 'Content-Type': 'text/plain' },
        body: 'audience=evil',
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(badCtRes.status).toBe(415);

    const missingCtNonEmptyRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Authorization: `Bearer ${rawEnabledAccess}` },
        body: JSON.stringify({ audience: 'comfyui' }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(missingCtNonEmptyRes.status).toBe(415);
  });

  it('invalidates outstanding embed tickets on revoke-all and DELETE /api/auth/session, and rejects unknown /api/auth/embed-ticket fields', async () => {
    const email = `revoke-ticket-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const testIp = `203.0.113.${Math.floor(Math.random() * 200) + 10}`;
    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'cf-connecting-ip': testIp,
      },
      body: JSON.stringify({ email, password: 'EmbedTicketPass123!', name: 'Revoke Ticket User' }),
    });
    expect(signUpRes.status).toBe(200);
    const cookie = extractCookieHeader(signUpRes.headers.getSetCookie());
    const envWithSecret: DomonAuthBindings = { ...workerEnv, EMBED_TICKET_REDEEM_SECRET: REDEEM_SECRET };
    const app = createDomonAuthApp();

    const unknownFieldRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://domon.test', 'Content-Type': 'application/json' },
        body: JSON.stringify({ audience: 'comfyui', extra: true }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(unknownFieldRes.status).toBe(400);
    expect(await unknownFieldRes.json()).toEqual({ ok: false, error: 'invalid_request' });

    const issueRes1 = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie, Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(issueRes1.status).toBe(200);
    const { ticket: ticket1 } = (await issueRes1.json()) as { ticket: string };

    const sessionRes = await app.fetch(
      new Request('https://domon.test/api/auth/session', {
        method: 'GET',
        headers: { Cookie: cookie, Accept: 'application/json' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(sessionRes.status).toBe(200);
    const { csrf_token: csrfToken } = (await sessionRes.json()) as { csrf_token: string };

    const revokeAllRes = await app.fetch(
      new Request('https://domon.test/api/auth/sessions/revoke-all', {
        method: 'POST',
        headers: {
          Cookie: cookie,
          Origin: 'https://domon.test',
          'X-CSRF-Token': csrfToken,
          'Content-Type': 'application/json',
        },
        body: '{}',
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(revokeAllRes.status).toBe(200);

    const redeemAfterRevokeAll = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket: ticket1 }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(redeemAfterRevokeAll.status).toBe(401);
    expect(await redeemAfterRevokeAll.json()).toEqual({ ok: false, error: 'invalid_or_replayed_ticket' });

    const signInRes = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'cf-connecting-ip': testIp,
      },
      body: JSON.stringify({ email, password: 'EmbedTicketPass123!' }),
    });
    expect(signInRes.status).toBe(200);
    const cookie2 = extractCookieHeader(signInRes.headers.getSetCookie());

    const issueRes2 = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie2, Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(issueRes2.status).toBe(200);
    const { ticket: ticket2 } = (await issueRes2.json()) as { ticket: string };

    const signOutRes = await app.fetch(
      new Request('https://domon.test/api/auth/session', {
        method: 'DELETE',
        headers: { Cookie: cookie2, Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(signOutRes.status).toBe(200);

    const redeemAfterSignOut = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket: ticket2 }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(redeemAfterSignOut.status).toBe(401);
    expect(await redeemAfterSignOut.json()).toEqual({ ok: false, error: 'invalid_or_replayed_ticket' });

    const redeemUnknownField = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket: 'etk_dummy1234567890', extra: true }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(redeemUnknownField.status).toBe(400);
    expect(await redeemUnknownField.json()).toEqual({ ok: false, error: 'invalid_request' });

    const signInRes2 = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://domon.test',
        'cf-connecting-ip': testIp,
      },
      body: JSON.stringify({ email, password: 'EmbedTicketPass123!' }),
    });
    expect(signInRes2.status).toBe(200);
    const cookie3 = extractCookieHeader(signInRes2.headers.getSetCookie());

    const issueRes3 = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Cookie: cookie3, Origin: 'https://domon.test' },
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(issueRes3.status).toBe(200);
    const { ticket: ticket3 } = (await issueRes3.json()) as { ticket: string };

    const betterAuthSignOutRes = await SELF.fetch('https://domon.test/api/auth/sign-out', {
      method: 'POST',
      headers: { Cookie: cookie3, Origin: 'https://domon.test', 'cf-connecting-ip': testIp },
    });
    expect(betterAuthSignOutRes.status).toBe(200);

    const redeemAfterBetterAuthSignOut = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket: ticket3 }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(redeemAfterBetterAuthSignOut.status).toBe(401);
    expect(await redeemAfterBetterAuthSignOut.json()).toEqual({ ok: false, error: 'invalid_or_replayed_ticket' });
  });

  it('enforces WRITE_RATE_LIMITER and dual caller+audience matching on /api/auth/embed-ticket/redeem', async () => {
    const envWithSecret: DomonAuthBindings = { ...workerEnv, EMBED_TICKET_REDEEM_SECRET: REDEEM_SECRET };
    const app = createDomonAuthApp();
    const rateLimitedEnv: DomonAuthBindings = {
      ...envWithSecret,
      WRITE_RATE_LIMITER: {
        limit: async () => ({ success: false }),
      },
    };
    const rateRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-aiapp-embed-redeem-secret': REDEEM_SECRET },
        body: JSON.stringify({ ticket: 'etk_dummy_ticket_0123456789' }),
      }),
      rateLimitedEnv,
      createExecutionContext(),
    );
    expect(rateRes.status).toBe(429);
    expect(rateRes.headers.get('retry-after')).toBe('60');

    const userId = `u-dual-${crypto.randomUUID().slice(0, 8)}`;
    const clientId = `comfyui_dual-${crypto.randomUUID().slice(0, 6)}`;
    const clientSecret = 'dual-audience-secret-0123456789abcdef';
    const rawAccessToken = `at-dual-${crypto.randomUUID()}`;
    const now = new Date();
    const db = getDb(envWithSecret);
    await db.insert(users).values({
      id: userId,
      email: `${userId}@domon.test`,
      name: 'Dual Audience User',
      emailVerified: true,
      createdAt: now,
      updatedAt: now,
    });
    await db.insert(appOauthClients).values({
      id: crypto.randomUUID(),
      clientId,
      clientSecret: await symmetricEncrypt({ key: envWithSecret.BETTER_AUTH_SECRET, data: clientSecret }),
      redirectUris: JSON.stringify(['https://comfy.domon.test/auth/callback']),
      type: 'confidential',
      disabled: false,
      createdAt: now,
      updatedAt: now,
      name: 'Dual Audience Client',
    });
    await db.insert(appOauthAccessTokens).values({
      id: crypto.randomUUID(),
      token: await sha256Base64Url(rawAccessToken),
      clientId,
      userId,
      expiresAt: new Date(now.getTime() + 300_000),
      createdAt: now,
      scopes: JSON.stringify(['app:identity']),
    });

    const issueRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket', {
        method: 'POST',
        headers: { Authorization: `Bearer ${rawAccessToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ audience: clientId }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(issueRes.status).toBe(200);
    const { ticket } = (await issueRes.json()) as { ticket: string };

    const mismatchRes = await app.fetch(
      new Request('https://domon.test/api/auth/embed-ticket/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ticket,
          client_id: clientId,
          client_secret: clientSecret,
          audience: 'dsh_other',
        }),
      }),
      envWithSecret,
      createExecutionContext(),
    );
    expect(mismatchRes.status).toBe(403);
    expect(await mismatchRes.json()).toEqual({ ok: false, error: 'audience_mismatch' });
  });
});
