import { SELF } from 'cloudflare:test';
import { afterEach, describe, expect, it } from 'vitest';
import {
  registerRecoveryEmailTestSink,
  type RecoveryEmailMessage,
} from '../src/lib/recovery-email';

function extractCookieHeader(headers: Headers): string {
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const rawCookies =
    typeof getSetCookie === 'function'
      ? getSetCookie.call(headers)
      : headers.get('set-cookie')
        ? [headers.get('set-cookie')!]
        : [];
  return rawCookies
    .map((entry) => entry.split(';')[0]?.trim() ?? '')
    .filter((entry) => entry.length > 0)
    .join('; ');
}

afterEach(() => {
  registerRecoveryEmailTestSink(null);
});

describe('aiapp-auth password reset & session revocation end-to-end', () => {
  it('delivers reset token via sendResetPassword, resets password, and revokes prior sessions', async () => {
    const email = `recovery-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const oldPassword = 'OldPassword123!';
    const newPassword = 'NewPassword456!';

    const signUpRes = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://domon.test',
      },
      body: JSON.stringify({ email, password: oldPassword, name: 'Recovery Tester' }),
    });
    expect(signUpRes.status).toBe(200);
    const initialCookie = extractCookieHeader(signUpRes.headers);
    expect(initialCookie.length).toBeGreaterThan(0);

    const captured: RecoveryEmailMessage[] = [];
    registerRecoveryEmailTestSink((msg) => {
      captured.push(msg);
    });

    const reqResetRes = await SELF.fetch('https://domon.test/api/auth/request-password-reset', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://domon.test',
      },
      body: JSON.stringify({
        email,
        redirectTo: 'https://domon.test/account/recovery?mode=reset',
      }),
    });
    expect(reqResetRes.status).toBe(200);
    expect(captured.length).toBe(1);
    const resetMsg = captured[0]!;
    expect(resetMsg.kind).toBe('password_reset');
    expect(resetMsg.to).toBe(email);
    expect(resetMsg.token.length).toBeGreaterThan(0);
    expect(resetMsg.url).toContain('callbackURL=');

    const resetRes = await SELF.fetch('https://domon.test/api/auth/reset-password', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://domon.test',
      },
      body: JSON.stringify({ token: resetMsg.token, newPassword }),
    });
    expect(resetRes.status).toBe(200);

    const oldSignIn = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://domon.test',
      },
      body: JSON.stringify({ email, password: oldPassword }),
    });
    expect(oldSignIn.status).toBe(401);

    const newSignIn = await SELF.fetch('https://domon.test/api/auth/sign-in/email', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://domon.test',
      },
      body: JSON.stringify({ email, password: newPassword }),
    });
    expect(newSignIn.status).toBe(200);

    const staleSessionRes = await SELF.fetch('https://domon.test/api/auth/get-session', {
      headers: { cookie: initialCookie },
    });
    const staleBody = (await staleSessionRes.json()) as { session?: unknown } | null;
    expect(staleBody?.session ?? null).toBeNull();
  });
});
