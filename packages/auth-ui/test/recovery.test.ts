import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  parseRecoveryArrival,
  requestPasswordReset,
  submitPasswordReset,
} from '../src/lib/recovery.ts';

const HERE = dirname(fileURLToPath(import.meta.url));

test('parseRecoveryArrival handles valid reset tokens, verified mode, errors, and unsafe inputs', () => {
  assert.deepEqual(parseRecoveryArrival('?mode=reset&token=tok_abc-1.2'), {
    mode: 'reset',
    resetToken: 'tok_abc-1.2',
    invalidToken: false,
    invalidVerification: false,
  });

  assert.deepEqual(parseRecoveryArrival('?mode=reset&token=a&token=b'), {
    mode: 'reset',
    resetToken: null,
    invalidToken: true,
    invalidVerification: false,
  });

  assert.deepEqual(parseRecoveryArrival('?mode=reset&token=bad/token'), {
    mode: 'reset',
    resetToken: null,
    invalidToken: true,
    invalidVerification: false,
  });

  assert.deepEqual(parseRecoveryArrival('?mode=reset&token=tok_1&error=expired'), {
    mode: 'reset',
    resetToken: null,
    invalidToken: true,
    invalidVerification: false,
  });

  assert.deepEqual(parseRecoveryArrival('?mode=verified'), {
    mode: 'verified',
    resetToken: null,
    invalidToken: false,
    invalidVerification: false,
  });

  assert.deepEqual(parseRecoveryArrival('?mode=verified&error=invalid_token'), {
    mode: 'verified',
    resetToken: null,
    invalidToken: false,
    invalidVerification: true,
  });

  assert.deepEqual(parseRecoveryArrival('?mode=unknown'), {
    mode: 'recover',
    resetToken: null,
    invalidToken: false,
    invalidVerification: false,
  });
});

test('requestPasswordReset validates email and handles success/error responses safely', async () => {
  const invalid = await requestPasswordReset('not-an-email', 'https://auth.test/auth/recovery?mode=reset');
  assert.equal(invalid.ok, false);

  let capturedBody = '';
  const okResult = await requestPasswordReset(
    ' alice@example.com ',
    'https://auth.test/auth/recovery?mode=reset',
    async (_url, init) => {
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify({ status: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  );
  assert.deepEqual(okResult, { ok: true });
  assert.deepEqual(JSON.parse(capturedBody), {
    email: 'alice@example.com',
    redirectTo: 'https://auth.test/auth/recovery?mode=reset',
  });

  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('non-json error'));
    },
    cancel() {
      cancelled = true;
    },
  });
  const errResult = await requestPasswordReset(
    'alice@example.com',
    'https://auth.test/auth/recovery?mode=reset',
    async () => new Response(stream, { status: 429, headers: { 'content-type': 'text/plain' } }),
  );
  assert.equal(errResult.ok, false);
  assert.equal(cancelled, true);
});

test('submitPasswordReset validates token/password and sanitizes error responses', async () => {
  const badToken = await submitPasswordReset('bad/token', 'NewPassword123!');
  assert.equal(badToken.ok, false);

  const shortPassword = await submitPasswordReset('tok_123', 'short');
  assert.equal(shortPassword.ok, false);

  const okResult = await submitPasswordReset('tok_123', 'NewPassword123!', async () =>
    new Response(JSON.stringify({ status: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }),
  );
  assert.deepEqual(okResult, { ok: true });

  const leakResult = await submitPasswordReset('tok_123', 'NewPassword123!', async () =>
    new Response(JSON.stringify({ message: 'Error at /home/secret/file.ts token=abc' }), {
      status: 400,
      headers: { 'content-type': 'application/json' },
    }),
  );
  assert.equal(leakResult.ok, false);
  assert.equal(leakResult.message, 'Unable to reset password. The link may be invalid or expired.');
});

test('auth and recovery forms use novalidate with accessible inline errors and field focus on empty submit', () => {
  const recoverySrc = readFileSync(resolve(HERE, '../src/components/RecoveryView.vue'), 'utf8');
  assert.ok(recoverySrc.includes('novalidate @submit.prevent="handleRequestReset"'));
  assert.ok(recoverySrc.includes('novalidate @submit.prevent="handleSubmitReset"'));
  assert.ok(recoverySrc.includes('validateRecoveryEmailForm'));
  assert.ok(recoverySrc.includes('emailInput.value?.focus()'));

  const sharedFormSrc = readFileSync(resolve(HERE, '../src/components/EmailPasswordAuthForm.vue'), 'utf8');
  assert.ok(sharedFormSrc.includes('novalidate @submit.prevent="submit"'));
  assert.ok(sharedFormSrc.includes('validateAuthForm'));
  assert.ok(sharedFormSrc.includes('emailInput.value?.focus()'));
  assert.ok(sharedFormSrc.includes('passwordInput.value?.focus()'));
  assert.ok(sharedFormSrc.includes('termsInput.value?.focus()'));

  const authSrc = readFileSync(resolve(HERE, '../src/components/AuthView.vue'), 'utf8');
  assert.ok(authSrc.includes('EmailPasswordAuthForm'));

  const appAuthSrc = readFileSync(resolve(HERE, '../src/components/AppAuthorizationView.vue'), 'utf8');
  assert.ok(appAuthSrc.includes('EmailPasswordAuthForm'));
});
