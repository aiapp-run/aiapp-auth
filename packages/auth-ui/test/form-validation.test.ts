import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createFormErrorState,
  isValidEmailAddress,
  MIN_PASSWORD_LENGTH,
  REGISTRATION_POLICY,
  validateAuthForm,
  validateRecoveryEmailForm,
  validateRecoveryResetForm,
  type AuthFormField,
  type RecoveryFormField,
} from '../src/lib/form-validation.ts';
import { AUTH_MESSAGES, authLocale, setAuthLocale } from '../src/lib/i18n.ts';
import { requestPasswordReset, submitPasswordReset } from '../src/lib/recovery.ts';

const HERE = dirname(fileURLToPath(import.meta.url));

describe('auth-ui shared form validation', () => {
  it('validates email strictly while accepting valid local and standard addresses', () => {
    const validEmails = [
      'alice@domon.local',
      'user+tag@example.com',
      'user+1@example.com',
      '  alice@domon.local  ',
      'first.last@sub.domain.co.uk',
      'Alice@Domon.Local',
      'a@x.co',
    ];
    for (const candidate of validEmails) {
      assert.equal(isValidEmailAddress(candidate), true, `expected valid: ${candidate}`);
    }

    const invalidEmails = [
      '',
      '   ',
      'not-an-email',
      'bad@',
      '@foo.com',
      '@example.com',
      'a@',
      'a@b',
      'foo@bar.',
      'a@b.c',
      'foo@.bar.com',
      'foo@bar..com',
      'foo@-bar.com',
      'foo@bar-.com',
      'a b@example.com',
      'a@b@example.com',
      'alice\n@domon.local',
      'alice\u202e@domon.local',
      `${'a'.repeat(310)}@example.com`,
    ];
    for (const candidate of invalidEmails) {
      assert.equal(isValidEmailAddress(candidate), false, `expected invalid: ${candidate}`);
    }

    assert.equal(
      isValidEmailAddress('alice@domon.local', { checkValidity: () => false }),
      false,
      'must respect native input.checkValidity() === false',
    );
    assert.equal(
      isValidEmailAddress('alice@domon.local', { checkValidity: () => true }),
      true,
    );
  });

  it('validates auth form fields in strict order under unified registration policy: email -> password -> terms', () => {
    assert.equal(MIN_PASSWORD_LENGTH, 8);
    assert.deepEqual(REGISTRATION_POLICY, {
      minPasswordLength: 8,
      requireTermsConfirmation: true,
    });

    // Regression: bad@ with empty password must fail email FIRST, not password
    assert.deepEqual(
      validateAuthForm({ email: 'bad@', password: '', mode: 'login' }),
      { field: 'email', errorKey: 'auth.invalidEmail' },
    );
    assert.deepEqual(
      validateAuthForm({ email: 'bad@', password: '', mode: 'register', acceptedTerms: false }),
      { field: 'email', errorKey: 'auth.invalidEmail' },
    );
    assert.deepEqual(
      validateAuthForm({ email: '@example.com', password: 'Password123!', mode: 'login' }),
      { field: 'email', errorKey: 'auth.invalidEmail' },
    );
    assert.deepEqual(
      validateAuthForm({ email: 'a@', password: '', mode: 'login' }),
      { field: 'email', errorKey: 'auth.invalidEmail' },
    );

    // Valid local email with empty password fails password
    assert.deepEqual(
      validateAuthForm({ email: 'alice@example.local', password: '', mode: 'login' }),
      { field: 'password', errorKey: 'auth.passwordRequired' },
    );

    // Register checks minimum password length before terms
    assert.deepEqual(
      validateAuthForm({
        email: 'alice@example.local',
        password: 'short',
        mode: 'register',
        acceptedTerms: false,
      }),
      { field: 'password', errorKey: 'auth.passwordTooShort' },
    );

    // Login allows legacy passwords (< 8 chars) to be verified server-side and never requires terms checkbox
    assert.equal(
      validateAuthForm({ email: 'alice@example.local', password: 'short', mode: 'login' }),
      null,
    );

    // Unified registration policy ALWAYS enforces terms confirmation when acceptedTerms is omitted or false
    assert.deepEqual(
      validateAuthForm({
        email: 'user+1@example.com',
        password: 'Password123!',
        mode: 'register',
        acceptedTerms: false,
      }),
      { field: 'terms', errorKey: 'auth.acceptTerms' },
    );
    assert.deepEqual(
      validateAuthForm({
        email: 'user+1@example.com',
        password: 'Password123!',
        mode: 'register',
      }),
      { field: 'terms', errorKey: 'auth.acceptTerms' },
    );

    assert.equal(
      validateAuthForm({
        email: 'user+1@example.com',
        password: 'Password123!',
        mode: 'register',
        acceptedTerms: true,
      }),
      null,
    );
  });

  it('validates recovery email and reset password forms in strict order', () => {
    assert.deepEqual(validateRecoveryEmailForm({ email: '' }), {
      field: 'email',
      errorKey: 'recovery.invalidEmail',
    });
    assert.deepEqual(validateRecoveryEmailForm({ email: 'bad@' }), {
      field: 'email',
      errorKey: 'recovery.invalidEmail',
    });
    assert.equal(validateRecoveryEmailForm({ email: 'alice@domon.local' }), null);

    assert.deepEqual(
      validateRecoveryResetForm({ newPassword: '123', confirmPassword: '' }),
      { field: 'newPassword', errorKey: 'recovery.passwordTooShort' },
    );
    assert.deepEqual(
      validateRecoveryResetForm({ newPassword: 'Password123!', confirmPassword: 'Different123!' }),
      { field: 'confirmPassword', errorKey: 'recovery.passwordMismatch' },
    );
    assert.equal(
      validateRecoveryResetForm({ newPassword: 'Password123!', confirmPassword: 'Password123!' }),
      null,
    );
  });

  it('re-translates active validation errors reactively when authLocale switches en <-> zh-CN', () => {
    const previousLocale = authLocale.value;
    try {
      setAuthLocale('en');
      const recoveryError = createFormErrorState<RecoveryFormField>();
      recoveryError.setValidationError('recovery.invalidEmail', 'email');

      assert.equal(recoveryError.displayedError.value, AUTH_MESSAGES.en['recovery.invalidEmail']);
      assert.equal(recoveryError.isFieldInvalid('email'), true);
      assert.equal(recoveryError.isFieldInvalid('newPassword'), undefined);
      assert.equal(recoveryError.isFieldInvalid('confirmPassword'), undefined);

      // Switching locale must immediately update the active alert text
      setAuthLocale('zh-CN');
      assert.equal(recoveryError.displayedError.value, AUTH_MESSAGES['zh-CN']['recovery.invalidEmail']);

      setAuthLocale('en');
      assert.equal(recoveryError.displayedError.value, AUTH_MESSAGES.en['recovery.invalidEmail']);

      // Auth form error reactivity + per-field clearing
      const authError = createFormErrorState<AuthFormField>();
      authError.setValidationError('auth.invalidEmail', 'email');
      assert.equal(authError.isFieldInvalid('email'), true);
      assert.equal(authError.isFieldInvalid('password'), undefined);
      assert.equal(authError.isFieldInvalid('terms'), undefined);

      setAuthLocale('zh-CN');
      assert.equal(authError.displayedError.value, AUTH_MESSAGES['zh-CN']['auth.invalidEmail']);

      // Editing a different field keeps the email error; editing email clears it
      authError.clearErrorForField('password');
      assert.equal(authError.errorKey.value, 'auth.invalidEmail');
      authError.clearErrorForField('email');
      assert.equal(authError.displayedError.value, '');
      assert.equal(authError.invalidField.value, null);

      // Server fallback errors also reactively translate when sanitized to fallback
      authError.setServerError({ message: 'Error at /home/secret/file.ts token=abc' }, 'auth.signInFailed');
      assert.equal(authError.displayedError.value, AUTH_MESSAGES['zh-CN']['auth.signInFailed']);
      setAuthLocale('en');
      assert.equal(authError.displayedError.value, AUTH_MESSAGES.en['auth.signInFailed']);

      // Editing any field clears form-level server errors
      authError.clearErrorForField('password');
      assert.equal(authError.displayedError.value, '');

      // Safe server messages are displayed verbatim and cleared by clearError()
      authError.setServerError({ message: 'Invalid email or password' }, 'auth.signInFailed');
      assert.equal(authError.displayedError.value, 'Invalid email or password');
      authError.clearError();
      assert.equal(authError.displayedError.value, '');

      // Terms and short-password registration errors re-translate immediately on locale switch
      authError.setValidationError('auth.acceptTerms', 'terms');
      assert.equal(authError.isFieldInvalid('terms'), true);
      assert.equal(authError.displayedError.value, AUTH_MESSAGES.en['auth.acceptTerms']);
      setAuthLocale('zh-CN');
      assert.equal(authError.displayedError.value, AUTH_MESSAGES['zh-CN']['auth.acceptTerms']);
      authError.clearErrorForField('email');
      assert.equal(authError.errorKey.value, 'auth.acceptTerms');
      authError.clearErrorForField('terms');
      assert.equal(authError.displayedError.value, '');
      assert.equal(authError.invalidField.value, null);

      authError.setValidationError('auth.passwordTooShort', 'password');
      assert.equal(authError.isFieldInvalid('password'), true);
      assert.equal(authError.displayedError.value, AUTH_MESSAGES['zh-CN']['auth.passwordTooShort']);
      setAuthLocale('en');
      assert.equal(authError.displayedError.value, AUTH_MESSAGES.en['auth.passwordTooShort']);
      authError.clearError();
      assert.equal(authError.displayedError.value, '');
    } finally {
      setAuthLocale(previousLocale);
    }
  });

  it('requestPasswordReset and submitPasswordReset enforce strict email and return localized errorKeys', async () => {
    let fetchCalled = false;
    const rejectFetch: typeof fetch = async () => {
      fetchCalled = true;
      return new Response(null, { status: 200 });
    };

    for (const badEmail of ['bad@', '@example.com', 'a@', 'a@b', 'foo@bar.']) {
      const res = await requestPasswordReset(badEmail, 'https://auth.test/auth/recovery?mode=reset', rejectFetch);
      assert.equal(res.ok, false, `expected reject for ${badEmail}`);
      assert.equal(res.errorKey, 'recovery.invalidEmail');
    }
    assert.equal(fetchCalled, false);

    const localOk = await requestPasswordReset(
      'alice@domon.local',
      'https://auth.test/auth/recovery?mode=reset',
      async () =>
        new Response(JSON.stringify({ status: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    );
    assert.deepEqual(localOk, { ok: true });

    const sendFallback = await requestPasswordReset(
      'user+1@example.com',
      'https://auth.test/auth/recovery?mode=reset',
      async () => new Response('Server error', { status: 500, headers: { 'content-type': 'text/plain' } }),
    );
    assert.equal(sendFallback.ok, false);
    assert.equal(sendFallback.errorKey, 'recovery.sendResetFailed');

    const resetFallback = await submitPasswordReset('tok_123', 'NewPassword123!', async () =>
      new Response(JSON.stringify({ message: 'Error at /home/secret/file.ts token=abc' }), {
        status: 400,
        headers: { 'content-type': 'application/json' },
      }),
    );
    assert.equal(resetFallback.ok, false);
    assert.equal(resetFallback.errorKey, 'recovery.resetFailed');
    assert.equal(resetFallback.message, AUTH_MESSAGES.en['recovery.resetFailed']);
  });

  it('wires unified EmailPasswordAuthForm across standalone and app-authorization flows with reactive errors and field focus', () => {
    const sharedFormSrc = readFileSync(resolve(HERE, '../src/components/EmailPasswordAuthForm.vue'), 'utf8');
    const authSrc = readFileSync(resolve(HERE, '../src/components/AuthView.vue'), 'utf8');
    const recoverySrc = readFileSync(resolve(HERE, '../src/components/RecoveryView.vue'), 'utf8');
    const appAuthSrc = readFileSync(resolve(HERE, '../src/components/AppAuthorizationView.vue'), 'utf8');

    for (const [name, src] of [
      ['EmailPasswordAuthForm.vue', sharedFormSrc],
      ['RecoveryView.vue', recoverySrc],
    ] as const) {
      assert.equal(src.includes("includes('@')"), false, `${name} must not use weak includes('@')`);
      assert.ok(src.includes('../lib/form-validation'), `${name} must use shared form-validation helper`);
      assert.ok(src.includes('createFormErrorState'), `${name} must use reactive createFormErrorState`);
      assert.ok(src.includes('isFieldInvalid('), `${name} must bind per-field :aria-invalid`);
      assert.ok(src.includes('displayedError'), `${name} must render reactive displayedError`);
    }

    // Both AuthView and AppAuthorizationView must delegate to the single shared form
    // rather than duplicating or diverging registration rules.
    for (const [name, src] of [
      ['AuthView.vue', authSrc],
      ['AppAuthorizationView.vue', appAuthSrc],
    ] as const) {
      assert.ok(src.includes("import EmailPasswordAuthForm from './EmailPasswordAuthForm.vue'"), `${name} must import shared form`);
      assert.ok(src.includes('<EmailPasswordAuthForm'), `${name} must render shared form`);
      assert.equal(src.includes('requireTerms'), false, `${name} must not override unified terms policy`);
      assert.equal(src.includes('signUp.email'), false, `${name} must not duplicate signUp form logic`);
    }

    // Shared form enforces unified password hint, terms/privacy confirmation, and field focus
    assert.ok(sharedFormSrc.includes('validateAuthForm'));
    assert.ok(sharedFormSrc.includes('MIN_PASSWORD_LENGTH'));
    assert.ok(sharedFormSrc.includes("t('auth.passwordHint')"));
    assert.ok(sharedFormSrc.includes('class="domon-auth-consent"'));
    assert.ok(sharedFormSrc.includes("t('auth.acceptTermsPrefix')"));
    assert.ok(sharedFormSrc.includes("t('auth.privacyPolicyLink')"));
    assert.ok(sharedFormSrc.includes('emailInput.value?.focus()'));
    assert.ok(sharedFormSrc.includes('passwordInput.value?.focus()'));
    assert.ok(sharedFormSrc.includes('termsInput.value?.focus()'));
    assert.ok(sharedFormSrc.includes("isFieldInvalid('email')"));
    assert.ok(sharedFormSrc.includes("isFieldInvalid('password')"));
    assert.ok(sharedFormSrc.includes("isFieldInvalid('terms')"));

    // OAuth app authorization consent remains cleanly separated from account registration terms
    assert.ok(appAuthSrc.includes("t('appAuth.scopeNotice')"));
    assert.ok(appAuthSrc.includes('data-testid="approve"'));
    assert.ok(appAuthSrc.includes('data-testid="deny"'));
    assert.equal(appAuthSrc.includes('domon-auth-consent'), false);

    assert.ok(recoverySrc.includes('validateRecoveryEmailForm'));
    assert.ok(recoverySrc.includes('validateRecoveryResetForm'));
    assert.ok(recoverySrc.includes('emailInput.value?.focus()'));
    assert.ok(recoverySrc.includes('newPasswordInput.value?.focus()'));
    assert.ok(recoverySrc.includes('confirmPasswordInput.value?.focus()'));
    assert.ok(recoverySrc.includes("isFieldInvalid('email')"));
    assert.ok(recoverySrc.includes("isFieldInvalid('newPassword')"));
    assert.ok(recoverySrc.includes("isFieldInvalid('confirmPassword')"));
  });

  it('keeps registration consent legal links atomic at 320px without mid-phrase breaking or horizontal overflow (R9 §1 C)', () => {
    const sharedFormSrc = readFileSync(resolve(HERE, '../src/components/EmailPasswordAuthForm.vue'), 'utf8');
    const indexHtml = readFileSync(resolve(HERE, '../index.html'), 'utf8');

    // Both Terms and Privacy Policy consent links carry the atomic link class inside a wrappable text span
    assert.ok(sharedFormSrc.includes('class="domon-auth-consent-text"'));
    const atomicLinkMatches = sharedFormSrc.match(/class="domon-auth-consent-link"/g) ?? [];
    assert.equal(atomicLinkMatches.length, 2, 'both Terms and Privacy Policy consent links must use domon-auth-consent-link');

    // Consent wrapper text wraps normally with min-width: 0 to prevent flex overflow at 320px
    const consentTextMatch = indexHtml.match(/\.domon-auth-consent-text\s*\{([^}]*)\}/);
    assert.ok(consentTextMatch !== null, 'missing .domon-auth-consent-text CSS block');
    const consentTextCss = consentTextMatch[1] ?? '';
    assert.match(consentTextCss, /min-width:\s*0/);
    assert.match(consentTextCss, /white-space:\s*normal/);
    assert.match(consentTextCss, /overflow-wrap:\s*break-word/);

    // Inline legal links wrap as atomic non-breaking whole phrases with touch-friendly vertical padding
    const consentLinkMatch = indexHtml.match(/\.domon-auth-consent a,\s*\.domon-auth-consent-link\s*\{([^}]*)\}/);
    assert.ok(consentLinkMatch !== null, 'missing .domon-auth-consent-link CSS block');
    const consentLinkCss = consentLinkMatch[1] ?? '';
    assert.match(consentLinkCss, /display:\s*inline-block/);
    assert.match(consentLinkCss, /white-space:\s*nowrap/);
    assert.match(consentLinkCss, /max-width:\s*100%/);
    assert.match(consentLinkCss, /padding:\s*2px 0/);

    // Footer legal links also avoid mid-phrase wrapping and keyboard focus remains visible
    const footerLinkMatch = indexHtml.match(/\.domon-auth-legal a\s*\{([^}]*)\}/);
    assert.ok(footerLinkMatch !== null, 'missing .domon-auth-legal a CSS block');
    assert.match(footerLinkMatch[1] ?? '', /white-space:\s*nowrap/);
    assert.match(footerLinkMatch[1] ?? '', /display:\s*inline-block/);
    assert.match(indexHtml, /:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--color-focus\)/);

    // Chinese & English legal link labels stay concise phrases that never overflow a 320px card
    assert.equal(AUTH_MESSAGES['zh-CN']['auth.termsLink'], '服务条款');
    assert.equal(AUTH_MESSAGES['zh-CN']['auth.privacyPolicyLink'], '隐私政策');
    assert.equal(AUTH_MESSAGES.en['auth.termsLink'], 'Terms');
    assert.equal(AUTH_MESSAGES.en['auth.privacyPolicyLink'], 'Privacy Policy');
  });
});
