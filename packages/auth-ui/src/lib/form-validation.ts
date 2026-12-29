import { computed, ref, shallowRef, type ComputedRef, type Ref } from 'vue';
import { hasControlOrBidiChars } from './boundary-safety.ts';
import { sanitizeUiErrorMessage } from './bounded-json.ts';
import { t, type AuthMessageKey } from './i18n.ts';

// Matches HTML5 email local-part characters and requires a multi-label domain
// with an alphanumeric 2..63-char final TLD (e.g. alice@domon.local, user+1@example.com)
// while rejecting incomplete/malformed inputs such as bad@, @foo.com, a@b, foo@bar., or a@b.c.
const STRICT_EMAIL_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])$/;

export const MIN_PASSWORD_LENGTH = 8;

export const REGISTRATION_POLICY = {
  minPasswordLength: MIN_PASSWORD_LENGTH,
  requireTermsConfirmation: true,
} as const;

export interface ValidityCheckable {
  checkValidity(): boolean;
}

export type AuthFormField = 'email' | 'password' | 'terms';
export type RecoveryRequestField = 'email';
export type RecoveryResetField = 'newPassword' | 'confirmPassword';
export type RecoveryFormField = RecoveryRequestField | RecoveryResetField;

export interface ValidationFailure<Field extends string> {
  readonly field: Field;
  readonly errorKey: AuthMessageKey;
}

export interface AuthFormValidationInput {
  readonly email: string;
  readonly password: string;
  readonly mode: 'login' | 'register';
  readonly acceptedTerms?: boolean;
  readonly emailInput?: ValidityCheckable | null;
}

export function isValidEmailAddress(
  rawEmail: string,
  input?: ValidityCheckable | null,
): boolean {
  if (hasControlOrBidiChars(rawEmail)) return false;
  const trimmed = rawEmail.trim();
  if (trimmed.length === 0 || trimmed.length > 320 || !STRICT_EMAIL_RE.test(trimmed)) {
    return false;
  }
  if (input && typeof input.checkValidity === 'function' && !input.checkValidity()) {
    return false;
  }
  return true;
}

export function validateAuthForm(
  input: AuthFormValidationInput,
): ValidationFailure<AuthFormField> | null {
  if (!isValidEmailAddress(input.email, input.emailInput)) {
    return { field: 'email', errorKey: 'auth.invalidEmail' };
  }
  if (input.password.length === 0) {
    return { field: 'password', errorKey: 'auth.passwordRequired' };
  }
  if (input.mode === 'register' && input.password.length < REGISTRATION_POLICY.minPasswordLength) {
    return { field: 'password', errorKey: 'auth.passwordTooShort' };
  }
  if (
    input.mode === 'register' &&
    REGISTRATION_POLICY.requireTermsConfirmation &&
    input.acceptedTerms !== true
  ) {
    return { field: 'terms', errorKey: 'auth.acceptTerms' };
  }
  return null;
}

export function validateRecoveryEmailForm(input: {
  readonly email: string;
  readonly emailInput?: ValidityCheckable | null;
}): ValidationFailure<RecoveryRequestField> | null {
  if (!isValidEmailAddress(input.email, input.emailInput)) {
    return { field: 'email', errorKey: 'recovery.invalidEmail' };
  }
  return null;
}

export function validateRecoveryResetForm(input: {
  readonly newPassword: string;
  readonly confirmPassword: string;
}): ValidationFailure<RecoveryResetField> | null {
  if (input.newPassword.length < MIN_PASSWORD_LENGTH) {
    return { field: 'newPassword', errorKey: 'recovery.passwordTooShort' };
  }
  if (input.newPassword !== input.confirmPassword) {
    return { field: 'confirmPassword', errorKey: 'recovery.passwordMismatch' };
  }
  return null;
}

interface InvalidFieldBox<Field extends string> {
  readonly field: Field | null;
}

export interface FormErrorState<Field extends string> {
  readonly errorKey: Ref<AuthMessageKey | null>;
  readonly serverErrorMessage: Ref<string>;
  readonly invalidField: ComputedRef<Field | null>;
  readonly displayedError: ComputedRef<string>;
  readonly setValidationError: (key: AuthMessageKey, field?: Field | null) => void;
  readonly setServerError: (rawError: unknown, fallbackKey: AuthMessageKey, field?: Field | null) => void;
  readonly clearError: () => void;
  readonly clearErrorForField: (field: Field) => void;
  readonly isFieldInvalid: (field: Field) => true | undefined;
}

export function createFormErrorState<Field extends string>(): FormErrorState<Field> {
  const errorKey = ref<AuthMessageKey | null>(null);
  const serverErrorMessage = ref('');
  const invalidFieldBox = shallowRef<InvalidFieldBox<Field>>({ field: null });
  const invalidField = computed<Field | null>(() => invalidFieldBox.value.field);

  const displayedError = computed(() =>
    errorKey.value !== null ? t(errorKey.value) : serverErrorMessage.value,
  );

  function setValidationError(key: AuthMessageKey, field: Field | null = null): void {
    errorKey.value = key;
    serverErrorMessage.value = '';
    invalidFieldBox.value = { field };
  }

  function setServerError(
    rawError: unknown,
    fallbackKey: AuthMessageKey,
    field: Field | null = null,
  ): void {
    const safeMessage = sanitizeUiErrorMessage(rawError, '');
    if (safeMessage !== '') {
      errorKey.value = null;
      serverErrorMessage.value = safeMessage;
    } else {
      errorKey.value = fallbackKey;
      serverErrorMessage.value = '';
    }
    invalidFieldBox.value = { field };
  }

  function clearError(): void {
    errorKey.value = null;
    serverErrorMessage.value = '';
    invalidFieldBox.value = { field: null };
  }

  function clearErrorForField(field: Field): void {
    if (
      invalidFieldBox.value.field === field ||
      (invalidFieldBox.value.field === null && (errorKey.value !== null || serverErrorMessage.value !== ''))
    ) {
      clearError();
    }
  }

  function isFieldInvalid(field: Field): true | undefined {
    return invalidFieldBox.value.field === field ? true : undefined;
  }

  return {
    errorKey,
    serverErrorMessage,
    invalidField,
    displayedError,
    setValidationError,
    setServerError,
    clearError,
    clearErrorForField,
    isFieldInvalid,
  };
}
