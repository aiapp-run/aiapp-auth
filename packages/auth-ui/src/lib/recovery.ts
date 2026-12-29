import {
  authUiTimeoutSignal,
  cancelResponseBody,
  readBoundedJsonResponse,
  sanitizeUiErrorMessage,
} from './bounded-json.ts';
import { isValidEmailAddress, MIN_PASSWORD_LENGTH } from './form-validation.ts';
import { AUTH_MESSAGES, type AuthMessageKey } from './i18n.ts';

export type RecoveryMode = 'recover' | 'reset' | 'verified';

export const SAFE_RECOVERY_TOKEN_RE = /^[A-Za-z0-9._-]{1,256}$/;

export interface RecoveryArrival {
  readonly mode: RecoveryMode;
  readonly resetToken: string | null;
  readonly invalidToken: boolean;
  readonly invalidVerification: boolean;
}

export type RecoveryActionResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly message: string; readonly errorKey?: AuthMessageKey };

export function parseRecoveryArrival(search: string): RecoveryArrival {
  let params: URLSearchParams;
  try {
    params = new URLSearchParams(search);
  } catch {
    return {
      mode: 'recover',
      resetToken: null,
      invalidToken: false,
      invalidVerification: false,
    };
  }
  const rawMode = params.getAll('mode')[0] ?? 'recover';
  const mode: RecoveryMode = rawMode === 'reset' || rawMode === 'verified' ? rawMode : 'recover';
  const hasError = params.has('error');
  const tokens = params.getAll('token');
  const rawToken = tokens.length === 1 ? (tokens[0] ?? null) : null;
  const tokenValid = rawToken !== null && SAFE_RECOVERY_TOKEN_RE.test(rawToken);
  const resetToken = mode === 'reset' && !hasError && tokenValid ? rawToken : null;
  const invalidToken = mode === 'reset' && (hasError || tokens.length > 1 || !tokenValid);
  const invalidVerification = mode === 'verified' && hasError;

  return {
    mode,
    resetToken,
    invalidToken,
    invalidVerification,
  };
}

async function postRecoveryJson(
  url: string,
  payload: Record<string, string>,
  fallbackErrorKey: AuthMessageKey,
  fetchImpl: typeof fetch,
): Promise<RecoveryActionResult> {
  const fallbackError = AUTH_MESSAGES.en[fallbackErrorKey];
  const signal = authUiTimeoutSignal();
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'manual',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      ...(signal ? { signal } : {}),
    });

    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      cancelResponseBody(res);
      return { ok: false, message: fallbackError, errorKey: fallbackErrorKey };
    }

    if (!res.ok) {
      let body: unknown = null;
      const contentType = res.headers.get('content-type') ?? '';
      if (contentType.includes('application/json')) {
        try {
          body = await readBoundedJsonResponse(res, 64 * 1024);
        } catch {
          body = null;
        }
      } else {
        cancelResponseBody(res);
      }
      const safeMessage = sanitizeUiErrorMessage(body, '');
      if (safeMessage !== '') {
        return { ok: false, message: safeMessage };
      }
      return {
        ok: false,
        message: fallbackError,
        errorKey: fallbackErrorKey,
      };
    }

    cancelResponseBody(res);
    return { ok: true };
  } catch (err) {
    const safeMessage = sanitizeUiErrorMessage(err, '');
    if (safeMessage !== '') {
      return { ok: false, message: safeMessage };
    }
    return { ok: false, message: fallbackError, errorKey: fallbackErrorKey };
  }
}

export async function requestPasswordReset(
  email: string,
  redirectTo: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RecoveryActionResult> {
  if (!isValidEmailAddress(email)) {
    return {
      ok: false,
      message: AUTH_MESSAGES.en['recovery.invalidEmail'],
      errorKey: 'recovery.invalidEmail',
    };
  }
  const trimmedEmail = email.trim();
  return postRecoveryJson(
    '/api/auth/request-password-reset',
    { email: trimmedEmail, redirectTo },
    'recovery.sendResetFailed',
    fetchImpl,
  );
}

export async function submitPasswordReset(
  token: string,
  newPassword: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RecoveryActionResult> {
  if (!SAFE_RECOVERY_TOKEN_RE.test(token)) {
    return {
      ok: false,
      message: AUTH_MESSAGES.en['recovery.invalidResetLink'],
      errorKey: 'recovery.invalidResetLink',
    };
  }
  if (newPassword.length < MIN_PASSWORD_LENGTH) {
    return {
      ok: false,
      message: AUTH_MESSAGES.en['recovery.passwordTooShort'],
      errorKey: 'recovery.passwordTooShort',
    };
  }
  return postRecoveryJson(
    '/api/auth/reset-password',
    { token, newPassword },
    'recovery.resetFailed',
    fetchImpl,
  );
}
