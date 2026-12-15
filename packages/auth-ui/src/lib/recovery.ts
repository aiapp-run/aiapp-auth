import {
  authUiTimeoutSignal,
  cancelResponseBody,
  readBoundedJsonResponse,
  sanitizeUiErrorMessage,
} from './bounded-json.ts';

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
  | { readonly ok: false; readonly message: string };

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
  fallbackError: string,
  fetchImpl: typeof fetch,
): Promise<RecoveryActionResult> {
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
      return { ok: false, message: fallbackError };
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
      return {
        ok: false,
        message: sanitizeUiErrorMessage(body, fallbackError),
      };
    }

    cancelResponseBody(res);
    return { ok: true };
  } catch (err) {
    return { ok: false, message: sanitizeUiErrorMessage(err, fallbackError) };
  }
}

export async function requestPasswordReset(
  email: string,
  redirectTo: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RecoveryActionResult> {
  const trimmedEmail = email.trim();
  if (trimmedEmail.length === 0 || trimmedEmail.length > 320 || !trimmedEmail.includes('@')) {
    return { ok: false, message: 'Please enter a valid email address.' };
  }
  return postRecoveryJson(
    '/api/auth/request-password-reset',
    { email: trimmedEmail, redirectTo },
    'Unable to send password reset email. Please try again later.',
    fetchImpl,
  );
}

export async function submitPasswordReset(
  token: string,
  newPassword: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RecoveryActionResult> {
  if (!SAFE_RECOVERY_TOKEN_RE.test(token)) {
    return { ok: false, message: 'This password reset link is invalid or has expired.' };
  }
  if (newPassword.length < 8) {
    return { ok: false, message: 'Password must be at least 8 characters.' };
  }
  return postRecoveryJson(
    '/api/auth/reset-password',
    { token, newPassword },
    'Unable to reset password. The link may be invalid or expired.',
    fetchImpl,
  );
}
