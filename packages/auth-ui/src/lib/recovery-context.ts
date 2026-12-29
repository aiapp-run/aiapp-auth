import type { AppLoginContext } from './app-authorization.ts';
import { hasControlOrBidiChars, isSafeObjectRecord } from './boundary-safety.ts';
import { localizedBrandLegalUrl } from './brand.ts';
import { safeRedirectTarget } from './redirect.ts';

export const RECOVERY_APP_CONTEXT_STORAGE_KEY = 'aiapp-auth:recovery-app-context';
export const MAX_RECOVERY_APP_CONTEXT_TTL_MS = 30 * 60 * 1000;
export const RECOVERY_FLOW_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;

const MAX_STORED_CONTEXT_BYTES = 8192;
const MAX_RETURN_PATH_LENGTH = 2048;
const MAX_CLOCK_SKEW_MS = 60_000;

const ALLOWED_APP_FAMILIES = new Map<string, AppLoginContext['appName']>([
  ['store', 'store'],
  ['dsh', 'dsh'],
  ['gitcell', 'gitcell'],
  ['comfyui', 'comfyui'],
]);

const CLIENT_ID_RE = /^(store|dsh|gitcell|comfyui)_[A-Za-z0-9][A-Za-z0-9_-]{0,64}$/;
const CODE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const STATE_RE = /^[\x21-\x7e]{1,128}$/;
const REQUIRED_OAUTH_KEYS = [
  'client_id',
  'redirect_uri',
  'response_type',
  'scope',
  'code_challenge',
  'code_challenge_method',
  'state',
] as const;

const UNTRUSTED_RETURN_QUERY_KEYS = [
  'return_to',
  'redirect',
  'redirect_to',
  'next',
  'continue',
  'callback',
  'target',
] as const;

export type RecoveryAppContextStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export interface ValidatedAppLoginReturnPath {
  readonly returnPath: string;
  readonly routerPath: string;
  readonly appName: AppLoginContext['appName'];
  readonly appOrigin: string;
  readonly appHost: string;
  readonly queryExpiresAt: number | null;
}

export interface StoredRecoveryAppContext {
  readonly id: string;
  readonly returnPath: string;
  readonly appName: AppLoginContext['appName'];
  readonly appOrigin: string;
  readonly expiresAt: number;
  readonly storedAt: number;
}

export type ResolvedRecoveryAppContext =
  | { readonly status: 'none' }
  | {
      readonly status: 'active';
      readonly id: string;
      readonly returnPath: string;
      readonly routerPath: string;
      readonly appName: AppLoginContext['appName'];
      readonly appOrigin: string;
      readonly appHost: string;
      readonly expiresAt: number;
    }
  | {
      readonly status: 'expired';
      readonly appName: AppLoginContext['appName'] | null;
      readonly appOrigin: string | null;
      readonly appHost: string | null;
    }
  | { readonly status: 'invalid' };

function defaultSessionStorage(): RecoveryAppContextStorage | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function parseStrictHttpOrigin(raw: unknown): { readonly origin: string; readonly host: string } | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 512 || hasControlOrBidiChars(raw)) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (
      (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
      parsed.origin !== raw ||
      parsed.username !== '' ||
      parsed.password !== ''
    ) {
      return null;
    }
    return { origin: parsed.origin, host: parsed.host };
  } catch {
    return null;
  }
}

function parseQueryExpMs(params: URLSearchParams): { readonly ok: true; readonly value: number | null } | { readonly ok: false } {
  const expValues = params.getAll('exp');
  if (expValues.length === 0) return { ok: true, value: null };
  if (expValues.length !== 1) return { ok: false };
  const raw = expValues[0] ?? '';
  if (!/^\d{1,16}$/.test(raw)) return { ok: false };
  const numeric = Number(raw);
  if (!Number.isSafeInteger(numeric) || numeric <= 0) return { ok: false };
  const ms = numeric < 1_000_000_000_000 ? numeric * 1000 : numeric;
  if (!Number.isSafeInteger(ms) || ms <= 0) return { ok: false };
  return { ok: true, value: ms };
}

export function validateAppLoginReturnPath(rawPath: unknown): ValidatedAppLoginReturnPath | null {
  if (
    typeof rawPath !== 'string' ||
    rawPath.length === 0 ||
    rawPath.length > MAX_RETURN_PATH_LENGTH ||
    hasControlOrBidiChars(rawPath) ||
    !rawPath.startsWith('/auth/app-login?')
  ) {
    return null;
  }
  if (safeRedirectTarget(rawPath) !== rawPath) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawPath, 'https://internal.invalid');
  } catch {
    return null;
  }

  if (
    parsed.origin !== 'https://internal.invalid' ||
    parsed.pathname !== '/auth/app-login' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.hash !== '' ||
    parsed.search.length <= 1
  ) {
    return null;
  }

  const params = parsed.searchParams;
  for (const key of REQUIRED_OAUTH_KEYS) {
    if (params.getAll(key).length !== 1) {
      return null;
    }
  }

  const clientId = params.get('client_id') ?? '';
  const clientMatch = CLIENT_ID_RE.exec(clientId);
  const appName = clientMatch?.[1] ? ALLOWED_APP_FAMILIES.get(clientMatch[1]) : undefined;
  if (!appName) return null;

  if (
    params.get('response_type') !== 'code' ||
    params.get('scope') !== 'app:identity' ||
    params.get('code_challenge_method') !== 'S256' ||
    !CODE_CHALLENGE_RE.test(params.get('code_challenge') ?? '') ||
    !STATE_RE.test(params.get('state') ?? '')
  ) {
    return null;
  }

  const redirectUri = params.get('redirect_uri') ?? '';
  if (redirectUri.length === 0 || redirectUri.length > 2048 || hasControlOrBidiChars(redirectUri)) {
    return null;
  }
  let redirectUrl: URL;
  try {
    redirectUrl = new URL(redirectUri);
  } catch {
    return null;
  }
  if (
    (redirectUrl.protocol !== 'https:' && redirectUrl.protocol !== 'http:') ||
    redirectUrl.username !== '' ||
    redirectUrl.password !== ''
  ) {
    return null;
  }

  const expResult = parseQueryExpMs(params);
  if (!expResult.ok) return null;

  const sigValues = params.getAll('sig');
  if (sigValues.length > 1) return null;
  if (sigValues.length === 1) {
    const sig = sigValues[0] ?? '';
    if (sig.length < 16 || sig.length > 512 || hasControlOrBidiChars(sig) || /\s/.test(sig)) {
      return null;
    }
  }

  const rawQueryPart = rawPath.slice('/auth/app-login'.length);
  return {
    returnPath: rawPath,
    routerPath: `/app-login${rawQueryPart}`,
    appName,
    appOrigin: redirectUrl.origin,
    appHost: redirectUrl.host,
    queryExpiresAt: expResult.value,
  };
}

export function createRecoveryFlowId(): string {
  const bytes = new Uint8Array(18);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  let hex = '';
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, '0');
  }
  return hex;
}

export function clearRecoveryAppContext(
  storage: RecoveryAppContextStorage | null = defaultSessionStorage(),
): void {
  if (!storage) return;
  try {
    storage.removeItem(RECOVERY_APP_CONTEXT_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

export function saveRecoveryAppContext(input: {
  readonly context: AppLoginContext;
  readonly oauthQuery: string;
  readonly now?: number;
  readonly storage?: RecoveryAppContextStorage | null;
}): string | null {
  const now = input.now ?? Date.now();
  const storage = input.storage !== undefined ? input.storage : defaultSessionStorage();
  if (!storage || !Number.isSafeInteger(now) || now <= 0) {
    return null;
  }

  const cleanQuery = input.oauthQuery.startsWith('?') ? input.oauthQuery.slice(1) : input.oauthQuery;
  const returnPath = `/auth/app-login?${cleanQuery}`;
  const validated = validateAppLoginReturnPath(returnPath);
  if (!validated) return null;

  if (
    validated.appName !== input.context.appName ||
    validated.appOrigin !== input.context.appOrigin
  ) {
    return null;
  }

  const maxExpiresAt = now + MAX_RECOVERY_APP_CONTEXT_TTL_MS;
  const boundedExpiresAt = Math.min(
    input.context.expiresAt,
    validated.queryExpiresAt ?? input.context.expiresAt,
    maxExpiresAt,
  );
  if (!Number.isSafeInteger(boundedExpiresAt) || boundedExpiresAt <= now) {
    return null;
  }

  const id = createRecoveryFlowId();
  const payload: StoredRecoveryAppContext = {
    id,
    returnPath: validated.returnPath,
    appName: validated.appName,
    appOrigin: validated.appOrigin,
    expiresAt: boundedExpiresAt,
    storedAt: now,
  };

  try {
    const serialized = JSON.stringify(payload);
    if (serialized.length > MAX_STORED_CONTEXT_BYTES) {
      return null;
    }
    storage.setItem(RECOVERY_APP_CONTEXT_STORAGE_KEY, serialized);
    return id;
  } catch {
    return null;
  }
}

export function buildRecoveryRouteWithContext(flowId: string | null, locale: string): string {
  const base =
    flowId !== null && RECOVERY_FLOW_ID_RE.test(flowId)
      ? `/recovery?ctx=${encodeURIComponent(flowId)}`
      : '/recovery';
  return localizedBrandLegalUrl(base, locale);
}

export function buildRecoveryResetRedirectUrl(origin: string, flowId: string | null): string {
  const parsedOrigin = parseStrictHttpOrigin(origin);
  if (!parsedOrigin) {
    return '/auth/recovery?mode=reset';
  }
  if (flowId !== null && RECOVERY_FLOW_ID_RE.test(flowId)) {
    return `${parsedOrigin.origin}/auth/recovery?mode=reset&ctx=${encodeURIComponent(flowId)}`;
  }
  return `${parsedOrigin.origin}/auth/recovery?mode=reset`;
}

export function resolveRecoveryAppContext(input?: {
  readonly search?: string;
  readonly now?: number;
  readonly storage?: RecoveryAppContextStorage | null;
}): ResolvedRecoveryAppContext {
  const now = input?.now ?? Date.now();
  const search = input?.search ?? (typeof window !== 'undefined' ? window.location.search : '');
  const storage = input?.storage !== undefined ? input.storage : defaultSessionStorage();

  let params: URLSearchParams;
  try {
    params = new URLSearchParams(search);
  } catch {
    return { status: 'invalid' };
  }

  for (const untrustedKey of UNTRUSTED_RETURN_QUERY_KEYS) {
    if (params.has(untrustedKey)) {
      return { status: 'invalid' };
    }
  }

  const ctxValues = params.getAll('ctx');
  if (ctxValues.length === 0) {
    return { status: 'none' };
  }
  if (ctxValues.length > 1) {
    return { status: 'invalid' };
  }
  const flowId = ctxValues[0] ?? '';
  if (!RECOVERY_FLOW_ID_RE.test(flowId)) {
    return { status: 'invalid' };
  }

  let raw: string | null = null;
  if (storage) {
    try {
      raw = storage.getItem(RECOVERY_APP_CONTEXT_STORAGE_KEY);
    } catch {
      raw = null;
    }
  }

  if (raw === null) {
    return {
      status: 'expired',
      appName: null,
      appOrigin: null,
      appHost: null,
    };
  }

  if (raw.length === 0 || raw.length > MAX_STORED_CONTEXT_BYTES || hasControlOrBidiChars(raw)) {
    clearRecoveryAppContext(storage);
    return { status: 'invalid' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    clearRecoveryAppContext(storage);
    return { status: 'invalid' };
  }

  if (!isSafeObjectRecord(parsed)) {
    clearRecoveryAppContext(storage);
    return { status: 'invalid' };
  }

  const storedId = Reflect.get(parsed, 'id');
  const storedReturnPath = Reflect.get(parsed, 'returnPath');
  const storedAppName = Reflect.get(parsed, 'appName');
  const storedAppOrigin = Reflect.get(parsed, 'appOrigin');
  const storedExpiresAt = Reflect.get(parsed, 'expiresAt');
  const storedAt = Reflect.get(parsed, 'storedAt');

  const validatedPath = validateAppLoginReturnPath(storedReturnPath);
  const parsedOrigin = parseStrictHttpOrigin(storedAppOrigin);

  if (
    typeof storedId !== 'string' ||
    !RECOVERY_FLOW_ID_RE.test(storedId) ||
    !validatedPath ||
    !parsedOrigin ||
    typeof storedAppName !== 'string' ||
    storedAppName !== validatedPath.appName ||
    parsedOrigin.origin !== validatedPath.appOrigin ||
    typeof storedAt !== 'number' ||
    !Number.isSafeInteger(storedAt) ||
    storedAt <= 0 ||
    storedAt > now + MAX_CLOCK_SKEW_MS ||
    typeof storedExpiresAt !== 'number' ||
    !Number.isSafeInteger(storedExpiresAt) ||
    storedExpiresAt <= storedAt ||
    storedExpiresAt > storedAt + MAX_RECOVERY_APP_CONTEXT_TTL_MS
  ) {
    clearRecoveryAppContext(storage);
    return { status: 'invalid' };
  }

  if (storedId !== flowId) {
    return {
      status: 'expired',
      appName: null,
      appOrigin: null,
      appHost: null,
    };
  }

  const effectiveExpiresAt = Math.min(
    storedExpiresAt,
    validatedPath.queryExpiresAt ?? storedExpiresAt,
    storedAt + MAX_RECOVERY_APP_CONTEXT_TTL_MS,
  );

  if (now < effectiveExpiresAt) {
    return {
      status: 'active',
      id: storedId,
      returnPath: validatedPath.returnPath,
      routerPath: validatedPath.routerPath,
      appName: validatedPath.appName,
      appOrigin: validatedPath.appOrigin,
      appHost: validatedPath.appHost,
      expiresAt: effectiveExpiresAt,
    };
  }

  if (now <= storedAt + MAX_RECOVERY_APP_CONTEXT_TTL_MS) {
    return {
      status: 'expired',
      appName: validatedPath.appName,
      appOrigin: validatedPath.appOrigin,
      appHost: validatedPath.appHost,
    };
  }

  clearRecoveryAppContext(storage);
  return {
    status: 'expired',
    appName: null,
    appOrigin: null,
    appHost: null,
  };
}
