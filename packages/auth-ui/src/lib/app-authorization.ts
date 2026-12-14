import { hasControlOrBidiChars, isSafeObjectRecord } from './boundary-safety.ts';

export interface AppLoginContext {
  appName: 'store' | 'dsh' | 'gitcell' | 'comfyui';
  appOrigin: string;
  releaseId: string;
  state: string;
  authorizePath: string;
  expiresAt: number;
}

const ALLOWED_FAMILIES = new Map<string, AppLoginContext['appName']>([
  ['store', 'store'],
  ['dsh', 'dsh'],
  ['gitcell', 'gitcell'],
  ['comfyui', 'comfyui'],
]);
const SOURCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,64}$/;
const STATE_PATTERN = /^[\x21-\x7e]{1,128}$/;

function parseHttpOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 512 || hasControlOrBidiChars(raw)) return null;
  try {
    const parsed = new URL(raw);
    if (
      (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
      parsed.origin !== raw ||
      parsed.username ||
      parsed.password
    ) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function parseAppLoginContext(value: unknown, query: string): AppLoginContext {
  if (!isSafeObjectRecord(value)) throw new Error('Invalid login context');
  const rawAppName = Reflect.get(value, 'appName');
  const appName = typeof rawAppName === 'string' ? ALLOWED_FAMILIES.get(rawAppName) : undefined;
  const appOrigin = parseHttpOrigin(Reflect.get(value, 'appOrigin'));
  const releaseId = Reflect.get(value, 'releaseId');
  const state = Reflect.get(value, 'state');
  const expiresAt = Reflect.get(value, 'expiresAt');
  const authorizePath = Reflect.get(value, 'authorizePath');

  const params = new URLSearchParams(query);
  const clientId = params.get('client_id') ?? '';

  if (
    !appName ||
    !appOrigin ||
    typeof releaseId !== 'string' ||
    !SOURCE_PATTERN.test(releaseId) ||
    params.getAll('client_id').length !== 1 ||
    clientId !== `${appName}_${releaseId}` ||
    typeof state !== 'string' ||
    params.getAll('state').length !== 1 ||
    state !== params.get('state') ||
    !STATE_PATTERN.test(state) ||
    typeof expiresAt !== 'number' ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= Date.now() ||
    typeof authorizePath !== 'string' ||
    !authorizePath.startsWith('/') ||
    authorizePath.startsWith('//') ||
    authorizePath.startsWith('/\\') ||
    hasControlOrBidiChars(authorizePath) ||
    authorizePath.length > 4096
  ) {
    throw new Error('Invalid login context');
  }

  let target: URL;
  try {
    target = new URL(authorizePath, window.location.origin);
  } catch {
    throw new Error('Invalid authorization target');
  }

  const required = [
    'client_id',
    'redirect_uri',
    'response_type',
    'scope',
    'code_challenge',
    'code_challenge_method',
    'state',
  ];
  if (
    target.origin !== window.location.origin ||
    target.username ||
    target.password ||
    target.pathname !== '/api/auth/oauth2/authorize' ||
    target.hash ||
    [...target.searchParams.keys()].length !== required.length ||
    required.some(
      (key) =>
        params.getAll(key).length !== 1 ||
        target.searchParams.getAll(key).length !== 1 ||
        target.searchParams.get(key) !== params.get(key),
    ) ||
    target.searchParams.get('scope') !== 'app:identity' ||
    target.searchParams.get('response_type') !== 'code' ||
    target.searchParams.get('code_challenge_method') !== 'S256' ||
    !/^[A-Za-z0-9_-]{43}$/.test(target.searchParams.get('code_challenge') ?? '') ||
    target.searchParams.get('state') !== state ||
    target.searchParams.get('client_id') !== clientId
  ) {
    throw new Error('Invalid authorization target');
  }

  const redirectUri = target.searchParams.get('redirect_uri') ?? '';
  if (redirectUri.length === 0 || redirectUri.length > 2048 || hasControlOrBidiChars(redirectUri)) {
    throw new Error('Invalid application origin');
  }
  let redirectUrl: URL;
  try {
    redirectUrl = new URL(redirectUri);
  } catch {
    throw new Error('Invalid application origin');
  }
  if (
    (redirectUrl.protocol !== 'https:' && redirectUrl.protocol !== 'http:') ||
    redirectUrl.origin !== appOrigin ||
    redirectUrl.username ||
    redirectUrl.password
  ) {
    throw new Error('Invalid application origin');
  }

  return {
    appName,
    appOrigin,
    releaseId,
    state,
    authorizePath: target.pathname + target.search,
    expiresAt,
  };
}

export function appAuthorizationCallback(value: unknown, context: AppLoginContext): string {
  if (typeof value !== 'string' || value.length > 4096 || hasControlOrBidiChars(value)) {
    throw new Error('Invalid callback');
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('Invalid callback');
  }
  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.origin !== context.appOrigin ||
    url.hash ||
    url.username ||
    url.password ||
    url.searchParams.get('state') !== context.state ||
    url.searchParams.get('iss') !== `${window.location.origin}/api/auth` ||
    [...url.searchParams.keys()].length !== new Set(url.searchParams.keys()).size
  ) {
    throw new Error('Invalid callback');
  }
  const denied = url.searchParams.get('error') === 'access_denied';
  const allowed = denied ? ['error', 'error_description', 'state', 'iss'] : ['code', 'state', 'iss'];
  if ([...url.searchParams.keys()].some((key) => !allowed.includes(key)) || (!denied && !url.searchParams.get('code'))) {
    throw new Error('Invalid callback');
  }
  return url.href;
}

export function navigateAppAuthorization(url: string): void {
  if (typeof url !== 'string' || url.length === 0 || url.length > 4096 || hasControlOrBidiChars(url)) {
    throw new Error('Invalid authorization navigation target');
  }
  const parsed = new URL(url);
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new Error('Invalid authorization navigation target');
  }
  window.location.assign(parsed.href);
}
