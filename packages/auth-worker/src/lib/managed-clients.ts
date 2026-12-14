import { APIError } from 'better-auth/api';
import { symmetricDecrypt, symmetricEncrypt } from 'better-auth/crypto';
import type { DomonAuthBindings } from '../env';
import { APP_IDENTITY_SCOPE, appOAuthEnabled } from './oauth-provider';
import {
  isAllowedHttpOriginOrCallbackUrl,
  isRecord,
  parseBoundedJson,
} from './request-guards';

export type ManagedAppFamily = 'store' | 'dsh' | 'gitcell' | 'comfyui';

interface FamilySpec {
  readonly family: ManagedAppFamily;
  readonly prefix: string;
  readonly displayName: string;
  readonly defaultOrigin: string;
  readonly defaultCallbacks: readonly string[];
  readonly sourcesEnvKey: keyof Pick<
    DomonAuthBindings,
    | 'STORE_OAUTH_CLIENT_SOURCES'
    | 'DSH_OAUTH_CLIENT_SOURCES'
    | 'GITCELL_OAUTH_CLIENT_SOURCES'
    | 'COMFYUI_OAUTH_CLIENT_SOURCES'
  >;
  readonly callbacksEnvKey: keyof Pick<
    DomonAuthBindings,
    | 'STORE_OAUTH_CALLBACKS'
    | 'DSH_OAUTH_CALLBACKS'
    | 'GITCELL_OAUTH_CALLBACKS'
    | 'COMFYUI_OAUTH_CALLBACKS'
  >;
}

const FAMILY_SPECS: Readonly<Record<ManagedAppFamily, FamilySpec>> = {
  store: {
    family: 'store',
    prefix: 'store_',
    displayName: 'store.aiapp.run',
    defaultOrigin: 'https://store.aiapp.run',
    defaultCallbacks: ['https://aiapp.run/auth/callback', 'https://store.aiapp.run/auth/callback'],
    sourcesEnvKey: 'STORE_OAUTH_CLIENT_SOURCES',
    callbacksEnvKey: 'STORE_OAUTH_CALLBACKS',
  },
  dsh: {
    family: 'dsh',
    prefix: 'dsh_',
    displayName: 'dsh.aiapp.run',
    defaultOrigin: 'https://dsh.aiapp.run',
    defaultCallbacks: ['https://dsh.aiapp.run/auth/callback', 'https://domon.aiapp.run/auth/callback'],
    sourcesEnvKey: 'DSH_OAUTH_CLIENT_SOURCES',
    callbacksEnvKey: 'DSH_OAUTH_CALLBACKS',
  },
  gitcell: {
    family: 'gitcell',
    prefix: 'gitcell_',
    displayName: 'git.aiapp.run',
    defaultOrigin: 'https://git.aiapp.run',
    defaultCallbacks: [],
    sourcesEnvKey: 'GITCELL_OAUTH_CLIENT_SOURCES',
    callbacksEnvKey: 'GITCELL_OAUTH_CALLBACKS',
  },
  comfyui: {
    family: 'comfyui',
    prefix: 'comfyui_',
    displayName: 'comfyui.aiapp.run',
    defaultOrigin: 'https://comfyui.aiapp.run',
    defaultCallbacks: [],
    sourcesEnvKey: 'COMFYUI_OAUTH_CLIENT_SOURCES',
    callbacksEnvKey: 'COMFYUI_OAUTH_CALLBACKS',
  },
};

const SOURCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,64}$/;

interface ClientRow {
  client_id: string;
  client_secret: string | null;
  disabled: number | null;
  metadata: string | null;
  redirect_uris: string;
  scopes: string | null;
  grant_types: string | null;
  response_types: string | null;
  token_endpoint_auth_method: string | null;
  require_pkce: number | null;
  skip_consent: number | null;
  public: number | null;
  user_id: string | null;
}

export interface ManagedOAuthClient {
  family: ManagedAppFamily;
  clientId: string;
  sourceId: string;
  callback: string;
  callbacks: readonly string[];
}

const deny = () =>
  new APIError('UNAUTHORIZED', {
    error: 'invalid_client',
    error_description: 'Managed application authorization unavailable',
  });

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

function parseSources(value: unknown): ReadonlySet<string> | null {
  if (typeof value !== 'string' || CONTROL_CHARS_RE.test(value)) return null;
  const sources = [...new Set(value.split(',').map((s) => s.trim()).filter(Boolean))];
  return sources.length > 0 && sources.length <= 16 && sources.every((s) => SOURCE_PATTERN.test(s))
    ? new Set(sources)
    : null;
}

function resolveFamilyCallbacks(env: DomonAuthBindings, spec: FamilySpec): readonly string[] {
  const raw = env[spec.callbacksEnvKey];
  if (typeof raw === 'string' && !CONTROL_CHARS_RE.test(raw) && raw.trim().length > 0) {
    const list = [...new Set(raw.split(',').map((s) => s.trim()).filter(Boolean))];
    if (list.length > 0 && list.length <= 16 && list.every(isAllowedHttpOriginOrCallbackUrl)) {
      return list;
    }
    return [];
  }
  return spec.defaultCallbacks;
}

export function managedOAuthClientId(family: ManagedAppFamily, sourceId: string): string {
  if (!SOURCE_PATTERN.test(sourceId)) throw deny();
  return `${FAMILY_SPECS[family].prefix}${sourceId}`;
}

export function parseManagedClientId(
  clientId: string,
): { spec: FamilySpec; sourceId: string } | null {
  for (const spec of Object.values(FAMILY_SPECS)) {
    if (clientId.startsWith(spec.prefix)) {
      const sourceId = clientId.slice(spec.prefix.length);
      return SOURCE_PATTERN.test(sourceId) ? { spec, sourceId } : null;
    }
  }
  return null;
}

function assertAdmittedFamilySource(
  env: DomonAuthBindings,
  spec: FamilySpec,
  sourceId: string,
): readonly string[] {
  if (!SOURCE_PATTERN.test(sourceId) || !appOAuthEnabled(env, env.PUBLIC_BASE_URL)) throw deny();
  if (!parseSources(env[spec.sourcesEnvKey])?.has(sourceId)) throw deny();
  const callbacks = resolveFamilyCallbacks(env, spec);
  if (callbacks.length === 0) throw deny();
  return callbacks;
}

function clientMetadata(family: ManagedAppFamily, sourceId: string): string {
  return JSON.stringify({
    protocol: 'domon-oauth-client/v1',
    officialService: family,
    sourceId,
  });
}

async function managedHmacSecret(env: DomonAuthBindings, parts: string[]): Promise<string> {
  if (!env.BETTER_AUTH_SECRET) throw deny();
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(env.BETTER_AUTH_SECRET),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const data = new TextEncoder().encode(JSON.stringify(parts));
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
  return btoa(String.fromCharCode(...sig))
    .replaceAll('+', '-')
    .replaceAll('/', '_')
    .replace(/=+$/, '');
}

export async function managedClientRegistrationSecret(
  env: DomonAuthBindings,
  family: ManagedAppFamily,
  sourceId: string,
): Promise<string> {
  return managedHmacSecret(env, ['domon/oauth-client/v1', managedOAuthClientId(family, sourceId), sourceId]);
}

function arrayEquals(raw: string | null, expected: readonly string[]): boolean {
  if (raw === null) return false;
  const parsed = parseBoundedJson(raw, 16_384);
  return parsed.ok && JSON.stringify(parsed.value) === JSON.stringify(expected);
}

function validateClientRow(
  row: ClientRow,
  spec: FamilySpec,
  sourceId: string,
  callbacks: readonly string[],
): void {
  if (
    row.disabled ||
    row.user_id !== null ||
    row.metadata !== clientMetadata(spec.family, sourceId) ||
    !arrayEquals(row.redirect_uris, callbacks) ||
    !arrayEquals(row.scopes, [APP_IDENTITY_SCOPE]) ||
    !arrayEquals(row.grant_types, ['authorization_code']) ||
    !arrayEquals(row.response_types, ['code']) ||
    row.token_endpoint_auth_method !== 'client_secret_post' ||
    row.require_pkce !== 1 ||
    row.skip_consent !== 0 ||
    row.public !== 0 ||
    !row.client_secret
  ) {
    throw deny();
  }
}

async function verifyStoredSecret(
  env: DomonAuthBindings,
  clientId: string,
  expected: string,
): Promise<void> {
  const row = await env.DATABASE.prepare('SELECT client_secret FROM app_oauth_clients WHERE client_id=?')
    .bind(clientId)
    .first<{ client_secret: string }>();
  try {
    const stored = await symmetricDecrypt({ key: env.BETTER_AUTH_SECRET, data: row?.client_secret ?? '' });
    if (!stored || !expected) throw deny();
    const digest = async (v: string) => crypto.subtle.digest('SHA-256', new TextEncoder().encode(v));
    const [a, b] = await Promise.all([digest(stored), digest(expected)]);
    if (!crypto.subtle.timingSafeEqual(a, b)) throw deny();
  } catch {
    throw deny();
  }
}

function loadClientRow(env: DomonAuthBindings, clientId: string): Promise<ClientRow | null> {
  return env.DATABASE.prepare('SELECT * FROM app_oauth_clients WHERE client_id=?')
    .bind(clientId)
    .first<ClientRow>();
}

function validatedManagedClient(
  clientId: string,
  spec: FamilySpec,
  sourceId: string,
  callbacks: readonly string[],
  row: ClientRow,
): ManagedOAuthClient {
  validateClientRow(row, spec, sourceId, callbacks);
  return {
    family: spec.family,
    clientId,
    sourceId,
    callback: callbacks[0]!,
    callbacks,
  };
}

export async function readManagedOAuthClient(
  env: DomonAuthBindings,
  clientId: string,
): Promise<ManagedOAuthClient> {
  const parsed = parseManagedClientId(clientId);
  if (!parsed) throw deny();
  const callbacks = assertAdmittedFamilySource(env, parsed.spec, parsed.sourceId);
  const row = await loadClientRow(env, clientId);
  if (row) return validatedManagedClient(clientId, parsed.spec, parsed.sourceId, callbacks, row);

  await ensureManagedOAuthClient(env, parsed.spec.family, parsed.sourceId);
  const converged = await loadClientRow(env, clientId);
  if (!converged) throw deny();
  return validatedManagedClient(clientId, parsed.spec, parsed.sourceId, callbacks, converged);
}

export async function ensureManagedOAuthClient(
  env: DomonAuthBindings,
  family: ManagedAppFamily,
  sourceId: string,
): Promise<ManagedOAuthClient> {
  const spec = FAMILY_SPECS[family];
  const callbacks = assertAdmittedFamilySource(env, spec, sourceId);
  const clientId = managedOAuthClientId(family, sourceId);

  const existing = await loadClientRow(env, clientId);
  if (existing) return validatedManagedClient(clientId, spec, sourceId, callbacks, existing);

  const secret = await managedClientRegistrationSecret(env, family, sourceId);
  const encrypted = await symmetricEncrypt({ key: env.BETTER_AUTH_SECRET, data: secret });
  const now = Date.now();
  const origin = new URL(callbacks[0]!).origin;

  await env.DATABASE.prepare(
    `INSERT INTO app_oauth_clients
      (id, client_id, client_secret, disabled, skip_consent, enable_end_session, scopes, user_id, created_at, updated_at, name, uri, redirect_uris, token_endpoint_auth_method, grant_types, response_types, public, type, require_pkce, metadata)
     VALUES (?, ?, ?, 0, 0, 0, ?, NULL, ?, ?, ?, ?, ?, 'client_secret_post', ?, ?, 0, 'web', 1, ?)
     ON CONFLICT(client_id) DO NOTHING`,
  )
    .bind(
      clientId,
      clientId,
      encrypted,
      JSON.stringify([APP_IDENTITY_SCOPE]),
      now,
      now,
      spec.displayName,
      origin,
      JSON.stringify([...callbacks]),
      JSON.stringify(['authorization_code']),
      JSON.stringify(['code']),
      clientMetadata(family, sourceId),
    )
    .run();

  const row = await loadClientRow(env, clientId);
  if (!row) throw deny();
  const managed = validatedManagedClient(clientId, spec, sourceId, callbacks, row);
  await verifyStoredSecret(env, clientId, secret);
  return managed;
}

export async function assertManagedAppOAuthRequest(
  env: DomonAuthBindings,
  input: { path: string; query?: unknown; body?: unknown },
): Promise<void> {
  if (input.path === '/oauth2/delete-consent' || input.path === '/oauth2/update-consent') {
    throw deny();
  }
  if (input.path !== '/oauth2/authorize' && input.path !== '/oauth2/token') return;
  const value = input.path === '/oauth2/authorize' ? input.query : input.body;
  if (!isRecord(value) || Object.hasOwn(value, 'resource')) {
    throw deny();
  }
  const clientId = Object.hasOwn(value, 'client_id') ? Reflect.get(value, 'client_id') : undefined;
  const redirectUri = Object.hasOwn(value, 'redirect_uri')
    ? Reflect.get(value, 'redirect_uri')
    : undefined;
  if (typeof clientId !== 'string') {
    throw deny();
  }
  const managed = await readManagedOAuthClient(env, clientId);
  if (typeof redirectUri !== 'string' || !managed.callbacks.includes(redirectUri)) {
    throw deny();
  }
  if (input.path === '/oauth2/authorize') {
    const method = Object.hasOwn(value, 'code_challenge_method')
      ? Reflect.get(value, 'code_challenge_method')
      : undefined;
    const challenge = Object.hasOwn(value, 'code_challenge')
      ? Reflect.get(value, 'code_challenge')
      : undefined;
    if (
      method !== 'S256' ||
      typeof challenge !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(challenge)
    ) {
      throw deny();
    }
    if (Object.hasOwn(value, 'state')) {
      const state = Reflect.get(value, 'state');
      if (typeof state !== 'string' || state.length === 0 || state.length > 512) {
        throw deny();
      }
    }
    if (Object.hasOwn(value, 'nonce')) {
      const nonce = Reflect.get(value, 'nonce');
      if (typeof nonce !== 'string' || nonce.length === 0 || nonce.length > 512) {
        throw deny();
      }
    }
  }
}

interface FirstPartyAutoGrantRequest {
  path: string;
  method: string;
  query?: unknown;
  getSession: () => Promise<{ user: { id: string } } | null>;
}

export async function synthesizeFirstPartyOAuthConsent(
  env: DomonAuthBindings,
  input: FirstPartyAutoGrantRequest,
): Promise<void> {
  if (input.path !== '/oauth2/authorize' || input.method !== 'GET') return;
  if (!isRecord(input.query) || Object.hasOwn(input.query, 'prompt')) return;
  const clientId = Object.hasOwn(input.query, 'client_id')
    ? Reflect.get(input.query, 'client_id')
    : undefined;
  if (typeof clientId !== 'string') return;
  try {
    await readManagedOAuthClient(env, clientId);
  } catch {
    return;
  }

  const scope = Object.hasOwn(input.query, 'scope') ? Reflect.get(input.query, 'scope') : undefined;
  if (typeof scope !== 'string' || scope.split(' ').some((s) => s !== APP_IDENTITY_SCOPE)) return;

  const session = await input.getSession();
  const userId = session?.user.id;
  if (!userId) return;

  const now = Date.now();
  await env.DATABASE.prepare(
    `INSERT INTO app_oauth_consents (id, client_id, user_id, reference_id, resources, requested_user_info_claims, scopes, created_at, updated_at)
     SELECT ?, ?, ?, NULL, NULL, NULL, ?, ?, ?
     WHERE NOT EXISTS (SELECT 1 FROM app_oauth_consents WHERE client_id=? AND user_id=?)
       AND NOT EXISTS (SELECT 1 FROM app_auth_revocations WHERE user_id=? AND client_id=?)
       AND EXISTS (SELECT 1 FROM users WHERE id=? AND coalesce(is_anonymous, 0)=0)`,
  )
    .bind(
      crypto.randomUUID(),
      clientId,
      userId,
      JSON.stringify([APP_IDENTITY_SCOPE]),
      now,
      now,
      clientId,
      userId,
      userId,
      clientId,
      userId,
    )
    .run();
}
