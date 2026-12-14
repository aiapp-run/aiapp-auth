import {
  decodeBase64UrlToBytes,
  decodeBase64UrlUtf8,
  importHmacSha256Key,
  isRecord,
  parseBoundedJson,
} from './request-guards';

const encoder = new TextEncoder();

const SESSION_JWT_ISSUER = 'domon-session';
const SESSION_JWT_TTL_SECONDS = 3600;

const HS256_HEADER_B64 = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';

export interface SessionJwtClaims {
  sub: string;
  email: string;
  name: string;
  sessionId?: string;
}

interface SessionJwtPayload extends SessionJwtClaims {
  iss: typeof SESSION_JWT_ISSUER;
  iat: number;
  exp: number;
}

interface SessionJwtEnv {
  BETTER_AUTH_SECRET: string;
}

const base64UrlEncode = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

export const signSessionJwt = async (
  claims: SessionJwtClaims,
  env: SessionJwtEnv,
  expiresAt?: number,
): Promise<string> => {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionJwtPayload = {
    ...claims,
    iss: SESSION_JWT_ISSUER,
    iat: now,
    exp: Math.min(
      now + SESSION_JWT_TTL_SECONDS,
      expiresAt === undefined ? Infinity : Math.floor(expiresAt / 1000),
    ),
  };
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${HS256_HEADER_B64}.${payloadB64}`;
  const key = await importHmacSha256Key(env.BETTER_AUTH_SECRET);
  const sigBytes = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(signingInput)));
  return `${signingInput}.${base64UrlEncode(sigBytes)}`;
};

export const verifySessionJwt = async (
  token: string,
  env: SessionJwtEnv,
): Promise<SessionJwtClaims | null> => {
  if (!env.BETTER_AUTH_SECRET) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== HS256_HEADER_B64 || !parts[1] || !parts[2]) return null;
  const sigBytes = decodeBase64UrlToBytes(parts[2]);
  if (!sigBytes) return null;

  const key = await importHmacSha256Key(env.BETTER_AUTH_SECRET);
  const valid = await crypto.subtle.verify(
    'HMAC',
    key,
    sigBytes,
    encoder.encode(`${parts[0]}.${parts[1]}`),
  );
  if (!valid) return null;

  const payloadText = decodeBase64UrlUtf8(parts[1]);
  if (payloadText === null) return null;

  const payloadResult = parseBoundedJson(payloadText, 16_384);
  if (!payloadResult.ok) return null;
  const parsed = payloadResult.value;

  if (!isRecord(parsed)) return null;
  const iss = Object.hasOwn(parsed, 'iss') ? Reflect.get(parsed, 'iss') : undefined;
  const exp = Object.hasOwn(parsed, 'exp') ? Reflect.get(parsed, 'exp') : undefined;
  const sub = Object.hasOwn(parsed, 'sub') ? Reflect.get(parsed, 'sub') : undefined;
  const email = Object.hasOwn(parsed, 'email') ? Reflect.get(parsed, 'email') : undefined;
  const name = Object.hasOwn(parsed, 'name') ? Reflect.get(parsed, 'name') : undefined;
  const rawSessionId = Object.hasOwn(parsed, 'sessionId')
    ? Reflect.get(parsed, 'sessionId')
    : undefined;

  if (iss !== SESSION_JWT_ISSUER) return null;
  if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= Math.floor(Date.now() / 1000)) {
    return null;
  }
  if (typeof sub !== 'string' || !sub) return null;
  if (typeof email !== 'string' || typeof name !== 'string') return null;
  const sessionId = typeof rawSessionId === 'string' && rawSessionId ? rawSessionId : undefined;

  return {
    sub,
    email,
    name,
    ...(sessionId !== undefined ? { sessionId } : {}),
  };
};
