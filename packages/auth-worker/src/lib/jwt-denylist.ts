import type { KVNamespace } from '@cloudflare/workers-types';
import {
  decodeBase64UrlUtf8,
  isRecord,
  parseBoundedJson,
  sha256Hex,
} from './request-guards';

const DENYLIST_KEY_PREFIX = 'revoked:';
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 3600;

const computeTtlSeconds = (token: string): number | null => {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;
  const payloadText = decodeBase64UrlUtf8(parts[1]);
  if (payloadText === null) return null;
  const parsedResult = parseBoundedJson(payloadText, 16_384);
  if (!parsedResult.ok) return null;
  const parsed = parsedResult.value;
  if (!isRecord(parsed) || !Object.hasOwn(parsed, 'exp')) {
    return null;
  }
  const exp = Reflect.get(parsed, 'exp');
  if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= 0) return null;
  const remaining = exp - Math.floor(Date.now() / 1000);
  if (remaining <= 0) return null;
  return Math.min(Math.max(MIN_TTL_SECONDS, Math.floor(remaining)), MAX_TTL_SECONDS);
};

export const revokeToken = async (
  kv: KVNamespace,
  token: string,
): Promise<number | null> => {
  const ttl = computeTtlSeconds(token);
  if (ttl === null) return null;
  const hash = await sha256Hex(token);
  await kv.put(`${DENYLIST_KEY_PREFIX}${hash}`, '1', {
    expirationTtl: ttl,
  });
  return ttl;
};

export const isTokenRevoked = async (
  kv: KVNamespace,
  token: string,
): Promise<boolean> => {
  const hash = await sha256Hex(token);
  const value = await kv.get(`${DENYLIST_KEY_PREFIX}${hash}`);
  return value !== null;
};
