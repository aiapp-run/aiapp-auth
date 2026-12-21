const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_JSON_INSPECT_NODES = 4096;

/** Iterative prototype-pollution, depth, and node-count guard (safe against deep-nesting stack overflow). */
export function hasPrototypePollutionKey(
  value: unknown,
  maxDepth = 32,
  maxNodes = MAX_JSON_INSPECT_NODES,
): boolean {
  const seen = new Set<object>();
  const stack: { readonly node: unknown; readonly depth: number }[] = [{ node: value, depth: 0 }];
  let nodes = 0;

  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) continue;
    const { node, depth } = current;
    if (node === null || typeof node !== 'object') continue;
    nodes += 1;
    if (nodes > maxNodes || depth > maxDepth) return true;
    if (seen.has(node)) continue;
    seen.add(node);

    if (Array.isArray(node)) {
      if (node.length > 0 && depth + 1 > maxDepth) return true;
      if (nodes + stack.length + node.length > maxNodes) return true;
      for (let i = node.length - 1; i >= 0; i -= 1) {
        stack.push({ node: node[i], depth: depth + 1 });
      }
      continue;
    }

    const keys = Object.getOwnPropertyNames(node);
    if (keys.length > 0 && depth + 1 > maxDepth) return true;
    if (nodes + stack.length + keys.length > maxNodes) return true;
    for (const key of keys) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
      stack.push({ node: Reflect.get(node, key), depth: depth + 1 });
    }
  }
  return false;
}

export type BoundedJsonParseResult =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: 'body_too_large' | 'invalid_json' | 'unsafe_json' };

/** Parses JSON with bounded character length, iterative depth/node limits, and prototype-pollution rejection. */
const sharedEncoder = new TextEncoder();

export function parseBoundedJson(
  text: string,
  maxBytes: number,
  maxDepth = 32,
): BoundedJsonParseResult {
  if (text.length > maxBytes || sharedEncoder.encode(text).byteLength > maxBytes) {
    return { ok: false, error: 'body_too_large' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: 'invalid_json' };
  }
  if (/"__proto__"\s*:/.test(text) || hasPrototypePollutionKey(parsed, maxDepth)) {
    return { ok: false, error: 'unsafe_json' };
  }
  return { ok: true, value: parsed };
}

export function isForbiddenProtoKey(key: string): boolean {
  return FORBIDDEN_PROTO_KEYS.has(key);
}

const sharedUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function isRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    return false;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      return false;
    }
  }
  return true;
}

export function isLoopbackHostname(
  hostname: string,
  includeLocalhostSubdomains = false,
): boolean {
  const normalized = hostname.toLowerCase();
  if (
    normalized === '127.0.0.1' ||
    normalized === 'localhost' ||
    normalized === '::1' ||
    normalized === '[::1]'
  ) {
    return true;
  }
  return includeLocalhostSubdomains && normalized.endsWith('.localhost');
}

export function isAllowedHttpOriginOrCallbackUrl(raw: string): boolean {
  if (raw.length === 0 || raw.length > 2048 || /[\x00-\x1f\x7f]/.test(raw)) {
    return false;
  }
  try {
    const url = new URL(raw);
    if (url.username || url.password || url.hash) return false;
    if (url.protocol === 'https:') return true;
    return url.protocol === 'http:' && isLoopbackHostname(url.hostname, true);
  } catch {
    return false;
  }
}

export function decodeBase64UrlToBytes(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  try {
    const raw = atob(padded);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) {
      bytes[i] = raw.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export function decodeBase64UrlUtf8(value: string): string | null {
  const bytes = decodeBase64UrlToBytes(value);
  if (!bytes) return null;
  try {
    return sharedUtf8Decoder.decode(bytes);
  } catch {
    return null;
  }
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', sharedEncoder.encode(input));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function importHmacSha256Key(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    sharedEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

export async function computeWeakEtag(payload: unknown): Promise<string> {
  return `W/"${await sha256Hex(JSON.stringify(payload))}"`;
}

export function jsonNoStoreResponse(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  const payload = body === null ? null : JSON.stringify(body);
  return new Response(payload, {
    status,
    headers: {
      'Content-Type': 'application/json; charset=UTF-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

export function methodNotAllowedResponse(allowedMethods: readonly string[]): Response {
  return jsonNoStoreResponse({ error: 'METHOD_NOT_ALLOWED' }, 405, {
    Allow: allowedMethods.join(', '),
  });
}

export function notAcceptableResponse(method = 'GET'): Response {
  return jsonNoStoreResponse(method === 'HEAD' ? null : { error: 'NOT_ACCEPTABLE' }, 406);
}

export async function cancelResponseBody(res: Request | Response): Promise<void> {
  await res.body?.cancel().catch(() => {});
}

export type BoundedTextReadResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly error: 'body_too_large' | 'invalid_text' };

export async function readBoundedTextResponse(
  res: Request | Response,
  maxBytes: number,
): Promise<BoundedTextReadResult> {
  const rawLength = res.headers.get('content-length');
  if (rawLength !== null) {
    const trimmedLength = rawLength.trim();
    if (!/^[0-9]+$/.test(trimmedLength)) {
      await cancelResponseBody(res);
      return { ok: false, error: 'invalid_text' };
    }
    const declared = Number.parseInt(trimmedLength, 10);
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      await cancelResponseBody(res);
      return { ok: false, error: 'body_too_large' };
    }
  }
  let text: string;
  if (res.body !== null) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    let totalBytes = 0;
    const parts: string[] = [];
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, error: 'body_too_large' };
        }
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
      text = parts.join('');
    } catch {
      await reader.cancel().catch(() => {});
      return { ok: false, error: 'invalid_text' };
    } finally {
      reader.releaseLock();
    }
  } else {
    try {
      text = await res.text();
    } catch {
      return { ok: false, error: 'invalid_text' };
    }
    if (sharedEncoder.encode(text).byteLength > maxBytes) {
      return { ok: false, error: 'body_too_large' };
    }
  }
  return { ok: true, text };
}

export async function readBoundedJsonResponse(
  res: Request | Response,
  maxBytes: number,
  maxDepth = 64,
  allowEmpty = false,
): Promise<BoundedJsonParseResult> {
  const read = await readBoundedTextResponse(res, maxBytes);
  if (!read.ok) {
    return {
      ok: false,
      error: read.error === 'body_too_large' ? 'body_too_large' : 'invalid_json',
    };
  }
  if (allowEmpty && read.text === '') {
    return { ok: true, value: {} };
  }
  return parseBoundedJson(read.text, maxBytes, maxDepth);
}

function splitHeaderListOutsideQuotes(header: string): string[] | null {
  const items: string[] = [];
  let start = 0;
  let inQuotes = false;
  for (let i = 0; i < header.length; i += 1) {
    const ch = header[i];
    if (ch === '"' && header[i - 1] !== '\\') {
      inQuotes = !inQuotes;
    } else if (ch === ',' && !inQuotes) {
      items.push(header.slice(start, i));
      start = i + 1;
    }
  }
  if (inQuotes) return null;
  items.push(header.slice(start));
  return items;
}

function parseAcceptQuality(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?)$/.test(trimmed)) {
    return null;
  }
  return Number(trimmed);
}

/**
 * Evaluate RFC 9110 Section 12.5.1 `Accept` negotiation for a single target media type.
 * Absent `Accept` allows any representation; `q=0` or disjoint ranges return false (406).
 */
export function acceptsMediaType(acceptHeader: string | undefined, targetMediaType: string): boolean {
  if (acceptHeader === undefined) return true;
  if (/[\u0000-\u0008\u000a-\u001f\u007f\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/.test(acceptHeader)) return false;
  const trimmed = acceptHeader.trim();
  if (trimmed.length === 0) return true;

  const [targetTypeRaw, targetSubtypeRaw] = targetMediaType.toLowerCase().split('/');
  if (!targetTypeRaw || !targetSubtypeRaw) return false;

  const ranges = splitHeaderListOutsideQuotes(trimmed);
  if (!ranges) return false;

  let bestSpecificity = 0;
  let bestQ = 0;

  for (const rawRange of ranges) {
    const parts = rawRange.split(';');
    const mediaRange = parts[0]?.trim().toLowerCase() ?? '';
    const slashIdx = mediaRange.indexOf('/');
    if (slashIdx <= 0 || slashIdx !== mediaRange.lastIndexOf('/')) {
      continue;
    }
    const type = mediaRange.slice(0, slashIdx).trim();
    const subtype = mediaRange.slice(slashIdx + 1).trim();
    if (!type || !subtype) continue;

    let specificity = 0;
    if (type === targetTypeRaw && subtype === targetSubtypeRaw) {
      specificity = 3;
    } else if (type === targetTypeRaw && subtype === '*') {
      specificity = 2;
    } else if (type === '*' && subtype === '*') {
      specificity = 1;
    }
    if (specificity === 0) continue;

    let q = 1;
    let validParams = true;
    for (let i = 1; i < parts.length; i += 1) {
      const param = parts[i]?.trim();
      if (!param) continue;
      const eqIdx = param.indexOf('=');
      if (eqIdx <= 0) {
        validParams = false;
        break;
      }
      const key = param.slice(0, eqIdx).trim().toLowerCase();
      const val = param.slice(eqIdx + 1).trim().replace(/^"(.*)"$/, '$1');
      if (key === 'q') {
        const parsedQ = parseAcceptQuality(val);
        if (parsedQ === null) {
          validParams = false;
          break;
        }
        q = parsedQ;
      }
    }
    if (!validParams) continue;

    if (specificity > bestSpecificity || (specificity === bestSpecificity && q > bestQ)) {
      bestSpecificity = specificity;
      bestQ = q;
    }
  }

  return bestSpecificity > 0 && bestQ > 0;
}

const AUTH_COOKIE_NAMES = new Set([
  'better-auth.session_token',
  '__Secure-better-auth.session_token',
  'auth_token',
]);

export function hasDuplicateAuthCookie(rawCookieHeader: string | null | undefined): boolean {
  if (!rawCookieHeader) return false;
  const seen = new Set<string>();
  for (const part of rawCookieHeader.split(/[;,]/)) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = part.slice(0, eqIdx).trim();
    if (!AUTH_COOKIE_NAMES.has(name)) continue;
    if (seen.has(name)) return true;
    seen.add(name);
  }
  return false;
}

function hasValidContentType(
  contentType: string | undefined,
  matchesMediaType: (mediaType: string) => boolean,
): boolean {
  if (!contentType) return false;
  const parts = contentType.split(';');
  const mediaType = parts[0]?.trim().toLowerCase() ?? '';
  if (!matchesMediaType(mediaType)) {
    return false;
  }
  for (let i = 1; i < parts.length; i += 1) {
    const param = parts[i]?.trim();
    if (!param) continue;
    const eqIdx = param.indexOf('=');
    if (eqIdx <= 0) return false;
    const key = param.slice(0, eqIdx).trim().toLowerCase();
    const rawVal = param.slice(eqIdx + 1).trim();
    const val = rawVal.replace(/^"(.*)"$/, '$1').toLowerCase();
    if (key === 'charset' && val !== 'utf-8' && val !== 'utf8') {
      return false;
    }
  }
  return true;
}

export function isJsonContentType(contentType: string | undefined): boolean {
  return hasValidContentType(
    contentType,
    (mediaType) =>
      mediaType === 'application/json' ||
      (mediaType.startsWith('application/') && mediaType.endsWith('+json')),
  );
}

export function isFormUrlEncodedContentType(contentType: string | undefined): boolean {
  return hasValidContentType(
    contentType,
    (mediaType) => mediaType === 'application/x-www-form-urlencoded',
  );
}

const VALID_ENTITY_TAG_RE = /^(?:W\/)?"[^"]+"$/;

export function parseEntityTagList(header: string): readonly string[] | null {
  const trimmed = header.trim();
  if (trimmed.length === 0) return null;
  if (trimmed === '*') return ['*'];

  const tokens: string[] = [];
  let start = 0;
  let inQuotes = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === '"' && trimmed[i - 1] !== '\\') {
      inQuotes = !inQuotes;
    } else if (ch === ',' && !inQuotes) {
      const token = trimmed.slice(start, i).trim();
      if (!VALID_ENTITY_TAG_RE.test(token)) return null;
      tokens.push(token);
      start = i + 1;
    }
  }
  if (inQuotes) return null;
  const last = trimmed.slice(start).trim();
  if (!VALID_ENTITY_TAG_RE.test(last)) return null;
  tokens.push(last);
  return tokens;
}

export function matchesIfNoneMatch(header: string | undefined, etag: string): boolean {
  if (!header) return false;
  const tokens = parseEntityTagList(header);
  if (!tokens) return false;
  if (tokens.length === 1 && tokens[0] === '*') return true;
  const target = etag.replace(/^W\//, '');
  return tokens.some((candidate) => candidate.replace(/^W\//, '') === target);
}

export function validateContentLength(
  rawContentLength: string | undefined,
  maxBytes: number,
): 'ok' | 'invalid' | 'too_large' {
  if (rawContentLength === undefined) return 'ok';
  const trimmed = rawContentLength.trim();
  if (!/^\d+$/.test(trimmed)) return 'invalid';
  const bytes = Number(trimmed);
  if (!Number.isSafeInteger(bytes)) return 'invalid';
  if (bytes > maxBytes) return 'too_large';
  return 'ok';
}

const MAX_HEADER_COUNT = 64;
const MAX_HEADER_VALUE_BYTES = 8192;
const MAX_TOTAL_HEADER_BYTES = 16384;
const HEADER_CONTROL_CHAR_RE = /[\u0000-\u0008\u000a-\u001f\u007f]/;
const FORWARDED_HOST_RE = /^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$/;

function isValidForwardedPort(raw: string): boolean {
  if (!/^\d{1,5}$/.test(raw)) return false;
  const port = Number(raw);
  return Number.isSafeInteger(port) && port >= 1 && port <= 65535;
}

export function buildTimeoutSignal(timeoutMs: number, signal?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (signal === undefined) {
    return timeoutSignal;
  }
  if (typeof AbortSignal.any !== 'function') {
    throw new TypeError('AbortSignal.any is required to combine the caller signal and timeout');
  }
  return AbortSignal.any([signal, timeoutSignal]);
}

export function isValidForwardedHost(raw: string): boolean {
  if (HEADER_CONTROL_CHAR_RE.test(raw)) return false;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 255 || trimmed.includes(',')) return false;
  const match = FORWARDED_HOST_RE.exec(trimmed);
  if (!match) return false;
  if (match[1] !== undefined && !isValidForwardedPort(match[1])) return false;
  return true;
}

const FORWARDED_KEY_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;
const FORWARDED_VAL_RE = /^[A-Za-z0-9._:/[\]-]+$/;

export function isValidForwardedHeader(raw: string): boolean {
  if (HEADER_CONTROL_CHAR_RE.test(raw) || raw.length > 512 || raw.trim().length === 0) {
    return false;
  }
  const entries = raw.split(',');
  if (entries.length > 16) return false;
  return entries.every((entry) => {
    const trimmedEntry = entry.trim();
    if (trimmedEntry.length === 0) return false;
    const pairs = trimmedEntry.split(';');
    if (pairs.length > 8) return false;
    return pairs.every((pair) => {
      const eqIdx = pair.indexOf('=');
      if (eqIdx <= 0) return false;
      const key = pair.slice(0, eqIdx).trim().toLowerCase();
      const rawVal = pair.slice(eqIdx + 1).trim();
      if (!FORWARDED_KEY_RE.test(key) || rawVal.length === 0) return false;
      let val = rawVal;
      if (rawVal.startsWith('"')) {
        if (rawVal.length < 2 || !rawVal.endsWith('"')) return false;
        val = rawVal.slice(1, -1);
        if (val.includes('"') || val.includes('\\') || val.length === 0) return false;
      } else if (!FORWARDED_VAL_RE.test(rawVal)) {
        return false;
      }
      if (key === 'proto') {
        const lowerProto = val.toLowerCase();
        return lowerProto === 'http' || lowerProto === 'https';
      }
      if (key === 'host') {
        return isValidForwardedHost(val);
      }
      return true;
    });
  });
}

export function extractBearerHeaderToken(rawAuthHeader: string | null | undefined): string | null {
  if (typeof rawAuthHeader !== 'string' || /[\u0000-\u001f\u007f]/.test(rawAuthHeader)) {
    return null;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(rawAuthHeader.trim());
  const candidate = match?.[1];
  if (!candidate || candidate.length > 8_192) {
    return null;
  }
  return candidate;
}

export function validateRequestHeaders(headers: Headers): 'ok' | 'invalid' | 'too_large' {
  let count = 0;
  let totalBytes = 0;
  for (const [name, value] of headers.entries()) {
    count += 1;
    if (count > MAX_HEADER_COUNT) return 'too_large';
    if (HEADER_CONTROL_CHAR_RE.test(name) || HEADER_CONTROL_CHAR_RE.test(value)) {
      return 'invalid';
    }
    const lower = name.toLowerCase();
    if (lower === 'x-forwarded-proto') {
      const proto = value.trim().toLowerCase();
      if (proto !== 'http' && proto !== 'https') return 'invalid';
    } else if (lower === 'x-forwarded-port') {
      if (!isValidForwardedPort(value.trim())) return 'invalid';
    } else if (lower === 'x-forwarded-host') {
      if (!isValidForwardedHost(value)) return 'invalid';
    } else if (lower === 'forwarded') {
      if (!isValidForwardedHeader(value)) return 'invalid';
    }
    const nameBytes = sharedEncoder.encode(name).byteLength;
    const valueBytes = sharedEncoder.encode(value).byteLength;
    if (valueBytes > MAX_HEADER_VALUE_BYTES) return 'too_large';
    totalBytes += nameBytes + valueBytes;
    if (totalBytes > MAX_TOTAL_HEADER_BYTES) return 'too_large';
  }
  return 'ok';
}

const MAX_QUERY_STRING_LENGTH = 2048;
const MAX_QUERY_PARAM_COUNT = 64;
const MAX_QUERY_PARAM_PART_LENGTH = 200;
const QUERY_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function validateQueryParams(url: URL): boolean {
  if (url.search.length > MAX_QUERY_STRING_LENGTH) return false;
  const seen = new Set<string>();
  for (const [key, value] of url.searchParams.entries()) {
    if (
      seen.has(key) ||
      seen.size >= MAX_QUERY_PARAM_COUNT ||
      FORBIDDEN_PROTO_KEYS.has(key) ||
      key.length > MAX_QUERY_PARAM_PART_LENGTH ||
      value.length > MAX_QUERY_PARAM_PART_LENGTH ||
      QUERY_CONTROL_CHAR_RE.test(key) ||
      QUERY_CONTROL_CHAR_RE.test(value)
    ) {
      return false;
    }
    seen.add(key);
    if (key === 'limit') {
      if (!/^\d+$/.test(value)) return false;
      const num = Number(value);
      if (!Number.isSafeInteger(num) || num < 1 || num > 100) return false;
    } else if (key === 'offset') {
      if (!/^\d+$/.test(value)) return false;
      const num = Number(value);
      if (!Number.isSafeInteger(num) || num < 0) return false;
    }
  }
  return true;
}

export function isCrossSiteFetch(secFetchSite: string | null | undefined): boolean {
  if (typeof secFetchSite !== 'string') return false;
  return secFetchSite
    .split(',')
    .some((token) => token.trim().toLowerCase() === 'cross-site');
}
