import { FORBIDDEN_PROTO_KEYS, hasControlOrBidiChars } from './boundary-safety.ts';

const DEFAULT_AUTH_UI_JSON_MAX_BYTES = 2 * 1024 * 1024;
const MAX_JSON_DEPTH = 32;
const sharedTextEncoder = new TextEncoder();

function hasUnsafeJsonKeys(value: unknown, maxDepth = MAX_JSON_DEPTH): boolean {
  const seen = new Set<object>();
  const stack: Array<{ readonly node: unknown; readonly depth: number }> = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) continue;
    const { node, depth } = current;
    if (node === null || typeof node !== 'object') continue;
    if (depth > maxDepth) return true;
    if (seen.has(node)) continue;
    seen.add(node);
    if (Array.isArray(node)) {
      if (node.length > 0 && depth + 1 > maxDepth) return true;
      for (const item of node) stack.push({ node: item, depth: depth + 1 });
      continue;
    }
    const keys = Object.getOwnPropertyNames(node);
    if (keys.length > 0 && depth + 1 > maxDepth) return true;
    for (const key of keys) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
      stack.push({ node: Reflect.get(node, key), depth: depth + 1 });
    }
  }
  return false;
}

export function authUiTimeoutSignal(timeoutMs = 15_000): AbortSignal | null {
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return AbortSignal.timeout(timeoutMs);
  }
  return null;
}

export function cancelResponseBody(res: Response): void {
  void res.body?.cancel().catch(() => {});
}

export async function fetchAuthUiResponse(
  url: string,
  errorMessage: string,
  init: RequestInit = {},
): Promise<Response> {
  const timeoutSignal = authUiTimeoutSignal();
  let signal = init.signal ?? timeoutSignal;
  if (init.signal) {
    if (typeof AbortSignal.any !== 'function') {
      throw new TypeError('AbortSignal.any is required to combine the caller signal and timeout');
    }
    if (timeoutSignal) {
      signal = AbortSignal.any([init.signal, timeoutSignal]);
    }
  }
  const res = await fetch(url, {
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'manual',
    ...init,
    signal,
  });
  if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400) || !res.ok) {
    cancelResponseBody(res);
    throw new Error(errorMessage);
  }
  return res;
}

export async function fetchBoundedJson(
  url: string,
  errorMessage: string,
  init: RequestInit = {},
  maxBytes: number = DEFAULT_AUTH_UI_JSON_MAX_BYTES,
): Promise<unknown> {
  const res = await fetchAuthUiResponse(url, errorMessage, init);
  return readBoundedJsonResponse(res, maxBytes);
}

export async function readBoundedJsonResponse(
  res: Response,
  maxBytes: number = DEFAULT_AUTH_UI_JSON_MAX_BYTES,
): Promise<unknown> {
  const rawLength = res.headers.get('content-length');
  if (rawLength !== null) {
    const trimmedLength = rawLength.trim();
    if (!/^[0-9]+$/.test(trimmedLength)) {
      cancelResponseBody(res);
      throw new Error('Invalid Content-Length header');
    }
    const declared = Number(trimmedLength);
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      cancelResponseBody(res);
      throw new Error('Response body too large');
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
          throw new Error('Response body too large');
        }
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
      text = parts.join('');
    } catch (err) {
      await reader.cancel().catch(() => {});
      throw err;
    } finally {
      reader.releaseLock();
    }
  } else {
    text = await res.text();
    if (sharedTextEncoder.encode(text).byteLength > maxBytes) {
      throw new Error('Response body too large');
    }
  }
  if (text.trim().length === 0) {
    throw new Error('Empty JSON response');
  }
  const parsed: unknown = JSON.parse(text);
  if (hasUnsafeJsonKeys(parsed)) {
    throw new Error('Unsafe JSON payload');
  }
  return parsed;
}

function extractRawErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  if (typeof err === 'object' && err !== null && !Array.isArray(err)) {
    const msg = Reflect.get(err, 'message');
    if (typeof msg === 'string') return msg;
  }
  return '';
}

export function sanitizeUiErrorMessage(err: unknown, fallback: string): string {
  const raw = extractRawErrorMessage(err);
  if (
    raw.length === 0 ||
    raw.length > 200 ||
    hasControlOrBidiChars(raw) ||
    /\bbearer\s+\S+/i.test(raw) ||
    /https?:\/\/[^\s/@]+:[^\s/@]+@/i.test(raw) ||
    /\b(?:sk-(?:ant-|proj-)?|ghp_|gho_|whsec_)[A-Za-z0-9_-]{6,}\b/.test(raw) ||
    /(?:\/(?:h[o]me|Users|root|var|etc|tmp|opt|srv|private)\/|[A-Za-z]:\\)/.test(raw) ||
    /\b(?:api[_-]?key|token|password|secret)\s*[:=]\s*\S+/i.test(raw)
  ) {
    return fallback;
  }
  return raw;
}
