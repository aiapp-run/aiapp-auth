const FORBIDDEN_PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DEFAULT_BOUNDED_JSON_MAX_BYTES = 2 * 1024 * 1024;
let sharedTextEncoder: TextEncoder | null = null;

function hasForbiddenPrototypeKeys(value: unknown, maxDepth = 16): boolean {
  const boundedMaxDepth = Number.isSafeInteger(maxDepth) && maxDepth >= 0 ? maxDepth : 16;
  const seen = new Set<object>();
  const stack: Array<readonly [unknown, number]> = [[value, 0]];
  while (stack.length > 0) {
    const entry = stack.pop();
    if (entry === undefined) continue;
    const [node, depth] = entry;
    if (node === null || typeof node !== 'object') continue;
    if (depth > boundedMaxDepth) return true;
    if (seen.has(node)) continue;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        stack.push([node[i], depth + 1]);
      }
      continue;
    }
    for (const key of Object.getOwnPropertyNames(node)) {
      if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) return true;
      stack.push([Reflect.get(node, key), depth + 1]);
    }
  }
  return false;
}

export async function readBoundedTextResponse(
  res: Response,
  maxBytes: number = DEFAULT_BOUNDED_JSON_MAX_BYTES,
): Promise<{ readonly ok: true; readonly text: string } | { readonly ok: false; readonly error: 'too_large' | 'invalid_utf8' }> {
  const rawLength = res.headers.get('content-length');
  if (rawLength !== null) {
    const trimmedLength = rawLength.trim();
    if (!/^[0-9]+$/.test(trimmedLength)) {
      if (res.body !== null) {
        await res.body.cancel().catch(() => {});
      }
      return { ok: false, error: 'too_large' };
    }
    const declared = Number(trimmedLength);
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      if (res.body !== null) {
        await res.body.cancel().catch(() => {});
      }
      return { ok: false, error: 'too_large' };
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
          return { ok: false, error: 'too_large' };
        }
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
      text = parts.join('');
    } catch {
      await reader.cancel().catch(() => {});
      return { ok: false, error: 'invalid_utf8' };
    } finally {
      reader.releaseLock();
    }
  } else {
    text = await res.text();
    if ((sharedTextEncoder ??= new TextEncoder()).encode(text).byteLength > maxBytes) {
      return { ok: false, error: 'too_large' };
    }
  }
  return { ok: true, text };
}

function parseJsonWithProtoGuard(
  raw: string,
  maxChars: number = DEFAULT_BOUNDED_JSON_MAX_BYTES,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: 'too_large' | 'invalid_json' | 'unsafe_json' } {
  if (raw.length > maxChars) {
    return { ok: false, error: 'too_large' };
  }
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return { ok: false, error: 'invalid_json' };
  }
  if (hasForbiddenPrototypeKeys(value)) {
    return { ok: false, error: 'unsafe_json' };
  }
  return { ok: true, value };
}

export async function readBoundedJsonResponse(
  res: Response,
  maxBytes: number = DEFAULT_BOUNDED_JSON_MAX_BYTES,
): Promise<{ readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: 'too_large' | 'invalid_json' }> {
  const textResult = await readBoundedTextResponse(res, maxBytes);
  if (!textResult.ok) {
    return { ok: false, error: textResult.error === 'too_large' ? 'too_large' : 'invalid_json' };
  }
  const guarded = parseJsonWithProtoGuard(textResult.text, maxBytes);
  if (!guarded.ok) {
    return { ok: false, error: guarded.error === 'too_large' ? 'too_large' : 'invalid_json' };
  }
  return { ok: true, value: guarded.value };
}
