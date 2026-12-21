import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { readBoundedJsonResponse } from '../src/lib/bounded-json.ts';

describe('readBoundedJsonResponse', () => {
  it('parses valid bounded JSON responses', async () => {
    const res = new Response(JSON.stringify({ ok: true }), { status: 200 });
    assert.deepEqual(await readBoundedJsonResponse(res, 1024), { ok: true });
  });

  it('rejects oversized Content-Length, oversized streams, and malformed JSON', async () => {
    const headerTooLarge = new Response('{}', {
      status: 200,
      headers: { 'content-length': '4096' },
    });
    await assert.rejects(() => readBoundedJsonResponse(headerTooLarge, 1024), /too large/);

    const streamTooLarge = new Response('x'.repeat(200), { status: 200 });
    await assert.rejects(() => readBoundedJsonResponse(streamTooLarge, 64), /too large/);

    const badJson = new Response('{not-json', { status: 200 });
    await assert.rejects(() => readBoundedJsonResponse(badJson, 1024), SyntaxError);
  });

  it('Wave 84: fails closed on invalid UTF-8 bytes and decodes split multi-byte UTF-8', async () => {
    const invalidUtf8 = new Response(new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d]), {
      status: 200,
    });
    await assert.rejects(() => readBoundedJsonResponse(invalidUtf8, 1024), TypeError);

    const encoded = new TextEncoder().encode('{"msg":"你好🚀"}');
    const splitStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoded.subarray(0, 10));
        controller.enqueue(encoded.subarray(10));
        controller.close();
      },
    });
    assert.deepEqual(await readBoundedJsonResponse(new Response(splitStream, { status: 200 }), 1024), {
      msg: '你好🚀',
    });
  });

  it('Wave 103: rejects prototype-pollution keys, >32 depth nesting, and >16-digit Content-Length overflow', async () => {
    await assert.rejects(
      () => readBoundedJsonResponse(new Response('{"__proto__":{"admin":true}}', { status: 200 }), 1024),
      /Unsafe JSON payload/,
    );
    let deep: Record<string, unknown> = { ok: true };
    for (let i = 0; i < 40; i++) deep = { nested: deep };
    await assert.rejects(
      () => readBoundedJsonResponse(new Response(JSON.stringify(deep), { status: 200 }), 8192),
      /Unsafe JSON payload/,
    );
    await assert.rejects(
      () =>
        readBoundedJsonResponse(
          new Response('{"ok":true}', { status: 200, headers: { 'content-length': '9'.repeat(320) } }),
          1024,
        ),
      /Response body too large/,
    );
  });

  it('Wave 126: sanitizeUiErrorMessage redacts Bearer tokens, credentialed URLs, control chars, and oversized errors', async () => {
    const { sanitizeUiErrorMessage } = await import('../src/lib/bounded-json.ts');
    assert.equal(sanitizeUiErrorMessage(new Error('Unable to revoke session'), 'Fallback'), 'Unable to revoke session');
    assert.equal(sanitizeUiErrorMessage(new Error('Bearer tok-123'), 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage(new Error('https://user:pass@evil.example/cb'), 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage(new Error('bad\nerr'), 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage(new Error('x'.repeat(201)), 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage({ message: 'Invalid credentials' }, 'Fallback'), 'Invalid credentials');
    assert.equal(sanitizeUiErrorMessage({ message: 'Bearer tok-123' }, 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage({ message: 'https://user:pass@evil.example/cb' }, 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage({ message: 'bad\u0000msg' }, 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage({ message: 'sk-live12345678' }, 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage({ message: 'password=secret' }, 'Fallback'), 'Fallback');
  });

  it('Wave 181B: handles Turnstile/OTP 429 rate-limit payloads and rejects Bidi spoofing in error messages', async () => {
    const { readBoundedJsonResponse, sanitizeUiErrorMessage } = await import('../src/lib/bounded-json.ts');

    const rateLimitRes = new Response(
      JSON.stringify({
        error: 'OTP_RATE_LIMITED',
        message: 'Too many OTP requests. Retry after 60s.',
        retryAfterSeconds: 60,
      }),
      { status: 429, headers: { 'content-type': 'application/json', 'retry-after': '60' } },
    );
    const parsedRateLimit = (await readBoundedJsonResponse(rateLimitRes)) as {
      error: string;
      message: string;
      retryAfterSeconds: number;
    };
    assert.equal(parsedRateLimit.error, 'OTP_RATE_LIMITED');
    assert.equal(parsedRateLimit.retryAfterSeconds, 60);
    assert.equal(
      sanitizeUiErrorMessage(parsedRateLimit, 'Please wait before retrying.'),
      'Too many OTP requests. Retry after 60s.',
    );

    const turnstileRes = new Response(
      JSON.stringify({
        error: 'TURNSTILE_FAILED',
        message: 'Turnstile verification failed\u202e',
      }),
      { status: 403, headers: { 'content-type': 'application/json' } },
    );
    const parsedTurnstile = await readBoundedJsonResponse(turnstileRes);
    assert.equal(
      sanitizeUiErrorMessage(parsedTurnstile, 'Verification failed. Please try again.'),
      'Verification failed. Please try again.',
    );
    assert.equal(sanitizeUiErrorMessage(new Error('OTP\u200b limit exceeded'), 'Fallback'), 'Fallback');
    assert.equal(sanitizeUiErrorMessage(new Error('\ufeffTurnstile error'), 'Fallback'), 'Fallback');

    for (const key of ['__proto__', 'constructor', 'prototype']) {
      const pollutedRes = new Response(`{"${key}":{"p":1},"ok":true}`, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
      await assert.rejects(() => readBoundedJsonResponse(pollutedRes), /Unsafe JSON payload/);
    }
  });

  it('Wave 211B: cancelResponseBody cancels stream safely and readBoundedJsonResponse rejects empty body', async () => {
    const { cancelResponseBody } = await import('../src/lib/bounded-json.ts');
    let cancelled = false;
    const res = new Response(
      new ReadableStream({
        cancel() {
          cancelled = true;
        },
      }),
      { status: 503 },
    );
    cancelResponseBody(res);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(cancelled, true);

    await assert.rejects(
      () => readBoundedJsonResponse(new Response('', { status: 200 })),
      /Empty JSON response/,
    );
  });

  it('Wave 226B: authUiTimeoutSignal returns an AbortSignal | null compatible with exactOptionalPropertyTypes', async () => {
    const { authUiTimeoutSignal } = await import('../src/lib/bounded-json.ts');
    const sig = authUiTimeoutSignal(5_000);
    assert.ok(sig instanceof AbortSignal);
    assert.equal(sig.aborted, false);
  });

  it('Wave 236: fetchAuthUiResponse cancels non-OK bodies and fetchBoundedJson parses bounded JSON', async () => {
    const { fetchAuthUiResponse, fetchBoundedJson } = await import('../src/lib/bounded-json.ts');
    const originalFetch = globalThis.fetch;
    let cancelled = false;
    try {
      globalThis.fetch = (async () =>
        new Response(
          new ReadableStream({
            cancel() {
              cancelled = true;
            },
          }),
          { status: 500 },
        )) as typeof fetch;
      await assert.rejects(
        () => fetchAuthUiResponse('/api/test', 'Custom failure'),
        /Custom failure/,
      );
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(cancelled, true);

      globalThis.fetch = (async (_input, init) => {
        assert.equal(init?.credentials, 'same-origin');
        assert.equal(init?.cache, 'no-store');
        assert.equal(init?.redirect, 'manual');
        assert.ok(init?.signal instanceof AbortSignal);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }) as typeof fetch;
      assert.deepEqual(await fetchBoundedJson('/api/test', 'Should not fail'), { ok: true });

      globalThis.fetch = (async () =>
        new Response(null, { status: 302, headers: { location: 'https://evil.test/' } })) as typeof fetch;
      await assert.rejects(
        () => fetchAuthUiResponse('/api/test', 'Redirect refused'),
        /Redirect refused/,
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('Wave 291: readBoundedJsonResponse preserves BOM-as-data fail-closed and rejects invalid UTF-8 stream', async () => {
    const bomBytes = new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]);
    await assert.rejects(() => readBoundedJsonResponse(new Response(bomBytes, { status: 200 })));

    const badUtf8 = new Uint8Array([0x7b, 0xfe, 0x7d]);
    await assert.rejects(() => readBoundedJsonResponse(new Response(badUtf8, { status: 200 })));
  });
});
