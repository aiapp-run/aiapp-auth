import { SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { createDomonAuthApp } from '../src/index';

const OVERSIZED = 'x'.repeat(97 * 1024);

function extractCookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

describe('config-snapshot streaming 413 early-cancel boundary', () => {
  const app = createDomonAuthApp();
  let cookie = '';

  beforeAll(async () => {
    const email = `streaming-413-${crypto.randomUUID().slice(0, 8)}@domon.test`;
    const signUp = await SELF.fetch('https://domon.test/api/auth/sign-up/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://domon.test' },
      body: JSON.stringify({ email, password: 'DomonTestPassword123!', name: 'Streaming 413' }),
    });
    expect(signUp.status).toBe(200);
    cookie = extractCookieHeader(signUp.headers.getSetCookie());
  });

  it('answers 413 from the declared content-length before any body read', async () => {
    const res = await app.fetch(
      new Request('https://domon.test/api/dsh/config-snapshot', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          'content-length': String(96 * 1024 + 1024),
        },
        body: JSON.stringify({ entries: { k: { value: 1, updated_at: 1 } } }),
      }),
    );
    expect(res.status).toBe(413);
    expect((await res.json()) as { error: string }).toMatchObject({ error: 'PAYLOAD_TOO_LARGE' });
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('cancels an undeclared oversized streaming body mid-read and answers 413', async () => {
    const res = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        Cookie: cookie,
        'content-type': 'application/json',
      },
      body: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(OVERSIZED));
          controller.close();
        },
        cancel() {},
      }),
    });
    expect(res.status).toBe(413);
    expect((await res.json()) as { code: string }).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('streams an undeclared within-limit body past auth without cancelling it early', async () => {
    const res = await SELF.fetch('https://domon.test/api/dsh/config-snapshot', {
      method: 'PUT',
      headers: {
        Cookie: cookie,
        'content-type': 'application/json',
      },
      body: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(JSON.stringify({ entries: {} })));
          controller.close();
        },
        cancel() {},
      }),
    });
    expect([400, 401, 200]).toContain(res.status);
  });

  it('Wave 104: readBoundedJsonResponse rejects >16-digit Infinity Content-Length overflow immediately', async () => {
    const { readBoundedJsonResponse } = await import('../src/lib/request-guards');
    const overflowRes = new Response('{"ok":true}', {
      status: 200,
      headers: { 'content-length': '9'.repeat(320) },
    });
    expect(await readBoundedJsonResponse(overflowRes, 1024)).toEqual({ ok: false, error: 'body_too_large' });
  });

  it('readBoundedJsonResponse cancels oversized chunked Request streams and supports allowEmpty', async () => {
    const { readBoundedJsonResponse } = await import('../src/lib/request-guards');
    let cancelled = false;
    const bigReq = new Request('https://domon.test/api/product-auth/token', {
      method: 'POST',
      body: new ReadableStream<Uint8Array>({
        pull(controller) {
          controller.enqueue(new Uint8Array(2048).fill(65));
        },
        cancel() {
          cancelled = true;
        },
      }),
    });
    expect(await readBoundedJsonResponse(bigReq, 4096)).toEqual({ ok: false, error: 'body_too_large' });
    expect(cancelled).toBe(true);

    const emptyReq = new Request('https://domon.test/api/product-auth/token', { method: 'POST', body: '' });
    expect(await readBoundedJsonResponse(emptyReq, 4096, 64, true)).toEqual({ ok: true, value: {} });
  });
});
