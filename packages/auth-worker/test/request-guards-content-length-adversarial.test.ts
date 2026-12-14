import { describe, expect, it } from 'vitest';
import { readBoundedJsonResponse } from '../src/lib/request-guards';

describe('readBoundedJsonResponse strict Content-Length boundary', () => {
  it('rejects malformed Content-Length and cancels response body', async () => {
    for (const badCl of ['-5', 'abc', '10, 20', '0x10', '   ']) {
      let cancelled = false;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"ok":true}'));
        },
        cancel() {
          cancelled = true;
        },
      });
      const res = new Response(body, {
        status: 200,
        headers: { 'content-length': badCl },
      });

      const parsed = await readBoundedJsonResponse(res, 1024);
      expect(parsed).toEqual({ ok: false, error: 'invalid_json' });
      expect(cancelled, `expected body cancel for content-length=${JSON.stringify(badCl)}`).toBe(true);
    }
  });
});
