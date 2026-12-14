import { describe, expect, it } from 'vitest';
import { revokeDshSession } from '../src/lib/dsh-session';

describe('revokeDshSession response body cancellation', () => {
  it('cancels response body on both 204 and non-204 DSH revocation responses', async () => {
    let cancelled204 = false;
    let cancelled503 = false;

    const env204 = {
      DSH_ENABLED: '1',
      DSH_PLATFORM_SERVICE: {
        async fetch(): Promise<Response> {
          const fakeStream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new Uint8Array([1, 2, 3]));
            },
            cancel() {
              cancelled204 = true;
            },
          });
          // Simulate a Response-like object with a body on 204
          const res = new Response(fakeStream, { status: 200 });
          Object.defineProperty(res, 'status', { value: 204 });
          return res;
        },
      },
    };
    await revokeDshSession(env204, 'user-1', 'sess-1');
    expect(cancelled204).toBe(true);

    const env503 = {
      DSH_ENABLED: '1',
      DSH_PLATFORM_SERVICE: {
        async fetch(): Promise<Response> {
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('unavailable'));
            },
            cancel() {
              cancelled503 = true;
            },
          });
          return new Response(stream, { status: 503 });
        },
      },
    };
    await expect(revokeDshSession(env503, 'user-1', 'sess-1')).rejects.toThrow(
      'DSH session revocation unavailable',
    );
    expect(cancelled503).toBe(true);
  });
});
