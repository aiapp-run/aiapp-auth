import assert from 'node:assert/strict';
import test from 'node:test';
import { readBoundedJsonResponse } from '../src/lib/bounded-json.ts';
import { readBoundedTextResponse } from '../../dsh-auth/src/boundary.ts';

test('readBoundedJsonResponse and readBoundedTextResponse reject non-decimal Content-Length and cancel body', async () => {
  for (const badCl of ['0x10', '1e2', '-5', 'abc', '   ']) {
    let authCancelled = false;
    const authBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{}'));
      },
      cancel() {
        authCancelled = true;
      },
    });
    await assert.rejects(
      () =>
        readBoundedJsonResponse(
          new Response(authBody, { status: 200, headers: { 'content-length': badCl } }),
          1024,
        ),
      /Invalid Content-Length header/,
    );
    assert.equal(authCancelled, true, `expected auth-ui body cancel for content-length=${JSON.stringify(badCl)}`);

    let sharedCancelled = false;
    const sharedBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{}'));
      },
      cancel() {
        sharedCancelled = true;
      },
    });
    const res = await readBoundedTextResponse(
      new Response(sharedBody, { status: 200, headers: { 'content-length': badCl } }),
      1024,
    );
    assert.deepEqual(res, { ok: false, error: 'too_large' });
    assert.equal(sharedCancelled, true, `expected shared boundary body cancel for content-length=${JSON.stringify(badCl)}`);
  }
});
