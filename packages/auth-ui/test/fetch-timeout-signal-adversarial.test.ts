import assert from 'node:assert/strict';
import test from 'node:test';
import { fetchAuthUiResponse } from '../src/lib/bounded-json.ts';

test('fetchAuthUiResponse combines caller AbortSignal with timeout signal instead of dropping timeout', async () => {
  const origFetch = globalThis.fetch;
  const timeoutDescriptor = Object.getOwnPropertyDescriptor(AbortSignal, 'timeout');
  const nativeTimeout = AbortSignal.timeout;
  let observedSignal: AbortSignal | null | undefined;
  Object.defineProperty(AbortSignal, 'timeout', {
    configurable: true,
    value: () => nativeTimeout(20),
  });
  Reflect.set(globalThis, 'fetch', async (_url: unknown, init?: RequestInit) => {
    const signal = init?.signal;
    observedSignal = signal;
    return new Promise<Response>((_resolve, reject) => {
      if (signal === null || signal === undefined) {
        reject(new Error('missing_request_signal'));
        return;
      }
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    });
  });

  try {
    const controller = new AbortController();
    const pending = fetchAuthUiResponse('/api/session', 'session failed', {
      signal: controller.signal,
    });
    await assert.rejects(pending, (error: unknown) => error instanceof Error && error.name === 'TimeoutError');

    assert.ok(observedSignal instanceof AbortSignal);
    assert.notEqual(observedSignal, controller.signal);
    assert.equal(observedSignal.aborted, true);
    assert.equal(controller.signal.aborted, false);
  } finally {
    Reflect.set(globalThis, 'fetch', origFetch);
    if (timeoutDescriptor !== undefined) {
      Object.defineProperty(AbortSignal, 'timeout', timeoutDescriptor);
    } else {
      Reflect.deleteProperty(AbortSignal, 'timeout');
    }
  }
});

test('fetchAuthUiResponse follows caller abort before timeout', async () => {
  const origFetch = globalThis.fetch;
  let observedSignal: AbortSignal | null | undefined;
  Reflect.set(globalThis, 'fetch', async (_url: unknown, init?: RequestInit) => {
    const signal = init?.signal;
    observedSignal = signal;
    return new Promise<Response>((_resolve, reject) => {
      if (signal === null || signal === undefined) {
        reject(new Error('missing_request_signal'));
        return;
      }
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    });
  });

  try {
    const controller = new AbortController();
    const pending = fetchAuthUiResponse('/api/session', 'session failed', {
      signal: controller.signal,
    });
    const reason = new Error('caller_aborted');
    controller.abort(reason);
    await assert.rejects(pending, (error: unknown) => error === reason);
    assert.ok(observedSignal instanceof AbortSignal);
    assert.notEqual(observedSignal, controller.signal);
    assert.equal(observedSignal.reason, reason);
  } finally {
    Reflect.set(globalThis, 'fetch', origFetch);
  }
});

test('fetchAuthUiResponse fails explicitly when AbortSignal.any is unavailable with a caller signal', async () => {
  const origFetch = globalThis.fetch;
  const originalDescriptor = Object.getOwnPropertyDescriptor(AbortSignal, 'any');
  let fetchCalled = false;
  Object.defineProperty(AbortSignal, 'any', { configurable: true, value: undefined });
  Reflect.set(globalThis, 'fetch', async () => {
    fetchCalled = true;
    return new Response('{}');
  });

  try {
    await assert.rejects(
      fetchAuthUiResponse('/api/session', 'session failed', {
        signal: new AbortController().signal,
      }),
      TypeError,
    );
    assert.equal(fetchCalled, false);
  } finally {
    Reflect.set(globalThis, 'fetch', origFetch);
    if (originalDescriptor === undefined) {
      Reflect.deleteProperty(AbortSignal, 'any');
    } else {
      Object.defineProperty(AbortSignal, 'any', originalDescriptor);
    }
  }
});
