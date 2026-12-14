import test from 'node:test';
import assert from 'node:assert/strict';
import { isSafeObjectRecord } from '../src/lib/boundary-safety.ts';

test('isSafeObjectRecord rejects objects with non-enumerable prototype-pollution own keys', () => {
  const payload: Record<string, unknown> = { ok: true };
  Object.defineProperty(payload, 'constructor', {
    value: { polluted: true },
    enumerable: false,
  });
  assert.equal(isSafeObjectRecord(payload), false);
  assert.equal(isSafeObjectRecord({ ok: true }), true);
});
