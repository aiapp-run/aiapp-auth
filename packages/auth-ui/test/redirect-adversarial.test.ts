import assert from 'node:assert/strict';
import test from 'node:test';
import { safeRedirectTarget } from '../src/lib/redirect.ts';

test('auth-ui safeRedirectTarget rejects encoded/double-encoded backslash, traversal, protocol-relative, and over-encoded paths', () => {
  for (const bad of [
    '/%5cevil.com',
    '/%255cevil.com',
    '/%2f/evil.com',
    '/%252f/evil.com',
    '/%2e%2e/admin',
    '/%252e%252e/admin',
    '/%252525252fadmin',
    '/%00/admin',
    '/%ZZ/admin',
  ]) {
    assert.equal(safeRedirectTarget(bad), '/', bad);
  }
  assert.equal(safeRedirectTarget('/auth/apps?panel=sessions'), '/auth/apps?panel=sessions');
  assert.equal(safeRedirectTarget('/detail?id=abc'), '/detail?id=abc');
});
