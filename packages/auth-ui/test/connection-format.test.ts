import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatConnectedClientName,
  formatConnectedScopes,
  parseScopeTokens,
} from '../src/lib/connection-format.ts';

describe('connection-format', () => {
  it('uses registered client names when provided and stays brand-neutral without guessing from clientId prefixes', () => {
    assert.equal(
      formatConnectedClientName('comfyui_demo', 'Workflow Studio'),
      'Workflow Studio',
    );
    assert.equal(formatConnectedClientName('storefront-demo'), 'storefront-demo');
    assert.equal(formatConnectedClientName('domon-test'), 'domon-test');
    assert.equal(formatConnectedClientName('dsh_example', '   '), 'dsh_example');
    assert.equal(formatConnectedClientName('app-1', 'bad\u0000name'), 'app-1');
    assert.equal(formatConnectedClientName('app-1', 'x'.repeat(200)), 'app-1');
  });

  it('parses JSON-array and space-delimited scope strings safely without JSON.parse', () => {
    assert.deepEqual(parseScopeTokens('["app:identity"]'), ['app:identity']);
    assert.deepEqual(parseScopeTokens('["openid", "profile", "email", "openid"]'), [
      'openid',
      'profile',
      'email',
    ]);
    assert.deepEqual(parseScopeTokens('app:identity profile'), ['app:identity', 'profile']);
    assert.deepEqual(parseScopeTokens('bad\u0000scope'), []);
    assert.deepEqual(parseScopeTokens('a'.repeat(5000)), []);
  });

  it('formats known scopes with localized labels and keeps custom scopes readable', () => {
    const labels = {
      identity: 'Basic identity verification',
      profile: 'Profile info',
      email: 'Email address',
    };
    assert.equal(
      formatConnectedScopes('["app:identity"]', labels),
      'Basic identity verification',
    );
    assert.equal(
      formatConnectedScopes('openid profile email custom:read', labels),
      'Basic identity verification · Profile info · Email address · custom:read',
    );
    assert.equal(formatConnectedScopes('[]', labels), '');
    assert.equal(formatConnectedScopes('   ', labels), '');
  });
});
