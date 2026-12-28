import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatConnectedClientName,
  formatConnectedScopes,
  parseScopeTokens,
} from '../src/lib/connection-format.ts';

describe('connection-format', () => {
  it('maps known client IDs to human-readable product names and preserves unknown IDs', () => {
    assert.equal(formatConnectedClientName('comfyui_domon-comfyui'), 'ComfyUI Studio');
    assert.equal(formatConnectedClientName('domon-web'), 'DomonAI Workspace');
    assert.equal(formatConnectedClientName('aiapp-store'), 'AI App Store');
    assert.equal(formatConnectedClientName('aiapp_store'), 'AI App Store');
    assert.equal(formatConnectedClientName('dsh-site'), 'DSH Workspace');
    assert.equal(formatConnectedClientName('vivari-studio'), 'Vivari Studio');
    assert.equal(formatConnectedClientName('gitcell-local'), 'GitCell');
    assert.equal(formatConnectedClientName('custom-partner-app'), 'custom-partner-app');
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
