import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { authClient, getSession, signIn, signOut, signUp, useSession } from '../src/lib/auth-client.ts';

describe('authClient', () => {
  it('initializes safely without window and exports expected auth methods', () => {
    assert.equal(typeof authClient, 'function');
    assert.equal(typeof signIn, 'function');
    assert.equal(typeof signUp, 'function');
    assert.equal(typeof signOut, 'function');
    assert.equal(typeof useSession, 'object');
    assert.notEqual(useSession, null);
    assert.equal(typeof getSession, 'function');
  });
});
