import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import { nextAuthModeFromTabKey } from '../src/lib/auth-mode-tabs.ts';

describe('auth mode tab keyboard behavior', () => {
  it('moves and wraps with arrow keys and jumps to either edge with Home and End', () => {
    assert.equal(nextAuthModeFromTabKey('ArrowRight', 'login'), 'register');
    assert.equal(nextAuthModeFromTabKey('ArrowRight', 'register'), 'login');
    assert.equal(nextAuthModeFromTabKey('ArrowLeft', 'register'), 'login');
    assert.equal(nextAuthModeFromTabKey('ArrowLeft', 'login'), 'register');
    assert.equal(nextAuthModeFromTabKey('Home', 'register'), 'login');
    assert.equal(nextAuthModeFromTabKey('End', 'login'), 'register');
    assert.equal(nextAuthModeFromTabKey('Enter', 'login'), null);
  });

  it('wires roving focus and keyboard activation to the standalone auth mode tabs', () => {
    const source = readFileSync(resolve(import.meta.dirname, '../src/components/EmailPasswordAuthForm.vue'), 'utf8');
    assert.match(source, /:tabindex="mode === 'login' \? 0 : -1"/);
    assert.match(source, /:tabindex="mode === 'register' \? 0 : -1"/);
    assert.equal((source.match(/@keydown="handleTabKeydown\('[^']+', \$event\)"/g) ?? []).length, 2);
    assert.match(source, /nextAuthModeFromTabKey\(event\.key, current\)/);
    assert.match(source, /\(next === 'login' \? loginTab : registerTab\)\.value\?\.focus\(\)/);
  });
});
