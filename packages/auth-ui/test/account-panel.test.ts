import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ACCOUNT_PANELS, parseAccountPanel, parseAiPolicy } from '../src/lib/account-panel.ts';

describe('parseAccountPanel', () => {
  it('accepts every canonical account panel', () => {
    for (const panel of ACCOUNT_PANELS) {
      assert.equal(parseAccountPanel(panel), panel);
    }
  });

  it('rejects unknown strings and non-string values', () => {
    assert.equal(parseAccountPanel('unknown'), null);
    assert.equal(parseAccountPanel(''), null);
    assert.equal(parseAccountPanel('connections '), null);
    assert.equal(parseAccountPanel(null), null);
    assert.equal(parseAccountPanel(undefined), null);
    assert.equal(parseAccountPanel(42), null);
    assert.equal(parseAccountPanel(['connections']), null);
  });
});

describe('parseAiPolicy', () => {
  it('parses and trims valid AI policy payloads', () => {
    assert.deepEqual(
      parseAiPolicy({
        byokInferenceEnabled: true,
        dataBoundary: '  eu-west  ',
        modelOwnership: ' customer ',
      }),
      {
        byokInferenceEnabled: true,
        dataBoundary: 'eu-west',
        modelOwnership: 'customer',
      },
    );
  });

  it('rejects non-objects, arrays, and missing or invalid fields', () => {
    assert.equal(parseAiPolicy(null), null);
    assert.equal(parseAiPolicy('policy'), null);
    assert.equal(parseAiPolicy([]), null);
    assert.equal(
      parseAiPolicy({
        byokInferenceEnabled: 'true',
        dataBoundary: 'us',
        modelOwnership: 'domon',
      }),
      null,
    );
    assert.equal(
      parseAiPolicy({
        byokInferenceEnabled: false,
        dataBoundary: '   ',
        modelOwnership: 'domon',
      }),
      null,
    );
    assert.equal(
      parseAiPolicy({
        byokInferenceEnabled: false,
        dataBoundary: 'us',
        modelOwnership: '',
      }),
      null,
    );
  });
});

describe('parseAiPolicy error edges', () => {
  it('rejects whitespace-only trimmed fields', () => {
    assert.equal(
      parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: '   ', modelOwnership: 'x' }),
      null,
    );
    assert.equal(
      parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: 'x', modelOwnership: '\n\t ' }),
      null,
    );
  });

  it('rejects wrong-typed or missing required fields', () => {
    assert.equal(
      parseAiPolicy({ byokInferenceEnabled: 'yes', dataBoundary: 'x', modelOwnership: 'y' }),
      null,
    );
    assert.equal(parseAiPolicy({ dataBoundary: 'x', modelOwnership: 'y' }), null);
    assert.equal(parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: 'x' }), null);
  });

  it('Wave 170B: rejects control chars before .trim() and prototype-pollution keys', () => {
    assert.equal(
      parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: '\nus', modelOwnership: 'domon' }),
      null,
    );
    assert.equal(
      parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: 'us', modelOwnership: 'domon\x00' }),
      null,
    );
    assert.equal(
      parseAiPolicy(JSON.parse('{"__proto__":{"p":1},"byokInferenceEnabled":true,"dataBoundary":"us","modelOwnership":"domon"}')),
      null,
    );
  });

  it('Wave 179B: rejects Bidi and zero-width spoofing chars before .trim()', () => {
    for (const bad of ['\u202eus', 'us\u200b', '\ufeffus', 'us\u2066\u2069']) {
      assert.equal(
        parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: bad, modelOwnership: 'domon' }),
        null,
      );
      assert.equal(
        parseAiPolicy({ byokInferenceEnabled: true, dataBoundary: 'us', modelOwnership: bad }),
        null,
      );
    }
  });
});
