import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CHAIN_RULES,
  CryptoAddressInput,
  validateCryptoAddress,
  detectAddressPoisoning,
} from '../dist/index.js';

test('exports CryptoAddressInput component and all 12 chain rules', () => {
  assert.equal(typeof CryptoAddressInput, 'function');
  assert.equal(Object.keys(CHAIN_RULES).length, 12);
});

test('validates Bitcoin Bech32 and rejects corrupted checksum', () => {
  const ok = validateCryptoAddress(
    'BTC',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.code, 'VALID_VERIFIED');

  const bad = validateCryptoAddress(
    'BTC',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5'
  );
  assert.equal(bad.valid, false);
  assert.equal(bad.code, 'INVALID_CHECKSUM');
});

test('enforces mandatory memo tags on XRP and XLM', () => {
  const missing = validateCryptoAddress(
    'XRP',
    'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe'
  );
  assert.equal(missing.valid, false);
  assert.equal(missing.code, 'MISSING_MANDATORY_MEMO');

  const ok = validateCryptoAddress(
    'XRP',
    'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
    '104729'
  );
  assert.equal(ok.valid, true);

  const badMemo = validateCryptoAddress(
    'XLM',
    'GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H',
    'x'.repeat(29)
  );
  assert.equal(badMemo.valid, false);
  assert.equal(badMemo.code, 'INVALID_MEMO_FORMAT');
});

test('flags address poisoning lookalike against trustedAddress', () => {
  const trusted = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const spoofed = '0x5aAeb0000000000000000000000000000000eAed';
  assert.equal(detectAddressPoisoning(spoofed, trusted), true);

  const res = validateCryptoAddress('EVM', spoofed, '', trusted);
  assert.equal(res.valid, false);
  assert.equal(res.code, 'ADDRESS_POISONING_ALERT');
});
