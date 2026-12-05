import test from 'node:test';
import assert from 'node:assert/strict';
import { keccak256, toHex } from 'viem';
import { lamportKey, lamportSign, lamportVerify } from './lamport.mjs';

test('lamport sign/verify roundtrip and tamper detection', () => {
  const k = lamportKey(keccak256(toHex('alice-pq-seed-0')));
  const m = keccak256(toHex('hello'));
  const { sig, other } = lamportSign(k, m);
  assert.ok(lamportVerify(k.pkHash, m, sig, other));
  assert.ok(!lamportVerify(k.pkHash, keccak256(toHex('hellO')), sig, other));
});
