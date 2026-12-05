import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1';
import { bn254 } from '@noble/curves/bn254';
import { p256 } from '@noble/curves/p256';
import { privateKeyToAddress } from 'viem/accounts';
import { keccak256, toHex } from 'viem';
import { SECP_P, SECP_N, BN254_P, BN254_N, P256_P, P256_B, secpHashToCurve, bn254HashToCurve, p256HashToCurve, addressOfPoint, secpPubFromPriv, hex32 } from './curves.mjs';

test('secp256k1 constants match noble', () => {
  assert.equal(SECP_P, secp256k1.CURVE.p);
  assert.equal(SECP_N, secp256k1.CURVE.n);
});

test('bn254 constants match noble and the spec', () => {
  assert.equal(BN254_P, bn254.fields.Fp.ORDER);
  assert.equal(BN254_N, bn254.fields.Fr.ORDER);
  assert.equal(BN254_N.toString(), '21888242871839275222246405745257275088548364400416034343698204186575808495617');
});

test('secp hash-to-curve point is valid', () => {
  const seed = keccak256(toHex('test-seed'));
  const { x, y } = secpHashToCurve(seed);
  const pt = secp256k1.ProjectivePoint.fromAffine({ x, y });
  pt.assertValidity();
  assert.equal(y & 1n, 0n);
});

test('bn254 hash-to-curve point satisfies y^2 = x^3 + 3', () => {
  const seed = keccak256(toHex('bn-seed'));
  const { x, y } = bn254HashToCurve(seed);
  assert.equal((y * y) % BN254_P, (x * x * x + 3n) % BN254_P);
});

test('addressOfPoint matches viem privateKeyToAddress', () => {
  const k = 0xc0ffeen;
  const { x, y } = secpPubFromPriv(k);
  assert.equal(addressOfPoint(x, y).toLowerCase(), privateKeyToAddress(hex32(k)).toLowerCase());
});

test('p256 constants and hash-to-curve point valid', () => {
  assert.equal(P256_P, p256.CURVE.p);
  assert.equal(P256_B, p256.CURVE.b);
  const { x, y } = p256HashToCurve(keccak256(toHex('p256-seed')));
  p256.ProjectivePoint.fromAffine({ x, y }).assertValidity();
});
