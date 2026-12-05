#!/usr/bin/env node
// KANARYA canary key generation.
//
//   node keygen/keygen.mjs full  <seed-text>  [--out file]   full-strength secp256k1 canary (nobody knows k)
//   (graduated canaries are multi-party: see graduated/contribute.mjs; no single party ever knows k)
//   node keygen/keygen.mjs bn254 <seed-text>  [--out file]   full-strength BN254 G1 canary
//
// Full-strength: seed = keccak256(utf8(seed-text)); try-and-increment hash-to-curve, identical to the
// on-chain verification in Secp256k1Canary.createFullStrength / Bn254Canary.createFullStrength.
//
// Graduated (DEMO ONLY): the deployer knows k. In production k would be the sum of k_i chosen by several
// parties from the small range (P = sum P_i), so no single party knows it. The secret is written to
// demo-keys/ (gitignored) so the live demo can verify the kangaroo solver's answer.
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { keccak256, toHex } from 'viem';
import { secpHashToCurve, bn254HashToCurve, addressOfPoint, hex32 } from '../lib/curves.mjs';

const [, , mode, arg, ...rest] = process.argv;
const outIdx = rest.indexOf('--out');
const out = outIdx >= 0 ? rest[outIdx + 1] : null;

function emit(obj) {
  const json = JSON.stringify(obj, (_, v) => (typeof v === 'bigint' ? hex32(v) : v), 2);
  if (out) {
    mkdirSync(dirname(resolve(out)), { recursive: true });
    writeFileSync(out, json + '\n');
    console.error(`wrote ${out}`);
  }
  console.log(json);
}

if (mode === 'full') {
  if (!arg) throw new Error('seed text required');
  const seed = keccak256(toHex(arg));
  const { counter, x, y } = secpHashToCurve(seed);
  emit({ scheme: 'SECP256K1', kind: 'full-strength', seedText: arg, seed, counter: Number(counter), x, y, address: addressOfPoint(x, y) });
} else if (mode === 'bn254') {
  if (!arg) throw new Error('seed text required');
  const seed = keccak256(toHex(arg));
  const { counter, x, y } = bn254HashToCurve(seed);
  emit({ scheme: 'BN254', kind: 'full-strength', seedText: arg, seed, counter: Number(counter), x, y });
} else {
  console.error('usage: keygen.mjs full <seed-text> | bn254 <seed-text>  [--out file]');
  process.exit(1);
}
