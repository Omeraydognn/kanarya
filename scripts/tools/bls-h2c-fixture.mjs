#!/usr/bin/env node
// Writes contracts/test/fixtures/bls_h2c.json: RFC 9380 hash_to_curve (BLS12381G1_XMD:SHA-256_SSWU_RO_) outputs
// computed with @noble/curves, used to cross-check the on-chain implementation in Bls12381Canary.
import { bls12_381 } from '@noble/curves/bls12-381';
import { keccak_256 } from '@noble/hashes/sha3';
import { writeFileSync } from 'node:fs';
import { BLS_DST } from '../lib/curves.mjs';

const enc = (p) => {
  const a = p.toAffine();
  return '0x' + '00'.repeat(16) + a.x.toString(16).padStart(96, '0') + '00'.repeat(16) + a.y.toString(16).padStart(96, '0');
};
const QUUX = 'QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_';
const te = new TextEncoder();
const out = {
  source: '@noble/curves bls12_381.G1.hashToCurve (RFC 9380). The QUUX entries are the RFC 9380 Appendix J.9.1 test vectors.',
  quuxDst: QUUX,
  kanaryaDst: BLS_DST,
  quux: {},
  kanarya: {},
};
for (const m of ['', 'abc', 'abcdef0123456789']) out.quux[m || 'empty'] = enc(bls12_381.G1.hashToCurve(te.encode(m), { DST: QUUX }));
const seed = keccak_256(te.encode('KANARYA BLS12-381 full-strength canary #0'));
out.kanarya.seed = '0x' + Buffer.from(seed).toString('hex');
out.kanarya.point = enc(bls12_381.G1.hashToCurve(seed, { DST: BLS_DST }));
writeFileSync(new URL('../../contracts/test/fixtures/bls_h2c.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log(JSON.stringify(out, null, 1));
