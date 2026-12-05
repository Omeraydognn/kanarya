// Shared curve helpers for KANARYA off-chain tooling.
// All constants are standard curve parameters (SEC 2 for secp256k1, EIP-196/197 for BN254, FIPS 186-4 for P-256)
// and are cross-checked against @noble/curves in curves.test.mjs.
import { keccak256, encodePacked, toHex } from 'viem';
import { secp256k1 } from '@noble/curves/secp256k1';

export const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
export const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const P256_A = P256_P - 3n;
export const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const BN254_N = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export function modpow(b, e, m) {
  let r = 1n;
  b %= m;
  if (b < 0n) b += m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const mod = (a, m) => ((a % m) + m) % m;

/** Try-and-increment hash-to-curve for y^2 = x^3 + b over F_p with p = 3 mod 4. y is chosen even.
 *  x_i = uint256(keccak256(abi.encodePacked(bytes32 seed, uint256 i))) mod p.
 *  Must match Secp256k1Canary.hashToX / createFullStrength exactly. */
export function hashToCurve(seed, { p, b, a = 0n, maxCounter = 64 }) {
  if (p % 4n !== 3n) throw new Error('sqrt shortcut requires p = 3 mod 4');
  for (let i = 0n; i < BigInt(maxCounter); i++) {
    const x = BigInt(keccak256(encodePacked(['bytes32', 'uint256'], [seed, i]))) % p;
    const rhs = mod(x * x * x + a * x + b, p);
    let y = modpow(rhs, (p + 1n) / 4n, p);
    if ((y * y) % p !== rhs) continue;
    if (y & 1n) y = p - y;
    return { counter: i, x, y };
  }
  throw new Error('no point found within maxCounter');
}

export const secpHashToCurve = (seed) => hashToCurve(seed, { p: SECP_P, b: 7n });
export const bn254HashToCurve = (seed) => hashToCurve(seed, { p: BN254_P, b: 3n });
export const p256HashToCurve = (seed) => hashToCurve(seed, { p: P256_P, a: P256_A, b: P256_B });

/** Ethereum address of an uncompressed secp256k1 point. */
export function addressOfPoint(x, y) {
  const h = keccak256(encodePacked(['uint256', 'uint256'], [x, y]));
  return ('0x' + h.slice(-40));
}

export function secpPubFromPriv(k) {
  const pt = secp256k1.ProjectivePoint.BASE.multiply(k).toAffine();
  return { x: pt.x, y: pt.y };
}

export const hex32 = (v) => toHex(v, { size: 32 });

/** Domain separation tag for the BLS12-381 full-strength canary keys (RFC 9380 hash_to_curve, random-oracle suite). */
export const BLS_DST = 'KANARYA-V01-CS01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_';
