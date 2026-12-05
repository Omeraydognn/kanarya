// Keccak Lamport one-time signatures. Must match contracts/src/libraries/Lamport.sol and test/utils/LamportKey.sol.
//   sk[i][b] = keccak256(abi.encode(bytes32 seed, uint256 i, uint256 b))
//   pk[i][b] = keccak256(sk[i][b]);  pkHash = keccak256(pk[0][0] || pk[0][1] || ... || pk[255][1])
//   bit_i(m) = (m >> (255 - i)) & 1  (MSB first)
import { keccak256, encodeAbiParameters, concat } from 'viem';

export function lamportKey(seed) {
  const sk = [];
  const pk = [];
  for (let i = 0; i < 256; i++) {
    const s0 = keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }, { type: 'uint256' }], [seed, BigInt(i), 0n]));
    const s1 = keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }, { type: 'uint256' }], [seed, BigInt(i), 1n]));
    sk.push([s0, s1]);
    pk.push([keccak256(s0), keccak256(s1)]);
  }
  const pkHash = keccak256(concat(pk.flat()));
  return { seed, sk, pk, pkHash };
}

export function lamportSign(key, message) {
  const m = BigInt(message);
  const sig = [];
  const other = [];
  for (let i = 0; i < 256; i++) {
    const bit = Number((m >> BigInt(255 - i)) & 1n);
    sig.push(key.sk[i][bit]);
    other.push(key.pk[i][1 - bit]);
  }
  return { sig, other };
}

export function lamportVerify(pkHash, message, sig, other) {
  const m = BigInt(message);
  const flat = [];
  for (let i = 0; i < 256; i++) {
    const bit = Number((m >> BigInt(255 - i)) & 1n);
    const rev = keccak256(sig[i]);
    flat.push(...(bit === 0 ? [rev, other[i]] : [other[i], rev]));
  }
  return keccak256(concat(flat)) === pkHash;
}
