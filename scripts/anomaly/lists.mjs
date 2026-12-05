// Dormant-exposed-EOA lists for AnomalyOracle (layer 4).
//
// A list is PUBLIC data: the optimistic oracle only works if anyone can check it during the challenge window and
// build alarm proofs afterwards, so the full list is published next to the deployment
// (deployments/anomaly-<network>.json), and only its Merkle root goes on-chain.
//
// Leaf (must match AnomalyOracle.leafOf): keccak256(bytes.concat(keccak256(abi.encode(address addr, uint256 refBalance))))
// = OpenZeppelin StandardMerkleTree over ['address', 'uint256'].
import { StandardMerkleTree } from '@openzeppelin/merkle-tree';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { getAddress } from 'viem';
import { ROOT, NETWORK } from '../lib/config.mjs';

export const LEAF_TYPES = ['address', 'uint256'];
const FILE = join(ROOT, 'deployments', `anomaly-${NETWORK}.json`);

export function buildList(entries) {
  const values = entries.map((e) => [getAddress(e.addr), BigInt(e.refBalance).toString()]);
  const tree = StandardMerkleTree.of(values, LEAF_TYPES);
  return { root: tree.root, tree, values };
}

export function proofFor(tree, addr) {
  for (const [i, v] of tree.entries()) if (getAddress(v[0]) === getAddress(addr)) return tree.getProof(i);
  throw new Error(`${addr} not in list`);
}

/** Lists file is bound to one deployment (oracle address + deploy block hash); a stale file is ignored. */
export function loadLists(dep) {
  const empty = { network: NETWORK, oracle: dep.AnomalyOracle, deployment: dep.deployBlockHash, lists: [] };
  if (!existsSync(FILE)) return empty;
  const j = JSON.parse(readFileSync(FILE, 'utf8'));
  if (!j.oracle || getAddress(j.oracle) !== getAddress(dep.AnomalyOracle) || !dep.deployBlockHash || j.deployment !== dep.deployBlockHash) return empty;
  return j;
}

export function saveLists(obj) {
  writeFileSync(FILE, JSON.stringify(obj, null, 2) + '\n');
}

export function treeOf(list) {
  return StandardMerkleTree.of(list.entries.map((e) => [getAddress(e.addr), BigInt(e.refBalance).toString()]), LEAF_TYPES);
}
