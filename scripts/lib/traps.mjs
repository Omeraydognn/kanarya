// The SECRET honeypot list (demo-keys/traps.json) and its Merkle root.
//
// Leaves: OZ StandardMerkleTree over (address addr, address token, uint256 minBalance, bytes32 salt), i.e.
// keccak256(bytes.concat(keccak256(abi.encode(addr, token, minBalance, salt)))) as HoneypotRegistry expects.
// Only the root goes on-chain; the salt makes leaves unguessable even for someone who suspects an address.
import { StandardMerkleTree } from '@openzeppelin/merkle-tree';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { getAddress } from 'viem';
import { DEMO_KEYS, NETWORK, readSecret, writeSecret, loadDeployment, saveDeployment, abi, send, GAS, log, publicClient, deploymentId } from './config.mjs';

const LEAF_TYPES = ['address', 'address', 'uint256', 'bytes32'];
const FILE = 'traps.json';

/**
 * The secret list is bound to ONE deployment (registry address + deploy block hash). A list written for an older
 * deployment (e.g. a previous local chain, where anvil reuses the same addresses) is never merged into a new root:
 * its addresses would read as "spent" on the new chain and publishing them would arm false alarms.
 */
export function isCurrentList(t, dep) {
  return !!t && t.network === NETWORK && !!t.registry && getAddress(t.registry) === getAddress(dep.HoneypotRegistry) &&
    !!dep.deployBlockHash && t.deployment === dep.deployBlockHash;
}

export function loadTraps(dep = loadDeployment()) {
  const empty = { network: NETWORK, registry: dep.HoneypotRegistry, deployment: dep.deployBlockHash, root: null, traps: [] };
  if (!existsSync(join(DEMO_KEYS, FILE))) return empty;
  const t = readSecret(FILE);
  return isCurrentList(t, dep) ? t : empty;
}

/** Refuse to arm a trap that is already "sprung" (balance below threshold or code present). */
async function assertArmed(trap, registry) {
  const [triggered, bal] = await publicClient.readContract({
    address: registry, abi: abi('HoneypotRegistry'), functionName: 'isTriggered', args: [trap.addr, trap.token, BigInt(trap.minBalance)],
  });
  if (triggered) throw new Error(`refusing to publish trap ${trap.addr}: already triggered (balance ${bal} < ${trap.minBalance} or has code)`);
}

export function buildTree(traps) {
  const values = traps.map((e) => [e.addr, e.token, e.minBalance.toString(), e.salt]);
  const tree = StandardMerkleTree.of(values, LEAF_TYPES);
  return {
    root: tree.root,
    traps: traps.map((e, i) => ({ ...e, minBalance: e.minBalance.toString(), leaf: tree.leafHash(values[i]), proof: tree.getProof(i) })),
  };
}

/** Add traps to the secret list, rebuild the tree and publish the new root on-chain. */
export async function addTrapsAndPublish(newTraps, ownerWallet) {
  const dep = loadDeployment();
  await deploymentId(dep);
  const cur = loadTraps(dep);
  const all = [...cur.traps.map(({ leaf, proof, ...t }) => t), ...newTraps];
  for (const t of all) await assertArmed(t, dep.HoneypotRegistry);
  const { root, traps } = buildTree(all);
  await send(ownerWallet, { address: dep.HoneypotRegistry, abi: abi('HoneypotRegistry'), functionName: 'setRoot', args: [root], gas: GAS.setRoot });
  writeSecret(FILE, { network: NETWORK, registry: dep.HoneypotRegistry, deployment: dep.deployBlockHash, root, traps });
  dep.honeypotRoot = root;
  dep.honeypotCount = traps.length;
  saveDeployment(dep);
  log('traps', `root ${root} published for ${traps.length} traps (addresses stay off-chain)`);
  return { root, traps };
}
