#!/usr/bin/env node
// KANARYA honeypot watcher.
//
// Knows the SECRET trap list (demo-keys/traps.json, or TRAPS_FILE). On every new block (WebSocket newHeads,
// matching Monad's ~300 ms blocks; HTTP polling fallback) it reads each trap's balance/code. If a trap was spent
// from, it immediately submits HoneypotRegistry.trip(...) with the Merkle proof -> AlarmHub goes RED, then pokes
// GuardedVault.checkAlarm() so the Frozen event is emitted.
//
// The registry trusts the evidence, not the watcher: anyone holding the list can trip, so in production several
// independent watchers run (and the list can be split among them).
//
// usage: node watcher/watcher.mjs [--once] [--poll-ms 250]
import { formatEther } from 'viem';
import { readFileSync } from 'node:fs';
import {
  publicClient, wsClient, walletFor, deployerAccount, anvilAccount, loadDeployment, abi, GAS, log, NETWORK, chain, readSecret, deploymentId, operatorAccount, readMany
} from '../lib/config.mjs';
import { isCurrentList } from '../lib/traps.mjs';
import { privateKeyToAccount } from 'viem/accounts';

const args = process.argv.slice(2);
const once = args.includes('--once');
const pollMs = Number(args.includes('--poll-ms') ? args[args.indexOf('--poll-ms') + 1] : NETWORK === 'local' ? 250 : 2000);

const dep = loadDeployment();
const list = process.env.TRAPS_FILE ? JSON.parse(readFileSync(process.env.TRAPS_FILE, 'utf8')) : readSecret('traps.json');
const registryAbi = abi('HoneypotRegistry');
const vaultAbi = abi('GuardedVault');
const reporter = walletFor(
  operatorAccount('watcher'),
);

await deploymentId(dep);
if (!isCurrentList(list, dep)) {
  throw new Error(`trap list belongs to another deployment (registry ${list.registry ?? '?'}, deploy block ${list.deployment ?? '?'}): refusing to watch a stale list`);
}
const onchainRoot = await publicClient.readContract({ address: dep.HoneypotRegistry, abi: abi('HoneypotRegistry'), functionName: 'root' });
if (onchainRoot !== list.root) throw new Error(`trap list root ${list.root} != on-chain root ${onchainRoot}`);

const pending = new Set();
let lastBlock = 0n;
// One reporter account: submissions are serialized so concurrent trips never race on the nonce.
let submitQueue = Promise.resolve();
const enqueue = (fn) => (submitQueue = submitQueue.then(fn, fn));

async function checkTraps(blockNumber) {
  if (blockNumber <= lastBlock) return;
  lastBlock = blockNumber;
  // one Multicall3 eth_call per block for all traps (Monad's public RPC allows 20 req/s)
  const live = list.traps.filter((t) => !pending.has(t.leaf));
  const results = await readMany(
    live.map((t) => ({ address: dep.HoneypotRegistry, abi: registryAbi, functionName: 'isTriggered', args: [t.addr, t.token, BigInt(t.minBalance)] })),
    { blockNumber },
  );
  await Promise.all(
    live.map(async (t, i) => {
      const [triggered, bal] = results[i];
      if (!triggered) return;
      const already = await publicClient.readContract({ address: dep.HoneypotRegistry, abi: registryAbi, functionName: 'tripped', args: [t.leaf] });
      if (already) {
        pending.add(t.leaf);
        return;
      }
      pending.add(t.leaf);
      log('watcher', `!!! TRAP SPRUNG at block ${blockNumber}: ${t.addr} balance ${formatEther(bal)} < ${formatEther(BigInt(t.minBalance))} MON`);
      await enqueue(() => report(t));
    }),
  );
}

async function report(t) {
  try {
    const hash = await reporter.writeContract({
      chain, account: reporter.account, address: dep.HoneypotRegistry, abi: registryAbi, functionName: 'trip',
      args: [t.addr, t.token, BigInt(t.minBalance), t.salt, t.proof], gas: GAS.trip,
    });
    const r = await publicClient.waitForTransactionReceipt({ hash });
    if (r.status !== 'success') throw new Error(`trip tx ${hash} reverted`);
    log('watcher', `trip() mined in block ${r.blockNumber} -> AlarmHub SECP256K1 = RED`);
    const observed = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'frozenObserved' });
    if (!observed) {
      const h2 = await reporter.writeContract({ chain, account: reporter.account, address: dep.GuardedVault, abi: vaultAbi, functionName: 'checkAlarm', gas: GAS.checkAlarm });
      await publicClient.waitForTransactionReceipt({ hash: h2 });
      log('watcher', `GuardedVault.checkAlarm() -> Frozen(SECP256K1)`);
    }
  } catch (e) {
    log('watcher', `trip failed: ${e.shortMessage || e.message}`);
    pending.delete(t.leaf);
  }
}

async function main() {
  log('watcher', `watching ${list.traps.length} secret traps on ${NETWORK} (registry ${dep.HoneypotRegistry})`);
  if (once) {
    await checkTraps(await publicClient.getBlockNumber());
    return;
  }
  let usingWs = false;
  try {
    const ws = wsClient();
    ws.watchBlocks({
      onBlock: (b) => b?.number !== undefined && checkTraps(b.number).catch((e) => log('watcher', e.shortMessage || e.message)),
      onError: (e) => log('watcher', `ws error: ${e.message}`),
      emitOnBegin: true,
    });
    usingWs = true;
    log('watcher', `subscribed to newHeads over WebSocket`);
  } catch (e) {
    log('watcher', `WebSocket unavailable (${e.message}); polling`);
  }
  // belt and braces: also poll (cheap, and covers WS drops)
  setInterval(async () => {
    try {
      await checkTraps(await publicClient.getBlockNumber());
    } catch (e) {
      if (!usingWs) log('watcher', e.message);
    }
  }, pollMs);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
