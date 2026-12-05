#!/usr/bin/env node
// AnomalyOracle monitor: anyone can run it, it needs only the PUBLIC lists (deployments/anomaly-<network>.json).
//
// Every block, for every list:
//   - challenge window: if a listed address fell below its refBalance (or got code), the list is wrong ->
//     challenge() and take the publisher's bond (keeps publishers honest);
//   - active window: if >= THRESHOLD listed addresses dropped by >= DROP_BPS, call alarm() with their Merkle
//     proofs -> AlarmHub SECP256K1 YELLOW (statistical evidence: never RED).
// The contract re-reads every balance itself; the monitor's view is only a hint.
//
// usage: node anomaly/monitor.mjs [--once] [--poll-ms 250]
import { formatEther, getAddress, parseAbi } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { publicClient, walletFor, anvilAccount, deployerAccount, loadDeployment, abi, log, NETWORK, chain, sleep, revertReason, deploymentId, operatorAccount } from '../lib/config.mjs';
import { loadLists, treeOf, proofFor } from './lists.mjs';

const args = process.argv.slice(2);
const once = args.includes('--once');
const pollMs = Number(args.includes('--poll-ms') ? args[args.indexOf('--poll-ms') + 1] : NETWORK === 'local' ? 250 : 2000);
const dep = loadDeployment();
const oracleAbi = abi('AnomalyOracle');
const reporter = walletFor(operatorAccount('monitor'));

let THRESHOLD, DROP_BPS;
const done = new Set(); // list ids that fired, were invalidated or expired

async function gasFor(req) {
  const est = await publicClient.estimateContractGas({ account: reporter.account, ...req });
  return (est * 12n) / 10n; // Monad charges the limit: keep it tight
}

const MC3 = chain.contracts?.multicall3?.address;
const mc3Abi = parseAbi(['function getEthBalance(address) view returns (uint256)']);
/** Balances in one Multicall3 call where available; code is only needed during the challenge window. */
async function balancesOf(entries, withCode) {
  const bals = MC3
    ? await publicClient.multicall({ contracts: entries.map((e) => ({ address: MC3, abi: mc3Abi, functionName: 'getEthBalance', args: [e.addr] })), allowFailure: false })
    : await Promise.all(entries.map((e) => publicClient.getBalance({ address: e.addr })));
  const codes = withCode ? await Promise.all(entries.map((e) => publicClient.getCode({ address: e.addr }))) : [];
  return entries.map((e, i) => ({ ...e, ref: BigInt(e.refBalance), bal: bals[i], hasCode: withCode && !!codes[i] && codes[i] !== '0x' }));
}

async function tick(block) {
  const { lists } = loadLists(dep); // re-read: the publisher may add lists while we run
  for (const list of lists) {
    if (done.has(list.id)) continue;
    const st = await publicClient.readContract({ address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'lists', args: [BigInt(list.id)] });
    const [, root, , challengeEnds, activeEnds, , invalidated, , fired] = st;
    if (root !== list.root) {
      log('monitor', `list #${list.id}: local root ${list.root} != on-chain ${root}; ignoring`);
      done.add(list.id);
      continue;
    }
    if (invalidated || fired || block > activeEnds) {
      done.add(list.id);
      continue;
    }
    const tree = treeOf(list);
    const inWindow = block <= challengeEnds;
    const rows = await balancesOf(list.entries, inWindow);
    if (block <= challengeEnds) {
      const bad = rows.find((r) => r.bal < r.ref || r.hasCode);
      if (!bad) continue;
      const req = { address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'challenge', args: [BigInt(list.id), bad.addr, bad.ref, proofFor(tree, bad.addr)] };
      try {
        const hash = await reporter.writeContract({ chain, account: reporter.account, ...req, gas: await gasFor(req) });
        await publicClient.waitForTransactionReceipt({ hash });
        log('monitor', `list #${list.id} CHALLENGED: ${bad.addr} holds ${formatEther(bad.bal)} < ref ${formatEther(bad.ref)} during the window -> bond taken, list invalid`);
        done.add(list.id);
      } catch (e) {
        log('monitor', `challenge failed: ${await revertReason(e)}`);
      }
      continue;
    }
    const drained = rows.filter((r) => r.bal * 10_000n <= r.ref * (10_000n - DROP_BPS));
    if (drained.length < THRESHOLD) continue;
    drained.sort((a, b) => (BigInt(getAddress(a.addr)) < BigInt(getAddress(b.addr)) ? -1 : 1)); // strictly increasing
    const req = {
      address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'alarm',
      args: [BigInt(list.id), drained.map((r) => r.addr), drained.map((r) => r.ref), drained.map((r) => proofFor(tree, r.addr))],
    };
    log('monitor', `list #${list.id}: ${drained.length} dormant exposed wallets drained (>= ${Number(DROP_BPS) / 100}% drop), threshold ${THRESHOLD}`);
    try {
      const hash = await reporter.writeContract({ chain, account: reporter.account, ...req, gas: await gasFor(req) });
      const r = await publicClient.waitForTransactionReceipt({ hash });
      if (r.status !== 'success') throw new Error('reverted');
      log('monitor', `alarm() mined in block ${r.blockNumber} -> AlarmHub SECP256K1 >= YELLOW (anomaly oracle can never raise RED)`);
      done.add(list.id);
    } catch (e) {
      log('monitor', `alarm failed: ${await revertReason(e)}`);
    }
  }
}

async function main() {
  await deploymentId(dep);
  [THRESHOLD, DROP_BPS] = await Promise.all([
    publicClient.readContract({ address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'THRESHOLD' }),
    publicClient.readContract({ address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'DROP_BPS' }),
  ]).then(([t, d]) => [Number(t), BigInt(d)]);
  const { lists } = loadLists(dep);
  log('monitor', `AnomalyOracle ${dep.AnomalyOracle}: ${lists.length} list(s), threshold ${THRESHOLD}, drop ${Number(DROP_BPS) / 100}%`);
  let last = 0n;
  for (;;) {
    try {
      const b = await publicClient.getBlockNumber();
      if (b > last) {
        last = b;
        await tick(b).catch((e) => log('monitor', e.shortMessage || e.message));
      }
    } catch (e) {
      log('monitor', `rpc error (retrying): ${e.shortMessage || e.message}`); // transient network/DNS errors must not kill the monitor
    }
    if (once) return;
    await sleep(pollMs);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
