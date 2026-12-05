#!/usr/bin/env node
// Publish a list of DORMANT, KEY-EXPOSED EOAs to AnomalyOracle (layer 4), built only from public chain data.
//
//   exposed  : the address has sent a transaction (its public key is recoverable from the signature)
//   dormant  : it has not sent anything for --dormant-blocks blocks
//   plain EOA: no code (EIP-7702-delegated accounts excluded)
//   holding  : balance >= --min-balance
//
// refBalance = balance * (1 - margin) (default margin 2%): incoming funds never matter, small outflows (an EOA
// cannot spend without signing, so any outflow already breaks dormancy) are tolerated by the margin; a challenger
// can only take the bond if a listed address fell below its refBalance during the challenge window, which means
// the list was wrong. After the window, a >= 90% drop (DROP_BPS) of >= THRESHOLD listed addresses raises YELLOW.
//
// The full list is written to deployments/anomaly-<network>.json (public: challengers and reporters need it).
//
// usage: node anomaly/publish.mjs [--from-block N] [--dormant-blocks 20] [--min-balance 1] [--max 256] [--margin-bps 200]
import { formatEther, parseEther, getAddress } from 'viem';
import { publicClient, walletFor, deployerAccount, loadDeployment, abi, log, NETWORK, chain, deploymentId, scanBlocks } from '../lib/config.mjs';
import { buildList, loadLists, saveLists } from './lists.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const dep = loadDeployment();
const local = NETWORK === 'local';
const FROM = BigInt(opt('--from-block', String(local ? dep.deployBlock ?? 0 : dep.worldStartBlock ?? dep.deployBlock)));
// On shared networks the demo list covers only wallets funded by the deployer (our demo world).
const SCOPED = !local;
const DORMANT = BigInt(opt('--dormant-blocks', local ? '20' : '12000'));
const MIN_BALANCE = parseEther(opt('--min-balance', local ? '1' : '0.01'));
const MAX = Number(opt('--max', '256'));
const MARGIN_BPS = BigInt(opt('--margin-bps', '200'));
const oracleAbi = abi('AnomalyOracle');
const owner = walletFor(deployerAccount());

async function main() {
  await deploymentId(dep);
  const latest = await publicClient.getBlockNumber();
  if (latest - FROM < DORMANT) log('anomaly', `note: scan window (${latest - FROM} blocks) shorter than dormancy (${DORMANT}); dormancy is judged within the window`);
  const lastSent = new Map(); // address -> last block it sent a tx
  const ours = new Set();
  const me = getAddress(owner.account.address);
  await scanBlocks(FROM, latest, (block) => {
    for (const tx of block.transactions) {
      lastSent.set(getAddress(tx.from), block.number);
      if (getAddress(tx.from) === me && tx.to && tx.value > 0n) ours.add(getAddress(tx.to));
    }
  });
  if (SCOPED) for (const a of [...lastSent.keys()]) if (!ours.has(a)) lastSent.delete(a);
  const exclude = new Set([getAddress(owner.account.address)]);
  const candidates = [];
  for (const [addr, last] of lastSent) {
    if (exclude.has(addr) || latest - last < DORMANT) continue;
    const [bal, code, nonce] = await Promise.all([
      publicClient.getBalance({ address: addr, blockNumber: latest }),
      publicClient.getCode({ address: addr, blockNumber: latest }),
      publicClient.getTransactionCount({ address: addr, blockNumber: latest }),
    ]);
    if (code && code !== '0x') continue;
    if (nonce === 0 || bal < MIN_BALANCE) continue;
    candidates.push({ addr, balance: bal, lastSent: Number(last) });
  }
  candidates.sort((a, b) => (b.balance > a.balance ? 1 : -1));
  const entries = candidates.slice(0, MAX).map((c) => ({ ...c, refBalance: (c.balance * (10_000n - MARGIN_BPS)) / 10_000n }));
  log('anomaly', `scanned ${FROM}..${latest}: ${lastSent.size} exposed senders, ${entries.length} dormant (>= ${DORMANT} blocks) plain EOAs holding >= ${formatEther(MIN_BALANCE)} MON`);
  const threshold = await publicClient.readContract({ address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'THRESHOLD' });
  if (entries.length < threshold) {
    log('anomaly', `only ${entries.length} entries but the oracle needs ${threshold} drained addresses to alarm; not publishing`);
    process.exit(1);
  }
  const { root } = buildList(entries);
  const bond = await publicClient.readContract({ address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'MIN_BOND' });
  const { request, result: id } = await publicClient.simulateContract({
    account: owner.account, address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'publish', args: [root, entries.length], value: bond,
  });
  const hash = await owner.writeContract({ ...request, chain, gas: 200_000n });
  const r = await publicClient.waitForTransactionReceipt({ hash });
  if (r.status !== 'success') throw new Error('publish reverted');
  const onchain = await publicClient.readContract({ address: dep.AnomalyOracle, abi: oracleAbi, functionName: 'lists', args: [id] });
  const store = loadLists(dep);
  store.lists.push({
    id: Number(id), root, publishedBlock: Number(r.blockNumber), challengeEnds: Number(onchain[3]), activeEnds: Number(onchain[4]),
    dormantBlocks: Number(DORMANT), marginBps: Number(MARGIN_BPS),
    entries: entries.map((e) => ({ addr: e.addr, refBalance: e.refBalance.toString(), lastSent: e.lastSent })),
  });
  saveLists(store);
  log('anomaly', `list #${id} published in block ${r.blockNumber}: root ${root}, ${entries.length} addresses, bond ${formatEther(bond)} MON; challenge window until block ${onchain[3]}`);
  for (const e of entries) log('anomaly', `  ${e.addr}  ref ${formatEther(e.refBalance)} MON  (last sent in block ${e.lastSent})`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
