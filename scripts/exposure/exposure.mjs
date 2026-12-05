#!/usr/bin/env node
// Attack-surface measurement: what share of MON sits in EOAs whose public key is already on-chain?
//
// An EOA with nonce > 0 has signed at least one transaction, so its secp256k1 public key can be recovered from the
// chain — it is exposed to a "long-range" (at-rest) attack by anyone who can break secp256k1 given the public key.
//
// Method (a SAMPLE, not a census — Monad full nodes don't serve arbitrary historical state and there is no
// public holder index):
//   1. Scan the last --blocks blocks; collect every tx sender and recipient address.
//   2. Read balances, keep the --top largest, drop contracts (code length > 0; note EIP-7702-delegated EOAs have
//      code too and are counted as contracts here — conservative).
//   3. exposed = nonce > 0.  Metric: sum(balance of exposed) / sum(balance of all sampled EOAs).
//   Precompile/system addresses (< 0x10000, e.g. the 0x1000 staking precompile) are excluded.
// Bias: tx senders are exposed by definition; recipients balance that out only partially. Reported as a sample.
//
// usage: NETWORK=mainnet node exposure/exposure.mjs [--blocks 400] [--top 150] [--out ../deployments/exposure.json]
import { writeFileSync } from 'node:fs';
import { createPublicClient, http, formatEther } from 'viem';
import { chain, RPC_URL, NETWORK, sleep, log, ROOT } from '../lib/config.mjs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const BLOCKS = BigInt(opt('--blocks', '400'));
const TOP = Number(opt('--top', '150'));
const OUT = opt('--out', join(ROOT, 'deployments/exposure.json'));
// public RPC: 20 rps, 100/batch -> batch 25 calls, pace requests
const client = createPublicClient({ chain, transport: http(RPC_URL, { batch: { batchSize: 25, wait: 20 }, retryCount: 5, retryDelay: 500 }) });

async function paced(items, fn, perSec = 15) {
  const out = [];
  for (let i = 0; i < items.length; i += perSec) {
    const t0 = Date.now();
    out.push(...(await Promise.all(items.slice(i, i + perSec).map(fn))));
    const dt = Date.now() - t0;
    if (dt < 1100) await sleep(1100 - dt);
  }
  return out;
}

async function main() {
  const latest = await client.getBlockNumber();
  log('exposure', `${NETWORK} (chain ${chain.id}) latest block ${latest}; scanning ${BLOCKS} blocks`);
  const nums = [];
  for (let b = latest - BLOCKS + 1n; b <= latest; b++) nums.push(b);
  const blocks = await paced(nums, (n) => client.getBlock({ blockNumber: n, includeTransactions: true }).catch(() => null), 10);
  const addrs = new Set();
  let txs = 0;
  for (const b of blocks) {
    if (!b) continue;
    for (const tx of b.transactions) {
      txs++;
      addrs.add(tx.from.toLowerCase());
      if (tx.to) addrs.add(tx.to.toLowerCase());
    }
  }
  log('exposure', `${txs} txs, ${addrs.size} distinct addresses`);
  const list = [...addrs];
  const balances = await paced(list, (a) => client.getBalance({ address: a, blockNumber: latest }).catch(() => 0n), 15);
  const ranked = list.map((a, i) => ({ address: a, balance: balances[i] })).filter((x) => x.balance > 0n).sort((x, y) => (y.balance > x.balance ? 1 : -1));
  const rows = [];
  for (const r of ranked) {
    if (rows.length >= TOP) break;
    // precompiles / system addresses (e.g. 0x1000 staking precompile, which holds all staked MON and has no code)
    if (BigInt(r.address) < 0x10000n) continue;
    const [code, nonce] = await Promise.all([
      client.getCode({ address: r.address, blockNumber: latest }).catch(() => '0x'),
      client.getTransactionCount({ address: r.address, blockNumber: latest }).catch(() => 0),
    ]);
    await sleep(120);
    if (code && code !== '0x') continue; // contracts (and 7702-delegated EOAs) excluded
    rows.push({ address: r.address, balance: formatEther(r.balance), balanceWei: r.balance.toString(), nonce });
  }
  const total = rows.reduce((a, r) => a + BigInt(r.balanceWei), 0n);
  const exposed = rows.filter((r) => r.nonce > 0).reduce((a, r) => a + BigInt(r.balanceWei), 0n);
  const share = total ? Number((exposed * 1_000_000n) / total) / 1_000_000 : 0;
  const res = {
    network: NETWORK, chainId: chain.id, block: latest.toString(), measuredAt: new Date().toISOString(), blocksScanned: Number(BLOCKS),
    txsScanned: txs, addressesSeen: addrs.size, sampled: rows.length,
    exposedAccounts: rows.filter((r) => r.nonce > 0).length, exposedShare: share,
    totalSampledMON: formatEther(total), exposedMON: formatEther(exposed),
    method: 'Sample: addresses seen in recent blocks, top by balance, EOAs only; exposed = nonce > 0 (public key recoverable).',
    top: rows,
  };
  writeFileSync(OUT, JSON.stringify(res, null, 2) + '\n');
  log('exposure', `sampled ${rows.length} EOAs holding ${formatEther(total)} MON; exposed: ${res.exposedAccounts} accounts, ${(share * 100).toFixed(1)}% of value -> ${OUT}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
