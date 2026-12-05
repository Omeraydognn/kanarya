#!/usr/bin/env node
// Live demo: kill a graduated canary with Pollard kangaroo, then claim its bounty.
//
// 1. Read the canary's public key FROM CHAIN (the solver never sees the secret file).
// 2. Run the Rust kangaroo solver on it.
// 3. Sign the claim digest (bound to msg.sender, chainid, contract, id) with the recovered key and claim.
//
// usage: node kangaroo/solve-and-claim.mjs [--id <canaryId>] [--bits <n>]   (default: the 44-bit graduated canary)
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { formatEther, parseSignature } from 'viem';
import { sign } from 'viem/accounts';
import { publicClient, walletFor, anvilAccount, deployerAccount, loadDeployment, abi, send, GAS, log, NETWORK, ROOT, operatorAccount } from '../lib/config.mjs';
import { privateKeyToAccount } from 'viem/accounts';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const dep = loadDeployment();
const canaryAbi = abi('Secp256k1Canary');

const want = Number(opt('--bits', '44'));
const g = opt('--id', null) !== null ? dep.graduated.find((x) => x.id === Number(opt('--id'))) : dep.graduated.find((x) => x.bits === want);
if (!g) throw new Error('graduated canary not found in deployment');

const claimer = walletFor(
  operatorAccount('claimer'),
);

const bin = join(ROOT, 'scripts/kangaroo/target/release/kangaroo');
if (!existsSync(bin)) {
  log('kangaroo', 'building solver (cargo build --release)...');
  execFileSync('cargo', ['build', '--release'], { cwd: join(ROOT, 'scripts/kangaroo'), stdio: 'inherit' });
}

const c = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'getCanary', args: [BigInt(g.id)] });
if (c.claimed) {
  log('kangaroo', `canary ${g.id} already dead`);
  process.exit(0);
}
log('kangaroo', `target: canary id=${g.id}, ${c.bits}-bit graduated, bounty ${formatEther(c.bounty)} MON`);
log('kangaroo', `public key (from chain): ${c.pubKey.slice(0, 22)}...`);

const t0 = Date.now();
const k = execFileSync(bin, ['--pub', c.pubKey, '--bits', String(c.bits)], { stdio: ['ignore', 'pipe', 'inherit'] }).toString().trim();
const secs = ((Date.now() - t0) / 1000).toFixed(2);
log('kangaroo', `SOLVED in ${secs}s: k = ${k}`);

const digest = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'claimDigest', args: [BigInt(g.id), claimer.account.address] });
const sigHex = await sign({ hash: digest, privateKey: k, to: 'hex' });
const { r, s, v, yParity } = parseSignature(sigHex);
const vv = v !== undefined ? Number(v) : yParity + 27;
const before = await publicClient.getBalance({ address: claimer.account.address });
const rc = await send(claimer, { address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'claim', args: [BigInt(g.id), vv, r, s], gas: GAS.claimSecp });
const after = await publicClient.getBalance({ address: claimer.account.address });
log('kangaroo', `claim() mined in block ${rc.blockNumber}: CanaryDied(id=${g.id}, bits=${c.bits}); claimer received ~${formatEther(after - before)} MON (net of gas)`);
log('kangaroo', `this is a PROGRESS signal (graduated canary), not an alarm. Full-strength canary still alive => "no proven break".`);
