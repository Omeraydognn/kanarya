#!/usr/bin/env node
// Builds the demo world on top of a fresh deployment. Nothing here keeps a private key that would let anyone
// "cheat" later: every key below is either unknown to everyone or genuinely weak (crackable by the kangaroo).
//
//   - full-strength canaries for secp256k1, BN254, P-256 (try-and-increment from a public seed) and BLS12-381
//     (RFC 9380 hash_to_curve, derived on-chain); the RSA canaries are the RSA Challenge numbers.
//   - graduated secp256k1 canaries (32/40/44/64 bits) from MULTI-PARTY rounds: three contributor processes,
//     each with its own account, submit shares + proofs of possession and forget their secrets.
//   - the "weak world" of the attack demo: in this scaled-down world a laptop plays the quantum computer, so the
//     exposed victim wallets (and one honeypot) have WEAK_BITS-bit keys. The attacker really recovers them from
//     their on-chain public keys with Pollard's kangaroo; setup does not hand it anything. Setup forgets the keys.
//     The production traps (full-strength, MPC ceremony) are made by ceremony/mpc-ceremony.mjs.
//   - victim #0 is also a vault whale: deposits into GuardedVault and registers a Lamport (post-quantum) key.
//     The whale's Lamport seed is the whale's OWN legitimate key (demo-keys/whale-pq.json) for the PQ exit.
//
// usage: node setup-demo.mjs [--grad-bits 32,40,44,64] [--weak-bits 40]
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { parseEther, formatEther, toHex, keccak256, zeroAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { secpHashToCurve, bn254HashToCurve, p256HashToCurve, hex32 } from './lib/curves.mjs';
import { lamportKey } from './lib/lamport.mjs';
import { addTrapsAndPublish } from './lib/traps.mjs';
import {
  publicClient, walletFor, deployerAccount, anvilAccount, loadDeployment, saveDeployment, abi, send, GAS,
  writeSecret, log, NETWORK, chain, ROOT, readSecret, operatorAccount, OPERATOR_ROLES, waitBlocks,
} from './lib/config.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const gradBits = opt('--grad-bits', '32,40,44,64').split(',').map(Number);
const WEAK_BITS = Number(opt('--weak-bits', '40'));
const SEED_TEXT = opt('--seed', 'KANARYA secp256k1 full-strength canary #0 / Monad / 2026-12-05');
const local = NETWORK === 'local';
const mon = (l, t) => parseEther(local ? l : t);

const dep = loadDeployment();
const owner = walletFor(deployerAccount());
const canaryAbi = abi('Secp256k1Canary');
const vaultAbi = abi('GuardedVault');

/** Uniform weak key in [2^(b-1), 2^b): exactly b bits, so it is "a b-bit key" and nothing smaller. */
function weakKey(bits) {
  const span = 1n << BigInt(bits - 1);
  return span + (BigInt('0x' + randomBytes(16).toString('hex')) % span);
}

async function transfer(from, to, value) {
  const r = await publicClient.waitForTransactionReceipt({ hash: await from.sendTransaction({ chain, account: from.account, to, value, gas: GAS.transfer }) });
  if (r.status !== 'success') throw new Error('transfer failed');
  // Monad executes asynchronously: consensus checks a sender's balance against state a few blocks behind the tip,
  // so a freshly funded account cannot pay for gas immediately. Let the funding settle.
  if (!local) await waitBlocks(r.blockNumber, 4);
  return r;
}

function contributorAccounts() {
  if (local) return [10, 11, 12].map((i) => withPk(toHex(anvilAccount(i).getHdKey().privateKey)));
  // testnet: dedicated gas-only accounts, kept in demo-keys/contributors.json
  let c;
  try {
    c = readSecret('contributors.json');
  } catch {
    c = { NOTE: 'Gas-only accounts that submit graduated-canary shares. They never hold canary secrets.', keys: [0, 1, 2].map(() => toHex(randomBytes(32))) };
    writeSecret('contributors.json', c);
  }
  return c.keys.map(withPk);
}

function withPk(pk) {
  return Object.assign(privateKeyToAccount(pk), { pk });
}

function runContributor(account, roundId) {
  return new Promise((resolve, reject) => {
    const p = spawn('node', [join(ROOT, 'scripts/graduated/contribute.mjs'), '--round', String(roundId)], {
      env: { ...process.env, CONTRIBUTOR_PK: account.pk },
      stdio: ['ignore', 'inherit', 'inherit'],
    });
    p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`contributor exited ${code}`))));
  });
}

async function fullStrength() {
  const seed = keccak256(toHex(SEED_TEXT));
  const { counter, y } = secpHashToCurve(seed);
  if (!(await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'seedUsed', args: [seed] }))) {
    await send(owner, { address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'createFullStrength', args: [seed, counter, y], value: mon('100', '0.1'), gas: GAS.createFullStrength });
    log('setup', `secp256k1 full-strength canary from seed "${SEED_TEXT}" (counter ${counter})`);
  }
  for (const [name, h2c, text] of [
    ['Bn254Canary', bn254HashToCurve, 'KANARYA BN254 full-strength canary #0 / Monad / 2026-12-05'],
    ['P256Canary', p256HashToCurve, 'KANARYA P-256 full-strength canary #0 / Monad / 2026-12-05'],
  ]) {
    const a = abi(name);
    const sd = keccak256(toHex(text));
    if (await publicClient.readContract({ address: dep[name], abi: a, functionName: 'seedUsed', args: [sd] })) continue;
    const pt = h2c(sd);
    await send(owner, { address: dep[name], abi: a, functionName: 'createFullStrength', args: [sd, pt.counter, pt.y], value: mon('50', '0.1'), gas: GAS.createFullStrength });
    log('setup', `${name}: full-strength canary from seed "${text}" (counter ${pt.counter})`);
  }
  const blsSeed = keccak256(toHex('KANARYA BLS12-381 full-strength canary #0 / Monad / 2026-12-05'));
  const blsAbi = abi('Bls12381Canary');
  if (!(await publicClient.readContract({ address: dep.Bls12381Canary, abi: blsAbi, functionName: 'seedUsed', args: [blsSeed] }))) {
    await send(owner, { address: dep.Bls12381Canary, abi: blsAbi, functionName: 'createFullStrength', args: [blsSeed], value: mon('50', '0.1'), gas: GAS.createFullStrengthBls });
    log('setup', `Bls12381Canary: full-strength canary, key = RFC 9380 hash_to_curve(seed) computed ON-CHAIN`);
  }
  const rsaAbi = abi('Rsa2048Canary');
  for (const [id, amt] of [[0n, mon('75', '0.1')], [1n, mon('20', '0.02')], [2n, mon('30', '0.03')]]) {
    const c = await publicClient.readContract({ address: dep.Rsa2048Canary, abi: rsaAbi, functionName: 'getCanary', args: [id] });
    if (c.bounty > 0n) continue; // already funded (resumed setup)
    await send(owner, { address: dep.Rsa2048Canary, abi: rsaAbi, functionName: 'fund', args: [id], value: amt, gas: 80_000n });
  }
  log('setup', `RSA canaries funded: RSA-2048 (full strength), RSA-1024 and RSA-1536 (graduated) — unfactored RSA Challenge numbers`);
}

async function graduatedRounds() {
  const contributors = contributorAccounts();
  for (const c of contributors) {
    const bal = await publicClient.getBalance({ address: c.address });
    if (bal < mon('0.5', '0.1')) await transfer(owner, c.address, mon('1', '0.15') - bal);
  }
  const graduated = [];
  const nRounds = Number(await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'roundCount' }));
  const existing = [];
  for (let r = 0; r < nRounds; r++) existing.push({ id: BigInt(r), ...(await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'getRound', args: [BigInt(r)] })) });
  for (const bits of gradBits) {
    // resume: reuse a round of this difficulty that is already open or finalized
    let prior = existing.find((r) => Number(r.bits) === bits && !r.cancelled);
    let roundId;
    if (prior) {
      roundId = prior.id;
    } else {
      roundId = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'roundCount' });
      await send(owner, {
        address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'openGraduatedRound',
        args: [bits, contributors.map((c) => c.address)], value: mon(String(bits / 4), '0.01'), gas: 300_000n,
      });
    }
    // independent processes, one per contributor; each forgets its share. On a public RPC they run one after
    // another to stay inside the rate limit.
    const pending = [];
    for (const c of contributors) {
      const st = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'contributorStatus', args: [roundId, c.address] });
      if (Number(st) === 1) pending.push(c);
    }
    if (local) await Promise.all(pending.map((c) => runContributor(c, roundId)));
    else for (const c of pending) await runContributor(c, roundId);
    const round = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'getRound', args: [roundId] });
    if (!round.finalized) throw new Error(`round ${roundId} not finalized`);
    graduated.push({ id: Number(round.canaryId), round: Number(roundId), bits, pubKey: round.aggregate });
    log('setup', `graduated canary id=${round.canaryId} (${bits}-bit) = sum of 3 contributors' shares; nobody knows k`);
  }
  return graduated;
}

async function weakWorld() {
  const funder = local ? walletFor(anvilAccount(4)) : owner;
  const funder2 = local ? walletFor(anvilAccount(5)) : owner;
  const sink = local ? anvilAccount(9).address : owner.account.address;
  const victims = [];
  for (let i = 0; i < 4; i++) {
    let k = weakKey(WEAK_BITS);
    const acct = privateKeyToAccount(hex32(k));
    await transfer(funder, acct.address, mon(String(20 + 7 * i), '0.05'));
    // one ordinary payment -> public key exposed
    await transfer(walletFor(acct), sink, mon('0.001', '0.0001'));
    const v = { address: acct.address };
    if (i === 0) {
      // whale: deposit into the vault and register a Lamport PQ key, using its ECDSA key one last time
      const w = walletFor(acct);
      const deposit = mon('100', '0.02');
      await transfer(funder2, acct.address, deposit + mon('1', '0.02'));
      await send(w, { address: dep.GuardedVault, abi: vaultAbi, functionName: 'depositNative', value: deposit, gas: GAS.deposit });
      const pqSeed = toHex(randomBytes(32));
      await send(w, { address: dep.GuardedVault, abi: vaultAbi, functionName: 'registerPQKey', args: [lamportKey(pqSeed).pkHash], gas: GAS.registerPQ });
      writeSecret('whale-pq.json', {
        NOTE: "The whale's own Lamport (post-quantum) key seed: the LEGITIMATE owner's exit path when the alarm is RED.",
        address: acct.address,
        pqSeed,
        pqNonce: 0,
      });
      v.vaultDeposit = deposit.toString();
      log('setup', `whale ${acct.address}: ${formatEther(deposit)} MON in GuardedVault + Lamport PQ key registered`);
    }
    k = 0n; // forgotten: the attacker must recover it from the chain
    victims.push(v);
  }
  log('setup', `4 exposed wallets with ${WEAK_BITS}-bit keys funded; each signed a payment (public key on-chain); keys forgotten`);

  // one weak honeypot among them (a production trap is full-strength and made by the MPC ceremony)
  let tk = weakKey(WEAK_BITS);
  const trap = privateKeyToAccount(hex32(tk));
  await transfer(funder2, trap.address, mon('0.5', '0.01'));
  for (let j = 0; j < 2; j++) await transfer(walletFor(trap), privateKeyToAccount(toHex(randomBytes(32))).address, mon(`0.0${j + 2}`, '0.0002'));
  await transfer(funder, trap.address, mon('30', '0.04'));
  tk = 0n;
  const bal = await publicClient.getBalance({ address: trap.address });
  await addTrapsAndPublish([{ kind: 'weak-demo', addr: trap.address, token: zeroAddress, minBalance: bal, salt: toHex(randomBytes(32)) }], owner);
  log('setup', `weak demo honeypot hidden among them (${formatEther(bal)} MON); its key is forgotten too`);
  return victims;
}

/** Testnet: top up the gas-only operator accounts (watcher, monitor, relayers, claimer). */
async function fundOperators() {
  if (local) return;
  const target = { watcher: '0.1', monitor: '0.15', relayer: '0.8', claimer: '0.05', rotating: '0.6' };
  for (const role of OPERATOR_ROLES) {
    const a = operatorAccount(role);
    const want = parseEther(target[role]);
    const bal = await publicClient.getBalance({ address: a.address });
    if (bal < want) await transfer(owner, a.address, want - bal);
    log('setup', `operator ${role}: ${a.address} (${formatEther(await publicClient.getBalance({ address: a.address }))} MON, gas only)`);
  }
}

async function main() {
  await fundOperators();
  await fullStrength();
  const graduated = await graduatedRounds();
  const worldStartBlock = await publicClient.getBlockNumber();
  const victims = await weakWorld();
  dep.graduated = graduated;
  dep.fullStrengthSeedText = SEED_TEXT;
  dep.weakBits = WEAK_BITS;
  dep.worldStartBlock = Number(worldStartBlock);
  dep.whale = victims[0].address;
  saveDeployment(dep);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
