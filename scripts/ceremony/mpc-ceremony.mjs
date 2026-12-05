#!/usr/bin/env node
// KANARYA honeypot ceremony — coordinator, with REAL threshold ECDSA.
//
// Trap keys are created by `kanarya-tss` (scripts/tss): CGGMP21 n-of-n distributed key generation, so the private
// key never exists anywhere. The trap must look like an ordinary used wallet, so it signs a few transfers; those
// signatures are produced by the same MPC protocol (the key is still never assembled). Then every party erases
// its share and publishes a signed erasure statement. One honest erasure is enough: from then on the only way
// to move the trap's money is to break secp256k1, and doing so trips the alarm.
//
// The coordinator is NOT trusted with secrets: it never sees a share. It (1) builds the roster, (2) funds the trap
// addresses, (3) proposes the exposure transactions (every party re-checks them against the roster policy and
// computes the sighash itself), (4) broadcasts the signed transactions, (5) collects erasure statements and
// (6) adds the traps to the secret list and publishes the Merkle root.
//
// Modes:
//   local (default): spawns the relay and N party processes on this machine (each its own OS process with its own
//                    identity; --auto-approve so the demo runs unattended).
//   --external:      prints the roster and waits; each party runs
//                      kanarya-tss party --identity me.json --roster roster.json --relay <host:port>
//                    on its own machine and approves each transaction on its terminal.
//
// usage: node ceremony/mpc-ceremony.mjs [--traps 2] [--parties 3] [--fund 10] [--relay 127.0.0.1:7400] [--external]
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { parseEther, formatEther, toHex, zeroAddress, serializeTransaction, keccak256, recoverAddress, getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { publicClient, walletFor, deployerAccount, anvilAccount, NETWORK, chain, ROOT, DEMO_KEYS, GAS, log, writeSecret, sleep, waitBlocks } from '../lib/config.mjs';
import { addTrapsAndPublish } from '../lib/traps.mjs';
import { connectRelay, sealBroadcast, openBroadcast, newEd25519Identity, COORDINATOR, randomSession } from './tss-wire.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const nTraps = Number(opt('--traps', '2'));
const nParties = Number(opt('--parties', '3'));
const fundEach = parseEther(opt('--fund', NETWORK === 'local' ? '10' : '0.05'));
const relayAddr = opt('--relay', '127.0.0.1:7400');
const external = args.includes('--external');
const TSS_DIR = join(ROOT, 'scripts', 'tss');
const TSS_BIN = join(TSS_DIR, 'target', 'release', 'kanarya-tss');
const ID_DIR = join(DEMO_KEYS, 'tss');
const PARTY_NAMES = ['anadolu', 'boğaziçi', 'kapadokya', 'dicle', 'ege', 'fırat', 'göreme'].slice(0, nParties);

function ensureBinary() {
  if (existsSync(TSS_BIN)) return;
  log('ceremony', 'building kanarya-tss (release)…');
  execFileSync('cargo', ['build', '--release'], { cwd: TSS_DIR, stdio: 'inherit' });
}

function ensureIdentity(name) {
  const p = join(ID_DIR, `${name}.identity.json`);
  if (!existsSync(p)) execFileSync(TSS_BIN, ['identity', '--out', p], { stdio: ['ignore', 'ignore', 'inherit'] });
  const j = JSON.parse(readFileSync(p, 'utf8'));
  return { name, path: p, ed25519: j.ed25519, x25519: j.x25519 };
}

function coordinatorIdentity() {
  const p = join(ID_DIR, 'coordinator.identity.json');
  if (!existsSync(p)) writeFileSync(p, JSON.stringify(newEd25519Identity(), null, 2), { mode: 0o600 });
  return JSON.parse(readFileSync(p, 'utf8'));
}

/** Collect one broadcast per party for `phase` (or matching `pred`), verified against the roster. */
function collector(roster) {
  const inbox = [];
  const waiters = [];
  return {
    push(env) {
      if (env.from === COORDINATOR || env.to != null) return;
      const p = roster.parties[env.from];
      if (!p) return;
      let body;
      try {
        body = openBroadcast(env, p.ed25519);
      } catch (e) {
        log('ceremony', `rejected envelope: ${e.message}`);
        return;
      }
      inbox.push({ phase: env.phase, from: env.from, body });
      waiters.forEach((w) => w());
    },
    async waitAll(phase, pred = () => true, timeoutMs = 60 * 60 * 1000) {
      const t0 = Date.now();
      while (true) {
        const got = new Map();
        for (const m of inbox) if (m.phase === phase && pred(m.body)) got.set(m.from, m.body);
        if (got.size === roster.parties.length) return [...got.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
        if (Date.now() - t0 > timeoutMs) throw new Error(`timeout waiting for ${phase}`);
        await new Promise((r) => {
          waiters.push(r);
          setTimeout(r, 1000);
        });
      }
    },
  };
}

async function main() {
  ensureBinary();
  mkdirSync(ID_DIR, { recursive: true });
  const parties = PARTY_NAMES.map(ensureIdentity);
  const coord = coordinatorIdentity();
  const chainId = await publicClient.getChainId();
  const fees = await publicClient.estimateFeesPerGas();
  const exposureMax = parseEther(NETWORK === 'local' ? '0.05' : '0.002');

  const roster = {
    session: randomSession(`kanarya-traps-${NETWORK}`),
    keys: nTraps,
    parties: parties.map(({ name, ed25519, x25519 }) => ({ name, ed25519, x25519 })),
    coordinator: { ed25519: coord.public },
    policy: {
      chainId: String(chainId),
      maxValueWei: exposureMax.toString(),
      maxGas: GAS.transfer.toString(),
      maxFeePerGas: (fees.maxFeePerGas * 20n).toString(),
      maxTxsPerKey: 3,
    },
  };
  const rosterPath = join(ID_DIR, `roster-${roster.session}.json`);
  writeFileSync(rosterPath, JSON.stringify(roster, null, 2));
  log('ceremony', `session ${roster.session}: ${nParties} parties (${PARTY_NAMES.join(', ')}), ${nTraps} trap keys, n-of-n`);
  log('ceremony', `roster: ${rosterPath}`);

  const children = [];
  const cleanup = () => children.forEach((c) => c.kill('SIGTERM'));
  process.on('exit', cleanup);
  if (!external) {
    const relay = spawn(TSS_BIN, ['relay', '--listen', relayAddr], { stdio: ['ignore', 'ignore', 'inherit'] });
    children.push(relay);
    await sleep(400);
  }
  const inbox = collector(roster);
  const conn = await connectRelay(relayAddr, roster.session, (env) => inbox.push(env));
  if (!external) {
    for (const p of parties) {
      const c = spawn(TSS_BIN, ['party', '--identity', p.path, '--roster', rosterPath, '--relay', relayAddr, '--auto-approve'], {
        stdio: ['ignore', 'ignore', 'inherit'],
      });
      c.on('exit', (code) => code && log('ceremony', `party ${p.name} exited with ${code}`));
      children.push(c);
    }
  } else {
    log('ceremony', `EXTERNAL mode: give every party the roster and the relay ${relayAddr}, then wait.`);
  }

  // 1. trap public keys (every party must report the same address per key)
  const traps = [];
  for (let k = 0; k < nTraps; k++) {
    const anns = await inbox.waitAll(`pubkey/${k}`);
    const addrs = new Set(anns.map((a) => a.address.toLowerCase()));
    if (addrs.size !== 1) throw new Error(`parties disagree on key ${k}`);
    const address = getAddress(anns[0].address);
    traps.push({ key: k, address, publicKey: anns[0].publicKey });
    log('ceremony', `trap #${k}: ${address} — generated by DKG, no private key exists`);
  }

  // 2. gas money from distinct sources (local: anvil #1..#3)
  const funders = NETWORK === 'local' ? [1, 2, 3].map((i) => walletFor(anvilAccount(i))) : [walletFor(deployerAccount())];
  const gasMoney = parseEther(NETWORK === 'local' ? '0.5' : '0.01');
  for (const t of traps) {
    const f = funders[t.key % funders.length];
    const rc = await publicClient.waitForTransactionReceipt({ hash: await f.sendTransaction({ chain, account: f.account, to: t.address, value: gasMoney, gas: GAS.transfer }) });
    // Monad: consensus sees the sender's balance a few blocks late; let the gas money settle before the trap spends
    if (NETWORK !== 'local') await waitBlocks(rc.blockNumber, 4);
  }

  // 3. exposure transactions: ordinary-looking small payments to fresh addresses
  const sinks = Array.from({ length: 6 }, () => privateKeyToAccount(toHex(randomBytes(32))).address);
  const fee = await publicClient.estimateFeesPerGas();
  const requests = [];
  for (const t of traps) {
    for (let j = 0; j < 2; j++) {
      const value = (exposureMax * BigInt(10 + Math.floor(Math.random() * 80))) / 100n;
      requests.push({
        id: `k${t.key}-tx${j}`,
        key: t.key,
        tx: {
          chainId: String(chainId),
          nonce: String(j),
          maxPriorityFeePerGas: fee.maxPriorityFeePerGas.toString(),
          maxFeePerGas: fee.maxFeePerGas.toString(),
          gas: GAS.transfer.toString(),
          to: sinks[(t.key * 2 + j) % sinks.length],
          value: value.toString(),
          data: '0x',
        },
      });
    }
  }
  conn.send(sealBroadcast(coord.secret, roster.session, 'sign-request', COORDINATOR, 0, { requests }));
  log('ceremony', `proposed ${requests.length} exposure transactions; parties check them against the policy and sign with MPC…`);

  const txHashes = [];
  const lastTrapTx = new Map(); // trap key -> inclusion block of its previous exposure tx
  for (const req of requests) {
    const sigs = await inbox.waitAll('signature', (b) => b.id === req.id);
    if (new Set(sigs.map((s) => s.r + s.s)).size !== 1) throw new Error(`parties produced different signatures for ${req.id}`);
    const { r, s, sighash } = sigs[0];
    const tx = {
      type: 'eip1559',
      chainId: Number(req.tx.chainId),
      nonce: Number(req.tx.nonce),
      maxPriorityFeePerGas: BigInt(req.tx.maxPriorityFeePerGas),
      maxFeePerGas: BigInt(req.tx.maxFeePerGas),
      gas: BigInt(req.tx.gas),
      to: req.tx.to,
      value: BigInt(req.tx.value),
      data: '0x',
    };
    if (keccak256(serializeTransaction(tx)) !== sighash) throw new Error(`sighash mismatch for ${req.id}`);
    const trap = traps[req.key];
    let yParity = -1;
    for (const v of [0, 1]) {
      if ((await recoverAddress({ hash: sighash, signature: { r, s, yParity: v } })) === trap.address) yParity = v;
    }
    if (yParity < 0) throw new Error(`signature for ${req.id} does not recover to the trap address`);
    const raw = serializeTransaction(tx, { r, s, yParity });
    // Monad reserve balance: a trap holds < 10 MON, so each value spend must be an "emptying" tx (no tx from the
    // same sender in the past k = 3 blocks). Space a trap's exposure txs 4+ blocks apart.
    if (lastTrapTx.has(req.key)) await waitBlocks(lastTrapTx.get(req.key), 4);
    const hash = await publicClient.sendRawTransaction({ serializedTransaction: raw });
    const rc = await publicClient.waitForTransactionReceipt({ hash });
    if (rc.status !== 'success') throw new Error(`exposure tx ${req.id} failed`);
    txHashes.push({ id: req.id, hash, block: rc.blockNumber });
    lastTrapTx.set(req.key, rc.blockNumber);
    log('ceremony', `  ${req.id}: ${trap.address} -> ${req.tx.to} ${formatEther(tx.value)} MON (MPC signature) block ${rc.blockNumber}`);
  }

  // 4. erasure statements from EVERY party
  const erasures = await inbox.waitAll('erased');
  for (const e of erasures) log('ceremony', `  erasure statement: ${e.party} — "${e.statement}"`);

  // 5. main funding, from a different source than the gas money
  for (const t of traps) {
    const f = funders[(t.key + 1) % funders.length];
    await publicClient.waitForTransactionReceipt({ hash: await f.sendTransaction({ chain, account: f.account, to: t.address, value: fundEach, gas: GAS.transfer }) });
    t.balance = await publicClient.getBalance({ address: t.address });
    t.nonce = await publicClient.getTransactionCount({ address: t.address });
    log('ceremony', `trap #${t.key} funded: ${formatEther(t.balance)} MON, nonce ${t.nonce} (public key on-chain)`);
  }

  // 6. secret list + on-chain root
  const owner = walletFor(deployerAccount());
  await addTrapsAndPublish(
    traps.map((t) => ({ kind: 'mpc', session: roster.session, addr: t.address, token: zeroAddress, minBalance: t.balance, salt: toHex(randomBytes(32)) })),
    owner,
  );
  writeSecret(`ceremony-${roster.session}.json`, {
    NOTE: 'Ceremony transcript. Contains NO key material (none ever existed). Keep private: it reveals trap addresses.',
    roster,
    traps,
    exposureTransactions: txHashes,
    erasureStatements: erasures,
  });
  log('ceremony', `done. ${traps.length} traps live; no private key for them exists anywhere.`);
  conn.close();
  cleanup();
  process.exit(0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
