#!/usr/bin/env node
// Post-quantum exit from GuardedVault while the SECP256K1 alarm is RED.
//
// The whale's ECDSA key is presumed compromised (in the demo it really was cracked by the attacker), so ECDSA
// withdrawals are frozen. The legitimate owner still holds a Lamport (hash-based, post-quantum) one-time key that
// was registered BEFORE the alarm (PQ_KEY_MIN_AGE blocks earlier). Each exit:
//   - signs pqMessage(user, token, amount, to, nextPkHash) with the current one-time key,
//   - rotates to the next one-time key (nextPkHash), so no Lamport key ever signs twice,
//   - is relayed by ANY account (the owner's ECDSA key is not used at all),
//   - is rate limited by the vault's per-block limit (separate PQ bucket), so large positions exit over blocks.
//
// One-time key discipline (critical for Lamport): key n is derived deterministically from the root seed
//   seed_0 = pqSeed, seed_n = keccak256(abi.encode(pqSeed, n))
// and the exact message signed with key n is persisted BEFORE broadcast. If a broadcast fails, the SAME message is
// re-sent; a second, different message is never signed with key n (that would leak more of the secret key).
//
// usage: node vault/pq-exit.mjs [--to <address>] [--max-chunks N]
import { formatEther, keccak256, encodeAbiParameters, zeroAddress, getAddress } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { lamportKey, lamportSign, lamportVerify } from '../lib/lamport.mjs';
import {
  publicClient, walletFor, anvilAccount, deployerAccount, loadDeployment, abi, GAS, log, NETWORK, chain,
  readSecret, writeSecret, revertReason, waitBlocks, operatorAccount
} from '../lib/config.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const dep = loadDeployment();
const vaultAbi = abi('GuardedVault');
const hubAbi = abi('AlarmHub');
const relayer = walletFor(operatorAccount('relayer'));
const MAX_CHUNKS = Number(opt('--max-chunks', '1000'));

const secret = readSecret('whale-pq.json');
const user = getAddress(secret.address);
// fresh destination: an address whose public key has never appeared on-chain
if (!secret.exitTo) {
  secret.exitTo = opt('--to', null) ?? privateKeyToAccount(generatePrivateKey()).address;
  writeSecret('whale-pq.json', secret);
}
const to = getAddress(secret.exitTo);

const seedAt = (n) => (n === 0 ? secret.pqSeed : keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }], [secret.pqSeed, BigInt(n)])));

async function pqState() {
  const [pkHash, registeredAt, nonce] = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'pqKeys', args: [user] });
  return { pkHash, registeredAt, nonce: Number(nonce) };
}

async function exitOnce() {
  const st = await pqState();
  const key = lamportKey(seedAt(st.nonce));
  if (key.pkHash !== st.pkHash) throw new Error(`Lamport key #${st.nonce} does not match the on-chain commitment (wrong seed file?)`);
  const next = lamportKey(seedAt(st.nonce + 1));

  // re-use a message already signed with this one-time key, if any
  secret.signed ??= {};
  let rec = secret.signed[st.nonce];
  if (!rec) {
    const bal = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'balanceOf', args: [user, zeroAddress] });
    if (bal === 0n) return null;
    const limit = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'perBlockLimit', args: [zeroAddress] });
    const amount = bal < limit ? bal : limit;
    const message = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'pqMessage', args: [user, zeroAddress, amount, to, next.pkHash] });
    const { sig, other } = lamportSign(key, message);
    if (!lamportVerify(key.pkHash, message, sig, other)) throw new Error('local Lamport verification failed');
    rec = { amount: amount.toString(), nextPkHash: next.pkHash, message, sig, other };
    secret.signed[st.nonce] = rec; // persisted BEFORE broadcast
    writeSecret('whale-pq.json', secret);
  }
  const amount = BigInt(rec.amount);
  const callArgs = [user, zeroAddress, amount, to, rec.nextPkHash, rec.sig, rec.other];
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      await publicClient.simulateContract({ account: relayer.account, address: dep.GuardedVault, abi: vaultAbi, functionName: 'withdrawPQ', args: callArgs });
      const hash = await relayer.writeContract({ chain, account: relayer.account, address: dep.GuardedVault, abi: vaultAbi, functionName: 'withdrawPQ', args: callArgs, gas: GAS.withdrawPQ });
      const r = await publicClient.waitForTransactionReceipt({ hash });
      if (r.status !== 'success') throw new Error('reverted');
      delete secret.signed[st.nonce];
      secret.pqNonce = st.nonce + 1;
      writeSecret('whale-pq.json', secret);
      log('pq-exit', `withdrawPQ #${st.nonce}: ${formatEther(amount)} MON -> ${to} in block ${r.blockNumber} (16 KB Lamport sig + half key; one-time key rotated)`);
      return { amount, block: r.blockNumber };
    } catch (e) {
      const why = await revertReason(e);
      if (why.startsWith('BlockLimitExceeded')) {
        await waitBlocks(await publicClient.getBlockNumber(), 1); // same signed message, next block
        continue;
      }
      throw new Error(`withdrawPQ failed: ${why}`);
    }
  }
  throw new Error('withdrawPQ kept hitting the per-block limit');
}

async function main() {
  const level = await publicClient.readContract({ address: dep.AlarmHub, abi: hubAbi, functionName: 'level', args: [0] });
  if (level !== 2) {
    log('pq-exit', 'SECP256K1 alarm is not RED: the PQ path is closed (normal ECDSA withdrawals apply).');
    process.exit(1);
  }
  const st = await pqState();
  const bal = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'balanceOf', args: [user, zeroAddress] });
  log('pq-exit', `alarm RED; ECDSA withdrawals frozen. whale ${user}: ${formatEther(bal)} MON in vault, Lamport key #${st.nonce} registered at block ${st.registeredAt}`);
  log('pq-exit', `exiting with hash-based one-time signatures to a fresh address ${to} (relayer ${relayer.account.address} pays gas)`);
  let total = 0n;
  let chunks = 0;
  while (chunks < MAX_CHUNKS) {
    const res = await exitOnce();
    if (!res) break;
    total += res.amount;
    chunks++;
  }
  const left = await publicClient.readContract({ address: dep.GuardedVault, abi: vaultAbi, functionName: 'balanceOf', args: [user, zeroAddress] });
  log('pq-exit', `done: ${formatEther(total)} MON recovered in ${chunks} PQ withdrawal(s); ${formatEther(left)} MON left in vault. The attacker had the ECDSA key and got nothing.`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
