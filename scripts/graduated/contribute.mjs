#!/usr/bin/env node
// One contributor's part of a multi-party graduated-canary round (Secp256k1Canary).
//
// Run by each contributor on their OWN machine with their OWN account:
//   1. read the round (difficulty `bits`, number of contributors n) from chain;
//   2. draw a private share k_i uniformly from [1, 2^bits / n) with the OS CSPRNG;
//   3. submit P_i = k_i*G with a proof of possession: an ECDSA signature by k_i over
//      shareDigest(round, myAddress) (bound to chain, contract, round and contributor, so it cannot be copied);
//   4. forget k_i (it only ever lived in this process's memory).
// The canary key is k = sum(k_i) < 2^bits; nobody knows it as long as one contributor really forgot their share.
//
// usage: CONTRIBUTOR_PK=0x… node graduated/contribute.mjs --round <id>
import { randomBytes } from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1';
import { toHex, concat, numberToHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { publicClient, walletFor, loadDeployment, abi, send, log, GAS } from '../lib/config.mjs';

const args = process.argv.slice(2);
const roundId = BigInt(args[args.indexOf('--round') + 1]);
if (!process.env.CONTRIBUTOR_PK) throw new Error('CONTRIBUTOR_PK required');
const me = walletFor(privateKeyToAccount(process.env.CONTRIBUTOR_PK));
const dep = loadDeployment();
const canaryAbi = abi('Secp256k1Canary');

/** Uniform integer in [1, bound) by rejection sampling over the OS CSPRNG. */
function uniformBelow(bound) {
  const bytes = Math.ceil(bound.toString(2).length / 8) + 8; // 64 extra bits: negligible modulo bias anyway
  while (true) {
    const v = BigInt('0x' + randomBytes(bytes).toString('hex')) % bound;
    if (v !== 0n) return v;
  }
}

const round = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'getRound', args: [roundId] });
const status = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'contributorStatus', args: [roundId, me.account.address] });
if (status !== 1) throw new Error(`not a pending contributor of round ${roundId} (status ${status})`);
const n = BigInt(round.contributors.length);
const bound = (1n << BigInt(round.bits)) / n;

let k = uniformBelow(bound);
const P = secp256k1.ProjectivePoint.BASE.multiply(k).toAffine();
const share = concat([numberToHex(P.x, { size: 32 }), numberToHex(P.y, { size: 32 })]);
const digest = await publicClient.readContract({ address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'shareDigest', args: [roundId, me.account.address] });
const sig = secp256k1.sign(digest.slice(2), k, { lowS: true });
const proof = concat([numberToHex(sig.r, { size: 32 }), numberToHex(sig.s, { size: 32 }), numberToHex(27 + sig.recovery, { size: 1 })]);
k = 0n; // forget the share (it was never written anywhere)

const rc = await send(me, { address: dep.Secp256k1Canary, abi: canaryAbi, functionName: 'contribute', args: [roundId, share, proof], gas: GAS.contribute });
log('contributor', `${me.account.address}: share for round ${roundId} (${round.bits}-bit, 1/${n}) submitted in block ${rc.blockNumber}; secret discarded`);
