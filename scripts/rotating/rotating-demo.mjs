#!/usr/bin/env node
// Prevention demo: RotatingKeyAccount leaves no live public key on-chain.
//
//  1. Derive signer keys from one HD seed (m/44'/60'/0'/0/i) and a Lamport PQ key.
//  2. Deploy the account, fund it, and make a payment through a relayer with nextSigner = key #1.
//  3. Show: the signature revealed key #0's public key, but key #0 is already retired; key #1 (the live one) has never
//     signed anything, so its public key is not on-chain. Nothing at rest for a silent attacker.
//  4. If the SECP256K1 alarm is RED, show that plain ECDSA is refused and the hybrid ECDSA+Lamport path works.
import { formatEther, parseEther, recoverPublicKey, keccak256, toHex, encodeAbiParameters } from 'viem';
import { mnemonicToAccount, generateMnemonic, english, sign, privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { lamportKey, lamportSign } from '../lib/lamport.mjs';
import { publicClient, walletFor, anvilAccount, deployerAccount, loadDeployment, saveDeployment, abi, GAS, log, NETWORK, chain, ROOT, revertReason, operatorAccount } from '../lib/config.mjs';

const dep = loadDeployment();
const rkaAbi = abi('RotatingKeyAccount');
const bytecode = JSON.parse(readFileSync(join(ROOT, 'contracts/out/RotatingKeyAccount.sol/RotatingKeyAccount.json'), 'utf8')).bytecode.object;
const relayer = walletFor(operatorAccount('rotating'));
const LEVEL = ['NONE', 'YELLOW', 'RED'];

const mnemonic = generateMnemonic(english);
const hd = HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic));
const keyAt = (i) => toHex(hd.derive(`m/44'/60'/0'/0/${i}`).privateKey);
const signerAt = (i) => privateKeyToAccount(keyAt(i));
const pqAt = (i) => lamportKey(keccak256(encodeAbiParameters([{ type: 'string' }, { type: 'uint256' }], [mnemonic, BigInt(i)])));

async function main() {
  const s0 = signerAt(0);
  const pq0 = pqAt(0);
  // deploy
  const dh = await relayer.deployContract({ chain, account: relayer.account, abi: rkaAbi, bytecode, args: [dep.AlarmHub, s0.address, pq0.pkHash], gas: 2_000_000n });
  const { contractAddress: acct } = await publicClient.waitForTransactionReceipt({ hash: dh });
  await publicClient.waitForTransactionReceipt({ hash: await relayer.sendTransaction({ chain, account: relayer.account, to: acct, value: parseEther(NETWORK === 'local' ? '5' : '0.01'), gas: 60_000n }) });
  log('rotating', `RotatingKeyAccount ${acct} deployed; signer = HD key #0 ${s0.address} (pubkey NOT on-chain)`);
  dep.RotatingKeyAccount = acct;
  saveDeployment(dep);

  const payee = privateKeyToAccount(generatePrivateKey()).address;
  const amount = parseEther(NETWORK === 'local' ? '1' : '0.001');
  const level = LEVEL[await publicClient.readContract({ address: dep.AlarmHub, abi: abi('AlarmHub'), functionName: 'level', args: [0] })];
  log('rotating', `SECP256K1 alarm: ${level}`);

  let i = 0;
  // --- ECDSA path
  {
    const next = signerAt(i + 1).address;
    const digest = await publicClient.readContract({ address: acct, abi: rkaAbi, functionName: 'executeDigest', args: [payee, amount, '0x', next] });
    const sig = await sign({ hash: digest, privateKey: keyAt(i), to: 'hex' });
    try {
      await publicClient.simulateContract({ account: relayer.account, address: acct, abi: rkaAbi, functionName: 'execute', args: [payee, amount, '0x', next, sig] });
      const h = await relayer.writeContract({ chain, account: relayer.account, address: acct, abi: rkaAbi, functionName: 'execute', args: [payee, amount, '0x', next, sig], gas: GAS.rotatingExecute });
      const r = await publicClient.waitForTransactionReceipt({ hash: h });
      log('rotating', `execute(): paid ${formatEther(amount)} MON in block ${r.blockNumber}, signer rotated #0 -> #1 in the same tx`);
      const pub = await recoverPublicKey({ hash: digest, signature: sig });
      log('rotating', `  revealed pubkey of key #0: ${pub.slice(0, 20)}…  -> already retired (usedSigner=true), useless to an attacker`);
      i = 1;
    } catch (e) {
      log('rotating', `execute() refused: ${await revertReason(e)} — ECDSA alone is not accepted while secp256k1 is RED`);
    }
  }
  // --- hybrid ECDSA + Lamport path (mandatory in RED, optional otherwise)
  if (level === 'RED') {
    const next = signerAt(i + 1).address;
    const pqNext = pqAt(1);
    const call = { target: payee, value: amount, data: '0x', nextSigner: next, nextPqKeyHash: pqNext.pkHash };
    const digest = await publicClient.readContract({ address: acct, abi: rkaAbi, functionName: 'executePQDigest', args: [payee, amount, '0x', next, pqNext.pkHash] });
    const sig = await sign({ hash: digest, privateKey: keyAt(i), to: 'hex' });
    const { sig: ls, other: lo } = lamportSign(pq0, digest);
    const h = await relayer.writeContract({ chain, account: relayer.account, address: acct, abi: rkaAbi, functionName: 'executePQ', args: [call, sig, ls, lo], gas: GAS.rotatingExecutePQ });
    const r = await publicClient.waitForTransactionReceipt({ hash: h });
    log('rotating', `executePQ(): ECDSA + Lamport one-time signature accepted in block ${r.blockNumber} (gas used ${r.gasUsed}); PQ key rotated too`);
    i += 1;
  }

  const live = signerAt(i).address;
  const nonceLive = await publicClient.getTransactionCount({ address: live });
  const onchainSigner = await publicClient.readContract({ address: acct, abi: rkaAbi, functionName: 'signer' });
  log('rotating', `live signer now ${onchainSigner} (HD key #${i}); it has never signed (nonce ${nonceLive}) -> its public key is NOT on-chain`);
  log('rotating', `"We can't catch a silent attacker, but we leave him nothing to steal."`);
  log('rotating', `known limit: the relayer EOA ${relayer.account.address} has an exposed key, but only holds gas money (4337 bundler in production).`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
