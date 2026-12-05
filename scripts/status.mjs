#!/usr/bin/env node
// Prints the KANARYA barometer, alarm levels and vault state (CLI twin of the web panel).
import { formatEther } from 'viem';
import { publicClient, loadDeployment, abi, NETWORK } from './lib/config.mjs';

const dep = loadDeployment();
const SCHEMES = ['SECP256K1', 'P256', 'BN254', 'BLS12_381', 'RSA2048', 'ML_DSA'];
const LEVEL = ['NONE', 'YELLOW', 'RED'];

const levels = await publicClient.readContract({ address: dep.AlarmHub, abi: abi('AlarmHub'), functionName: 'levels' });
console.log(`\n== KANARYA status (${NETWORK}, chain ${dep.chainId}) ==`);
console.log('Alarm levels:', SCHEMES.map((s, i) => `${s}=${LEVEL[levels[i]]}`).join('  '));

const SCHEME_LABEL = ['secp256k1', 'P-256', 'BN254', 'BLS12-381', 'RSA-2048', 'ML-DSA'];
console.log('\nBarometer:');
let unclaimed = 0n;
for (const name of ['Secp256k1Canary', 'P256Canary', 'Bn254Canary', 'Bls12381Canary', 'Rsa2048Canary']) {
  if (!dep[name]) continue;
  const ca = abi(name);
  const n = await publicClient.readContract({ address: dep[name], abi: ca, functionName: 'canaryCount' });
  for (let i = 0n; i < n; i++) {
    const c = await publicClient.readContract({ address: dep[name], abi: ca, functionName: 'getCanary', args: [i] });
    console.log(`  ${SCHEME_LABEL[c.scheme].padEnd(9)} #${i}  ${String(c.bits).padStart(4)}-bit ${c.fullStrength ? 'FULL-STRENGTH' : 'graduated    '}  ${c.claimed ? 'DEAD  ' : 'ALIVE '} bounty ${formatEther(c.bounty)} MON${c.claimed ? `  (claimed by ${c.claimer})` : ''}`);
  }
  unclaimed += await publicClient.readContract({ address: dep[name], abi: ca, functionName: 'totalUnclaimedFullStrengthBounty' });
}
console.log(`  -> nobody could take: ${formatEther(unclaimed)} MON (full-strength bounties alive)`);

const v = abi('GuardedVault');
const [frozen, tvl, lim] = await Promise.all([
  publicClient.readContract({ address: dep.GuardedVault, abi: v, functionName: 'isFrozen' }),
  publicClient.readContract({ address: dep.GuardedVault, abi: v, functionName: 'totalDeposits', args: ['0x0000000000000000000000000000000000000000'] }),
  publicClient.readContract({ address: dep.GuardedVault, abi: v, functionName: 'effectiveLimit', args: ['0x0000000000000000000000000000000000000000'] }),
]);
console.log(`\nGuardedVault: ${frozen ? 'FROZEN' : 'open'}  TVL ${formatEther(tvl)} MON  per-block limit now ${formatEther(lim)} MON`);
const tripped = await publicClient.readContract({ address: dep.HoneypotRegistry, abi: abi('HoneypotRegistry'), functionName: 'trippedCount' });
console.log(`HoneypotRegistry: ${tripped} trap(s) tripped (root ${dep.honeypotRoot ?? 'unset'})\n`);
