// Copies contract ABIs (from contracts/out) and deployments/*.json into lib/generated.json for the panel.
import { readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '../..');
const names = ['AlarmHub', 'Secp256k1Canary', 'HoneypotRegistry', 'GuardedVault', 'RotatingKeyAccount', 'Bn254Canary', 'Rsa2048Canary', 'P256Canary', 'Bls12381Canary'];
// On a host without the Foundry build (e.g. Vercel, which only gets web/), keep the committed snapshot.
if (!existsSync(join(root, 'contracts/out'))) {
  console.log('contracts/out not found: keeping committed lib/generated.json');
  process.exit(0);
}
const abis = {};
for (const n of names) {
  const p = join(root, 'contracts/out', `${n}.sol`, `${n}.json`);
  if (existsSync(p)) abis[n] = JSON.parse(readFileSync(p, 'utf8')).abi;
}
const deployments = {};
const ddir = join(root, 'deployments');
if (existsSync(ddir)) for (const f of readdirSync(ddir)) if (f.endsWith('.json') && !f.startsWith('anomaly-')) deployments[f.replace('.json', '')] = JSON.parse(readFileSync(join(ddir, f), 'utf8'));
let exposure = null;
const ep = join(root, 'deployments/exposure.json');
if (existsSync(ep)) exposure = JSON.parse(readFileSync(ep, 'utf8'));
writeFileSync(join(here, '../lib/generated.json'), JSON.stringify({ abis, deployments, exposure }, null, 0));
console.log(`synced ${Object.keys(abis).length} ABIs, deployments: ${Object.keys(deployments).join(', ') || 'none'}`);
