// Shared config for KANARYA scripts: network selection, deployment addresses, ABIs, clients.
//
// env:
//   NETWORK      "local" (anvil, default) | "testnet" (Monad testnet, chain 10143)
//   RPC_URL      override HTTP RPC
//   WS_URL       override WebSocket RPC
//   DEPLOYER_PK  deployer / owner key (defaults to anvil account #0 on local)
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import 'dotenv/config';
import { createPublicClient, createWalletClient, http, webSocket, fallback, defineChain } from 'viem';
import { privateKeyToAccount, mnemonicToAccount } from 'viem/accounts';
import { monadTestnet, monad } from 'viem/chains';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const NETWORK = process.env.NETWORK || 'local';
export const DEMO_KEYS = join(ROOT, 'demo-keys');

export const anvil = defineChain({
  id: 31337,
  name: 'Anvil (local)',
  nativeCurrency: { name: 'MON', symbol: 'MON', decimals: 18 },
  rpcUrls: { default: { http: ['http://127.0.0.1:8545'], webSocket: ['ws://127.0.0.1:8545'] } },
});

// Verified 2026-12-05 against docs.monad.xyz/developer-essentials/testnets: chain id 10143,
// https://testnet-rpc.monad.xyz and wss://testnet-rpc.monad.xyz (20 rps limit).
// Second public endpoint listed by the Monad docs (verified chain id 10143): used as automatic failover.
const testnet = {
  ...monadTestnet,
  rpcUrls: {
    default: { http: ['https://testnet-rpc.monad.xyz', 'https://rpc-testnet.monadinfra.com'], webSocket: ['wss://testnet-rpc.monad.xyz', 'wss://rpc-testnet.monadinfra.com'] },
  },
};

// Mainnet (chain 143) is used read-only (exposure measurement). Verified against
// docs.monad.xyz/developer-essentials/network-information: https://rpc.monad.xyz (20 rps, 100/batch).
const mainnet = { ...monad, rpcUrls: { default: { http: ['https://rpc.monad.xyz'], webSocket: ['wss://rpc.monad.xyz'] } } };

export const chain = NETWORK === 'testnet' ? testnet : NETWORK === 'mainnet' ? mainnet : anvil;
export const RPC_URL = process.env.RPC_URL || chain.rpcUrls.default.http[0];
export const WS_URL = process.env.WS_URL || chain.rpcUrls.default.webSocket[0];

// Anvil's well-known dev mnemonic (public, for local only).
const ANVIL_MNEMONIC = 'test test test test test test test test test test test junk';
export function anvilAccount(i) {
  return mnemonicToAccount(ANVIL_MNEMONIC, { addressIndex: i });
}

export function deployerAccount() {
  // Local anvil always uses dev account #0 (the .env DEPLOYER_PK is a TESTNET key and is unfunded on anvil).
  if (NETWORK === 'local') return process.env.LOCAL_DEPLOYER_PK ? privateKeyToAccount(process.env.LOCAL_DEPLOYER_PK) : anvilAccount(0);
  if (process.env.DEPLOYER_PK) return privateKeyToAccount(process.env.DEPLOYER_PK);
  throw new Error('DEPLOYER_PK required on testnet (see .env.example)');
}

// Fast polling: Monad blocks are 300 ms (and the local demo uses ~1 s); viem's default 4 s polling is far too slow.
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const POLLING_MS = Number(process.env.POLLING_MS || 200);
// Public Monad RPCs allow 20 req/s (100 calls/batch): batch and retry on remote networks.
// No JSON-RPC batching: the limit counts calls, so each call is one throttled request.
const httpOpts = NETWORK === 'local' ? {} : { retryCount: 2, retryDelay: 500, timeout: 20_000 };
// Per-process throttle (several demo processes share the 20 req/s budget) + backoff on "Rate limit exceeded".
const RPS = Number(process.env.RPC_RPS || 5);
let nextSlot = 0;
async function slot() {
  const now = Date.now();
  const at = Math.max(now, nextSlot);
  nextSlot = at + 1000 / RPS;
  if (at > now) await sleep(at - now);
}
const RPC_URLS = process.env.RPC_URL ? [process.env.RPC_URL] : chain.rpcUrls.default.http;
function transport() {
  const base = RPC_URLS.length > 1 ? fallback(RPC_URLS.map((u) => http(u, httpOpts))) : http(RPC_URLS[0], httpOpts);
  if (NETWORK === 'local') return base;
  return (cfg) => {
    const t = base(cfg);
    const request = async (args, opts) => {
      for (let i = 0; ; i++) {
        await slot();
        try {
          return await t.request(args, opts);
        } catch (e) {
          const msg = String(e?.details || e?.message || '') + String(e?.cause?.details || '');
          const status = e?.status ?? e?.cause?.status;
          if (i < 8 && (status === 429 || /rate limit|429|too many requests/i.test(msg))) {
            await sleep(400 * 2 ** i + Math.random() * 300);
            continue;
          }
          throw e;
        }
      }
    };
    return { ...t, request };
  };
}
// On Monad, concurrent readContract calls are folded into one Multicall3 eth_call (fewer requests vs the rate limit).
export const publicClient = createPublicClient({ chain, transport: transport(), pollingInterval: POLLING_MS, batch: chain.contracts?.multicall3 ? { multicall: true } : undefined });
export function wsClient() {
  return createPublicClient({ chain, transport: webSocket(WS_URL), pollingInterval: POLLING_MS });
}
// Monad reserve balance (docs.monad.xyz/developer-essentials/reserve-balance, checked 2026-12-05): an EOA whose
// balance would end below 10 MON because of a VALUE spend reverts, unless the tx is "emptying": undelegated sender
// that sent nothing in the past k = 3 blocks. Our testnet accounts hold < 10 MON, so every value transfer relies
// on that exception: value-bearing sends from the same account are spaced RESERVE_GAP blocks apart.
const RESERVE_GAP = 4n;
const lastValueSend = new Map(); // address -> block number at submission
async function reserveSpacing(address, value) {
  if (NETWORK === 'local') return;
  const prev = lastValueSend.get(address);
  for (;;) {
    const b = await publicClient.getBlockNumber();
    if (prev === undefined || b >= prev + RESERVE_GAP) {
      lastValueSend.set(address, b);
      return;
    }
    await sleep(POLLING_MS);
  }
}

export function walletFor(account) {
  const w = createWalletClient({ chain, account, transport: transport(), pollingInterval: POLLING_MS });
  if (NETWORK === 'local') return w;
  const addr = account.address;
  const spaced = (fn) => async (req) => {
    // every tx from an account under the reserve counts for the k-block window, value or not
    await reserveSpacing(addr, req.value ?? 0n);
    return fn(req);
  };
  const write = w.writeContract.bind(w);
  const sizedWrite = async (req) => {
    // Monad bills the gas LIMIT and prices cold access differently from Ethereum: size from the node's estimate.
    const est = await publicClient.estimateContractGas({ account, ...req });
    return write({ ...req, gas: (est * 125n) / 100n });
  };
  return Object.assign(w, {
    sendTransaction: spaced(w.sendTransaction.bind(w)),
    writeContract: spaced(sizedWrite),
    deployContract: spaced(w.deployContract.bind(w)),
  });
}

// Operator roles get their own gas-only accounts so concurrent services never race on one nonce.
const ROLE_ANVIL = { watcher: 7, monitor: 2, relayer: 3, claimer: 8, rotating: 6 };
export const OPERATOR_ROLES = Object.keys(ROLE_ANVIL);
export function operatorAccount(role) {
  if (!(role in ROLE_ANVIL)) throw new Error(`unknown role ${role}`);
  const env = process.env[`${role.toUpperCase()}_PK`];
  if (env) return privateKeyToAccount(env);
  if (NETWORK === 'local') return anvilAccount(ROLE_ANVIL[role]);
  const p = join(DEMO_KEYS, 'operators.json');
  let ops = existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : { NOTE: 'Gas-only operator accounts (watcher, monitor, relayers). They never hold protocol secrets.' };
  if (!ops[role]) {
    ops[role] = '0x' + [...crypto.getRandomValues(new Uint8Array(32))].map((x) => x.toString(16).padStart(2, '0')).join('');
    mkdirSync(DEMO_KEYS, { recursive: true });
    writeFileSync(p, JSON.stringify(ops, null, 2) + '\n', { mode: 0o600 });
  }
  return privateKeyToAccount(ops[role]);
}

export function loadDeployment() {
  const p = join(ROOT, 'deployments', `${NETWORK}.json`);
  if (!existsSync(p)) throw new Error(`no deployment at ${p}; run the Deploy script first`);
  return JSON.parse(readFileSync(p, 'utf8'));
}

export function saveDeployment(dep) {
  const p = join(ROOT, 'deployments', `${NETWORK}.json`);
  writeFileSync(p, JSON.stringify(dep, null, 2) + '\n');
}

/**
 * Unique id of a deployment: the hash of its deploy block. Contract addresses alone are NOT unique (anvil redeploys
 * to the same addresses on every fresh chain), so off-chain state (secret trap list, anomaly lists) is bound to this.
 */
export async function deploymentId(dep = loadDeployment()) {
  if (!dep.deployBlockHash) {
    const b = await publicClient.getBlock({ blockNumber: BigInt(dep.deployBlock) });
    dep.deployBlockHash = b.hash;
    saveDeployment(dep);
  }
  return dep.deployBlockHash;
}

export function abi(name) {
  const p = join(ROOT, 'contracts', 'out', `${name}.sol`, `${name}.json`);
  return JSON.parse(readFileSync(p, 'utf8')).abi;
}

export function readSecret(file) {
  const p = join(DEMO_KEYS, file);
  if (!existsSync(p)) throw new Error(`missing ${p}`);
  return JSON.parse(readFileSync(p, 'utf8'));
}

export function writeSecret(file, obj) {
  mkdirSync(DEMO_KEYS, { recursive: true });
  writeFileSync(join(DEMO_KEYS, file), JSON.stringify(obj, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2) + '\n', { mode: 0o600 });
}

// Monad charges the gas LIMIT (docs.monad.xyz/developer-essentials/gas-pricing), so every write sets an explicit,
// measured limit instead of relying on wallet over-estimation.
export const GAS = {
  transfer: 21_000n,
  claimSecp: 150_000n,
  trip: 150_000n,
  checkAlarm: 60_000n,
  withdraw: 120_000n,
  deposit: 80_000n,
  setRoot: 60_000n,
  registerPQ: 80_000n,
  createFullStrength: 400_000n,
  createFullStrengthBls: 900_000n,
  contribute: 400_000n,
  withdrawPQ: 1_500_000n,
  rotatingExecute: 200_000n,
  rotatingExecutePQ: 1_500_000n,
};

export async function send(wallet, req) {
  // on non-local networks walletFor() sizes the gas limit from the node's estimate (Monad bills the limit)
  const hash = await wallet.writeContract({ chain, account: wallet.account, ...req });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success') throw new Error(`tx ${hash} reverted`);
  return receipt;
}


export function log(tag, ...args) {
  const t = new Date().toISOString().slice(11, 23);
  console.log(`[${t}] [${tag}]`, ...args);
}

/** Human-readable revert reason (custom error name + args) from a viem error. */
export async function revertReason(e) {
  const { BaseError, ContractFunctionRevertedError } = await import('viem');
  if (e instanceof BaseError) {
    const rev = e.walk((x) => x instanceof ContractFunctionRevertedError);
    if (rev?.data?.errorName) return `${rev.data.errorName}(${(rev.data.args || []).join(', ')})`;
    if (rev?.reason) return rev.reason;
  }
  return e.shortMessage || e.message;
}

/** Batch of read calls: one eth_call via Multicall3 where the chain has it (Monad), plain reads otherwise (anvil). */
export async function readMany(calls, opts = {}) {
  if (chain.contracts?.multicall3) {
    const res = await publicClient.multicall({ contracts: calls, allowFailure: false, ...opts });
    return res;
  }
  return Promise.all(calls.map((c) => publicClient.readContract({ ...c, ...opts })));
}

/** Fetch blocks [from, to] with transactions, at most `perSec` requests per second (public RPC limits). */
export async function scanBlocks(from, to, onBlock, perSec = NETWORK === 'local' ? 1000 : 12) {
  for (let b = from; b <= to; ) {
    const t0 = Date.now();
    const batch = [];
    for (let i = 0; i < perSec && b <= to; i++, b++) batch.push(b);
    const blocks = await Promise.all(batch.map((n) => publicClient.getBlock({ blockNumber: n, includeTransactions: true })));
    for (const blk of blocks) await onBlock(blk);
    const dt = Date.now() - t0;
    if (NETWORK !== 'local' && dt < 1050) await sleep(1050 - dt);
  }
}

/** Wait until the chain has advanced `n` blocks past `from`. */
export async function waitBlocks(from, n) {
  while ((await publicClient.getBlockNumber()) < from + BigInt(n)) await sleep(POLLING_MS);
}
