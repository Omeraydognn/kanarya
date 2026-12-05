import { createPublicClient, http, defineChain, type Abi, type Address } from 'viem';
import { monadTestnet } from 'viem/chains';
import generated from './generated.json';

export const NETWORK = (process.env.NEXT_PUBLIC_NETWORK || 'local') as 'local' | 'testnet';

const anvil = defineChain({
  id: 31337,
  name: 'Anvil (local)',
  nativeCurrency: { name: 'MON', symbol: 'MON', decimals: 18 },
  rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
});

export const chain = NETWORK === 'testnet' ? monadTestnet : anvil;
export const rpcUrl = process.env.NEXT_PUBLIC_RPC_URL || chain.rpcUrls.default.http[0];
// Public Monad RPC: 20 req/s per IP.
export const client = createPublicClient({
  chain,
  transport: http(rpcUrl, NETWORK === 'local' ? {} : { retryCount: 4, retryDelay: 800 }),
  pollingInterval: 500,
  // every contract read of a tick becomes ONE Multicall3 eth_call on Monad
  batch: NETWORK === 'local' ? undefined : { multicall: { wait: 50 } },
});
export const POLL_MS = NETWORK === 'local' ? 1000 : 4000;

type Gen = { abis: Record<string, Abi>; deployments: Record<string, any>; exposure: any };
const gen = generated as unknown as Gen;
export const abis = gen.abis;
export const deployment: Record<string, any> | undefined = gen.deployments[NETWORK];
export const exposure = gen.exposure;
export const addr = (name: string) => deployment?.[name] as Address | undefined;

export const SCHEMES = ['SECP256K1', 'P-256', 'BN254', 'BLS12-381', 'RSA-2048', 'ML-DSA'] as const;
export const LEVELS = ['NONE', 'YELLOW', 'RED'] as const;
export const NATIVE = '0x0000000000000000000000000000000000000000' as Address;

export const fmt = (wei: bigint, dp = 2) => {
  const s = (Number(wei) / 1e18).toLocaleString('en-US', { maximumFractionDigits: dp, minimumFractionDigits: 0 });
  return s;
};
export const short = (a?: string) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : '—');

/** Block explorer links (Monad testnet: MonadVision). Undefined on the local chain. */
const EXPLORER = NETWORK === 'testnet' ? 'https://testnet.monadvision.com' : undefined;
export const explorerAddress = (a?: string) => (EXPLORER && a ? `${EXPLORER}/address/${a}` : undefined);
export const explorerTx = (h?: string) => (EXPLORER && h ? `${EXPLORER}/tx/${h}` : undefined);
