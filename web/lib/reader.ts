import { createPublicClient, fallback, http, parseAbiItem, type Address } from 'viem';
import { chain, abis, addr, deployment, NATIVE, NETWORK } from './chain';

// Server-side client: one shared reader for every browser tab, so the public RPC sees a single slow stream.
const urls = NETWORK === 'testnet' ? ['https://testnet-rpc.monad.xyz', 'https://testnet-rpc.monadinfra.com'] : [chain.rpcUrls.default.http[0]];
const client = createPublicClient({ chain, transport: fallback(urls.map((u) => http(u, { retryCount: 2, retryDelay: 600, timeout: 8000 }))), batch: NETWORK === 'local' ? undefined : { multicall: { wait: 20 } } });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export type CanaryRow = {
  contract: string; id: number; bits: number; fullStrength: boolean; claimed: boolean; bounty: bigint; claimer: string; scheme: number;
};
export type FeedItem = { block: bigint; kind: string; text: string; tone: 'red' | 'yellow' | 'ok' | 'info'; tx?: string };

export type KanaryaState = {
  ok: boolean; error?: string; block: bigint; levels: number[];
  canaries: CanaryRow[]; unclaimedFull: bigint;
  vault?: { frozen: boolean; tvl: bigint; limit: bigint; baseLimit: bigint };
  trapsTripped: bigint; feed: FeedItem[]; feedSyncing?: boolean;
};

const CANARY_CONTRACTS = ['Secp256k1Canary', 'P256Canary', 'Bn254Canary', 'Bls12381Canary', 'Rsa2048Canary'];
const SCHEME_NAMES = ['secp256k1', 'P-256', 'BN254', 'BLS12-381', 'RSA-2048', 'ML-DSA'];
const LEVEL_NAMES = ['NONE', 'YELLOW', 'RED'];

const ev = {
  alarm: parseAbiItem('event AlarmRaised(uint8 indexed scheme, uint8 level, address indexed source, bytes32 evidence)'),
  died: parseAbiItem('event CanaryDied(uint256 indexed id, uint8 scheme, uint16 bits, address claimer)'),
  created: parseAbiItem('event CanaryCreated(uint256 indexed id, uint8 scheme, uint16 bits, uint256 bounty)'),
  trap: parseAbiItem('event HoneypotTripped(address indexed addr, address token, uint256 balanceNow)'),
  frozen: parseAbiItem('event Frozen(uint8 scheme)'),
  pq: parseAbiItem('event WithdrawnPQ(address indexed user, address indexed token, uint256 amount, address to, bytes32 nextPkHash)'),
};

async function readCanaries(name: string): Promise<CanaryRow[]> {
  const a = addr(name);
  if (!a || !abis[name]) return [];
  const n = (await client.readContract({ address: a, abi: abis[name], functionName: 'canaryCount' })) as bigint;
  const rows = await Promise.all(
    Array.from({ length: Number(n) }, (_, i) => client.readContract({ address: a, abi: abis[name], functionName: 'getCanary', args: [BigInt(i)] })),
  );
  return rows.map((c: any, i) => ({ contract: name, id: i, bits: Number(c.bits), fullStrength: c.fullStrength, claimed: c.claimed, bounty: c.bounty, claimer: c.claimer, scheme: Number(c.scheme) }));
}

// Event feed, read in fixed block windows. Monad's public RPC caps eth_getLogs at 100 blocks per call, so a window
// is many small calls. Windows are aligned to the deployment block, so a finished window is immutable and the
// route can let the CDN cache it forever: the history is paid for once, not per visitor or per cold start.
const LOG_RANGE = 100n;
export const FEED_WINDOW = 2000n;

export async function readFeedWindow(from: bigint): Promise<{ items: FeedItem[]; to: bigint; complete: boolean; latest: bigint }> {
  const latest = await client.getBlockNumber();
  const end = from + FEED_WINDOW - 1n;
  const to = end < latest ? end : latest;
  const addresses = ['AlarmHub', ...CANARY_CONTRACTS, 'HoneypotRegistry', 'GuardedVault'].map(addr).filter(Boolean) as Address[];
  const logs: any[] = [];
  for (let a = from; a <= to; a += LOG_RANGE) {
    const b = a + LOG_RANGE - 1n < to ? a + LOG_RANGE - 1n : to;
    logs.push(...(await client.getLogs({ address: addresses, events: Object.values(ev), fromBlock: a, toBlock: b })));
    if (NETWORK !== 'local') await sleep(60);
  }
  const items: FeedItem[] = [];
  for (const l of logs as any[]) {
    const a = l.args;
    switch (l.eventName) {
      case 'AlarmRaised':
        items.push({ block: l.blockNumber, tx: l.transactionHash, kind: 'ALARM', tone: a.level === 2 ? 'red' : 'yellow', text: `${SCHEME_NAMES[a.scheme]} alarmı ${LEVEL_NAMES[a.level] === 'RED' ? 'KIRMIZI' : 'SARI'} seviyeye çıktı` });
        break;
      case 'CanaryDied':
        items.push({ block: l.blockNumber, tx: l.transactionHash, kind: 'KANARYA ÖLDÜ', tone: a.bits >= 254 ? 'red' : 'info', text: `${SCHEME_NAMES[a.scheme]} ${a.bits}-bit kanarya #${a.id} çözüldü, ödül ${String(a.claimer).slice(0, 8)}… adresine` });
        break;
      case 'CanaryCreated':
        items.push({ block: l.blockNumber, tx: l.transactionHash, kind: 'KANARYA', tone: 'ok', text: `${SCHEME_NAMES[a.scheme]} ${a.bits}-bit kanarya #${a.id} kuruldu` });
        break;
      case 'HoneypotTripped':
        items.push({ block: l.blockNumber, tx: l.transactionHash, kind: 'TUZAK', tone: 'red', text: `Gizli tuzak ${String(a.addr).slice(0, 10)}… boşaltıldı: anahtarı birisi kırdı` });
        break;
      case 'Frozen':
        items.push({ block: l.blockNumber, tx: l.transactionHash, kind: 'KASA', tone: 'red', text: `GuardedVault donduruldu (${SCHEME_NAMES[a.scheme]} KIRMIZI)` });
        break;
      case 'WithdrawnPQ':
        items.push({ block: l.blockNumber, tx: l.transactionHash, kind: 'PQ ÇIKIŞ', tone: 'ok', text: `Lamport imzalı çekim: ${(Number(a.amount) / 1e18).toFixed(3)} MON` });
        break;
    }
  }
  return { items, to, complete: to === end, latest };
}

export async function readState(): Promise<KanaryaState> {
    if (!deployment) throw new Error(`no deployment for network "${NETWORK}" — run scripts/demo.sh or deploy first`);
    const block = await client.getBlockNumber();
    const hub = addr('AlarmHub')!;
    const [levels, canaryLists, vault, tripped] = await Promise.all([
      client.readContract({ address: hub, abi: abis.AlarmHub, functionName: 'levels' }) as Promise<readonly number[]>,
      Promise.all(CANARY_CONTRACTS.map(readCanaries)),
      (async () => {
        const v = addr('GuardedVault');
        if (!v) return undefined;
        const [frozen, tvl, limit, baseLimit] = await Promise.all([
          client.readContract({ address: v, abi: abis.GuardedVault, functionName: 'isFrozen' }),
          client.readContract({ address: v, abi: abis.GuardedVault, functionName: 'totalDeposits', args: [NATIVE] }),
          client.readContract({ address: v, abi: abis.GuardedVault, functionName: 'effectiveLimit', args: [NATIVE] }),
          client.readContract({ address: v, abi: abis.GuardedVault, functionName: 'perBlockLimit', args: [NATIVE] }),
        ]);
        return { frozen: frozen as boolean, tvl: tvl as bigint, limit: limit as bigint, baseLimit: baseLimit as bigint };
      })(),
      client.readContract({ address: addr('HoneypotRegistry')!, abi: abis.HoneypotRegistry, functionName: 'trippedCount' }) as Promise<bigint>,
    ]);
    const canaries = canaryLists.flat();
    const unclaimedFull = canaries.filter((c) => c.fullStrength && !c.claimed).reduce((a, c) => a + c.bounty, 0n);
    return { ok: true, block, levels: [...levels].map(Number), canaries, unclaimedFull, vault, trapsTripped: tripped, feed: [] };
}
