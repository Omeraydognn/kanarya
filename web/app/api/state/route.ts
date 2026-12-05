// Single cached chain reader for all panel viewers. Monad's public RPC allows ~20 req/s per IP, so browsers must
// not each poll it; they poll this route, which refreshes the snapshot at most once per TTL.
import { readState } from '@/lib/reader';
import { NETWORK } from '@/lib/chain';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const TTL = NETWORK === 'local' ? 700 : 3000;
const g = globalThis as unknown as { __kState?: { at: number; body: string; inflight?: Promise<string> } };
g.__kState ??= { at: 0, body: '' };

const ser = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? `${x}n` : x));

async function refresh() {
  const c = g.__kState!;
  if (!c.inflight) {
    c.inflight = readState()
      .then((s) => { c.body = ser(s); c.at = Date.now(); return c.body; })
      .catch((e) => (c.body ? c.body : ser({ ok: false, error: e?.shortMessage || e?.message || String(e) })))
      .finally(() => { c.inflight = undefined; });
  }
  return c.inflight;
}

export async function GET() {
  const c = g.__kState!;
  const body = Date.now() - c.at < TTL && c.body ? c.body : c.body && Date.now() - c.at < 30_000 ? (refresh(), c.body) : await refresh();
  return new Response(body, { headers: { 'content-type': 'application/json', 'cache-control': 'public, s-maxage=2, stale-while-revalidate=10' } });
}
