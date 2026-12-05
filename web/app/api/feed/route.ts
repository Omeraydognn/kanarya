// One aligned block window of the event feed. Finished windows never change, so the CDN may cache them forever;
// the open (head) window is cached for a couple of seconds only.
import { readFeedWindow, FEED_WINDOW } from '@/lib/reader';
import { deployment } from '@/lib/chain';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';
export const maxDuration = 60;

const ser = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? `${x}n` : x));

export async function GET(req: Request) {
  const start = BigInt(deployment?.deployBlock ?? 0);
  let from: bigint;
  try {
    from = BigInt(new URL(req.url).searchParams.get('from') ?? '');
  } catch {
    return Response.json({ error: 'from must be a block number' }, { status: 400 });
  }
  if (from < start || (from - start) % FEED_WINDOW !== 0n) return Response.json({ error: 'from must be an aligned window start' }, { status: 400 });
  try {
    const w = await readFeedWindow(from);
    const cache = w.complete ? 'public, max-age=3600, s-maxage=31536000, immutable' : 'public, s-maxage=2, stale-while-revalidate=10';
    return new Response(ser(w), { headers: { 'content-type': 'application/json', 'cache-control': cache } });
  } catch (e: any) {
    return Response.json({ error: e?.shortMessage || e?.message || String(e) }, { status: 502, headers: { 'cache-control': 'no-store' } });
  }
}
