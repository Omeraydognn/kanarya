'use client';
import { useEffect, useState } from 'react';
import { POLL_MS, deployment } from './chain';
import type { FeedItem, KanaryaState } from './reader';
export type { CanaryRow, FeedItem, KanaryaState } from './reader';

// The browser never talks to the RPC: it polls /api/state (one cached read for all viewers) and walks the event
// history through /api/feed in aligned windows that the CDN caches once they are complete.
const revive = (_k: string, v: any) => (typeof v === 'string' && /^-?\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v);
const getJSON = async (url: string) => {
  const r = await fetch(url);
  const j = JSON.parse(await r.text(), revive);
  if (!r.ok) throw new Error(j?.error || `HTTP ${r.status}`);
  return j;
};

// shared across pages so navigating doesn't refetch the history
const WINDOW = 2000n; // = FEED_WINDOW on the server
const feedStore: { windows: Map<string, FeedItem[]>; done: Set<string>; busy: boolean } = { windows: new Map(), done: new Set(), busy: false };

async function pumpFeed(latest: bigint, onProgress: () => void) {
  if (feedStore.busy || !deployment || latest === 0n) return;
  feedStore.busy = true;
  try {
    const start = BigInt(deployment.deployBlock ?? 0);
    const todo: bigint[] = [];
    for (let w = start; w <= latest; w += WINDOW) if (!feedStore.done.has(w.toString())) todo.push(w);
    todo.reverse(); // newest first: recent events appear before the old history
    // 3 windows in flight keeps us under the public RPC's per-IP rate limit
    const worker = async () => {
      for (let w = todo.shift(); w !== undefined; w = todo.shift()) {
        try {
          const r = await getJSON(`/api/feed?from=${w}`);
          feedStore.windows.set(w.toString(), r.items);
          if (r.complete) feedStore.done.add(w.toString());
          onProgress();
        } catch {
          /* retried next tick */
        }
      }
    };
    await Promise.all([worker(), worker(), worker()]);
  } finally {
    feedStore.busy = false;
    onProgress();
  }
}
const currentFeed = () => [...feedStore.windows.values()].flat().sort((a, b) => (a.block < b.block ? 1 : a.block > b.block ? -1 : 0)).slice(0, 40);

export function useKanarya(requestedMs = 1000): KanaryaState {
  const intervalMs = Math.max(requestedMs, POLL_MS);
  const [s, setS] = useState<KanaryaState>({ ok: false, block: 0n, levels: [0, 0, 0, 0, 0, 0], canaries: [], unclaimedFull: 0n, trapsTripped: 0n, feed: [] });
  useEffect(() => {
    let stop = false;
    async function tick() {
      try {
        const j = (await getJSON('/api/state')) as KanaryaState;
        if (j.ok) pumpFeed(j.block, () => !stop && setS((p) => ({ ...p, feed: currentFeed(), feedSyncing: feedStore.busy })));
        if (!stop) setS((p) => (j.ok ? { ...j, feed: currentFeed(), feedSyncing: feedStore.busy || feedStore.done.size === 0 } : { ...p, ok: false, error: j.error }));
      } catch (e: any) {
        if (!stop) setS((p) => ({ ...p, ok: false, error: e?.message || String(e) }));
      }
    }
    tick();
    const id = setInterval(tick, intervalMs);
    return () => { stop = true; clearInterval(id); };
  }, [intervalMs]);
  return s;
}
