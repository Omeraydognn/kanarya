// Hosted panel = the live demo machine, when it is up.
//
// The full demo (Rust kangaroo, CGGMP21 ceremony, attacker, local chain) cannot run on serverless functions, so the
// hosted panel forwards every request to the demo machine published at DEMO_BACKEND (a tunnel to the same panel
// running locally with DEMO_CONTROL=1). If that machine is unreachable, the hosted build answers itself: the
// read-only view of the real Monad testnet deployment.
import { NextResponse, type NextRequest } from 'next/server';

const BACKEND = process.env.DEMO_BACKEND?.replace(/\/$/, '');
let health: { ok: boolean; at: number } = { ok: false, at: 0 };

async function backendUp(): Promise<boolean> {
  if (!BACKEND) return false;
  if (Date.now() - health.at < 10_000) return health.ok;
  try {
    const r = await fetch(`${BACKEND}/api/demo`, { signal: AbortSignal.timeout(5000), cache: 'no-store' });
    health = { ok: r.ok, at: Date.now() };
  } catch {
    health = { ok: false, at: Date.now() };
  }
  return health.ok;
}

export async function proxy(req: NextRequest) {
  if (!(await backendUp())) {
    const res = NextResponse.next();
    res.headers.set('x-kanarya-backend', BACKEND ? 'down' : 'unset');
    return res;
  }
  const target = new URL(req.nextUrl.pathname + req.nextUrl.search, BACKEND);
  const res = NextResponse.rewrite(target);
  res.headers.set('x-kanarya-backend', 'live');
  return res;
}
