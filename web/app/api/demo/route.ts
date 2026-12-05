// Local-only demo control: spawns the off-chain scripts and buffers their output.
// Disabled unless DEMO_CONTROL=1 (set automatically by `npm run dev` on a local network via .env.local).
import { spawn } from 'node:child_process';
import path from 'node:path';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const ROOT = path.resolve(process.cwd(), '..');
const NET = process.env.NEXT_PUBLIC_NETWORK || 'local';
type Job = { running: boolean; action: string; lines: string[]; startedAt: number; code: number | null };
const g = globalThis as unknown as { __kanaryaJob?: Job };
g.__kanaryaJob ??= { running: false, action: '', lines: [], startedAt: 0, code: null };

// Paths are assembled at runtime so the bundler doesn't try to resolve them as modules.
const S = (...p: string[]) => [ROOT, 'scripts', ...p].join(path.sep);
const ACTIONS: Record<string, { cmd: string; args: () => string[] }> = {
  setup: { cmd: 'bash', args: () => [S('demo.sh'), '--setup-only'] },
  kangaroo: { cmd: 'node', args: () => [S('kangaroo', 'solve-and-claim.mjs'), '--bits', '44'] },
  attack: { cmd: 'node', args: () => [S('attacker', 'attacker.mjs')] },
  pqexit: { cmd: 'node', args: () => [S('vault', 'pq-exit.mjs')] },
  rotating: { cmd: 'node', args: () => [S('rotating', 'rotating-demo.mjs')] },
  status: { cmd: 'node', args: () => [S('status.mjs')] },
};

function enabled() {
  return process.env.DEMO_CONTROL === '1';
}

export async function GET() {
  const j = g.__kanaryaJob!;
  return Response.json({ enabled: enabled(), ...j, lines: j.lines.slice(-400) });
}

export async function POST(req: Request) {
  if (!enabled()) return Response.json({ error: 'demo control disabled (set DEMO_CONTROL=1, local only)' }, { status: 403 });
  const { action } = await req.json().catch(() => ({}));
  const a = ACTIONS[action as string];
  if (action === 'setup' && NET !== 'local') return Response.json({ error: 'reset is local-only (a public deployment is never wiped)' }, { status: 400 });
  if (!a) return Response.json({ error: 'unknown action' }, { status: 400 });
  const j = g.__kanaryaJob!;
  if (j.running) return Response.json({ error: `busy: ${j.action}` }, { status: 409 });
  const args = a.args();
  Object.assign(j, { running: true, action, lines: [`$ ${a.cmd} ${args.map((x) => x.replace(ROOT + path.sep, '')).join(' ')}`], startedAt: Date.now(), code: null });
  const child = spawn(/*turbopackIgnore: true*/ a.cmd, args, { cwd: ROOT, env: { ...process.env, NETWORK: NET, KEEP_ANVIL: '1', FORCE_COLOR: '0' } });
  const push = (buf: Buffer) => j.lines.push(...buf.toString().replace(/\x1b\[[0-9;]*m/g, '').split('\n').filter((l) => l.length));
  child.stdout.on('data', push);
  child.stderr.on('data', push);
  child.on('close', (code) => {
    j.running = false;
    j.code = code;
    j.lines.push(`[exit ${code}]`);
  });
  return Response.json({ ok: true });
}
