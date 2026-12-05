// JS side of the kanarya-tss wire format (see scripts/tss/src/wire.rs). The coordinator only ever sends and
// reads BROADCAST envelopes (sign requests out; public keys, signatures and erasure statements in), so it needs
// Ed25519 signing/verification but no encryption. signingBytes() must stay byte-identical to the Rust version;
// tss-wire.test.mjs and the Rust test `signing_bytes_vector` share a fixed vector.
import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import readline from 'node:readline';

export const ENVELOPE_DOMAIN = new TextEncoder().encode('KANARYA-TSS-ENVELOPE-V1');
export const COORDINATOR = 0xffff;

const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const u16 = (n) => Uint8Array.of(n >>> 8, n & 255);
function u64(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
const lp = (b) => concat(u32(b.length), b);
const utf8 = (s) => new TextEncoder().encode(s);
const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
export const hex = (b) => Buffer.from(b).toString('hex');
export const unhex = (s) => new Uint8Array(Buffer.from(s.replace(/^0x/, ''), 'hex'));

export function signingBytes(session, phase, from, to, seq, nonce, body) {
  return sha256(
    concat(ENVELOPE_DOMAIN, lp(utf8(session)), lp(utf8(phase)), u16(from), Uint8Array.of(to == null ? 0 : 1), u16(to ?? 0), u64(seq), lp(nonce), lp(body)),
  );
}

export function newEd25519Identity() {
  const secret = ed25519.utils.randomPrivateKey();
  return { secret: hex(secret), public: hex(ed25519.getPublicKey(secret)) };
}

export function sealBroadcast(secretHex, session, phase, from, seq, bodyObj) {
  const body = utf8(JSON.stringify(bodyObj));
  const sig = ed25519.sign(signingBytes(session, phase, from, null, seq, new Uint8Array(), body), unhex(secretHex));
  return { session, phase, from, to: null, seq, nonce: '', body: b64(body), sig: b64(sig) };
}

/** Verify a broadcast envelope against the sender's Ed25519 public key; returns the parsed JSON body. */
export function openBroadcast(env, publicHex) {
  if (env.to != null) throw new Error('not a broadcast');
  const nonce = unb64(env.nonce);
  if (nonce.length) throw new Error('broadcast with nonce');
  const body = unb64(env.body);
  const ok = ed25519.verify(unb64(env.sig), signingBytes(env.session, env.phase, env.from, null, env.seq, nonce, body), unhex(publicHex));
  if (!ok) throw new Error(`bad signature on ${env.phase} from ${env.from}`);
  return JSON.parse(new TextDecoder().decode(body));
}

/** Coordinator connection to the relay. onEnvelope receives every raw envelope of the session. */
export function connectRelay(hostPort, session, onEnvelope) {
  const [host, port] = hostPort.split(':');
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port: Number(port) }, () => {
      sock.write(JSON.stringify({ hello: { session } }) + '\n');
      const rl = readline.createInterface({ input: sock });
      rl.on('line', (l) => {
        try {
          onEnvelope(JSON.parse(l));
        } catch {
          /* ignore malformed */
        }
      });
      resolve({ send: (env) => sock.write(JSON.stringify(env) + '\n'), close: () => sock.end() });
    });
    sock.on('error', reject);
  });
}

export const randomSession = (label) => `${label}-${new Date().toISOString().slice(0, 10)}-${hex(randomBytes(8))}`;
