# demo-keys/ — local secrets of the demo

Everything in this folder (except this README) is gitignored. Never put a real key here.

What the scripts write here, and why none of it lets anyone "cheat":
- `traps.json` — the secret honeypot list (address, token, minBalance, salt, Merkle proof). The watcher needs it.
  It contains NO private keys.
- `tss/` — per-party identities (Ed25519 signing + X25519 box keys) and, during a ceremony, each party's CGGMP21
  key share. Shares are erased at the end of the ceremony and every party signs an erasure statement
  (`ceremony-*.json`). The trap's private key never exists in one place.
- `contributors.json` (testnet) — gas-only accounts that submit graduated-canary shares. Each contributor process
  draws its secret share in memory and forgets it; no file ever holds a graduated canary key.
- `whale-pq.json` — the vault whale's OWN Lamport (post-quantum) seed: the legitimate owner's exit path when the
  alarm is RED. It also records messages already signed with a one-time key, so no Lamport key ever signs twice.

The demo world's weak wallets (victims and one weak honeypot) have 40-bit keys that setup forgets. The attacker
recovers them from their on-chain public keys with Pollard's kangaroo; nothing here hands them over.
