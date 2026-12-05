# MIP draft: Alarm-gated post-quantum factor for Flexible Account Authentication

| | |
|---|---|
| Status | Idea / pre-draft (hackathon) |
| Builds on | "Flexible and Upgradeable Account Authentication" MIP draft (forum.monad.xyz/t/…/526) |
| Authors | ArfDev (KANARYA) |

## Abstract

Monad's post-quantum roadmap lets accounts *add* PQ credentials (P0) but has no rule for *when* classical
credentials stop being sufficient. We propose a protocol-level, evidence-driven switch: an on-chain **AlarmHub**
records, per signature scheme, whether a break has been *proven* (RED). When the scheme backing an account's
classical credential is RED, Flexible Auth requires an **additional PQ factor** for that account, automatically, in
the same block the proof lands.

## Motivation

* Break announcements arrive as rumours (Dec 2026: ~$200bn drawdown without evidence). Protocols need a
  machine-checkable trigger, not a tweet.
* A proven break of secp256k1 makes every exposed account (50–65 % of ether by one estimate) instantly stealable.
  Without a pre-agreed trigger, the response is a social-consensus emergency fork.
* Canaries (bounties claimable only by a break) and honeypots (trap wallets whose keys were destroyed) produce
  exactly the evidence needed, and they already run on Monad today (see KANARYA).

## Specification (sketch)

1. **Alarm source.** A system contract (or precompile-backed registry) `AlarmHub` exposes
   `level(scheme) ∈ {NONE, YELLOW, RED}`, sticky. RED can only be raised by evidence verifiers:
   * a full-strength canary claim (signature or Schnorr proof under a hash-to-curve key, or a factor of RSA-2048);
   * a honeypot trip (Merkle-proven trap address whose balance dropped or gained code).
   YELLOW may come from bonded, challengeable oracles (anomaly detection).
2. **Auth rule.** For an account whose active credential set *C* contains classical credentials of scheme *s*:
   * `level(s) == NONE`: unchanged.
   * `level(s) == YELLOW`: wallets SHOULD prompt to add a PQ credential; protocols MAY rate-limit (KANARYA's
     `limitFactor` = ¼).
   * `level(s) == RED`: a transaction is valid only if it **also** carries a valid signature from a PQ credential
     in *C* (ML-DSA, or hash-based) registered at least `MIN_AGE` blocks before the RED block. Accounts without such a
     credential become **frozen-but-recoverable**: they can only execute a migration transaction authorised by a
     PQ credential pre-committed as a hash (Lamport/WOTS+ style), or by a governance-defined recovery path.
3. **Pre-registration age.** The `MIN_AGE` rule prevents an attacker who silently controls a classical key from
   registering his own PQ credential just before the alarm.
4. **No funds movement.** The alarm only adds requirements; it never moves funds. Worst case of a false RED
   (ceremony collusion): users must sign with their PQ factor.

## Rationale

* Evidence-based RED makes griefing require breaking cryptography (or colluding against a 1-of-N-honest ceremony).
* Monad's 300 ms blocks / 600 ms finality mean the switch takes effect within a second of the proof.
* Hybrid (classical + PQ) during RED keeps defence in depth if the PQ scheme has an implementation bug.

## Reference implementation

KANARYA (this repository): `AlarmHub`, canaries for secp256k1 / P-256 / BN254 / RSA-2048, `HoneypotRegistry`,
`GuardedVault` (rate limits + RED freeze + Lamport exit with key age), `RotatingKeyAccount` (rotation + hybrid
ECDSA/Lamport when RED).

## Open questions

* Should RED for BLS12-381 also trigger consensus-level measures (P1, Quantum Cadence) automatically?
* Governance of trap-list roots (timelock + multisig, superset-only updates).
* Calldata cost of hash-based signatures (~16 KB for Lamport); WOTS+ or ML-DSA precompile reduce it.
* Interaction with the BTX encrypted mempool, which is itself pairing-based.
