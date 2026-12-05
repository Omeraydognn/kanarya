# Pitch notes

**Pitch line (TR):** "Kırıldı mı sorusunun cevabı artık bir tweet değil, Monad'daki bir kontrat."
**Pitch line (EN):** "Is it broken? is no longer a tweet. It's a contract on Monad."

## Claim check (verified 2026-12-05)

Use only ✅ claims as stated. ⚠️ = reword as noted. ❌ = drop or source elsewhere.

| # | Claim in the brief | Status | What the source actually says / how to say it |
|---|---|---|---|
| 1 | Dec 2: NSA, CISA, ONCD joint statement; US AI companies privately reported discoveries affecting some cryptosystems; no algorithm named; inventory curves other than P-384/P-521 | ✅ | Blockhead, 2026-12-04. "Frontier AI companies privately disclosed discoveries that impact the security of some cryptographic systems currently in use." No company, no algorithm named. |
| 2 | Nov 30: Anthropic published a quasi-polynomial quantum algorithm for structured lattices (ML-KEM/ML-DSA); "galactic", not practical | ⚠️ | Supported, but **"galactic" is the CIRG review group's word**, not Anthropic's. Anthropic said it is "dramatically slower" at real key sizes. Blockhead mentions four papers. |
| 3 | Dec 3: Justin Drake — secp256k1 no longer "unconditionally secure"; BLS12-381 & BN254 "even more exposed"; speculative | ✅ | The Block, 2026-12-03. His own words: a "speculative best guess". |
| 4 | Yehuda Lindell (Coinbase) called it a "very bad take", no evidence of a break | ❌ | **Not found** in The Block or CoinDesk coverage. Drop the name or find the original post. Safe alternative: "other cryptographers pushed back: there is no evidence of a break" (CoinDesk quotes Valsorda and Adam Back). |
| 5 | Crypto market lost ~$200bn on Thursday (Reuters) | ✅ | Reuters via Sowetan, 2026-12-04: "wiping out about $200bn". |
| 6 | Monad PQ roadmap P0–P5; no emergency / canary / freeze | ✅ | monad.xyz blog 2026-09-28. Confirmed absence. |
| 7 | 50–65 % of ether in key-exposed accounts ("Quantum Horizon", arXiv 2606.14484) | ✅ | Abstract: "50 to 65% of Ether sits at key-revealed accounts". |
| 8 | Google (Mar 2026): primed attack finds the key ~9–12 min after the public key is learned | ❌→⚠️ | **9–12 min not found** in the Google blog or the arXiv 2603.28846 abstract (they say "minutes", < 500k physical qubits). **Monad's own roadmap cites the Google whitepaper as "18 or 23 minutes"** per secp256k1 key. Say: *"Google's March 2026 estimate, as cited by Monad: ~18–23 minutes per key."* |
| 9 | ~1000× safety margin vs 600 ms finality | ⚠️ | With 18 min: 1080 s / 0.6 s = **1800×**. Say "over 1000×". |
| 10 | Quantum Cadence (Category Labs), arXiv 2610.32803 | ⚠️ | Paper exists (Jalalzai, Klenze, Komatovic, 2026-10-23); category.xyz lists "Quantum Cadence" as a project. The Monad roadmap cites a *different* paper (arXiv 2607.02275) for PQ Cadence. |
| 11 | BTX: ePrint 2026/754 | ✅ | "BTX: Simple and Efficient Batch Threshold Encryption", Category Labs authors. |
| 12 | Tree-BTE (ePrint 2026/2463) is LWE-based | ⚠️ | Abstract: instantiable under DDH, DCR, LWR, LWE; **implementation is DDH-based**, partial RLWE instantiation. Say "can be instantiated post-quantum (LWE)". |
| 13 | Flexible Auth MIP draft: secp256k1, P-256, Ed25519, ML-DSA | ✅ | forum.monad.xyz/t/…/526 (2026-08-21, Kushal Babel & Jan Camenisch). Also lists WebAuthn P-256 and a ZK-OAuth verifier. |
| 14 | Monad 300 ms blocks, 600 ms finality | ✅ | docs.monad.xyz (MonadBFT: finality 2 slots). |

## Our own numbers (reproducible)

* Pollard kangaroo, 10-core laptop (Apple Silicon), random keys: 40-bit ≈ 0.2 s, 44-bit ≈ 0.1–1.7 s,
  48-bit ≈ 1–7.5 s, 52-bit ≈ 18–27 s. Live demo uses **44-bit**. (`scripts/kangaroo/target/release/kangaroo --bench 44`)
* Demo run: trap drained in block N → `trip()` in block N+1 → vault frozen; attacker's vault withdrawal reverts with
  `AlarmRed(0)`; 2 real wallets lost, vault (500 MON) untouched.
* Gas (Foundry, Ethereum pricing): secp256k1 claim ≈ 88k, honeypot `trip` ≈ 133k, vault `withdraw` ≈ 61k,
  RotatingKeyAccount `execute` ≈ 66–139k, `executePQ` ≈ 683k execution (+ ~16.6 KB calldata), RSA-2048 factor check
  ≈ 110k.
* Exposure sample, Monad mainnet (block ~128M, 300 blocks): **100 % of the value held by the 150 largest active EOAs
  sits behind exposed public keys** — biased by construction (active senders are exposed), so say "the money that
  moves on Monad is behind exposed keys". The 0x1000 staking precompile (~23.6 bn MON staked, no code) must be
  excluded from such scans.

## One-liners for Q&A

* *Can the alarm be faked?* RED needs a valid signature/proof under a canary key nobody knows, or a trap balance
  drop. Trap keys come from a ceremony where one honest deletion suffices. Probabilistic sources are capped at YELLOW.
* *What if nobody ever claims?* Then the bounty is a standing, priced statement: "nobody could take X MON".
* *Silent attacker?* Undetectable if he never acts — so RotatingKeyAccount leaves him nothing at rest.
* *Why Monad?* 300 ms blocks + 600 ms finality turn "next block" into sub-second response; cheap precompiles for
  every curve we watch; and Monad's roadmap explicitly lacks this layer.
