# Monad verification log (2026-12-05)

Everything below was checked against docs.monad.xyz or the live chain on 2026-12-05. Differences from the original
project brief (CLAUDE.md §3) are marked **Δ**.

## Network

| Item | Value | Source |
|---|---|---|
| Testnet chain id | **10143** (`0x279f`) | docs.monad.xyz/developer-essentials/testnets; `cast chain-id` on the RPC |
| Testnet RPC | `https://testnet-rpc.monad.xyz`, `wss://testnet-rpc.monad.xyz` (20 rps); alt `https://rpc-testnet.monadinfra.com` | same |
| Testnet explorers | `https://testnet.monadvision.com`, `https://testnet.monadscan.com` | same |
| Faucet | `https://faucet.monad.xyz` | same |
| **Δ** Testnet reset | Testnet was reset from genesis on 2025-12-16 | same |
| Mainnet | chain id **143**, `https://rpc.monad.xyz` (20 rps, 100/batch) | developer-essentials/network-information |
| viem | `viem/chains` `monadTestnet` (10143) and `monad` (143) match the docs | checked in code |

## Execution / gas

| Item | Value |
|---|---|
| Gas charged | **gas limit**, not gas used (`value + gas_bid * gas_limit`) |
| Block gas limit / tx gas limit | 150M / 30M |
| Min base fee | 100 MON-gwei |
| Block time / finality | 300 ms / 2 slots = 600 ms (speculative: 1 slot) |
| Max contract size / initcode | **Δ** 128 KB / 256 KB (Ethereum: 24 KB / 48 KB) |
| Memory | linear expansion, max 8 MB per tx |
| Cold access | more expensive than Ethereum; the 2300 stipend of `transfer` does not cover a cold SLOAD (8100) — we never rely on `transfer` |
| Storage | slots grouped in 128-slot pages, warmed per page; `eth_getProof` unsupported |
| Reserve balance | txs can be included and still revert for overspending MON (they pay gas). `0x1001` precompile `dippedIntoReserve()` (MIP-4) |
| EIP-7702 | supported; a delegated EOA cannot go below 10 MON; CREATE/CREATE2 banned in delegated code |
| Blob txs (type 3) | not supported |
| Historical state | full nodes don't serve arbitrary historic state (affects the exposure method: we read at `latest`) |
| **Δ** Max tx size | **not documented** (checked differences, rpc-differences, best-practices, transactions, tx lifecycle pages). Our largest calldata is ~16.6 KB (Lamport paths). |

## Precompiles (docs + live calls on testnet)

| Addr | Name | Monad gas (docs) | Live check on 10143 |
|---|---|---|---|
| 0x01 | ecRecover | 6000 (repriced) | geth test vector → `0x7156526f…768c8a` ✅ |
| 0x05 | modexp | see evm.codes | `3^5 mod 7 = 5` ✅; RSA-2048 base mod 1024-bit p works, tx estimate 33,746 gas ✅ |
| 0x06 | BN254 ecAdd | 300 | `G+G` = known `2G` ✅ |
| 0x07 | BN254 ecMul | 30,000 | `2·G` = same `2G` ✅ |
| 0x08 | BN254 ecPairing | 225,000 | not used |
| 0x0b–0x11 | BLS12-381 (EIP-2537) | g1_add 375, g2_add 600, map_fp_to_g1 5500, map_fp2_to_g2 23800, msm/pairing per EIP-2537 | `g1add(∞,∞)` returns data ✅ |
| 0x0100 | P-256 verify (EIP-7951) | 6900; input exactly 160 bytes | valid sig → `…01`, invalid → empty ✅; tx estimate 30,811 |
| 0x1000 | staking | per method | n/a — **note:** it holds all staked MON and has no code, so balance scans must exclude it |
| 0x1001 | reserve balance | 100, `CALL` only | n/a |

Repriced vs Ethereum: 0x01, 0x06, 0x07, 0x08, 0x09, 0x0a. Consequence: our Foundry gas numbers (revm, Ethereum
pricing) under-estimate BN254 claims on Monad by ≈ 2×(30,000−6,000) + (300−150) ≈ 48k gas; scripts' gas limits include
that margin.

## Post-quantum roadmap (monad.xyz/blog/post-quantum-roadmap, 2026-09-28)

P0 wallets (Flexible and Upgradeable Account Authentication draft), P1 consensus (BLS12-381 today), P2 staking, P3
EVM crypto (ecrecover, P-256, BN254/BLS12-381, KZG), P4 proof infrastructure, P5 encrypted mempool (BTX).
**Confirmed: no emergency, canary, break-detection or freeze mechanism is mentioned.**

## Local tooling

* anvil 1.5.1, `--hardfork prague`. anvil has no RIP-7212 precompile on prague; `P256Canary` uses OZ `P256.verify`,
  which falls back to a Solidity verifier, so the same contract works on anvil and on Monad (precompile).
