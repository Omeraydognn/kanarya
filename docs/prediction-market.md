# Break prediction market (design only, P2)

**Question:** "Will scheme X be broken (canary dies) before date T?" — a binary market whose **oracle is the canary
contract itself**: YES resolves iff `CanaryDied(id)` for a full-strength canary of scheme X happens before T
(equivalently `AlarmHub.level(X) == RED` with evidence from a canary/honeypot source). NO resolves at T otherwise.

Why: people who *know* something (a lab sitting on a disclosed attack, a well-funded attacker) can express it in
price without revealing it. The market turns private information into a public, continuously updated
probability; the canary turns the outcome into an objective, unforgeable fact. No human oracle, no dispute game.

Sketch:
* `BreakMarket(scheme, canaryContract, canaryId, deadline)`; YES/NO ERC-20 shares minted 1:1 against MON (complete
  sets), traded on any AMM on Monad.
* `resolve()`: if `canary.getCanary(id).claimed && diedAtBlock <= deadlineBlock` → YES pays 1, else after deadline
  NO pays 1. Fully permissionless.
* Graduated canaries give a whole term structure: "will the 64-bit canary die before T?", "80-bit?", … — a market
  priced curve of attack progress.
* Interaction with bounties: a breaker can earn the bounty **and** the market payoff, increasing the incentive to
  reveal rather than exploit silently.

Risks: thin liquidity; insider manipulation is the point (it reveals information); a false RED can't resolve YES
because only cryptographic-evidence sources reach RED.
