#!/usr/bin/env bash
# KANARYA end-to-end demo on a local anvil chain.
#
#   ./scripts/demo.sh            full run (starts anvil if needed, deploys, sets up, runs the 3-minute story)
#   KEEP_ANVIL=1 ./scripts/demo.sh   leave anvil + watcher running afterwards (e.g. for the web panel)
#   BLOCK_TIME=1 ./scripts/demo.sh   anvil block time in seconds (default 1; Monad is 0.3s)
#   ./scripts/demo.sh --setup-only   fresh chain + deploy + world + watcher, then exit leaving anvil/watcher running
#                                    (used by the web panel's "Reset world" button; run the story steps from the panel)
#
# Nothing in the story is scripted: the honeypots come from a real CGGMP21 threshold-ECDSA ceremony, the graduated
# canaries from multi-party rounds, and the attacker recovers keys from on-chain public keys with Pollard's kangaroo.
# The only scaled-down part is the attacker's capability (a laptop plays the quantum computer, so the demo world's
# exposed wallets have 40-bit keys that setup forgets). Local secrets live in demo-keys/ (gitignored).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export NETWORK=local
BLOCK_TIME="${BLOCK_TIME:-1}"
RPC=http://127.0.0.1:8545
ANVIL_PK0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil dev account #0 (public)

bold() { printf "\n\033[1m%s\033[0m\n" "$*"; }
pids=()
cleanup() {
  if [[ "${KEEP_ANVIL:-0}" != "1" ]]; then
    for p in "${pids[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  fi
}
trap cleanup EXIT

SETUP_ONLY=0
[[ "${1:-}" == "--setup-only" ]] && SETUP_ONLY=1 && KEEP_ANVIL=1
if [[ "$SETUP_ONLY" == "1" || "${RESET:-0}" == "1" ]]; then
  pkill -f "watcher/watcher.mjs" 2>/dev/null || true
  pkill -f "anomaly/monitor.mjs" 2>/dev/null || true
  pkill -x anvil 2>/dev/null || true
  sleep 0.5
fi

# --- 0. chain
if ! cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
  bold "Starting anvil (block time ${BLOCK_TIME}s, prague)"
  anvil --block-time "$BLOCK_TIME" --hardfork prague --silent > "$ROOT/anvil.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 1 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
fi

# --- 1. build + deploy
bold "1/8 Build & deploy contracts"
rm -f deployments/local.json
( cd contracts && forge build -q && DEPLOYER_PK=$ANVIL_PK0 DEPLOYMENT_NAME=local VAULT_NATIVE_LIMIT=25000000000000000000 \
    ANOMALY_CHALLENGE=3 ANOMALY_THRESHOLD=3 \
    forge script script/Deploy.s.sol --rpc-url "$RPC" --broadcast -q )
test -f deployments/local.json || { echo "deploy failed"; exit 1; }
[[ -x scripts/kangaroo/target/release/kangaroo ]] || ( cd scripts/kangaroo && cargo build --release -q )
[[ -x scripts/tss/target/release/kanarya-tss ]] || ( cd scripts/tss && cargo build --release -q )
( cd scripts && [[ -d node_modules ]] || npm install --silent )

# --- 2. world setup
bold "2/8 Canaries (multi-party graduated rounds), exposed wallets, vault whale"
node scripts/setup-demo.mjs
bold "3/8 Honeypot ceremony: CGGMP21 threshold ECDSA, 3 parties -> trap keys never exist -> shares erased"
node scripts/ceremony/mpc-ceremony.mjs --traps 2 --fund 10

# --- 3. watcher
bold "4/8 Starting watcher (WebSocket newHeads) + anomaly oracle (dormant exposed wallets list, monitor)"
node scripts/watcher/watcher.mjs > "$ROOT/watcher.log" 2>&1 &
pids+=($!)
node scripts/anomaly/publish.mjs --dormant-blocks 20
node scripts/anomaly/monitor.mjs > "$ROOT/monitor.log" 2>&1 &
pids+=($!)
sleep 2
node scripts/status.mjs
if [[ "$SETUP_ONLY" == "1" ]]; then
  bold "Setup done. anvil + watcher keep running (logs: anvil.log, watcher.log)."
  exit 0
fi

# --- 4. live canary kill
bold "5/8 LIVE: Pollard kangaroo vs the 44-bit multi-party graduated canary"
node scripts/kangaroo/solve-and-claim.mjs --bits 44

# --- 5. the silent attacker
bold "6/8 Silent attacker: recovers exposed keys from chain data, drains what it can (one wallet is a honeypot)"
node scripts/attacker/attacker.mjs
sleep 2
echo "--- watcher log ---"; cat "$ROOT/watcher.log"
echo "--- anomaly monitor log ---"; cat "$ROOT/monitor.log"

# --- 6. the owner's way out
bold "7/8 Whale's post-quantum exit: Lamport one-time signatures while ECDSA is frozen"
node scripts/vault/pq-exit.mjs

# --- 7. prevention
bold "8/8 Prevention: RotatingKeyAccount (no live public key on-chain)"
node scripts/rotating/rotating-demo.mjs

bold "Final state"
node scripts/status.mjs
