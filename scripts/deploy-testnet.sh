#!/usr/bin/env bash
# Deploy KANARYA to Monad testnet (chain 10143) and write deployments/testnet.json.
#
#   export DEPLOYER_PK=0x...      # funded testnet key (faucet: https://faucet.monad.xyz)
#   ./scripts/deploy-testnet.sh            # core contracts only
#   SETUP=1 ./scripts/deploy-testnet.sh    # + canaries (small bounties), weak demo world, MPC ceremony (uses DEPLOYER_PK as funder)
#
# Notes (verified 2026-12-05 against docs.monad.xyz):
#  - RPC https://testnet-rpc.monad.xyz is limited to 20 req/s; forge uses --slow to send one tx at a time.
#  - Monad charges gas_limit * price (not gas used). Forge estimates each tx; the 1.2x multiplier keeps the waste small.
#  - Contract size limit is 128 KB (we are far below); per-tx gas limit 30M; block gas limit 150M.
#  - DEMO_MODE defaults to true (AlarmHub.demoReset exists). Set DEMO_MODE=false for anything beyond a demo.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# load DEPLOYER_PK from the gitignored .env if not already set
if [[ -z "${DEPLOYER_PK:-}" && -f .env ]]; then set -a; source .env; set +a; fi
: "${DEPLOYER_PK:?set DEPLOYER_PK to a funded Monad testnet key}"
RPC="${RPC_URL:-https://testnet-rpc.monad.xyz}"
[[ "$(cast chain-id --rpc-url "$RPC")" == "10143" ]] || { echo "RPC is not Monad testnet (10143)"; exit 1; }
DEPLOYER=$(cast wallet address --private-key "$DEPLOYER_PK")
echo "deployer $DEPLOYER balance $(cast balance "$DEPLOYER" --rpc-url "$RPC" --ether) MON"

( cd contracts && DEPLOYMENT_NAME=testnet DEMO_MODE="${DEMO_MODE:-true}" forge script script/Deploy.s.sol \
    --rpc-url "$RPC" --broadcast --slow --gas-estimate-multiplier 120 )
cat deployments/testnet.json

if [[ "${SETUP:-0}" == "1" ]]; then
  export NETWORK=testnet DEPLOYER_PK
  ( cd scripts && [[ -d node_modules ]] || npm install --silent )
  node scripts/setup-demo.mjs --grad-bits 32,40,44
  node scripts/ceremony/mpc-ceremony.mjs --traps 2 --fund 0.05
  echo "Start the watcher:  NETWORK=testnet node scripts/watcher/watcher.mjs"
fi
