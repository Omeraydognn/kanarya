// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Secp256k1Canary} from "../src/canaries/Secp256k1Canary.sol";
import {HoneypotRegistry} from "../src/HoneypotRegistry.sol";
import {GuardedVault} from "../src/GuardedVault.sol";
import {Bn254Canary} from "../src/canaries/Bn254Canary.sol";
import {Rsa2048Canary} from "../src/canaries/Rsa2048Canary.sol";
import {P256Canary} from "../src/canaries/P256Canary.sol";
import {Bls12381Canary} from "../src/canaries/Bls12381Canary.sol";
import {AnomalyOracle} from "../src/AnomalyOracle.sol";
import {BreakMarketFactory} from "../src/BreakMarket.sol";
import {Scheme} from "../src/interfaces/IAlarmHub.sol";

/// @notice Deploys the P0 core and writes addresses to ../deployments/<name>.json
///
/// env:
///   DEPLOYER_PK          deployer private key (required)
///   DEMO_MODE            "true" enables AlarmHub.demoReset (default true; NEVER for production)
///   DEPLOYMENT_NAME      output file name (default: "local" on chain 31337, "testnet" otherwise)
///   VAULT_NATIVE_LIMIT   per-block MON limit in wei (default 5 ether)
///   PQ_KEY_MIN_AGE       blocks (default 10)
///   YELLOW_BITS          graduated-canary YELLOW threshold (default 160)
///   ANOMALY_BOND         publisher bond in wei (default 1 ether)
///   ANOMALY_CHALLENGE    challenge window in blocks (default 12000 = ~1 h at 300 ms)
///   ANOMALY_ACTIVE       active window in blocks (default 288000 = ~24 h)
///   ANOMALY_THRESHOLD    drained dormant EOAs needed for YELLOW (default 5)
///
/// Monad charges the gas LIMIT: broadcast with an explicit --gas-estimate-multiplier / --gas-limit as needed.
contract Deploy is Script {
    // kept in storage to stay under the stack limit
    AlarmHub hub;
    Secp256k1Canary canary;
    HoneypotRegistry honeypots;
    GuardedVault vault;
    Bn254Canary bn;
    Rsa2048Canary rsa;
    P256Canary p256;
    Bls12381Canary bls;
    AnomalyOracle anomaly;
    BreakMarketFactory markets;

    function run() external {
        uint256 pk = vm.envUint("DEPLOYER_PK");
        address deployer = vm.addr(pk);
        bool demoMode = vm.envOr("DEMO_MODE", true);
        uint16 yellowBits = uint16(vm.envOr("YELLOW_BITS", uint256(160)));

        vm.startBroadcast(pk);
        hub = new AlarmHub(deployer, demoMode);
        canary = new Secp256k1Canary(hub, deployer, yellowBits);
        honeypots = new HoneypotRegistry(hub, deployer, bytes32(0));
        vault = new GuardedVault(
            hub, deployer, vm.envOr("VAULT_NATIVE_LIMIT", uint256(5 ether)), vm.envOr("PQ_KEY_MIN_AGE", uint256(10))
        );
        bn = new Bn254Canary(hub, deployer, yellowBits);
        rsa = new Rsa2048Canary(hub, deployer, yellowBits);
        p256 = new P256Canary(hub, deployer, yellowBits);
        bls = new Bls12381Canary(hub, deployer, yellowBits);
        anomaly = new AnomalyOracle(
            hub,
            Scheme.SECP256K1,
            vm.envOr("ANOMALY_BOND", uint256(1 ether)),
            uint64(vm.envOr("ANOMALY_CHALLENGE", uint256(12_000))),
            uint64(vm.envOr("ANOMALY_ACTIVE", uint256(288_000))),
            uint32(vm.envOr("ANOMALY_THRESHOLD", uint256(5))),
            9000 // balance fell by >= 90%
        );
        markets = new BreakMarketFactory();
        hub.setSource(address(canary), true);
        hub.setSource(address(honeypots), true);
        hub.setSource(address(bn), true);
        hub.setSource(address(rsa), true);
        hub.setSource(address(p256), true);
        hub.setSource(address(bls), true);
        hub.setSource(address(anomaly), false); // probabilistic: YELLOW only
        vm.stopBroadcast();

        _write(deployer, demoMode);
    }

    function _write(address deployer, bool demoMode) internal {
        string memory name = vm.envOr("DEPLOYMENT_NAME", block.chainid == 31337 ? string("local") : string("testnet"));
        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeUint(o, "deployBlock", block.number);
        vm.serializeAddress(o, "deployer", deployer);
        vm.serializeBool(o, "demoMode", demoMode);
        vm.serializeAddress(o, "AlarmHub", address(hub));
        vm.serializeAddress(o, "Secp256k1Canary", address(canary));
        vm.serializeAddress(o, "HoneypotRegistry", address(honeypots));
        vm.serializeAddress(o, "Bn254Canary", address(bn));
        vm.serializeAddress(o, "Rsa2048Canary", address(rsa));
        vm.serializeAddress(o, "P256Canary", address(p256));
        vm.serializeAddress(o, "Bls12381Canary", address(bls));
        vm.serializeAddress(o, "AnomalyOracle", address(anomaly));
        vm.serializeAddress(o, "BreakMarketFactory", address(markets));
        string memory json = vm.serializeAddress(o, "GuardedVault", address(vault));
        string memory path = string.concat(vm.projectRoot(), "/../deployments/", name, ".json");
        vm.writeJson(json, path);

        console2.log("AlarmHub         ", address(hub));
        console2.log("Secp256k1Canary  ", address(canary));
        console2.log("HoneypotRegistry ", address(honeypots));
        console2.log("GuardedVault     ", address(vault));
        console2.log("Bn254Canary      ", address(bn));
        console2.log("Rsa2048Canary    ", address(rsa));
        console2.log("P256Canary       ", address(p256));
        console2.log("Bls12381Canary   ", address(bls));
        console2.log("AnomalyOracle    ", address(anomaly));
        console2.log("BreakMarketFactory", address(markets));
        console2.log("written to       ", path);
    }
}
