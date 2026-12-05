// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {Bn254Canary} from "../src/canaries/Bn254Canary.sol";
import {BN254} from "../src/libraries/BN254.sol";
import {ModExp} from "../src/libraries/ModExp.sol";
import {CanaryBase} from "../src/canaries/CanaryBase.sol";

contract Bn254CanaryHarness is Bn254Canary {
    constructor(AlarmHub h, address o) Bn254Canary(h, o, 160) {}

    function createFullStrengthUnsafe(uint256 x, uint256 y) external returns (uint256) {
        return _create(254, true, abi.encode(x, y));
    }
}

contract Bn254CanaryTest is Test {
    using BN254 for BN254.G1;

    AlarmHub hub;
    Bn254CanaryHarness canary;
    address owner = address(0xA11CE);
    address alice = address(0xA1);
    address bob = address(0xB0B);

    function setUp() public {
        hub = new AlarmHub(owner, true);
        canary = new Bn254CanaryHarness(hub, owner);
        vm.prank(owner);
        hub.setSource(address(canary), true);
        vm.deal(owner, 10 ether);
    }

    function _pub(uint256 k) internal view returns (BN254.G1 memory) {
        return BN254.generator().mul(k);
    }

    /// Schnorr proof for claimer: R = r*G, s = r + c*k mod n
    function _prove(uint256 id, uint256 k, uint256 r, address claimer)
        internal
        view
        returns (BN254.G1 memory R, uint256 s)
    {
        R = BN254.generator().mul(r);
        uint256 c = canary.challenge(id, R, claimer);
        s = addmod(r, mulmod(c, k, BN254.N), BN254.N);
    }

    function _shareProof(uint256 roundId, address c, uint256 ki, uint256 nonce)
        internal
        view
        returns (bytes memory share, bytes memory proof)
    {
        BN254.G1 memory p = _pub(ki);
        share = abi.encode(p.x, p.y);
        proof = _schnorr(p, ki, nonce, canary.shareDigest(roundId, c));
    }

    function _schnorr(BN254.G1 memory p, uint256 ki, uint256 nonce, bytes32 digest)
        internal
        view
        returns (bytes memory)
    {
        BN254.G1 memory R = BN254.generator().mul(nonce);
        uint256 ch = canary.shareChallenge(R.x, R.y, p.x, p.y, digest);
        return abi.encode(R.x, R.y, addmod(nonce, mulmod(ch, ki, BN254.N), BN254.N));
    }

    /// Graduated canary from a real 2-party round: k = k0 + k1.
    function _graduated(uint16 bits, uint256 k, uint256 bounty) internal returns (uint256) {
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound{value: bounty}(bits, cs);
        uint256 k0 = uint256(keccak256(abi.encode("split", k))) % (BN254.N - 1) + 1;
        if (k0 == k % BN254.N) k0 = k0 % (BN254.N - 1) + 1;
        uint256 k1 = (k % BN254.N + BN254.N - k0) % BN254.N;
        for (uint256 i; i < 2; i++) {
            (bytes memory share, bytes memory proof) = _shareProof(roundId, cs[i], i == 0 ? k0 : k1, 1000 + i);
            vm.prank(cs[i]);
            canary.contribute(roundId, share, proof);
        }
        uint256 id = canary.getRound(roundId).canaryId;
        BN254.G1 memory p = canary.pubKey(id);
        BN254.G1 memory expect = _pub(k);
        assertTrue(p.eq(expect));
        return id;
    }

    function test_shareProofRules() public {
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound(30, cs);
        (bytes memory share, bytes memory proof) = _shareProof(roundId, cs[0], 4242, 7);
        vm.startPrank(cs[1]);
        vm.expectRevert(CanaryBase.BadShareProof.selector); // bound to cs[0]
        canary.contribute(roundId, share, proof);
        vm.expectRevert(CanaryBase.BadShare.selector); // off curve
        canary.contribute(roundId, abi.encode(uint256(1), uint256(3)), proof);
        vm.expectRevert(CanaryBase.BadShare.selector); // infinity
        canary.contribute(roundId, abi.encode(uint256(0), uint256(0)), proof);
        vm.stopPrank();
        (, bytes memory wrong) = _shareProof(roundId, cs[0], 4243, 7);
        vm.prank(cs[0]);
        vm.expectRevert(CanaryBase.BadShareProof.selector);
        canary.contribute(roundId, share, wrong);
        vm.prank(owner);
        vm.expectRevert(CanaryBase.BitsOutOfRange.selector);
        canary.openGraduatedRound(254, cs);
    }

    function test_generatorOnCurve() public pure {
        assertTrue(BN254.isOnCurve(BN254.G1(1, 2)));
        assertFalse(BN254.isOnCurve(BN254.G1(1, 3)));
    }

    function test_groupOrder() public view {
        // n*G = infinity, (n-1)*G = -G
        BN254.G1 memory z = BN254.generator().mul(BN254.N);
        assertEq(z.x, 0);
        assertEq(z.y, 0);
        BN254.G1 memory m = BN254.generator().mul(BN254.N - 1);
        assertEq(m.x, 1);
        assertEq(m.y, BN254.P - 2);
    }

    function test_validProofClaims() public {
        uint256 k = 0xBEEF1234;
        uint256 id = _graduated(32, k, 1 ether);
        (BN254.G1 memory R, uint256 s) = _prove(id, k, 0x5eed, alice);
        vm.prank(alice);
        canary.claim(id, R, s);
        assertTrue(canary.getCanary(id).claimed);
        assertEq(alice.balance, 1 ether);
        assertEq(uint8(hub.level(Scheme.BN254)), uint8(Level.NONE));
    }

    function test_fullStrengthDeathRaisesRed() public {
        uint256 k = 777;
        BN254.G1 memory p = _pub(k);
        uint256 id = canary.createFullStrengthUnsafe(p.x, p.y);
        (BN254.G1 memory R, uint256 s) = _prove(id, k, 99, alice);
        vm.prank(alice);
        canary.claim(id, R, s);
        assertEq(uint8(hub.level(Scheme.BN254)), uint8(Level.RED));
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.NONE));
    }

    function test_frontRunFails() public {
        uint256 k = 0xBEEF1234;
        uint256 id = _graduated(32, k, 0);
        (BN254.G1 memory R, uint256 s) = _prove(id, k, 0x5eed, alice);
        vm.prank(bob);
        vm.expectRevert(Bn254Canary.BadProof.selector);
        canary.claim(id, R, s);
    }

    function test_wrongKeyFails() public {
        uint256 id = _graduated(32, 1000, 0);
        (BN254.G1 memory R, uint256 s) = _prove(id, 1001, 5, alice);
        vm.prank(alice);
        vm.expectRevert(Bn254Canary.BadProof.selector);
        canary.claim(id, R, s);
    }

    function test_rejectsOffCurveR_and_bigS() public {
        uint256 id = _graduated(32, 1000, 0);
        vm.expectRevert(Bn254Canary.BadProof.selector);
        canary.claim(id, BN254.G1(1, 3), 1);
        vm.expectRevert(Bn254Canary.BadProof.selector);
        canary.claim(id, BN254.G1(1, 2), BN254.N);
        vm.expectRevert(Bn254Canary.BadProof.selector);
        canary.claim(id, BN254.G1(0, 0), 1);
    }

    function test_hashToCurveFullStrength() public {
        bytes32 seed = keccak256("KANARYA BN254 full-strength canary #0");
        uint256 counter;
        uint256 x;
        uint256 y;
        for (counter = 0; counter < 64; counter++) {
            x = canary.hashToX(seed, counter);
            uint256 rhs = addmod(mulmod(mulmod(x, x, BN254.P), x, BN254.P), 3, BN254.P);
            y = ModExp.modexp(rhs, (BN254.P + 1) / 4, BN254.P);
            if (mulmod(y, y, BN254.P) == rhs) break;
        }
        if (y & 1 == 1) y = BN254.P - y;
        uint256 id = canary.createFullStrength{value: 0}(seed, counter, y);
        assertTrue(canary.getCanary(id).fullStrength);
        // the point really is usable with the precompiles (in the group)
        BN254.G1 memory p = canary.pubKey(id);
        BN254.G1 memory z = p.mul(BN254.N);
        assertEq(z.x, 0);
        vm.expectRevert(Bn254Canary.SeedUsed.selector);
        canary.createFullStrength(seed, counter, y);
    }

    function test_jsFixture() public {
        string memory path = "test/fixtures/bn254_full.json";
        if (!vm.exists(path)) return;
        string memory json = vm.readFile(path);
        uint256 id = canary.createFullStrength(
            vm.parseJsonBytes32(json, ".seed"), vm.parseJsonUint(json, ".counter"), vm.parseJsonUint(json, ".y")
        );
        assertEq(canary.pubKey(id).x, vm.parseJsonUint(json, ".x"));
    }

    function testFuzz_schnorr(uint256 k, uint256 r) public {
        k = bound(k, 1, BN254.N - 1);
        r = bound(r, 1, BN254.N - 1);
        uint256 id = _graduated(100, k, 0);
        (BN254.G1 memory R, uint256 s) = _prove(id, k, r, alice);
        vm.prank(alice);
        canary.claim(id, R, s);
    }
}
