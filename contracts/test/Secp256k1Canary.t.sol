// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {CanaryBase} from "../src/canaries/CanaryBase.sol";
import {Secp256k1Canary} from "../src/canaries/Secp256k1Canary.sol";
import {ModExp} from "../src/libraries/ModExp.sol";
import {ShortWeierstrass} from "../src/libraries/ShortWeierstrass.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/// Test-only: lets us create a "full-strength" canary whose key we know, to exercise the RED path.
contract Secp256k1CanaryHarness is Secp256k1Canary {
    constructor(AlarmHub h, address o) Secp256k1Canary(h, o, 160) {}

    function createFullStrengthUnsafe(bytes calldata pubKey) external payable returns (uint256) {
        return _create(256, true, pubKey);
    }
}

contract RejectingClaimer {
    bool public accept;

    function claim(Secp256k1Canary c, uint256 id, uint8 v, bytes32 r, bytes32 s) external {
        c.claim(id, v, r, s);
    }

    function setAccept(bool a) external {
        accept = a;
    }

    function withdraw(Secp256k1Canary c) external {
        c.withdrawPendingBounty();
    }

    receive() external payable {
        require(accept, "rejecting");
    }
}

contract Secp256k1CanaryTest is Test {
    uint256 constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    // secp256k1 generator (SEC 2, section 2.4.1)
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

    AlarmHub hub;
    Secp256k1CanaryHarness canary;
    address owner = address(0xA11CE);
    address alice = address(0xA1);
    address bob = address(0xB0B);

    function setUp() public {
        hub = new AlarmHub(owner, true);
        canary = new Secp256k1CanaryHarness(hub, owner);
        vm.prank(owner);
        hub.setSource(address(canary), true);
        vm.deal(owner, 100 ether);
        vm.deal(alice, 1 ether);
    }

    // ---------------------------------------------------------------- helpers

    function _pub(uint256 k) internal returns (bytes memory) {
        Vm.Wallet memory w = vm.createWallet(k);
        return abi.encodePacked(w.publicKeyX, w.publicKeyY);
    }

    function _sign(uint256 k, uint256 id, address claimer) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        return vm.sign(k, canary.claimDigest(id, claimer));
    }

    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function _contributors(uint256 n) internal returns (address[] memory cs) {
        cs = new address[](n);
        for (uint256 i; i < n; i++) {
            cs[i] = makeAddr(string(abi.encodePacked("contributor", vm.toString(i))));
        }
    }

    function _proof(uint256 ki, uint256 roundId, address contributor) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ki, canary.shareDigest(roundId, contributor));
        return abi.encodePacked(r, s, v);
    }

    function _open(uint16 bits, address[] memory cs, uint256 bounty) internal returns (uint256 roundId) {
        vm.prank(owner);
        roundId = canary.openGraduatedRound{value: bounty}(bits, cs);
    }

    function _contribute(uint256 roundId, address c, uint256 ki) internal returns (bool) {
        bytes memory share = _pub(ki);
        bytes memory proof = _proof(ki, roundId, c);
        vm.prank(c);
        return canary.contribute(roundId, share, proof);
    }

    /// Graduated canary with secret k, produced by a real 2-party round (k = k1 + k2).
    function _graduated(uint16 bits, uint256 k, uint256 bounty) internal returns (uint256 id) {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(bits, cs, bounty);
        // independent random split; both shares non-zero
        uint256 k1 = uint256(keccak256(abi.encode("split", k))) % (N - 1) + 1;
        if (k1 == k % N) k1 = k1 % (N - 1) + 1;
        uint256 k2 = (k % N + N - k1) % N;
        assertFalse(_contribute(roundId, cs[0], k1));
        assertTrue(_contribute(roundId, cs[1], k2));
        id = canary.getRound(roundId).canaryId;
    }

    /// Reference try-and-increment, computed independently in the test.
    function _hashToCurve(bytes32 seed) internal view returns (uint256 counter, uint256 x, uint256 y) {
        for (counter = 0; counter < 64; counter++) {
            x = uint256(keccak256(abi.encodePacked(seed, counter))) % P;
            uint256 rhs = addmod(mulmod(mulmod(x, x, P), x, P), 7, P);
            y = ModExp.modexp(rhs, (P + 1) / 4, P); // p = 3 mod 4
            if (mulmod(y, y, P) == rhs) {
                if (y & 1 == 1) y = P - y;
                return (counter, x, y);
            }
        }
        revert("no point");
    }

    // ------------------------------------------------------------------ tests

    function test_generatorOnCurve() public view {
        assertTrue(canary.isOnCurve(GX, GY));
        assertFalse(canary.isOnCurve(GX, GY + 1));
        assertFalse(canary.isOnCurve(P, 0));
    }

    function test_canaryAddressMatchesEthereumAddress() public {
        uint256 k = 0xC0FFEE;
        uint256 id = _graduated(24, k, 0);
        assertEq(canary.canaryAddress(id), vm.addr(k));
    }

    function test_graduatedClaimPaysAndNoAlarmBelowThreshold() public {
        uint256 k = 123456789; // < 2^40
        uint256 id = _graduated(40, k, 1 ether);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, alice);

        vm.expectEmit(true, false, false, true);
        emit CanaryBase.CanaryDied(id, Scheme.SECP256K1, 40, alice);
        vm.prank(alice);
        canary.claim(id, v, r, s);

        assertEq(alice.balance, 2 ether);
        Secp256k1Canary.Canary memory c = canary.getCanary(id);
        assertTrue(c.claimed);
        assertEq(c.claimer, alice);
        assertEq(c.bounty, 0);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.NONE));
    }

    function test_graduatedAboveThresholdRaisesYellow() public {
        uint256 k = 0xABCDEF0123;
        uint256 id = _graduated(160, k, 0);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, alice);
        vm.prank(alice);
        canary.claim(id, v, r, s);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.YELLOW));
    }

    function test_fullStrengthDeathRaisesRed() public {
        uint256 k = 0xDEADBEEF;
        uint256 id = canary.createFullStrengthUnsafe{value: 1 ether}(_pub(k));
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, alice);
        vm.prank(alice);
        canary.claim(id, v, r, s);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
    }

    function test_frontRunWithCopiedSignatureFails() public {
        uint256 k = 4242;
        uint256 id = _graduated(36, k, 1 ether);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, alice);
        // bob sees alice's tx in the mempool and copies (v, r, s)
        vm.prank(bob);
        vm.expectRevert(Secp256k1Canary.BadSignature.selector);
        canary.claim(id, v, r, s);
        // alice still claims
        vm.prank(alice);
        canary.claim(id, v, r, s);
        assertEq(canary.getCanary(id).claimer, alice);
    }

    function test_wrongKeyFails() public {
        uint256 id = _graduated(36, 4242, 0);
        (uint8 v, bytes32 r, bytes32 s) = _sign(4243, id, alice);
        vm.prank(alice);
        vm.expectRevert(Secp256k1Canary.BadSignature.selector);
        canary.claim(id, v, r, s);
    }

    function test_garbageSignatureFails() public {
        uint256 id = _graduated(36, 4242, 0);
        vm.prank(alice);
        vm.expectRevert(Secp256k1Canary.BadSignature.selector);
        canary.claim(id, 27, bytes32(0), bytes32(0));
    }

    function test_signatureForOtherIdFails() public {
        uint256 k = 777;
        uint256 id0 = _graduated(36, k, 0);
        uint256 id1 = _graduated(36, k, 0);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id0, alice);
        vm.prank(alice);
        vm.expectRevert(Secp256k1Canary.BadSignature.selector);
        canary.claim(id1, v, r, s);
    }

    function test_signatureReplayOnOtherChainFails() public {
        uint256 k = 777;
        uint256 id = _graduated(36, k, 0);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, alice);
        vm.chainId(999);
        vm.prank(alice);
        vm.expectRevert(Secp256k1Canary.BadSignature.selector);
        canary.claim(id, v, r, s);
    }

    function test_doubleClaimFails() public {
        uint256 k = 31337;
        uint256 id = _graduated(36, k, 1 ether);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, alice);
        vm.prank(alice);
        canary.claim(id, v, r, s);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.AlreadyClaimed.selector, id));
        canary.claim(id, v, r, s);
    }

    function test_fundIncreasesBountyAndFundingDeadFails() public {
        uint256 k = 31337;
        uint256 id = _graduated(36, k, 1 ether);
        vm.prank(alice);
        canary.fund{value: 0.5 ether}(id);
        assertEq(canary.getCanary(id).bounty, 1.5 ether);

        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, bob);
        vm.prank(bob);
        canary.claim(id, v, r, s);
        assertEq(bob.balance, 1.5 ether);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.AlreadyClaimed.selector, id));
        canary.fund{value: 0.1 ether}(id);
    }

    function test_fundZeroAndUnknownRevert() public {
        vm.expectRevert(CanaryBase.ZeroValue.selector);
        canary.fund(0);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.UnknownCanary.selector, 5));
        canary.fund{value: 1}(5);
    }

    function test_rejectingClaimerGetsPullCredit() public {
        RejectingClaimer rc = new RejectingClaimer();
        uint256 k = 999;
        uint256 id = _graduated(36, k, 1 ether);
        (uint8 v, bytes32 r, bytes32 s) = _sign(k, id, address(rc));
        rc.claim(canary, id, v, r, s);
        assertTrue(canary.getCanary(id).claimed);
        assertEq(canary.pendingBounty(address(rc)), 1 ether);
    }

    function test_withdrawPendingBounty() public {
        RejectingClaimer rc = new RejectingClaimer();
        uint256 id = _graduated(36, 999, 1 ether);
        (uint8 v, bytes32 r, bytes32 s) = _sign(999, id, address(rc));
        rc.claim(canary, id, v, r, s);
        rc.setAccept(true);
        rc.withdraw(canary);
        assertEq(address(rc).balance, 1 ether);
        assertEq(canary.pendingBounty(address(rc)), 0);
        vm.prank(alice);
        vm.expectRevert(CanaryBase.NothingToWithdraw.selector);
        canary.withdrawPendingBounty();
    }

    // ------------------------------------------------------ graduated rounds

    function test_onlyOwnerOpensRounds() public {
        address[] memory cs = _contributors(2);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        canary.openGraduatedRound(36, cs);
    }

    function test_roundValidation() public {
        address[] memory cs = _contributors(2);
        vm.startPrank(owner);
        vm.expectRevert(CanaryBase.BitsOutOfRange.selector);
        canary.openGraduatedRound(0, cs);
        vm.expectRevert(CanaryBase.BitsOutOfRange.selector);
        canary.openGraduatedRound(256, cs);
        vm.expectRevert(CanaryBase.BadContributors.selector);
        canary.openGraduatedRound(36, _contributors(1));
        address[] memory dup = new address[](2);
        dup[0] = alice;
        dup[1] = alice;
        vm.expectRevert(CanaryBase.BadContributors.selector);
        canary.openGraduatedRound(36, dup);
        dup[1] = address(0);
        vm.expectRevert(CanaryBase.BadContributors.selector);
        canary.openGraduatedRound(36, dup);
        vm.expectRevert(CanaryBase.BadContributors.selector);
        canary.openGraduatedRound(36, _contributors(33));
        vm.stopPrank();
    }

    function test_threePartyAggregationMatchesSumOfSecrets() public {
        address[] memory cs = _contributors(3);
        uint256 roundId = _open(44, cs, 2 ether);
        uint256[3] memory ks = [uint256(0x1234567), 0x0ABCDEF01, 0x77777];
        for (uint256 i; i < 3; i++) {
            assertEq(canary.contributorStatus(roundId, cs[i]), 1);
            bool fin = _contribute(roundId, cs[i], ks[i]);
            assertEq(fin, i == 2);
            assertEq(canary.contributorStatus(roundId, cs[i]), 2);
        }
        CanaryBase.Round memory r = canary.getRound(roundId);
        assertTrue(r.finalized);
        assertEq(r.bounty, 0);
        Secp256k1Canary.Canary memory c = canary.getCanary(r.canaryId);
        assertEq(c.bits, 44);
        assertFalse(c.fullStrength);
        assertEq(c.bounty, 2 ether);
        // P = (k1 + k2 + k3) * G
        assertEq(canary.canaryAddress(r.canaryId), vm.addr(ks[0] + ks[1] + ks[2]));
        // and the summed key really claims it
        (uint8 v, bytes32 rr, bytes32 ss) = _sign(ks[0] + ks[1] + ks[2], r.canaryId, alice);
        vm.prank(alice);
        canary.claim(r.canaryId, v, rr, ss);
        assertEq(alice.balance, 3 ether);
    }

    function test_equalSharesUseDoubling() public {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(40, cs, 0);
        _contribute(roundId, cs[0], 0xBEEF);
        _contribute(roundId, cs[1], 0xBEEF);
        assertEq(canary.canaryAddress(canary.getRound(roundId).canaryId), vm.addr(2 * 0xBEEF));
    }

    function test_sumAtInfinityReverts() public {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(40, cs, 0);
        _contribute(roundId, cs[0], 0xBEEF);
        bytes memory share = _pub(N - 0xBEEF);
        bytes memory proof = _proof(N - 0xBEEF, roundId, cs[1]);
        vm.prank(cs[1]);
        vm.expectRevert(ShortWeierstrass.PointAtInfinity.selector);
        canary.contribute(roundId, share, proof);
    }

    function test_contributionRules() public {
        address[] memory cs = _contributors(3);
        uint256 roundId = _open(40, cs, 0);
        // outsider
        bytes memory share = _pub(11);
        bytes memory proof = _proof(11, roundId, alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.NotContributor.selector, alice));
        canary.contribute(roundId, share, proof);
        // contribute once only
        _contribute(roundId, cs[0], 11);
        share = _pub(12);
        proof = _proof(12, roundId, cs[0]);
        vm.prank(cs[0]);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.NotContributor.selector, cs[0]));
        canary.contribute(roundId, share, proof);
        // invalid encodings
        vm.startPrank(cs[1]);
        vm.expectRevert(CanaryBase.BadShare.selector);
        canary.contribute(roundId, hex"01", proof);
        vm.expectRevert(CanaryBase.BadShare.selector);
        canary.contribute(roundId, abi.encodePacked(GX, GY + 1), proof);
        vm.stopPrank();
        // unknown round
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.UnknownRound.selector, 9));
        canary.contribute(9, share, proof);
    }

    /// Copying another contributor's share + proof fails: the proof is bound to the contributor address.
    function test_copiedShareProofRejected() public {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(40, cs, 0);
        bytes memory share = _pub(77);
        bytes memory proof = _proof(77, roundId, cs[0]);
        vm.prank(cs[1]);
        vm.expectRevert(CanaryBase.BadShareProof.selector);
        canary.contribute(roundId, share, proof);
    }

    /// Rogue-key attack: the last contributor wants the canary key to be K (known to them), so submits
    /// P2 = K*G - P1. They cannot sign for P2 (they don't know its discrete log), so the share is refused.
    function test_rogueKeyAttackRejected() public {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(40, cs, 0);
        uint256 k1 = 0x5EC12E7; // honest secret, unknown to the attacker
        _contribute(roundId, cs[0], k1);
        Vm.Wallet memory target = vm.createWallet(42); // attacker knows 42
        Vm.Wallet memory p1 = vm.createWallet(k1); // attacker sees P1 on-chain
        (uint256 rx, uint256 ry) =
            ShortWeierstrassHarness.add(target.publicKeyX, target.publicKeyY, p1.publicKeyX, P - p1.publicKeyY, 0, P);
        bytes memory rogue = abi.encodePacked(rx, ry);
        // best the attacker can do: sign with a key they know
        bytes memory proof = _proof(42, roundId, cs[1]);
        vm.prank(cs[1]);
        vm.expectRevert(CanaryBase.BadShareProof.selector);
        canary.contribute(roundId, rogue, proof);
    }

    function test_cancelRefundsOwnerAndClosesRound() public {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(40, cs, 3 ether);
        _contribute(roundId, cs[0], 5);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        canary.cancelGraduatedRound(roundId);
        uint256 before = owner.balance;
        vm.prank(owner);
        canary.cancelGraduatedRound(roundId);
        assertEq(owner.balance, before + 3 ether);
        bytes memory share = _pub(6);
        bytes memory proof = _proof(6, roundId, cs[1]);
        vm.prank(cs[1]);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.RoundClosed.selector, roundId));
        canary.contribute(roundId, share, proof);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.RoundClosed.selector, roundId));
        canary.cancelGraduatedRound(roundId);
    }

    function test_finalizedRoundIsClosed() public {
        address[] memory cs = _contributors(2);
        uint256 roundId = _open(40, cs, 0);
        _contribute(roundId, cs[0], 5);
        _contribute(roundId, cs[1], 6);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CanaryBase.RoundClosed.selector, roundId));
        canary.cancelGraduatedRound(roundId);
    }

    // ---------------------------------------------------------- hash-to-curve

    function test_fullStrengthFromSeed() public {
        bytes32 seed = keccak256("KANARYA secp256k1 full-strength canary #0");
        (uint256 counter, uint256 x, uint256 y) = _hashToCurve(seed);
        vm.prank(alice);
        uint256 id = canary.createFullStrength{value: 0.25 ether}(seed, counter, y);
        Secp256k1Canary.Canary memory c = canary.getCanary(id);
        assertTrue(c.fullStrength);
        assertEq(c.bits, 256);
        assertEq(keccak256(c.pubKey), keccak256(abi.encodePacked(x, y)));
        assertEq(canary.totalUnclaimedFullStrengthBounty(), 0.25 ether);
        // same seed twice is rejected
        vm.expectRevert(Secp256k1Canary.SeedUsed.selector);
        canary.createFullStrength(seed, counter, y);
    }

    function test_fullStrengthRejectsOddY() public {
        bytes32 seed = keccak256("seed-odd");
        (uint256 counter,, uint256 y) = _hashToCurve(seed);
        vm.expectRevert(Secp256k1Canary.BadHashToCurve.selector);
        canary.createFullStrength(seed, counter, P - y);
    }

    function test_fullStrengthRejectsNonCanonicalCounter() public {
        // find a seed whose canonical counter is > 0, then try to skip ahead / go back
        for (uint256 i; i < 50; i++) {
            bytes32 seed = keccak256(abi.encode("search", i));
            (uint256 counter,, uint256 y) = _hashToCurve(seed);
            if (counter == 0) continue;
            // a later counter that also lands on the curve must be rejected because counter is canonical
            for (uint256 j = counter + 1; j < 64; j++) {
                uint256 xj = uint256(keccak256(abi.encodePacked(seed, j))) % P;
                uint256 rhs = addmod(mulmod(mulmod(xj, xj, P), xj, P), 7, P);
                uint256 yj = ModExp.modexp(rhs, (P + 1) / 4, P);
                if (mulmod(yj, yj, P) != rhs) continue;
                if (yj & 1 == 1) yj = P - yj;
                vm.expectRevert(Secp256k1Canary.BadHashToCurve.selector);
                canary.createFullStrength(seed, j, yj);
                // and the canonical one works
                canary.createFullStrength(seed, counter, y);
                return;
            }
        }
        revert("no suitable seed found");
    }

    function test_fullStrengthRejectsWrongY() public {
        bytes32 seed = keccak256("seed-wrong-y");
        (uint256 counter,,) = _hashToCurve(seed);
        vm.expectRevert(Secp256k1Canary.NotOnCurve.selector);
        canary.createFullStrength(seed, counter, 2);
    }

    /// Fixture produced by scripts/keygen (JS). Ensures on-chain and off-chain derivation agree.
    function test_fullStrengthMatchesJsKeygenFixture() public {
        string memory path = "test/fixtures/secp256k1_full.json";
        if (!vm.exists(path)) {
            emit log("fixture missing, run scripts/keygen; skipping");
            return;
        }
        string memory json = vm.readFile(path);
        bytes32 seed = vm.parseJsonBytes32(json, ".seed");
        uint256 counter = vm.parseJsonUint(json, ".counter");
        uint256 x = vm.parseJsonUint(json, ".x");
        uint256 y = vm.parseJsonUint(json, ".y");
        address addr = vm.parseJsonAddress(json, ".address");
        uint256 id = canary.createFullStrength(seed, counter, y);
        assertEq(keccak256(canary.getCanary(id).pubKey), keccak256(abi.encodePacked(x, y)));
        assertEq(canary.canaryAddress(id), addr);
    }

    function testFuzz_onlyKeyHolderCanClaim(uint256 k, uint256 wrong, address claimer) public {
        k = bound(k, 1, 2 ** 40);
        wrong = bound(wrong, 1, 2 ** 40);
        vm.assume(k != wrong && claimer != address(0) && claimer.code.length == 0 && uint160(claimer) > 0x10000);
        uint256 id = _graduated(40, k, 0);
        (uint8 v, bytes32 r, bytes32 s) = _sign(wrong, id, claimer);
        vm.prank(claimer);
        vm.expectRevert(Secp256k1Canary.BadSignature.selector);
        canary.claim(id, v, r, s);
        (v, r, s) = _sign(k, id, claimer);
        vm.prank(claimer);
        canary.claim(id, v, r, s);
    }
}

library ShortWeierstrassHarness {
    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2, uint256 a, uint256 p)
        external
        view
        returns (uint256, uint256)
    {
        return ShortWeierstrass.add(x1, y1, x2, y2, a, p);
    }
}
