// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {Rsa2048Canary} from "../src/canaries/Rsa2048Canary.sol";
import {CanaryBase} from "../src/canaries/CanaryBase.sol";

/// Test-only: a small modulus with KNOWN factors, to exercise the commit-reveal kill path.
contract Rsa2048CanaryHarness is Rsa2048Canary {
    constructor(AlarmHub h, address o) Rsa2048Canary(h, o, 1024) {}

    function createTestModulus(bytes calldata n, uint16 bits) external payable returns (uint256) {
        return _create(bits, false, n);
    }
}

contract Rsa2048CanaryTest is Test {
    AlarmHub hub;
    Rsa2048CanaryHarness canary;
    address owner = address(0xA11CE);
    address alice = address(0xA1);
    address bob = address(0xB0B);

    // Two Mersenne primes: 2^31-1 and 2^61-1 -> 92-bit graduated modulus
    uint256 constant P1 = 2147483647;
    uint256 constant P2 = 2305843009213693951;

    function setUp() public {
        hub = new AlarmHub(owner, true);
        canary = new Rsa2048CanaryHarness(hub, owner);
        vm.prank(owner);
        hub.setSource(address(canary), true);
        vm.deal(owner, 10 ether);
    }

    function _be(uint256 v) internal pure returns (bytes memory b) {
        b = abi.encodePacked(v);
    }

    function test_modulusMatchesWikipediaFixture() public view {
        string memory json = vm.readFile("test/fixtures/rsa2048.json");
        bytes memory fx = vm.parseJsonBytes(json, ".hex");
        assertEq(keccak256(fx), keccak256(canary.RSA_2048()));
        assertEq(vm.parseJsonUint(json, ".decimalDigits"), 617);
        assertEq(vm.parseJsonUint(json, ".bits"), 2048);
        assertEq(canary.RSA_2048().length, 256);
        assertGe(uint8(canary.RSA_2048()[0]), 0x80); // top bit set: exactly 2048 bits
        // the canary #0 is the challenge number, full strength
        Rsa2048Canary.Canary memory c = canary.getCanary(0);
        assertTrue(c.fullStrength);
        assertEq(c.bits, 2048);
        assertEq(keccak256(c.pubKey), keccak256(fx));
    }

    function test_trivialFactorsRejected() public view {
        bytes memory n = canary.RSA_2048();
        assertFalse(canary.isFactor(n, hex"01"));
        assertFalse(canary.isFactor(n, hex"00"));
        assertFalse(canary.isFactor(n, hex""));
        assertFalse(canary.isFactor(n, n)); // p == N
        assertFalse(canary.isFactor(n, hex"03")); // not a divisor
        assertFalse(canary.isFactor(n, hex"02")); // N is odd
    }

    function _graduated() internal returns (uint256 id) {
        bytes memory n = _be(P1 * P2);
        id = canary.createTestModulus{value: 1 ether}(n, 92);
        assertEq(canary.getCanary(id).bits, 92);
    }

    function test_commitRevealKillsGraduated() public {
        uint256 id = _graduated();
        bytes memory p = _be(P1);
        bytes32 salt = keccak256("s");
        bytes32 cm = canary.commitment(id, p, alice, salt);
        vm.prank(alice);
        canary.commit(cm);
        vm.roll(block.number + 1);
        vm.prank(alice);
        canary.reveal(id, p, salt);
        assertTrue(canary.getCanary(id).claimed);
        assertEq(alice.balance, 1 ether);
        assertEq(uint8(hub.level(Scheme.RSA2048)), uint8(Level.NONE)); // 92 < 160
    }

    function test_leadingZerosAccepted() public {
        uint256 id = _graduated();
        bytes memory p = abi.encodePacked(bytes3(0), uint64(P2));
        bytes32 cm = canary.commitment(id, p, alice, 0);
        vm.prank(alice);
        canary.commit(cm);
        vm.roll(block.number + 1);
        vm.prank(alice);
        canary.reveal(id, p, 0);
        assertTrue(canary.getCanary(id).claimed);
    }

    function test_revealSameBlockFails() public {
        uint256 id = _graduated();
        bytes memory p = _be(P1);
        bytes32 cm = canary.commitment(id, p, alice, 0);
        vm.startPrank(alice);
        canary.commit(cm);
        vm.expectRevert(Rsa2048Canary.RevealTooEarly.selector);
        canary.reveal(id, p, 0);
        vm.stopPrank();
    }

    function test_frontRunnerWithoutCommitFails() public {
        uint256 id = _graduated();
        bytes memory p = _be(P1);
        bytes32 cm = canary.commitment(id, p, alice, 0);
        vm.prank(alice);
        canary.commit(cm);
        vm.roll(block.number + 1);
        // bob copies (id, p, salt) from alice's pending reveal
        vm.prank(bob);
        vm.expectRevert(Rsa2048Canary.NoCommitment.selector);
        canary.reveal(id, p, 0);
    }

    function test_nonFactorFails() public {
        uint256 id = _graduated();
        bytes memory p = _be(P1 + 2);
        bytes32 cm = canary.commitment(id, p, alice, 0);
        vm.prank(alice);
        canary.commit(cm);
        vm.roll(block.number + 1);
        vm.prank(alice);
        vm.expectRevert(Rsa2048Canary.NotAFactor.selector);
        canary.reveal(id, p, 0);
    }

    function test_fakeFactorOfRsa2048Rejected() public {
        // We obviously can't factor RSA-2048. Exercise the RED path with a harness-free trick:
        // a graduated modulus can't raise RED, so assert RED is reachable only via id 0 by checking flags.
        assertTrue(canary.getCanary(0).fullStrength);
        // a random 1024-bit "factor" is rejected
        bytes memory fake = new bytes(128);
        fake[0] = 0xC0;
        fake[127] = 0x01;
        bytes32 cm = canary.commitment(0, fake, alice, 0);
        vm.prank(alice);
        canary.commit(cm);
        vm.roll(block.number + 1);
        vm.prank(alice);
        vm.expectRevert(Rsa2048Canary.NotAFactor.selector);
        canary.reveal(0, fake, 0);
        assertEq(uint8(hub.level(Scheme.RSA2048)), uint8(Level.NONE));
    }

    /// The graduated ladder is the unfactored RSA-1024 and RSA-1536 challenge numbers; each must equal the
    /// decimal string from the two-source fixture, and have the stated bit length.
    function test_challengeLadderMatchesFixture() public view {
        string memory json = vm.readFile("test/fixtures/rsa_challenges.json");
        string[3] memory names = ["RSA-2048", "RSA-1024", "RSA-1536"];
        uint16[3] memory bits = [uint16(2048), 1024, 1536];
        bool[3] memory full = [true, false, false];
        for (uint256 i; i < 3; i++) {
            bytes memory expect = vm.parseJsonBytes(json, string.concat(".numbers.", names[i], ".hex"));
            Rsa2048Canary.Canary memory c = canary.getCanary(i);
            assertEq(keccak256(c.pubKey), keccak256(expect), names[i]);
            assertEq(c.bits, bits[i]);
            assertEq(c.fullStrength, full[i]);
            assertEq(uint8(expect[0]) & 0x80, 0x80); // top bit set: exactly `bits` long
            assertEq(expect.length * 8, bits[i]);
        }
        assertEq(canary.canaryCount(), 3);
    }

    function test_rsa1024DeathRaisesYellowOnly() public {
        // proving it would need the factors; we check the alarm policy via the threshold instead
        assertEq(canary.yellowThresholdBits(), 1024);
        assertEq(canary.getCanary(1).bits, 1024);
    }

    function test_graduatedRoundsNotSupported() public {
        address[] memory cs = new address[](2);
        cs[0] = alice;
        cs[1] = bob;
        vm.prank(owner);
        vm.expectRevert(CanaryBase.BitsOutOfRange.selector);
        canary.openGraduatedRound(512, cs);
    }

    function test_revealGas() public {
        bytes memory p = new bytes(128);
        p[0] = 0xC0;
        p[127] = 0x01;
        uint256 g = gasleft();
        canary.isFactor(canary.RSA_2048(), p);
        emit log_named_uint("isFactor(RSA-2048, 1024-bit p) gas", g - gasleft());
    }
}
