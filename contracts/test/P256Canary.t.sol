// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {P256Canary} from "../src/canaries/P256Canary.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ModExp} from "../src/libraries/ModExp.sol";
import {CanaryBase} from "../src/canaries/CanaryBase.sol";

contract P256CanaryHarness is P256Canary {
    constructor(AlarmHub h, address o) P256Canary(h, o, 160) {}

    function createFullStrengthUnsafe(uint256 x, uint256 y) external returns (uint256) {
        return _create(256, true, abi.encode(x, y));
    }
}

contract P256CanaryTest is Test {
    AlarmHub hub;
    P256CanaryHarness canary;
    address owner = address(0xA11CE);
    address alice = address(0xA1);
    address bob = address(0xB0B);

    function setUp() public {
        hub = new AlarmHub(owner, true);
        canary = new P256CanaryHarness(hub, owner);
        vm.prank(owner);
        hub.setSource(address(canary), true);
    }

    function _sign(uint256 k, bytes32 d) internal pure returns (bytes32 r, bytes32 s) {
        (r, s) = vm.signP256(k, d);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s)); // low-s (OZ rejects high-s)
    }

    function _contribute(uint256 roundId, address c, uint256 ki) internal {
        (uint256 x, uint256 y) = vm.publicKeyP256(ki);
        (bytes32 r, bytes32 s) = _sign(ki, canary.shareDigest(roundId, c));
        vm.prank(c);
        canary.contribute(roundId, abi.encode(x, y), abi.encodePacked(r, s));
    }

    /// Graduated canary from a real 3-party round: k = k0 + k1 + k2 (k > 3).
    function _graduated(uint16 bits, uint256 k) internal returns (uint256 id) {
        address[] memory cs = new address[](3);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        cs[2] = makeAddr("c2");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound(bits, cs);
        _contribute(roundId, cs[0], k / 3);
        _contribute(roundId, cs[1], k / 3);
        _contribute(roundId, cs[2], k - 2 * (k / 3));
        id = canary.getRound(roundId).canaryId;
        (uint256 x, uint256 y) = vm.publicKeyP256(k);
        assertEq(keccak256(canary.getCanary(id).pubKey), keccak256(abi.encode(x, y)));
    }

    function test_claimGraduated() public {
        uint256 k = 0xC0FFEE;
        uint256 id = _graduated(24, k);
        (bytes32 r, bytes32 s) = _sign(k, canary.claimDigest(id, alice));
        vm.prank(alice);
        canary.claim(id, r, s);
        assertTrue(canary.getCanary(id).claimed);
        assertEq(uint8(hub.level(Scheme.P256)), uint8(Level.NONE));
    }

    function test_fullStrengthDeathRaisesRed() public {
        uint256 k = 0xABCDEF;
        (uint256 x, uint256 y) = vm.publicKeyP256(k);
        uint256 id = canary.createFullStrengthUnsafe(x, y);
        (bytes32 r, bytes32 s) = _sign(k, canary.claimDigest(id, alice));
        vm.prank(alice);
        canary.claim(id, r, s);
        assertEq(uint8(hub.level(Scheme.P256)), uint8(Level.RED));
    }

    function test_frontRunFails() public {
        uint256 k = 0xC0FFEE;
        uint256 id = _graduated(24, k);
        (bytes32 r, bytes32 s) = _sign(k, canary.claimDigest(id, alice));
        vm.prank(bob);
        vm.expectRevert(P256Canary.BadSignature.selector);
        canary.claim(id, r, s);
    }

    function test_wrongKeyFails() public {
        uint256 id = _graduated(24, 1234);
        (bytes32 r, bytes32 s) = _sign(4321, canary.claimDigest(id, alice));
        vm.prank(alice);
        vm.expectRevert(P256Canary.BadSignature.selector);
        canary.claim(id, r, s);
    }

    function test_invalidShareAndProofRejected() public {
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound(24, cs);
        (bytes32 r, bytes32 s) = _sign(5, canary.shareDigest(roundId, cs[0]));
        (uint256 x, uint256 y) = vm.publicKeyP256(5);
        vm.startPrank(cs[0]);
        vm.expectRevert(CanaryBase.BadShare.selector);
        canary.contribute(roundId, abi.encode(P256.GX, P256.GY + 1), abi.encodePacked(r, s));
        vm.stopPrank();
        vm.prank(cs[1]); // proof bound to cs[0]
        vm.expectRevert(CanaryBase.BadShareProof.selector);
        canary.contribute(roundId, abi.encode(x, y), abi.encodePacked(r, s));
    }

    function test_hashToCurve() public {
        bytes32 seed = keccak256("KANARYA P-256 full-strength canary #0");
        uint256 counter;
        uint256 x;
        uint256 y;
        for (counter = 0; counter < 64; counter++) {
            x = canary.hashToX(seed, counter);
            uint256 rhs = addmod(
                addmod(mulmod(mulmod(x, x, P256.P), x, P256.P), mulmod(P256.A, x, P256.P), P256.P), P256.B, P256.P
            );
            y = ModExp.modexp(rhs, (P256.P + 1) / 4, P256.P);
            if (mulmod(y, y, P256.P) == rhs) break;
        }
        if (y & 1 == 1) y = P256.P - y;
        assertTrue(P256.isValidPublicKey(bytes32(x), bytes32(y)));
        uint256 id = canary.createFullStrength(seed, counter, y);
        assertTrue(canary.getCanary(id).fullStrength);
    }
}
