// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {AlarmConsumer} from "../src/AlarmConsumer.sol";
import {IAlarmHub, Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract ConsumerHarness is AlarmConsumer {
    uint256 public counter;

    constructor(IAlarmHub h) AlarmConsumer(h) {}

    function act() external whenNotRed(Scheme.SECP256K1) {
        counter++;
    }
}

contract AlarmHubTest is Test {
    AlarmHub hub;
    AlarmHub prodHub;
    address owner = address(0xA11CE);
    address redSrc = address(0xC0FFEE);
    address yellowSrc = address(0xBEEF);
    address rando = address(0xDEAD);

    event AlarmRaised(Scheme indexed scheme, Level level, address indexed source, bytes32 evidence);

    function setUp() public {
        hub = new AlarmHub(owner, true);
        prodHub = new AlarmHub(owner, false);
        vm.startPrank(owner);
        hub.setSource(redSrc, true);
        hub.setSource(yellowSrc, false);
        prodHub.setSource(redSrc, true);
        vm.stopPrank();
    }

    function test_initialLevelsNone() public view {
        Level[6] memory ls = hub.levels();
        for (uint256 i; i < 6; i++) {
            assertEq(uint8(ls[i]), uint8(Level.NONE));
        }
    }

    function test_redSourceRaisesRed() public {
        vm.expectEmit(true, true, false, true);
        emit AlarmRaised(Scheme.SECP256K1, Level.RED, redSrc, bytes32("ev"));
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, bytes32("ev"));
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
        assertTrue(hub.isRed(Scheme.SECP256K1));
        // other schemes untouched
        assertEq(uint8(hub.level(Scheme.BN254)), uint8(Level.NONE));
        AlarmHub.State memory st = hub.state(Scheme.SECP256K1);
        assertEq(st.source, redSrc);
        assertEq(st.evidence, bytes32("ev"));
        assertEq(st.raisedAtBlock, block.number);
    }

    function test_yellowSourceCannotRaiseRed() public {
        vm.prank(yellowSrc);
        vm.expectRevert(abi.encodeWithSelector(AlarmHub.RedNotAllowed.selector, yellowSrc));
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
    }

    function test_yellowSourceRaisesYellow() public {
        vm.prank(yellowSrc);
        hub.raise(Scheme.SECP256K1, Level.YELLOW, 0);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.YELLOW));
    }

    function test_unauthorizedCannotRaise() public {
        vm.prank(rando);
        vm.expectRevert(abi.encodeWithSelector(AlarmHub.NotSource.selector, rando));
        hub.raise(Scheme.SECP256K1, Level.YELLOW, 0);
    }

    function test_cannotRaiseNone() public {
        vm.prank(redSrc);
        vm.expectRevert(AlarmHub.InvalidLevel.selector);
        hub.raise(Scheme.SECP256K1, Level.NONE, 0);
    }

    function test_redIsSticky() public {
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, bytes32("first"));
        // A later YELLOW is a no-op, never a downgrade.
        vm.prank(yellowSrc);
        hub.raise(Scheme.SECP256K1, Level.YELLOW, bytes32("second"));
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
        // Re-raising RED is idempotent and keeps the original evidence.
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, bytes32("third"));
        assertEq(hub.state(Scheme.SECP256K1).evidence, bytes32("first"));
    }

    function test_yellowThenRedUpgrades() public {
        vm.prank(yellowSrc);
        hub.raise(Scheme.P256, Level.YELLOW, 0);
        vm.prank(redSrc);
        hub.raise(Scheme.P256, Level.RED, 0);
        assertEq(uint8(hub.level(Scheme.P256)), uint8(Level.RED));
    }

    function test_removeSource() public {
        vm.prank(owner);
        hub.removeSource(redSrc);
        vm.prank(redSrc);
        vm.expectRevert(abi.encodeWithSelector(AlarmHub.NotSource.selector, redSrc));
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
    }

    function test_onlyOwnerSetsSources() public {
        vm.prank(rando);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, rando));
        hub.setSource(rando, true);
    }

    function test_demoResetInDemoMode() public {
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
        vm.prank(owner);
        hub.demoReset(Scheme.SECP256K1);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.NONE));
    }

    function test_demoResetRevertsInProduction() public {
        vm.prank(redSrc);
        prodHub.raise(Scheme.SECP256K1, Level.RED, 0);
        vm.prank(owner);
        vm.expectRevert(AlarmHub.NotDemoMode.selector);
        prodHub.demoReset(Scheme.SECP256K1);
        assertEq(uint8(prodHub.level(Scheme.SECP256K1)), uint8(Level.RED));
    }

    function test_demoResetOnlyOwner() public {
        vm.prank(rando);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, rando));
        hub.demoReset(Scheme.SECP256K1);
    }

    function test_consumerHelpers() public {
        ConsumerHarness c = new ConsumerHarness(hub);
        assertEq(c.limitFactor(Scheme.SECP256K1), 10_000);
        c.act();

        vm.prank(yellowSrc);
        hub.raise(Scheme.SECP256K1, Level.YELLOW, 0);
        assertEq(c.limitFactor(Scheme.SECP256K1), 2_500);
        c.act();

        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
        assertEq(c.limitFactor(Scheme.SECP256K1), 0);
        vm.expectRevert(abi.encodeWithSelector(AlarmConsumer.AlarmRed.selector, Scheme.SECP256K1));
        c.act();
        assertEq(c.counter(), 2);
    }

    /// Fuzz: whatever sequence of raises happens, the level never decreases.
    function testFuzz_monotonic(uint8[8] memory seq) public {
        uint8 prev;
        for (uint256 i; i < seq.length; i++) {
            uint8 l = uint8(bound(seq[i], 1, 2));
            vm.prank(l == 2 ? redSrc : yellowSrc);
            hub.raise(Scheme.BN254, Level(l), bytes32(i));
            uint8 cur = uint8(hub.level(Scheme.BN254));
            assertGe(cur, prev);
            prev = cur;
        }
    }
}
