// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Secp256k1Canary} from "../src/canaries/Secp256k1Canary.sol";
import {CanaryBase} from "../src/canaries/CanaryBase.sol";
import {BreakMarket, BreakMarketFactory} from "../src/BreakMarket.sol";

contract BreakMarketTest is Test {
    AlarmHub hub;
    Secp256k1Canary canary;
    BreakMarketFactory factory;
    address owner = address(0xA11CE);
    address yesA = address(0x1A);
    address yesB = address(0x1B);
    address noA = address(0x2A);
    address noB = address(0x2B);
    address claimer = address(0xC1);
    uint256 constant K0 = 0x1234;
    uint256 constant K1 = 0x5678;
    uint256 canaryId;

    function setUp() public {
        vm.roll(1000);
        hub = new AlarmHub(owner, true);
        canary = new Secp256k1Canary(hub, owner, 160);
        vm.prank(owner);
        hub.setSource(address(canary), true);
        factory = new BreakMarketFactory();
        // a real 2-party graduated canary, k = K0 + K1
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound(32, cs);
        _contribute(roundId, cs[0], K0);
        _contribute(roundId, cs[1], K1);
        canaryId = canary.getRound(roundId).canaryId;
        address[5] memory who = [yesA, yesB, noA, noB, claimer];
        for (uint256 i; i < 5; i++) {
            vm.deal(who[i], 100 ether);
        }
    }

    function _contribute(uint256 roundId, address c, uint256 k) internal {
        Vm.Wallet memory w = vm.createWallet(k);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k, canary.shareDigest(roundId, c));
        vm.prank(c);
        canary.contribute(roundId, abi.encodePacked(w.publicKeyX, w.publicKeyY), abi.encodePacked(r, s, v));
    }

    function _kill() internal {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(K0 + K1, canary.claimDigest(canaryId, claimer));
        vm.prank(claimer);
        canary.claim(canaryId, v, r, s);
    }

    function _market(uint64 deadlineIn, uint64 lockout) internal returns (BreakMarket) {
        return factory.create(canary, canaryId, uint64(block.number) + deadlineIn, lockout);
    }

    function _bet(BreakMarket m, address who, bool yes, uint256 amt) internal {
        vm.prank(who);
        m.bet{value: amt}(yes);
    }

    function _settle(BreakMarket m, address who) internal returns (uint256) {
        vm.prank(who);
        return m.settle();
    }

    function test_createValidation() public {
        vm.expectRevert(BreakMarket.BadMarket.selector);
        factory.create(canary, canaryId, uint64(block.number), 10);
        vm.expectRevert(BreakMarket.BadMarket.selector);
        factory.create(canary, canaryId, uint64(block.number) + 100, 0);
        vm.expectRevert(BreakMarket.BadMarket.selector);
        factory.create(canary, canaryId, uint64(block.number) + 100, 2001);
        _kill();
        vm.expectRevert(BreakMarket.BadMarket.selector);
        factory.create(canary, canaryId, uint64(block.number) + 100, 10);
        assertEq(factory.marketCount(), 0);
    }

    function test_noWinsAfterDeadlineAndPaysProRata() public {
        BreakMarket m = _market(100, 10);
        _bet(m, yesA, true, 3 ether);
        _bet(m, noA, false, 1 ether);
        _bet(m, noB, false, 3 ether);
        vm.expectRevert(BreakMarket.NotResolvable.selector);
        m.resolve();
        vm.roll(block.number + 101);
        vm.expectRevert(BreakMarket.BettingClosed.selector);
        _bet(m, yesB, true, 1 ether);
        m.resolve();
        assertEq(uint8(m.outcome()), uint8(BreakMarket.Outcome.NO));
        // NO pool 4, YES pool 3: noA gets 1 + 3*1/4, noB gets 3 + 3*3/4
        assertEq(_settle(m, noA), 1.75 ether);
        assertEq(_settle(m, noB), 5.25 ether);
        vm.prank(yesA);
        vm.expectRevert(BreakMarket.NothingToSettle.selector);
        m.settle();
        vm.prank(noA);
        vm.expectRevert(BreakMarket.AlreadySettled.selector);
        m.settle();
        assertEq(address(m).balance, 0);
    }

    function test_yesWinsWhenCanaryDiesAndLockoutRefunds() public {
        BreakMarket m = _market(1000, 10);
        _bet(m, yesA, true, 2 ether); // counted
        _bet(m, noA, false, 6 ether); // counted
        vm.roll(block.number + 50);
        _bet(m, yesB, true, 5 ether); // within 10 blocks of death -> refunded
        _bet(m, noB, false, 1 ether); // within window too -> refunded
        vm.roll(block.number + 5);
        _kill();
        vm.expectRevert(BreakMarket.BettingClosed.selector);
        _bet(m, yesA, true, 1 ether);
        m.resolve();
        assertEq(uint8(m.outcome()), uint8(BreakMarket.Outcome.YES));
        assertEq(m.diedAtBlock(), block.number);
        assertEq(m.countedYes(), 2 ether);
        assertEq(m.countedNo(), 6 ether);
        assertEq(_settle(m, yesA), 8 ether); // 2 + 6
        assertEq(_settle(m, yesB), 5 ether); // refund only
        assertEq(_settle(m, noB), 1 ether); // refund only
        vm.prank(noA);
        vm.expectRevert(BreakMarket.NothingToSettle.selector);
        m.settle();
        assertEq(address(m).balance, 0);
    }

    /// The claimer, who knows the outcome, bets YES in the same block as the claim: refunded, earns nothing.
    function test_claimerFrontRunEarnsNothing() public {
        BreakMarket m = _market(1000, 5);
        _bet(m, noA, false, 10 ether);
        vm.roll(block.number + 20);
        _bet(m, claimer, true, 10 ether);
        _kill();
        m.resolve();
        assertEq(_settle(m, claimer), 10 ether); // just the stake back
        assertEq(_settle(m, noA), 10 ether); // no counted YES -> refunded
    }

    function test_deathAfterDeadlineIsNo() public {
        BreakMarket m = _market(10, 3);
        _bet(m, yesA, true, 1 ether);
        _bet(m, noA, false, 1 ether);
        vm.roll(block.number + 20);
        _kill();
        m.resolve();
        assertEq(uint8(m.outcome()), uint8(BreakMarket.Outcome.NO));
        assertEq(_settle(m, noA), 2 ether);
    }

    function test_resolveOnlyOnce() public {
        BreakMarket m = _market(10, 3);
        vm.roll(block.number + 11);
        m.resolve();
        vm.expectRevert(BreakMarket.AlreadyResolved.selector);
        m.resolve();
    }

    function test_payoutViewBeforeResolution() public {
        BreakMarket m = _market(10, 3);
        vm.expectRevert(BreakMarket.NotResolved.selector);
        m.payoutOf(yesA);
    }

    /// Solvency: for any bets, the sum of all payouts never exceeds what was deposited.
    function testFuzz_solvency(uint96[6] memory amts, uint8 deathOffset, bool dies) public {
        BreakMarket m = _market(200, 7);
        address[4] memory who = [yesA, yesB, noA, noB];
        for (uint256 i; i < 6; i++) {
            uint256 a = bound(amts[i], 1, 10 ether);
            _bet(m, who[i % 4], i % 2 == 0, a);
            vm.roll(block.number + 3);
        }
        if (dies) {
            vm.roll(block.number + bound(deathOffset, 0, 20));
            _kill();
        } else {
            vm.roll(block.number + 300);
        }
        m.resolve();
        uint256 deposited = address(m).balance;
        uint256 paid;
        for (uint256 i; i < 4; i++) {
            uint256 p = m.payoutOf(who[i]);
            if (p > 0) paid += _settle(m, who[i]);
        }
        assertLe(paid, deposited);
        assertLe(address(m).balance, 4); // dust only
    }
}
