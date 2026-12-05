// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {AlarmConsumer} from "../src/AlarmConsumer.sol";
import {GuardedVault} from "../src/GuardedVault.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {LamportKey} from "./utils/LamportKey.sol";

contract VaultToken is ERC20 {
    constructor() ERC20("Vault Token", "VT") {}

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }
}

contract Reenterer {
    GuardedVault v;
    bool armed;

    constructor(GuardedVault v_) {
        v = v_;
    }

    function go() external payable {
        v.depositNative{value: msg.value}();
        armed = true;
        v.withdraw(address(0), msg.value / 2, address(this));
    }

    receive() external payable {
        if (armed) {
            armed = false;
            v.withdraw(address(0), 1, address(this));
        }
    }
}

contract GuardedVaultTest is Test {
    AlarmHub hub;
    GuardedVault vault;
    VaultToken token;
    address owner = address(0xA11CE);
    address alarmSrc = address(0xC0FFEE);
    address yellowSrc = address(0xBEEF);
    address alice = address(0xA1);
    address bob = address(0xB0B);
    address relayer = address(0x7E1A7);
    bytes32 constant PQ_SEED = keccak256("alice-pq-seed-0");
    bytes32 constant PQ_SEED_NEXT = keccak256("alice-pq-seed-1");
    uint256 constant LIMIT = 10 ether;
    uint256 constant MIN_AGE = 5;

    function setUp() public {
        hub = new AlarmHub(owner, true);
        vault = new GuardedVault(hub, owner, LIMIT, MIN_AGE);
        token = new VaultToken();
        vm.startPrank(owner);
        hub.setSource(alarmSrc, true);
        hub.setSource(yellowSrc, false);
        vault.setPerBlockLimit(address(token), 1000e18);
        vm.stopPrank();

        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
        vm.prank(alice);
        vault.depositNative{value: 50 ether}();
        token.mint(bob, 5000e18);
        vm.startPrank(bob);
        token.approve(address(vault), type(uint256).max);
        vault.deposit(address(token), 5000e18);
        vm.stopPrank();
    }

    function _red() internal {
        vm.prank(alarmSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, bytes32("test"));
    }

    function test_depositAccounting() public view {
        assertEq(vault.balanceOf(alice, address(0)), 50 ether);
        assertEq(vault.balanceOf(bob, address(token)), 5000e18);
        assertEq(vault.totalDeposits(address(0)), 50 ether);
        assertEq(address(vault).balance, 50 ether);
    }

    function test_withdrawWithinLimit() public {
        vm.expectEmit(true, true, false, true);
        emit GuardedVault.LimitApplied(address(0), block.number, 4 ether, LIMIT);
        vm.prank(alice);
        vault.withdraw(address(0), 4 ether, alice);
        assertEq(alice.balance, 54 ether);
        assertEq(vault.balanceOf(alice, address(0)), 46 ether);
    }

    function test_perBlockLimitIsGlobalAndResetsNextBlock() public {
        vm.prank(alice);
        vault.withdraw(address(0), 6 ether, alice);
        // bob deposits MON and tries in the same block: only 4 left
        vm.prank(bob);
        vault.depositNative{value: 10 ether}();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(GuardedVault.BlockLimitExceeded.selector, 5 ether, 4 ether));
        vault.withdraw(address(0), 5 ether, bob);
        assertEq(vault.remainingThisBlock(address(0)), 4 ether);
        vm.roll(block.number + 1);
        vm.prank(bob);
        vault.withdraw(address(0), 5 ether, bob);
        assertEq(vault.remainingThisBlock(address(0)), 5 ether);
    }

    function test_attackerCannotDrainInOneBlock() public {
        // attacker holds alice's key: tries to take everything at once
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(GuardedVault.BlockLimitExceeded.selector, 50 ether, LIMIT));
        vault.withdraw(address(0), 50 ether, address(0xBAD));
    }

    function test_yellowQuartersLimit() public {
        vm.prank(yellowSrc);
        hub.raise(Scheme.SECP256K1, Level.YELLOW, 0);
        assertEq(vault.effectiveLimit(address(0)), LIMIT / 4);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(GuardedVault.BlockLimitExceeded.selector, 3 ether, 2.5 ether));
        vault.withdraw(address(0), 3 ether, alice);
        vm.prank(alice);
        vault.withdraw(address(0), 2.5 ether, alice);
    }

    function test_redFreezesNormalWithdrawals() public {
        _red();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(AlarmConsumer.AlarmRed.selector, Scheme.SECP256K1));
        vault.withdraw(address(0), 1 ether, alice);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(AlarmConsumer.AlarmRed.selector, Scheme.SECP256K1));
        vault.withdraw(address(token), 1, bob);
        assertEq(vault.effectiveLimit(address(0)), 0);
        assertTrue(vault.isFrozen());
    }

    function test_checkAlarmEmitsFrozenOnce() public {
        assertFalse(vault.checkAlarm());
        _red();
        vm.expectEmit(false, false, false, true);
        emit GuardedVault.Frozen(Scheme.SECP256K1);
        assertTrue(vault.checkAlarm());
        assertTrue(vault.frozenObserved());
        vm.recordLogs();
        vault.checkAlarm();
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function test_tokenWithdrawAndLimit() public {
        vm.prank(bob);
        vault.withdraw(address(token), 1000e18, bob);
        assertEq(token.balanceOf(bob), 1000e18);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(GuardedVault.BlockLimitExceeded.selector, 1, 0));
        vault.withdraw(address(token), 1, bob);
    }

    function test_unconfiguredTokenHasZeroLimit() public {
        VaultToken t2 = new VaultToken();
        t2.mint(alice, 1e18);
        vm.startPrank(alice);
        t2.approve(address(vault), 1e18);
        vault.deposit(address(t2), 1e18);
        vm.expectRevert(abi.encodeWithSelector(GuardedVault.BlockLimitExceeded.selector, 1e18, 0));
        vault.withdraw(address(t2), 1e18, alice);
        vm.stopPrank();
    }

    function test_insufficientBalance() public {
        vm.prank(bob);
        vm.expectRevert(GuardedVault.InsufficientBalance.selector);
        vault.withdraw(address(0), 1 ether, bob);
    }

    function test_zeroAmountReverts() public {
        vm.prank(alice);
        vm.expectRevert(GuardedVault.ZeroAmount.selector);
        vault.withdraw(address(0), 0, alice);
        vm.expectRevert(GuardedVault.ZeroAmount.selector);
        vault.depositNative{value: 0}();
    }

    function test_depositNativeViaTokenPathReverts() public {
        vm.expectRevert(GuardedVault.UseDepositNative.selector);
        vault.deposit(address(0), 1);
    }

    function test_reentrancyBlocked() public {
        Reenterer r = new Reenterer(vault);
        vm.deal(address(r), 0);
        vm.expectRevert(GuardedVault.NativeTransferFailed.selector);
        r.go{value: 2 ether}();
    }

    function test_onlyOwnerSetsLimit() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        vault.setPerBlockLimit(address(0), 1);
    }

    // ------------------------------------------------------------------ PQ

    function _registerAlicePQ() internal {
        vm.prank(alice);
        vault.registerPQKey(LamportKey.pkHash(PQ_SEED));
    }

    function test_pqWithdrawAfterRed() public {
        _registerAlicePQ();
        vm.roll(block.number + MIN_AGE);
        _red();
        bytes32 next = LamportKey.pkHash(PQ_SEED_NEXT);
        bytes32 m = vault.pqMessage(alice, address(0), 3 ether, alice, next);
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(PQ_SEED, m);
        vm.prank(relayer); // anyone can relay
        vault.withdrawPQ(alice, address(0), 3 ether, alice, next, sig, other);
        assertEq(alice.balance, 53 ether);
        (bytes32 pkHash,, uint64 nonce) = vault.pqKeys(alice);
        assertEq(pkHash, next);
        assertEq(nonce, 1);

        // the old one-time signature cannot be replayed
        vm.expectRevert(GuardedVault.BadPQSignature.selector);
        vault.withdrawPQ(alice, address(0), 3 ether, alice, next, sig, other);

        // the rotated key works for the next withdrawal
        bytes32 next2 = LamportKey.pkHash(keccak256("alice-pq-seed-2"));
        m = vault.pqMessage(alice, address(0), 1 ether, alice, next2);
        (sig, other) = LamportKey.sign(PQ_SEED_NEXT, m);
        vault.withdrawPQ(alice, address(0), 1 ether, alice, next2, sig, other);
        assertEq(alice.balance, 54 ether);
    }

    function test_pqWithdrawRequiresRed() public {
        _registerAlicePQ();
        bytes32 m = vault.pqMessage(alice, address(0), 1 ether, alice, bytes32(0));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(PQ_SEED, m);
        vm.expectRevert(GuardedVault.NotRed.selector);
        vault.withdrawPQ(alice, address(0), 1 ether, alice, bytes32(0), sig, other);
    }

    function test_pqTamperedRecipientFails() public {
        _registerAlicePQ();
        vm.roll(block.number + MIN_AGE);
        _red();
        bytes32 m = vault.pqMessage(alice, address(0), 3 ether, alice, bytes32(0));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(PQ_SEED, m);
        // relayer swaps the recipient to itself
        vm.expectRevert(GuardedVault.BadPQSignature.selector);
        vault.withdrawPQ(alice, address(0), 3 ether, relayer, bytes32(0), sig, other);
    }

    function test_pqWrongKeyFails() public {
        _registerAlicePQ();
        vm.roll(block.number + MIN_AGE);
        _red();
        bytes32 m = vault.pqMessage(alice, address(0), 1 ether, alice, bytes32(0));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(keccak256("attacker"), m);
        vm.expectRevert(GuardedVault.BadPQSignature.selector);
        vault.withdrawPQ(alice, address(0), 1 ether, alice, bytes32(0), sig, other);
    }

    function test_pqKeyRegisteredTooLateRejected() public {
        // silent attacker with alice's ECDSA key registers its own PQ key right before the alarm
        bytes32 attackerSeed = keccak256("attacker-pq");
        vm.roll(100);
        vm.prank(alice);
        vault.registerPQKey(LamportKey.pkHash(attackerSeed));
        vm.roll(102); // only 2 blocks later
        _red();
        bytes32 m = vault.pqMessage(alice, address(0), 1 ether, address(0xBAD), bytes32(0));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(attackerSeed, m);
        vm.expectRevert(GuardedVault.PQKeyTooYoung.selector);
        vault.withdrawPQ(alice, address(0), 1 ether, address(0xBAD), bytes32(0), sig, other);
    }

    function test_ecdsaCannotReplaceRegisteredPQKey() public {
        // a silent attacker holding alice's ECDSA key tries to swap in his own PQ key long before the alarm
        _registerAlicePQ();
        vm.prank(alice);
        vm.expectRevert(GuardedVault.PQKeyAlreadySet.selector);
        vault.registerPQKey(LamportKey.pkHash(keccak256("attacker-pq")));
        (bytes32 pk,,) = vault.pqKeys(alice);
        assertEq(pk, LamportKey.pkHash(PQ_SEED));
    }

    function test_rotatePQKeyWithCurrentPQKey() public {
        _registerAlicePQ();
        vm.roll(block.number + MIN_AGE);
        bytes32 next = LamportKey.pkHash(PQ_SEED_NEXT);
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(PQ_SEED, vault.pqRotateMessage(alice, next));
        vault.rotatePQKey(alice, next, sig, other); // relayed by anyone
        (bytes32 pk,,) = vault.pqKeys(alice);
        assertEq(pk, next);
        // the rotated key exits during RED (inherits the original registration age)
        _red();
        bytes32 m = vault.pqMessage(alice, address(0), 1 ether, alice, bytes32(uint256(7)));
        (sig, other) = LamportKey.sign(PQ_SEED_NEXT, m);
        vault.withdrawPQ(alice, address(0), 1 ether, alice, bytes32(uint256(7)), sig, other);
    }

    function test_rotatePQKeyRejectsWrongKey() public {
        _registerAlicePQ();
        bytes32 next = LamportKey.pkHash(keccak256("attacker-pq"));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(keccak256("attacker-pq"), vault.pqRotateMessage(alice, next));
        vm.expectRevert(GuardedVault.BadPQSignature.selector);
        vault.rotatePQKey(alice, next, sig, other);
    }

    function test_cannotRegisterPQKeyDuringRed() public {
        _red();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(AlarmConsumer.AlarmRed.selector, Scheme.SECP256K1));
        vault.registerPQKey(bytes32(uint256(1)));
    }

    function test_noPQKey() public {
        _red();
        bytes32[256] memory z;
        vm.expectRevert(GuardedVault.NoPQKey.selector);
        vault.withdrawPQ(bob, address(0), 1, bob, bytes32(0), z, z);
    }

    function test_pqExitsAreRateLimited() public {
        _registerAlicePQ();
        vm.roll(block.number + MIN_AGE);
        _red();
        bytes32 m = vault.pqMessage(alice, address(0), 11 ether, alice, bytes32(0));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(PQ_SEED, m);
        vm.expectRevert(abi.encodeWithSelector(GuardedVault.BlockLimitExceeded.selector, 11 ether, LIMIT));
        vault.withdrawPQ(alice, address(0), 11 ether, alice, bytes32(0), sig, other);
    }

    /// Cross-check with scripts/lib/lamport.mjs (same seed -> same commitment).
    function test_lamportMatchesJs() public pure {
        assertEq(LamportKey.pkHash(PQ_SEED), 0x716553d77655ade7b647c0fba1825b3c858ef9b117b222bf3928d3d8a2fb5f00);
    }

    function test_pqGasCost() public {
        _registerAlicePQ();
        vm.roll(block.number + MIN_AGE);
        _red();
        bytes32 m = vault.pqMessage(alice, address(0), 1 ether, alice, bytes32(0));
        (bytes32[256] memory sig, bytes32[256] memory other) = LamportKey.sign(PQ_SEED, m);
        uint256 g = gasleft();
        vault.withdrawPQ(alice, address(0), 1 ether, alice, bytes32(0), sig, other);
        emit log_named_uint("withdrawPQ execution gas (excl. calldata)", g - gasleft());
    }

    function testFuzz_limitNeverExceededWithinBlock(uint96[6] memory amts) public {
        uint256 total;
        for (uint256 i; i < amts.length; i++) {
            uint256 a = bound(amts[i], 1, 20 ether);
            vm.prank(alice);
            try vault.withdraw(address(0), a, alice) {
                total += a;
            } catch {}
        }
        assertLe(total, LIMIT);
    }
}
