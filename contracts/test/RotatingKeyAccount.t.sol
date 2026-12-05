// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {RotatingKeyAccount} from "../src/RotatingKeyAccount.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {LamportKey} from "./utils/LamportKey.sol";

contract Target {
    uint256 public x;
    address public lastCaller;

    function set(uint256 v) external payable {
        x = v;
        lastCaller = msg.sender;
    }

    function boom() external pure {
        revert("boom");
    }
}

contract RotatingKeyAccountTest is Test {
    AlarmHub hub;
    RotatingKeyAccount acct;
    Target target;
    address owner = address(0xA11CE);
    address redSrc = address(0xC0FFEE);
    address relayer = address(0x7E1A7);

    // HD-like key sequence (test only)
    function k(uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("rka-key", i)))
            % 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140 + 1;
    }

    function pqSeed(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("rka-pq", i));
    }

    function setUp() public {
        hub = new AlarmHub(owner, true);
        vm.prank(owner);
        hub.setSource(redSrc, true);
        acct = new RotatingKeyAccount(hub, vm.addr(k(0)), LamportKey.pkHash(pqSeed(0)));
        target = new Target();
        vm.deal(address(acct), 10 ether);
    }

    function _sig(uint256 key, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, d);
        return abi.encodePacked(r, s, v);
    }

    function _exec(uint256 keyIdx, uint256 nextIdx, uint256 val) internal {
        bytes memory data = abi.encodeCall(Target.set, (val));
        address next = vm.addr(k(nextIdx));
        bytes32 d = acct.executeDigest(address(target), 0, data, next);
        vm.prank(relayer);
        acct.execute(address(target), 0, data, next, _sig(k(keyIdx), d));
    }

    function test_executeRotatesSigner() public {
        _exec(0, 1, 42);
        assertEq(target.x(), 42);
        assertEq(target.lastCaller(), address(acct));
        assertEq(acct.signer(), vm.addr(k(1)));
        assertEq(acct.nonce(), 1);
        assertTrue(acct.usedSigner(vm.addr(k(0))));
        _exec(1, 2, 43);
        _exec(2, 3, 44);
        assertEq(target.x(), 44);
        assertEq(acct.nonce(), 3);
    }

    function test_oldKeyIsUselessAfterRotation() public {
        _exec(0, 1, 1);
        // attacker "breaks" the now-exposed key k(0) and tries to use it
        bytes memory data = abi.encodeCall(Target.set, (666));
        bytes32 d = acct.executeDigest(address(target), 0, data, address(0xBAD));
        bytes memory sig = _sig(k(0), d);
        vm.expectRevert(RotatingKeyAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, address(0xBAD), sig);
    }

    function test_replayFails() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        address next = vm.addr(k(1));
        bytes memory sig = _sig(k(0), acct.executeDigest(address(target), 0, data, next));
        acct.execute(address(target), 0, data, next, sig);
        vm.expectRevert(RotatingKeyAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, next, sig);
    }

    function test_relayerCannotChangeParams() public {
        bytes memory data = abi.encodeCall(Target.set, (7));
        address next = vm.addr(k(1));
        bytes memory sig = _sig(k(0), acct.executeDigest(address(target), 0, data, next));
        // relayer swaps nextSigner to its own key
        vm.expectRevert(RotatingKeyAccount.BadSignature.selector);
        acct.execute(address(target), 0, data, relayer, sig);
        // relayer adds value
        vm.expectRevert(RotatingKeyAccount.BadSignature.selector);
        acct.execute(address(target), 1 ether, data, next, sig);
    }

    function test_cannotRotateBackToUsedSigner() public {
        _exec(0, 1, 1);
        bytes memory data = abi.encodeCall(Target.set, (2));
        address back = vm.addr(k(0));
        bytes memory sig = _sig(k(1), acct.executeDigest(address(target), 0, data, back));
        vm.expectRevert(abi.encodeWithSelector(RotatingKeyAccount.SignerReused.selector, back));
        acct.execute(address(target), 0, data, back, sig);
    }

    function test_cannotRotateToSelfOrZero() public {
        bytes memory data = abi.encodeCall(Target.set, (2));
        address self = vm.addr(k(0));
        bytes memory sig = _sig(k(0), acct.executeDigest(address(target), 0, data, self));
        vm.expectRevert(abi.encodeWithSelector(RotatingKeyAccount.SignerReused.selector, self));
        acct.execute(address(target), 0, data, self, sig);
        sig = _sig(k(0), acct.executeDigest(address(target), 0, data, address(0)));
        vm.expectRevert(RotatingKeyAccount.ZeroSigner.selector);
        acct.execute(address(target), 0, data, address(0), sig);
    }

    function test_valueTransfer() public {
        address payable bob = payable(address(0xB0B));
        address next = vm.addr(k(1));
        bytes memory sig = _sig(k(0), acct.executeDigest(bob, 3 ether, "", next));
        acct.execute(bob, 3 ether, "", next, sig);
        assertEq(bob.balance, 3 ether);
    }

    function test_failedCallRevertsAndDoesNotRotate() public {
        bytes memory data = abi.encodeCall(Target.boom, ());
        address next = vm.addr(k(1));
        bytes memory sig = _sig(k(0), acct.executeDigest(address(target), 0, data, next));
        vm.expectRevert();
        acct.execute(address(target), 0, data, next, sig);
        assertEq(acct.signer(), vm.addr(k(0)));
        assertEq(acct.nonce(), 0);
    }

    function test_redRequiresPQ() public {
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
        bytes memory data = abi.encodeCall(Target.set, (1));
        address next = vm.addr(k(1));
        bytes memory sig = _sig(k(0), acct.executeDigest(address(target), 0, data, next));
        vm.expectRevert(RotatingKeyAccount.PQModeRequired.selector);
        acct.execute(address(target), 0, data, next, sig);
    }

    function _execPQ(uint256 keyIdx, uint256 pqIdx, uint256 val, bytes32 lamportSeedForSigning) internal {
        bytes memory data = abi.encodeCall(Target.set, (val));
        address next = vm.addr(k(keyIdx + 1));
        bytes32 nextPq = LamportKey.pkHash(pqSeed(pqIdx + 1));
        bytes32 d = acct.executePQDigest(address(target), 0, data, next, nextPq);
        (bytes32[256] memory ls, bytes32[256] memory lo) = LamportKey.sign(lamportSeedForSigning, d);
        acct.executePQ(RotatingKeyAccount.PQCall(address(target), 0, data, next, nextPq), _sig(k(keyIdx), d), ls, lo);
    }

    function test_executePQInRed() public {
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
        _execPQ(0, 0, 99, pqSeed(0));
        assertEq(target.x(), 99);
        assertEq(acct.pqKeyHash(), LamportKey.pkHash(pqSeed(1)));
        assertEq(acct.signer(), vm.addr(k(1)));
        // rotated PQ key works next time
        _execPQ(1, 1, 100, pqSeed(1));
        assertEq(target.x(), 100);
    }

    function test_executePQRejectsWrongLamport() public {
        vm.prank(redSrc);
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
        bytes memory data = abi.encodeCall(Target.set, (1));
        address next = vm.addr(k(1));
        bytes32 d = acct.executePQDigest(address(target), 0, data, next, bytes32(uint256(1)));
        (bytes32[256] memory ls, bytes32[256] memory lo) = LamportKey.sign(keccak256("attacker"), d);
        bytes memory sig = _sig(k(0), d); // attacker broke ECDSA: valid ECDSA sig
        vm.expectRevert(RotatingKeyAccount.BadPQSignature.selector);
        acct.executePQ(RotatingKeyAccount.PQCall(address(target), 0, data, next, bytes32(uint256(1))), sig, ls, lo);
    }

    function test_executePQRejectsWrongEcdsa() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        address next = vm.addr(k(1));
        bytes32 d = acct.executePQDigest(address(target), 0, data, next, bytes32(uint256(1)));
        (bytes32[256] memory ls, bytes32[256] memory lo) = LamportKey.sign(pqSeed(0), d);
        bytes memory sig = _sig(k(5), d);
        vm.expectRevert(RotatingKeyAccount.BadSignature.selector);
        acct.executePQ(RotatingKeyAccount.PQCall(address(target), 0, data, next, bytes32(uint256(1))), sig, ls, lo);
    }

    function test_ecdsaSigNotReusableAcrossModes() public {
        bytes memory data = abi.encodeCall(Target.set, (1));
        address next = vm.addr(k(1));
        bytes memory sig = _sig(k(0), acct.executeDigest(address(target), 0, data, next));
        bytes32 d = acct.executePQDigest(address(target), 0, data, next, bytes32(0));
        (bytes32[256] memory ls, bytes32[256] memory lo) = LamportKey.sign(pqSeed(0), d);
        vm.expectRevert(RotatingKeyAccount.BadSignature.selector);
        acct.executePQ(RotatingKeyAccount.PQCall(address(target), 0, data, next, bytes32(0)), sig, ls, lo);
    }

    function test_receiveEmits() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(acct).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(acct).balance, 11 ether);
    }
}
