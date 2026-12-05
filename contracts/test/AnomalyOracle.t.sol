// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {AnomalyOracle} from "../src/AnomalyOracle.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {Hashes} from "@openzeppelin/contracts/utils/cryptography/Hashes.sol";

contract AnomalyOracleTest is Test {
    AlarmHub hub;
    AnomalyOracle oracle;
    address owner = address(0xA11CE);
    address publisher = address(0x9B);
    address challenger = address(0xC4);
    address[4] dormant;
    uint256 constant REF = 10 ether;
    bytes32[4] leaves;

    function setUp() public {
        hub = new AlarmHub(owner, true);
        // bond 1 MON, 10-block challenge window, 100 active blocks, 3 drained addresses, >= 90% drop
        oracle = new AnomalyOracle(hub, Scheme.SECP256K1, 1 ether, 10, 100, 3, 9000);
        vm.prank(owner);
        hub.setSource(address(oracle), false); // YELLOW only
        // sorted addresses
        dormant = [address(0x1001001), address(0x2002002), address(0x3003003), address(0x4004004)];
        for (uint256 i; i < 4; i++) {
            vm.deal(dormant[i], REF);
            leaves[i] = oracle.leafOf(dormant[i], REF);
        }
        vm.deal(publisher, 5 ether);
    }

    function _root() internal view returns (bytes32) {
        return Hashes.commutativeKeccak256(
            Hashes.commutativeKeccak256(leaves[0], leaves[1]), Hashes.commutativeKeccak256(leaves[2], leaves[3])
        );
    }

    function _proof(uint256 i) internal view returns (bytes32[] memory p) {
        p = new bytes32[](2);
        p[0] = leaves[i ^ 1];
        p[1] = i < 2
            ? Hashes.commutativeKeccak256(leaves[2], leaves[3])
            : Hashes.commutativeKeccak256(leaves[0], leaves[1]);
    }

    function _publish() internal returns (uint256 id) {
        vm.prank(publisher);
        id = oracle.publish{value: 1 ether}(_root(), 4);
    }

    function _drain(uint256 i) internal {
        vm.prank(dormant[i]);
        payable(address(0xBAD)).transfer(REF - 0.1 ether);
    }

    function _alarmArgs(uint256 n)
        internal
        view
        returns (address[] memory a, uint256[] memory r, bytes32[][] memory p)
    {
        a = new address[](n);
        r = new uint256[](n);
        p = new bytes32[][](n);
        for (uint256 i; i < n; i++) {
            a[i] = dormant[i];
            r[i] = REF;
            p[i] = _proof(i);
        }
    }

    function test_bondRequired() public {
        vm.prank(publisher);
        vm.expectRevert(AnomalyOracle.BondTooSmall.selector);
        oracle.publish{value: 0.5 ether}(_root(), 4);
    }

    function test_massDrainRaisesYellowOnly() public {
        uint256 id = _publish();
        vm.roll(block.number + 11);
        _drain(0);
        _drain(1);
        _drain(2);
        (address[] memory a, uint256[] memory r, bytes32[][] memory p) = _alarmArgs(3);
        oracle.alarm(id, a, r, p);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.YELLOW));
    }

    function test_belowThresholdFails() public {
        uint256 id = _publish();
        vm.roll(block.number + 11);
        _drain(0);
        _drain(1);
        (address[] memory a, uint256[] memory r, bytes32[][] memory p) = _alarmArgs(3);
        vm.expectRevert(abi.encodeWithSelector(AnomalyOracle.NotEnough.selector, 2, 3));
        oracle.alarm(id, a, r, p);
    }

    function test_duplicateAddressesRejected() public {
        uint256 id = _publish();
        vm.roll(block.number + 11);
        _drain(0);
        (address[] memory a, uint256[] memory r, bytes32[][] memory p) = _alarmArgs(3);
        a[1] = a[0];
        a[2] = a[0];
        p[1] = p[0];
        p[2] = p[0];
        vm.expectRevert(AnomalyOracle.NotDistinct.selector);
        oracle.alarm(id, a, r, p);
    }

    function test_cannotAlarmDuringChallengeWindow() public {
        uint256 id = _publish();
        _drain(0);
        _drain(1);
        _drain(2);
        (address[] memory a, uint256[] memory r, bytes32[][] memory p) = _alarmArgs(3);
        vm.expectRevert(AnomalyOracle.NotActive.selector);
        oracle.alarm(id, a, r, p);
    }

    function test_challengeWrongListSlashesBond() public {
        uint256 id = _publish();
        // address 3 already moved during the window -> list is wrong / not dormant
        _drain(3);
        vm.prank(challenger);
        oracle.challenge(id, dormant[3], REF, _proof(3));
        assertEq(challenger.balance, 1 ether);
        // invalid list can't alarm
        vm.roll(block.number + 11);
        _drain(0);
        _drain(1);
        _drain(2);
        (address[] memory a, uint256[] memory r, bytes32[][] memory p) = _alarmArgs(3);
        vm.expectRevert(AnomalyOracle.ListInvalid.selector);
        oracle.alarm(id, a, r, p);
    }

    function test_challengeHonestListFails() public {
        uint256 id = _publish();
        bytes32[] memory p = _proof(0);
        vm.prank(challenger);
        vm.expectRevert(AnomalyOracle.NotAnomalous.selector);
        oracle.challenge(id, dormant[0], REF, p);
    }

    function test_oracleCannotRaiseRed() public {
        // even if the oracle tried, the hub would refuse RED for a non-RED source
        vm.prank(address(oracle));
        vm.expectRevert(abi.encodeWithSelector(AlarmHub.RedNotAllowed.selector, address(oracle)));
        hub.raise(Scheme.SECP256K1, Level.RED, 0);
    }

    function test_bondReturnedAfterExpiry() public {
        uint256 id = _publish();
        vm.expectRevert(AnomalyOracle.TooEarly.selector);
        oracle.reclaimBond(id);
        vm.roll(block.number + 111);
        oracle.reclaimBond(id);
        assertEq(publisher.balance, 5 ether);
        vm.expectRevert(AnomalyOracle.Done.selector);
        oracle.reclaimBond(id);
    }
}
