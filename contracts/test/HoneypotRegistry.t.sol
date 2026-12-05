// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {HoneypotRegistry} from "../src/HoneypotRegistry.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {Hashes} from "@openzeppelin/contracts/utils/cryptography/Hashes.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract MockToken is ERC20 {
    constructor() ERC20("Mock LST", "mLST") {}

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }
}

contract Dummy {
    function hi() external pure returns (uint256) {
        return 1;
    }
}

contract HoneypotRegistryTest is Test {
    AlarmHub hub;
    HoneypotRegistry reg;
    MockToken token;
    address owner = address(0xA11CE);

    uint256 trapKey = 0x7A9;
    address trap;
    address trap2;
    uint256 trap2Key = 0x7AA;

    bytes32[4] leaves;
    bytes32 saltA = keccak256("salt-a");
    bytes32 saltB = keccak256("salt-b");

    function setUp() public {
        hub = new AlarmHub(owner, true);
        token = new MockToken();
        trap = vm.addr(trapKey);
        trap2 = vm.addr(trap2Key);
        vm.deal(trap, 10 ether);
        token.mint(trap2, 1000e18);

        leaves[0] = _leaf(trap, address(0), 10 ether, saltA);
        leaves[1] = _leaf(trap2, address(token), 1000e18, saltB);
        leaves[2] = keccak256("filler-2");
        leaves[3] = keccak256("filler-3");

        reg = new HoneypotRegistry(hub, owner, _root());
        vm.prank(owner);
        hub.setSource(address(reg), true);
    }

    // OZ-compatible 4-leaf tree (commutative hashing)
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

    function _leaf(address a, address t, uint256 m, bytes32 s) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(a, t, m, s))));
    }

    function test_leafMatchesHelper() public view {
        assertEq(reg.leafOf(trap, address(0), 10 ether, saltA), leaves[0]);
    }

    function test_untouchedTrapDoesNotTrip() public {
        bytes32[] memory p = _proof(0);
        vm.expectRevert(HoneypotRegistry.NotTripped.selector);
        reg.trip(trap, address(0), 10 ether, saltA, p);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.NONE));
    }

    function test_drainedNativeTrapRaisesRed() public {
        // the "attacker" (who somehow has the key) drains the trap
        vm.prank(trap);
        payable(address(0xBAD)).transfer(1 ether);

        vm.expectEmit(true, false, false, true);
        emit HoneypotRegistry.HoneypotTripped(trap, address(0), 9 ether);
        vm.prank(address(0x1234)); // anyone can report
        reg.trip(trap, address(0), 10 ether, saltA, _proof(0));

        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
        assertTrue(reg.tripped(leaves[0]));
        assertEq(reg.trippedCount(), 1);
    }

    function test_drainedTokenTrapRaisesRed() public {
        vm.prank(trap2);
        token.transfer(address(0xBAD), 1);
        reg.trip(trap2, address(token), 1000e18, saltB, _proof(1));
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
    }

    function test_tokenTrapIgnoresNativeBalance() public {
        // trap2 has zero native balance, but it is a token trap: must not trip
        bytes32[] memory p = _proof(1);
        vm.expectRevert(HoneypotRegistry.NotTripped.selector);
        reg.trip(trap2, address(token), 1000e18, saltB, p);
    }

    function test_codeAtTrapTrips_7702() public {
        // Simulate an EIP-7702 delegation: the trap EOA now has code.
        Dummy d = new Dummy();
        vm.signAndAttachDelegation(address(d), trapKey);
        assertGt(trap.code.length, 0);
        reg.trip(trap, address(0), 10 ether, saltA, _proof(0));
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
    }

    function test_wrongSaltFails() public {
        vm.prank(trap);
        payable(address(0xBAD)).transfer(1 ether);
        bytes32[] memory p = _proof(0);
        vm.expectRevert(HoneypotRegistry.InvalidProof.selector);
        reg.trip(trap, address(0), 10 ether, keccak256("guess"), p);
    }

    function test_wrongMinBalanceFails() public {
        // an attacker cannot lie about minBalance to fake a trip on an untouched trap
        bytes32[] memory p = _proof(0);
        vm.expectRevert(HoneypotRegistry.InvalidProof.selector);
        reg.trip(trap, address(0), 100 ether, saltA, p);
    }

    function test_nonTrapAddressFails() public {
        address victim = address(0xF00D);
        bytes32[] memory p = _proof(0);
        vm.expectRevert(HoneypotRegistry.InvalidProof.selector);
        reg.trip(victim, address(0), 10 ether, saltA, p);
    }

    function test_doubleTripReverts() public {
        vm.prank(trap);
        payable(address(0xBAD)).transfer(1 ether);
        reg.trip(trap, address(0), 10 ether, saltA, _proof(0));
        bytes32[] memory p = _proof(0);
        vm.expectRevert(HoneypotRegistry.AlreadyTripped.selector);
        reg.trip(trap, address(0), 10 ether, saltA, p);
    }

    function test_depositToTrapDoesNotTrip() public {
        vm.deal(address(this), 5 ether);
        payable(trap).transfer(5 ether);
        bytes32[] memory p = _proof(0);
        vm.expectRevert(HoneypotRegistry.NotTripped.selector);
        reg.trip(trap, address(0), 10 ether, saltA, p);
    }

    function test_setRootOnlyOwner() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0xBEEF)));
        reg.setRoot(bytes32(uint256(1)));
        vm.prank(owner);
        reg.setRoot(bytes32(uint256(1)));
        assertEq(reg.root(), bytes32(uint256(1)));
    }

    function test_registryMustBeHubSource() public {
        HoneypotRegistry rogue = new HoneypotRegistry(hub, owner, _root());
        vm.prank(trap);
        payable(address(0xBAD)).transfer(1 ether);
        bytes32[] memory p = _proof(0);
        vm.expectRevert(abi.encodeWithSelector(AlarmHub.NotSource.selector, address(rogue)));
        rogue.trip(trap, address(0), 10 ether, saltA, p);
    }

    /// Fixture produced by scripts/ceremony (JS, OZ merkle). Ensures off-chain tree == on-chain verification.
    function test_jsMerkleFixture() public {
        string memory path = "test/fixtures/honeypot_tree.json";
        if (!vm.exists(path)) {
            emit log("fixture missing; skipping");
            return;
        }
        string memory json = vm.readFile(path);
        bytes32 r = vm.parseJsonBytes32(json, ".root");
        address a = vm.parseJsonAddress(json, ".entry.addr");
        address t = vm.parseJsonAddress(json, ".entry.token");
        uint256 m = vm.parseJsonUint(json, ".entry.minBalance");
        bytes32 s = vm.parseJsonBytes32(json, ".entry.salt");
        bytes32[] memory p = vm.parseJsonBytes32Array(json, ".entry.proof");
        HoneypotRegistry r2 = new HoneypotRegistry(hub, owner, r);
        vm.prank(owner);
        hub.setSource(address(r2), true);
        // untouched (funded to minBalance): proof valid but not tripped
        vm.deal(a, m);
        vm.expectRevert(HoneypotRegistry.NotTripped.selector);
        r2.trip(a, t, m, s, p);
        // now set balance below min: trips
        vm.deal(a, m - 1);
        r2.trip(a, t, m, s, p);
        assertEq(uint8(hub.level(Scheme.SECP256K1)), uint8(Level.RED));
    }
}
