// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {ShortWeierstrass} from "../src/libraries/ShortWeierstrass.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

contract SWCaller {
    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2, uint256 a, uint256 p)
        external
        view
        returns (uint256, uint256)
    {
        return ShortWeierstrass.add(x1, y1, x2, y2, a, p);
    }
}

/// Cross-checks the on-chain affine addition against independent implementations (Foundry's secp256k1 and
/// P-256 key derivation): (a*G) + (b*G) must equal (a+b)*G for random scalars, including the doubling case.
contract ShortWeierstrassTest is Test {
    uint256 constant SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    SWCaller sw = new SWCaller();

    function _secp(uint256 k) internal returns (uint256, uint256) {
        Vm.Wallet memory w = vm.createWallet(k);
        return (w.publicKeyX, w.publicKeyY);
    }

    function testFuzz_secp256k1AddMatchesScalarSum(uint256 a, uint256 b) public {
        a = bound(a, 1, SECP_N - 1);
        b = bound(b, 1, SECP_N - 1);
        vm.assume(addmod(a, b, SECP_N) != 0);
        (uint256 ax, uint256 ay) = _secp(a);
        (uint256 bx, uint256 by) = _secp(b);
        (uint256 cx, uint256 cy) = _secp(addmod(a, b, SECP_N));
        (uint256 x, uint256 y) = sw.add(ax, ay, bx, by, 0, SECP_P);
        assertEq(x, cx);
        assertEq(y, cy);
    }

    function testFuzz_secp256k1Doubling(uint256 a) public {
        a = bound(a, 1, SECP_N - 1);
        (uint256 ax, uint256 ay) = _secp(a);
        (uint256 cx, uint256 cy) = _secp(mulmod(2, a, SECP_N));
        (uint256 x, uint256 y) = sw.add(ax, ay, ax, ay, 0, SECP_P);
        assertEq(x, cx);
        assertEq(y, cy);
    }

    function testFuzz_p256AddMatchesScalarSum(uint256 a, uint256 b) public {
        a = bound(a, 1, P256.N - 1);
        b = bound(b, 1, P256.N - 1);
        vm.assume(addmod(a, b, P256.N) != 0);
        (uint256 ax, uint256 ay) = vm.publicKeyP256(a);
        (uint256 bx, uint256 by) = vm.publicKeyP256(b);
        (uint256 cx, uint256 cy) = vm.publicKeyP256(addmod(a, b, P256.N));
        (uint256 x, uint256 y) = sw.add(ax, ay, bx, by, P256.A, P256.P);
        assertEq(x, cx);
        assertEq(y, cy);
    }

    function testFuzz_p256Doubling(uint256 a) public {
        a = bound(a, 1, P256.N - 1);
        (uint256 ax, uint256 ay) = vm.publicKeyP256(a);
        (uint256 cx, uint256 cy) = vm.publicKeyP256(mulmod(2, a, P256.N));
        (uint256 x, uint256 y) = sw.add(ax, ay, ax, ay, P256.A, P256.P);
        assertEq(x, cx);
        assertEq(y, cy);
    }

    function test_inverseSumIsInfinity() public {
        (uint256 ax, uint256 ay) = _secp(12345);
        vm.expectRevert(ShortWeierstrass.PointAtInfinity.selector);
        sw.add(ax, ay, ax, SECP_P - ay, 0, SECP_P);
    }
}
