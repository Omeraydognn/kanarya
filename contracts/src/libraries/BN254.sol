// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice BN254 (alt_bn128) G1 helpers over the EIP-196 precompiles: ecAdd (0x06) and ecMul (0x07).
/// Monad prices them at 300 and 30,000 gas (docs.monad.xyz/developer-essentials/precompiles).
library BN254 {
    /// Field modulus p and group order n (EIP-196/197).
    uint256 internal constant P = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 internal constant N = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct G1 {
        uint256 x;
        uint256 y;
    }

    error PrecompileFailed();

    function generator() internal pure returns (G1 memory) {
        return G1(1, 2);
    }

    /// @dev y^2 = x^3 + 3. (0,0) is the point at infinity in the precompile encoding. G1 has cofactor 1.
    function isOnCurve(G1 memory a) internal pure returns (bool) {
        if (a.x >= P || a.y >= P) return false;
        if (a.x == 0 && a.y == 0) return true;
        return mulmod(a.y, a.y, P) == addmod(mulmod(mulmod(a.x, a.x, P), a.x, P), 3, P);
    }

    function add(G1 memory a, G1 memory b) internal view returns (G1 memory r) {
        (bool ok, bytes memory out) = address(0x06).staticcall(abi.encode(a.x, a.y, b.x, b.y));
        if (!ok || out.length != 64) revert PrecompileFailed();
        (r.x, r.y) = abi.decode(out, (uint256, uint256));
    }

    function mul(G1 memory a, uint256 s) internal view returns (G1 memory r) {
        (bool ok, bytes memory out) = address(0x07).staticcall(abi.encode(a.x, a.y, s));
        if (!ok || out.length != 64) revert PrecompileFailed();
        (r.x, r.y) = abi.decode(out, (uint256, uint256));
    }

    function eq(G1 memory a, G1 memory b) internal pure returns (bool) {
        return a.x == b.x && a.y == b.y;
    }
}
