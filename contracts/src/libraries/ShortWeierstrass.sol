// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ModExp} from "./ModExp.sol";

/// @notice Affine point addition on a short Weierstrass curve y^2 = x^3 + a*x + b over F_p (p prime, odd).
/// Used to aggregate graduated-canary key shares on curves without an addition precompile (secp256k1, P-256).
///
/// Inputs MUST be valid affine points (coordinates < p, on the curve); callers validate before adding.
/// The point at infinity has no affine encoding, so a sum that would be infinity reverts.
/// Field inversion uses Fermat's little theorem through the modexp precompile (0x05): a^(p-2) mod p.
library ShortWeierstrass {
    error PointAtInfinity();

    function inv(uint256 v, uint256 p) internal view returns (uint256) {
        if (v % p == 0) revert PointAtInfinity();
        return ModExp.modexp(v, p - 2, p);
    }

    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2, uint256 a, uint256 p)
        internal
        view
        returns (uint256 x3, uint256 y3)
    {
        uint256 lambda;
        if (x1 == x2) {
            // Q == -P (or a 2-torsion point doubled) -> infinity
            if (y1 != y2 || y1 == 0) revert PointAtInfinity();
            // doubling: lambda = (3*x1^2 + a) / (2*y1)
            uint256 num = addmod(mulmod(3, mulmod(x1, x1, p), p), a, p);
            lambda = mulmod(num, inv(mulmod(2, y1, p), p), p);
        } else {
            // lambda = (y2 - y1) / (x2 - x1)
            lambda = mulmod(addmod(y2, p - y1, p), inv(addmod(x2, p - x1, p), p), p);
        }
        x3 = addmod(mulmod(lambda, lambda, p), p - addmod(x1, x2, p), p);
        y3 = addmod(mulmod(lambda, addmod(x1, p - x3, p), p), p - y1, p);
    }
}
