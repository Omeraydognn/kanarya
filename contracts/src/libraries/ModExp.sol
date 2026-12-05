// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Thin wrapper around the EIP-198 modexp precompile (0x05), which Monad supports.
library ModExp {
    address internal constant MODEXP = address(0x05);

    error ModExpFailed();

    /// @notice base^exp mod modulus for 256-bit operands.
    function modexp(uint256 base, uint256 exp, uint256 modulus) internal view returns (uint256 result) {
        bytes memory input = abi.encodePacked(uint256(32), uint256(32), uint256(32), base, exp, modulus);
        (bool ok, bytes memory out) = MODEXP.staticcall(input);
        if (!ok || out.length != 32) revert ModExpFailed();
        result = abi.decode(out, (uint256));
    }

    /// @notice base^exp mod modulus for arbitrary-length big-endian operands.
    /// @dev Output length equals modulus length (EIP-198).
    function modexpBytes(bytes memory base, bytes memory exp, bytes memory modulus)
        internal
        view
        returns (bytes memory out)
    {
        bytes memory input = abi.encodePacked(base.length, exp.length, modulus.length, base, exp, modulus);
        bool ok;
        (ok, out) = MODEXP.staticcall(input);
        if (!ok || out.length != modulus.length) revert ModExpFailed();
    }
}
