// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Test helper: deterministic Lamport keys. sk[i][b] = keccak256(abi.encode(seed, i, b)).
/// Matches scripts/lib/lamport.mjs.
library LamportKey {
    function sk(bytes32 seed, uint256 i, uint256 b) internal pure returns (bytes32) {
        return keccak256(abi.encode(seed, i, b));
    }

    function pkHash(bytes32 seed) internal pure returns (bytes32) {
        bytes32[512] memory pk;
        for (uint256 i; i < 256; i++) {
            pk[2 * i] = keccak256(abi.encodePacked(sk(seed, i, 0)));
            pk[2 * i + 1] = keccak256(abi.encodePacked(sk(seed, i, 1)));
        }
        return keccak256(abi.encodePacked(pk));
    }

    function sign(bytes32 seed, bytes32 message)
        internal
        pure
        returns (bytes32[256] memory sig, bytes32[256] memory other)
    {
        uint256 m = uint256(message);
        for (uint256 i; i < 256; i++) {
            uint256 bit = (m >> (255 - i)) & 1;
            sig[i] = sk(seed, i, bit);
            other[i] = keccak256(abi.encodePacked(sk(seed, i, 1 - bit)));
        }
    }
}
