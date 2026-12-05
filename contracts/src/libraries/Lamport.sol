// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Lamport
/// @notice Keccak-based Lamport one-time signatures (post-quantum: security reduces to hash preimage resistance).
///
/// Key: sk[i][b] for i in 0..255, b in {0,1} (32-byte secrets); pk[i][b] = keccak256(sk[i][b]).
/// Public key commitment: pkHash = keccak256(pk[0][0] || pk[0][1] || pk[1][0] || pk[1][1] || ... || pk[255][1]).
/// Signing a 256-bit message m: reveal sig[i] = sk[i][bit_i(m)], where bit_i(m) = (m >> (255 - i)) & 1 (MSB first).
///
/// Calldata optimisation: instead of the full 512-hash public key (16 KB) + signature (8 KB), the verifier receives
/// the signature (256 words) and only the *unrevealed* half of the public key (256 words) = 16 KB total, and
/// re-derives the revealed half as keccak256(sig[i]). The commitment check then authenticates everything.
///
/// ONE-TIME: a key must never sign two different messages. Callers rotate to a fresh pkHash on every use.
library Lamport {
    /// @return true iff (sig, other) is a valid signature of `message` under the key committed to by `pkHash`.
    function verify(bytes32 message, bytes32[256] calldata sig, bytes32[256] calldata other, bytes32 pkHash)
        internal
        pure
        returns (bool)
    {
        bytes32[512] memory pk;
        uint256 m = uint256(message);
        for (uint256 i; i < 256; i++) {
            uint256 bit = (m >> (255 - i)) & 1;
            bytes32 revealed = keccak256(abi.encodePacked(sig[i]));
            if (bit == 0) {
                pk[2 * i] = revealed;
                pk[2 * i + 1] = other[i];
            } else {
                pk[2 * i] = other[i];
                pk[2 * i + 1] = revealed;
            }
        }
        return keccak256(abi.encodePacked(pk)) == pkHash;
    }
}
