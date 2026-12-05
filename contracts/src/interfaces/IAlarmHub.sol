// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Cryptographic schemes tracked by KANARYA.
/// @dev Order is part of the ABI (enum -> uint8). Append only.
enum Scheme {
    SECP256K1,
    P256,
    BN254,
    BLS12_381,
    RSA2048,
    ML_DSA
}

/// @notice Alarm levels. Ordered: a level can only go up (sticky), never down.
enum Level {
    NONE,
    YELLOW,
    RED
}

interface IAlarmHub {
    event AlarmRaised(Scheme indexed scheme, Level level, address indexed source, bytes32 evidence);
    event SourceSet(address indexed source, bool allowed, bool allowedRed);
    event DemoReset(Scheme indexed scheme);

    function level(Scheme s) external view returns (Level);
    /// @notice Block at which the scheme's current level was reached (0 if NONE).
    function raisedAt(Scheme s) external view returns (uint64);
    function raise(Scheme s, Level l, bytes32 evidence) external;
}
