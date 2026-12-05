// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IAlarmHub, Scheme, Level} from "./interfaces/IAlarmHub.sol";

/// @title AlarmConsumer
/// @notice Helpers for protocols that subscribe to the AlarmHub ("IAlarmConsumer" in the spec).
abstract contract AlarmConsumer {
    /// @notice Denominator for `limitFactor`. NONE = 10_000 (1x), YELLOW = 2_500 (1/4x), RED = 0.
    uint256 public constant LIMIT_DENOMINATOR = 10_000;

    IAlarmHub public immutable hub;

    error AlarmRed(Scheme scheme);

    constructor(IAlarmHub hub_) {
        hub = hub_;
    }

    modifier whenNotRed(Scheme s) {
        if (hub.level(s) == Level.RED) revert AlarmRed(s);
        _;
    }

    /// @notice Multiplier (in units of 1/LIMIT_DENOMINATOR) to apply to rate limits.
    function limitFactor(Scheme s) public view returns (uint256) {
        Level l = hub.level(s);
        if (l == Level.NONE) return LIMIT_DENOMINATOR;
        if (l == Level.YELLOW) return LIMIT_DENOMINATOR / 4;
        return 0;
    }
}
