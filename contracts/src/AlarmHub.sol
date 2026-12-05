// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {IAlarmHub, Scheme, Level} from "./interfaces/IAlarmHub.sol";

/// @title AlarmHub
/// @notice Central, per-scheme alarm state for KANARYA.
///
/// Rules:
///  - Levels are sticky: they only go up (NONE -> YELLOW -> RED). The only way down is
///    `demoReset`, which exists ONLY when the hub was deployed with `demoMode == true`.
///  - Only whitelisted sources may raise.
///  - A source with `allowedRed == false` (e.g. a probabilistic anomaly oracle) can raise at most
///    YELLOW. Only sources that present cryptographic evidence (canaries, honeypots) get RED rights.
///    This bounds griefing: a false probabilistic signal can slow protocols down but never stop them.
///
/// MVP governance: `onlyOwner`. Production: timelocked multisig governance.
contract AlarmHub is IAlarmHub, Ownable2Step {
    struct Source {
        bool allowed;
        bool allowedRed;
    }

    struct State {
        Level level;
        uint64 raisedAtBlock; // block of the latest level increase
        address source; // source of the latest level increase
        bytes32 evidence; // evidence of the latest level increase
    }

    /// @notice If true, `demoReset` is available. Immutable: a production hub can never gain it.
    bool public immutable demoMode;

    mapping(address => Source) public sources;
    mapping(Scheme => State) internal _state;

    error NotSource(address caller);
    error RedNotAllowed(address caller);
    error NotDemoMode();
    error InvalidLevel();

    constructor(address initialOwner, bool demoMode_) Ownable(initialOwner) {
        demoMode = demoMode_;
    }

    // --------------------------------------------------------------------- views

    /// @inheritdoc IAlarmHub
    function level(Scheme s) external view returns (Level) {
        return _state[s].level;
    }

    /// @inheritdoc IAlarmHub
    function raisedAt(Scheme s) external view returns (uint64) {
        return _state[s].raisedAtBlock;
    }

    function state(Scheme s) external view returns (State memory) {
        return _state[s];
    }

    /// @notice Convenience: all six levels at once (for dashboards).
    function levels() external view returns (Level[6] memory out) {
        for (uint256 i = 0; i < 6; i++) {
            out[i] = _state[Scheme(i)].level;
        }
    }

    function isRed(Scheme s) external view returns (bool) {
        return _state[s].level == Level.RED;
    }

    // ------------------------------------------------------------------- raising

    /// @inheritdoc IAlarmHub
    /// @dev Raising to a level <= current level is a silent no-op (idempotent), so several
    ///      independent sources can report the same event without reverting.
    function raise(Scheme s, Level l, bytes32 evidence) external {
        Source memory src = sources[msg.sender];
        if (!src.allowed) revert NotSource(msg.sender);
        if (l == Level.NONE) revert InvalidLevel();
        if (l == Level.RED && !src.allowedRed) revert RedNotAllowed(msg.sender);

        State storage st = _state[s];
        if (uint8(l) <= uint8(st.level)) return;

        st.level = l;
        st.raisedAtBlock = uint64(block.number);
        st.source = msg.sender;
        st.evidence = evidence;
        emit AlarmRaised(s, l, msg.sender, evidence);
    }

    // ---------------------------------------------------------------- governance

    /// @notice Whitelist `src`. `allowedRed` grants RED rights (cryptographic-evidence sources only).
    function setSource(address src, bool allowedRed) external onlyOwner {
        sources[src] = Source({allowed: true, allowedRed: allowedRed});
        emit SourceSet(src, true, allowedRed);
    }

    function removeSource(address src) external onlyOwner {
        delete sources[src];
        emit SourceSet(src, false, false);
    }

    /// @notice DEMO ONLY. Resets a scheme to NONE. Reverts unless deployed in demo mode.
    function demoReset(Scheme s) external onlyOwner {
        if (!demoMode) revert NotDemoMode();
        delete _state[s];
        emit DemoReset(s);
    }
}
