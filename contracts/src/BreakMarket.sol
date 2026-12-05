// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {CanaryBase} from "./canaries/CanaryBase.sol";

/// @title BreakMarket
/// @notice Parimutuel binary market: "will canary #id die at or before block `deadlineBlock`?"
///         The ORACLE IS THE CANARY CONTRACT ITSELF: YES iff canary.claimed && diedAtBlock <= deadlineBlock.
///         No reporter, no committee. Anyone who privately believes a scheme is weak can express that belief at
///         a price without revealing the attack, which turns hidden knowledge into a public signal.
///
/// Front-running protection: whoever is about to claim the canary knows the outcome. A bet placed in the
///         `lockoutBlocks` blocks up to and including the death block is REFUNDED instead of counted (on both
///         sides), so the claimer cannot profitably bet YES right before submitting the claim.
///
/// Settlement: winners get their stake back plus a pro-rata share of the losing pool. If the winning pool is
///         empty, every counted bet is refunded. Rounding dust (< 1 wei per bettor) stays in the contract.
contract BreakMarket is ReentrancyGuard {
    enum Outcome {
        OPEN,
        YES,
        NO
    }

    struct Bet {
        uint128 amount;
        uint64 blockNumber;
        bool yes;
    }

    /// @notice Bounds the resolution loop (one iteration per lockout block).
    uint64 public constant MAX_LOCKOUT = 2_000;

    CanaryBase public immutable canary;
    uint256 public immutable canaryId;
    uint64 public immutable deadlineBlock;
    uint64 public immutable lockoutBlocks;

    Outcome public outcome;
    uint64 public diedAtBlock;
    uint256 public totalYes;
    uint256 public totalNo;
    /// @notice Pools after removing the refunded lockout window (set at resolution).
    uint256 public countedYes;
    uint256 public countedNo;

    mapping(uint256 => uint256) public yesByBlock;
    mapping(uint256 => uint256) public noByBlock;
    mapping(address => Bet[]) internal _bets;
    mapping(address => bool) public settled;

    event BetPlaced(address indexed bettor, bool yes, uint256 amount, uint256 blockNumber);
    event Resolved(Outcome outcome, uint64 diedAtBlock, uint256 countedYes, uint256 countedNo);
    event Settled(address indexed bettor, uint256 payout);

    error ZeroValue();
    error BettingClosed();
    error AlreadyResolved();
    error NotResolvable();
    error NotResolved();
    error AlreadySettled();
    error NothingToSettle();
    error TransferFailed();
    error BadMarket();

    constructor(CanaryBase canary_, uint256 canaryId_, uint64 deadlineBlock_, uint64 lockoutBlocks_) {
        if (deadlineBlock_ <= block.number || lockoutBlocks_ == 0 || lockoutBlocks_ > MAX_LOCKOUT) revert BadMarket();
        if (canary_.getCanary(canaryId_).claimed) revert BadMarket();
        canary = canary_;
        canaryId = canaryId_;
        deadlineBlock = deadlineBlock_;
        lockoutBlocks = lockoutBlocks_;
    }

    // -------------------------------------------------------------------- betting

    function bet(bool yes) external payable {
        if (msg.value == 0 || msg.value > type(uint128).max) revert ZeroValue();
        if (outcome != Outcome.OPEN || block.number > deadlineBlock || canary.getCanary(canaryId).claimed) {
            revert BettingClosed();
        }
        _bets[msg.sender].push(Bet(uint128(msg.value), uint64(block.number), yes));
        if (yes) {
            totalYes += msg.value;
            yesByBlock[block.number] += msg.value;
        } else {
            totalNo += msg.value;
            noByBlock[block.number] += msg.value;
        }
        emit BetPlaced(msg.sender, yes, msg.value, block.number);
    }

    // ----------------------------------------------------------------- resolution

    /// @notice Anyone can resolve: YES as soon as the canary died in time, NO once the deadline has passed alive.
    function resolve() external {
        if (outcome != Outcome.OPEN) revert AlreadyResolved();
        CanaryBase.Canary memory c = canary.getCanary(canaryId);
        if (c.claimed && c.diedAtBlock <= deadlineBlock) {
            outcome = Outcome.YES;
            diedAtBlock = c.diedAtBlock;
            uint256 exYes;
            uint256 exNo;
            uint256 from = _lockoutStart(c.diedAtBlock);
            for (uint256 b = from; b <= c.diedAtBlock; b++) {
                exYes += yesByBlock[b];
                exNo += noByBlock[b];
            }
            countedYes = totalYes - exYes;
            countedNo = totalNo - exNo;
        } else if (block.number > deadlineBlock) {
            // also covers a death AFTER the deadline
            outcome = Outcome.NO;
            countedYes = totalYes;
            countedNo = totalNo;
        } else {
            revert NotResolvable();
        }
        emit Resolved(outcome, diedAtBlock, countedYes, countedNo);
    }

    // ----------------------------------------------------------------- settlement

    function settle() external nonReentrant returns (uint256 payout) {
        payout = payoutOf(msg.sender);
        if (settled[msg.sender]) revert AlreadySettled();
        if (payout == 0) revert NothingToSettle();
        settled[msg.sender] = true;
        emit Settled(msg.sender, payout);
        (bool ok,) = msg.sender.call{value: payout}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice What `who` receives on settlement (0 before resolution or after settling).
    function payoutOf(address who) public view returns (uint256 payout) {
        if (outcome == Outcome.OPEN) revert NotResolved();
        if (settled[who]) return 0;
        bool yesWins = outcome == Outcome.YES;
        uint256 winPool = yesWins ? countedYes : countedNo;
        uint256 losePool = yesWins ? countedNo : countedYes;
        uint256 from = yesWins ? _lockoutStart(diedAtBlock) : type(uint256).max;
        uint256 refund;
        uint256 winStake;
        Bet[] storage bs = _bets[who];
        for (uint256 i; i < bs.length; i++) {
            Bet storage b = bs[i];
            if (b.blockNumber >= from) {
                refund += b.amount; // lockout window: refunded, not counted
            } else if (winPool == 0) {
                refund += b.amount; // nobody won: everyone gets their counted stake back
            } else if (b.yes == yesWins) {
                winStake += b.amount;
            }
        }
        payout = refund;
        if (winStake > 0) payout += winStake + (winStake * losePool) / winPool;
    }

    function betsOf(address who) external view returns (Bet[] memory) {
        return _bets[who];
    }

    function _lockoutStart(uint256 died) internal view returns (uint256) {
        return died >= lockoutBlocks ? died - lockoutBlocks + 1 : 0;
    }
}

/// @notice Permissionless market creation, with an on-chain index for the panel.
contract BreakMarketFactory {
    BreakMarket[] public markets;

    event MarketCreated(address indexed market, address indexed canary, uint256 indexed canaryId, uint64 deadlineBlock);

    function create(CanaryBase canary, uint256 canaryId, uint64 deadlineBlock, uint64 lockoutBlocks)
        external
        returns (BreakMarket m)
    {
        m = new BreakMarket(canary, canaryId, deadlineBlock, lockoutBlocks);
        markets.push(m);
        emit MarketCreated(address(m), address(canary), canaryId, deadlineBlock);
    }

    function marketCount() external view returns (uint256) {
        return markets.length;
    }
}
