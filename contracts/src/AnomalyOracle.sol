// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IAlarmHub, Scheme, Level} from "./interfaces/IAlarmHub.sol";

/// @title AnomalyOracle
/// @notice Probabilistic layer (#4): detects mass draining of DORMANT, key-exposed EOAs — the signature of a silent
///         attacker harvesting old wallets. Because this is statistical evidence, it can only raise YELLOW
///         (the hub must register it with allowedRed = false). Griefing is therefore bounded to "slow down".
///
/// Optimistic flow:
///   1. publish(root, ...) with a bond. Leaves: keccak256(bytes.concat(keccak256(abi.encode(addr, refBalance)))),
///      a list of dormant EOAs (nonce > 0 so their public key is exposed) and their balances.
///   2. Challenge window: if ANY listed address currently holds less than its refBalance, anyone can prove it and
///      take the bond (the list was wrong or not dormant) — the list is invalidated.
///   3. After the window the list is live for `activeBlocks`. alarm(...) with Merkle proofs of >= `threshold`
///      distinct listed addresses whose balance (read by the contract itself) fell below refBalance*(1-drop) raises
///      YELLOW. The bond is returned when the list expires.
contract AnomalyOracle is ReentrancyGuard {
    struct List {
        address publisher;
        bytes32 root;
        uint96 bond;
        uint64 challengeEnds; // block
        uint64 activeEnds; // block
        uint32 size;
        bool invalidated;
        bool bondReturned;
        bool fired;
    }

    IAlarmHub public immutable hub;
    Scheme public immutable SCHEME;
    uint256 public immutable MIN_BOND;
    uint64 public immutable CHALLENGE_BLOCKS;
    uint64 public immutable ACTIVE_BLOCKS;
    uint32 public immutable THRESHOLD; // distinct drained addresses needed
    uint16 public immutable DROP_BPS; // e.g. 9000 = balance fell by >= 90%

    List[] public lists;

    event ListPublished(uint256 indexed id, address indexed publisher, bytes32 root, uint32 size, uint64 challengeEnds);
    event ListChallenged(
        uint256 indexed id, address indexed challenger, address addr, uint256 refBalance, uint256 balanceNow
    );
    event AnomalyAlarm(uint256 indexed id, uint256 drained, address indexed reporter);
    event BondReturned(uint256 indexed id);

    error BondTooSmall();
    error NotInChallengeWindow();
    error NotActive();
    error InvalidProof();
    error NotAnomalous();
    error NotEnough(uint256 got, uint256 need);
    error NotDistinct();
    error ListInvalid();
    error TooEarly();
    error Done();

    constructor(
        IAlarmHub hub_,
        Scheme scheme_,
        uint256 minBond,
        uint64 challengeBlocks,
        uint64 activeBlocks,
        uint32 threshold,
        uint16 dropBps
    ) {
        hub = hub_;
        SCHEME = scheme_;
        MIN_BOND = minBond;
        CHALLENGE_BLOCKS = challengeBlocks;
        ACTIVE_BLOCKS = activeBlocks;
        THRESHOLD = threshold;
        DROP_BPS = dropBps;
    }

    function leafOf(address addr, uint256 refBalance) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(addr, refBalance))));
    }

    function listCount() external view returns (uint256) {
        return lists.length;
    }

    function publish(bytes32 root, uint32 size) external payable returns (uint256 id) {
        if (msg.value < MIN_BOND) revert BondTooSmall();
        uint64 ce = uint64(block.number) + CHALLENGE_BLOCKS;
        id = lists.length;
        lists.push(
            List({
                publisher: msg.sender,
                root: root,
                bond: uint96(msg.value),
                challengeEnds: ce,
                activeEnds: ce + ACTIVE_BLOCKS,
                size: size,
                invalidated: false,
                bondReturned: false,
                fired: false
            })
        );
        emit ListPublished(id, msg.sender, root, size, ce);
    }

    /// @notice During the window, prove a listed address is NOT holding its claimed balance -> take the bond.
    function challenge(uint256 id, address addr, uint256 refBalance, bytes32[] calldata proof) external nonReentrant {
        List storage l = lists[id];
        if (l.invalidated) revert ListInvalid();
        if (block.number > l.challengeEnds) revert NotInChallengeWindow();
        if (!MerkleProof.verifyCalldata(proof, l.root, leafOf(addr, refBalance))) revert InvalidProof();
        uint256 bal = addr.balance;
        if (bal >= refBalance && addr.code.length == 0) revert NotAnomalous();
        l.invalidated = true;
        uint256 bond = l.bond;
        l.bond = 0;
        emit ListChallenged(id, msg.sender, addr, refBalance, bal);
        (bool ok,) = msg.sender.call{value: bond}("");
        require(ok, "bond transfer failed");
    }

    /// @notice Prove that >= THRESHOLD distinct listed dormant addresses were drained. Raises YELLOW.
    /// @param addrs must be strictly increasing (distinctness check).
    function alarm(uint256 id, address[] calldata addrs, uint256[] calldata refBalances, bytes32[][] calldata proofs)
        external
    {
        List storage l = lists[id];
        if (l.invalidated) revert ListInvalid();
        if (block.number <= l.challengeEnds || block.number > l.activeEnds) revert NotActive();
        if (addrs.length < THRESHOLD) revert NotEnough(addrs.length, THRESHOLD);
        uint256 drained;
        address prev;
        for (uint256 i; i < addrs.length; i++) {
            if (addrs[i] <= prev) revert NotDistinct();
            prev = addrs[i];
            if (!MerkleProof.verifyCalldata(proofs[i], l.root, leafOf(addrs[i], refBalances[i]))) {
                revert InvalidProof();
            }
            if (addrs[i].balance * 10_000 <= refBalances[i] * (10_000 - DROP_BPS)) drained++;
        }
        if (drained < THRESHOLD) revert NotEnough(drained, THRESHOLD);
        l.fired = true;
        emit AnomalyAlarm(id, drained, msg.sender);
        hub.raise(SCHEME, Level.YELLOW, keccak256(abi.encode(address(this), id, drained)));
    }

    function reclaimBond(uint256 id) external nonReentrant {
        List storage l = lists[id];
        if (l.invalidated || l.bondReturned) revert Done();
        if (block.number <= l.activeEnds) revert TooEarly();
        l.bondReturned = true;
        uint256 bond = l.bond;
        l.bond = 0;
        emit BondReturned(id);
        (bool ok,) = l.publisher.call{value: bond}("");
        require(ok, "bond transfer failed");
    }
}
