// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {AlarmConsumer} from "./AlarmConsumer.sol";
import {IAlarmHub, Scheme, Level} from "./interfaces/IAlarmHub.sol";
import {Lamport} from "./libraries/Lamport.sol";

/// @title GuardedVault
/// @notice Example subscriber protocol. Holds MON and ERC20 deposits and protects them with the AlarmHub:
///
///  1. Per-block withdrawal limit per token: perBlockLimit[token] * limitFactor(SECP256K1).
///     NONE = 1x, YELLOW = 1/4x, RED = 0. Even an attacker holding stolen keys can only take one block's
///     worth before the alarm (raised in the same or next block) freezes everything.
///  2. RED: normal (ECDSA-authenticated) withdrawals revert. The only exit is `withdrawPQ`, authenticated by a
///     Lamport one-time signature against a post-quantum key the user registered *before* the alarm.
///
/// PQ-key registration is aged: a key registered at block b can be used in RED only if
/// b + PQ_KEY_MIN_AGE <= block at which RED was raised. A silent attacker who already controls a user's ECDSA
/// key cannot register a fresh PQ key "just in time" and then exit through the PQ door after the freeze.
contract GuardedVault is AlarmConsumer, Ownable2Step, ReentrancyGuard {
    using SafeERC20 for IERC20;

    address public constant NATIVE = address(0);
    Scheme public constant SCHEME = Scheme.SECP256K1;
    uint256 public immutable PQ_KEY_MIN_AGE; // blocks

    struct PQKey {
        bytes32 pkHash;
        uint64 registeredAt;
        uint64 nonce;
    }

    mapping(address user => mapping(address token => uint256)) public balanceOf;
    mapping(address token => uint256) public perBlockLimit;
    mapping(address token => mapping(uint256 blockNumber => uint256)) public withdrawnInBlock;
    mapping(address token => mapping(uint256 blockNumber => uint256)) public pqWithdrawnInBlock;
    mapping(address user => PQKey) public pqKeys;
    mapping(address token => uint256) public totalDeposits;
    bool public frozenObserved;

    event Deposited(address indexed user, address indexed token, uint256 amount);
    event Withdrawn(address indexed user, address indexed token, uint256 amount, address to);
    event WithdrawnPQ(address indexed user, address indexed token, uint256 amount, address to, bytes32 nextPkHash);
    event LimitApplied(address indexed token, uint256 indexed blockNumber, uint256 usedInBlock, uint256 limit);
    event Frozen(Scheme scheme);
    event PerBlockLimitSet(address indexed token, uint256 limit);
    event PQKeyRegistered(address indexed user, bytes32 pkHash);

    error InsufficientBalance();
    error BlockLimitExceeded(uint256 requested, uint256 remaining);
    error ZeroAmount();
    error NativeTransferFailed();
    error NoPQKey();
    error PQKeyAlreadySet();
    error PQKeyTooYoung();
    error BadPQSignature();
    error NotRed();
    error UseDepositNative();

    constructor(IAlarmHub hub_, address owner_, uint256 nativePerBlockLimit, uint256 pqKeyMinAge)
        AlarmConsumer(hub_)
        Ownable(owner_)
    {
        perBlockLimit[NATIVE] = nativePerBlockLimit;
        PQ_KEY_MIN_AGE = pqKeyMinAge;
        emit PerBlockLimitSet(NATIVE, nativePerBlockLimit);
    }

    // ------------------------------------------------------------------ admin

    function setPerBlockLimit(address token, uint256 limit) external onlyOwner {
        perBlockLimit[token] = limit;
        emit PerBlockLimitSet(token, limit);
    }

    // --------------------------------------------------------------- deposits

    function depositNative() external payable {
        if (msg.value == 0) revert ZeroAmount();
        balanceOf[msg.sender][NATIVE] += msg.value;
        totalDeposits[NATIVE] += msg.value;
        emit Deposited(msg.sender, NATIVE, msg.value);
    }

    function deposit(address token, uint256 amount) external nonReentrant {
        if (token == NATIVE) revert UseDepositNative();
        if (amount == 0) revert ZeroAmount();
        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = IERC20(token).balanceOf(address(this)) - before; // fee-on-transfer safe
        balanceOf[msg.sender][token] += received;
        totalDeposits[token] += received;
        emit Deposited(msg.sender, token, received);
    }

    // ------------------------------------------------------------- withdrawal

    /// @notice Current per-block limit for `token` after applying the alarm factor.
    function effectiveLimit(address token) public view returns (uint256) {
        return perBlockLimit[token] * limitFactor(SCHEME) / LIMIT_DENOMINATOR;
    }

    function remainingThisBlock(address token) external view returns (uint256) {
        uint256 lim = effectiveLimit(token);
        uint256 used = withdrawnInBlock[token][block.number];
        return used >= lim ? 0 : lim - used;
    }

    /// @notice Normal (ECDSA-authenticated) withdrawal. Reverts in RED.
    function withdraw(address token, uint256 amount, address to) external nonReentrant whenNotRed(SCHEME) {
        if (amount == 0) revert ZeroAmount();
        uint256 limit = effectiveLimit(token);
        uint256 used = withdrawnInBlock[token][block.number];
        if (used + amount > limit) revert BlockLimitExceeded(amount, limit > used ? limit - used : 0);

        uint256 bal = balanceOf[msg.sender][token];
        if (bal < amount) revert InsufficientBalance();

        // effects
        balanceOf[msg.sender][token] = bal - amount;
        totalDeposits[token] -= amount;
        withdrawnInBlock[token][block.number] = used + amount;
        emit LimitApplied(token, block.number, used + amount, limit);
        emit Withdrawn(msg.sender, token, amount, to);

        // interaction
        _send(token, to, amount);
    }

    /// @notice Anyone can poke the vault to record and broadcast that it is frozen.
    function checkAlarm() external returns (bool frozen) {
        frozen = hub.level(SCHEME) == Level.RED;
        if (frozen && !frozenObserved) {
            frozenObserved = true;
            emit Frozen(SCHEME);
        }
    }

    function isFrozen() external view returns (bool) {
        return hub.level(SCHEME) == Level.RED;
    }

    // ---------------------------------------------------------- PQ emergency

    /// @notice Register the caller's Lamport public-key commitment, once. Not possible during RED.
    /// @dev ECDSA can only ever set the FIRST key. Replacing it requires a signature from the current PQ key
    ///      (rotatePQKey), so an attacker who silently cracks the user's ECDSA key cannot swap in his own PQ key
    ///      ahead of the alarm and use the RED-mode exit himself.
    function registerPQKey(bytes32 pkHash) external whenNotRed(SCHEME) {
        PQKey storage k = pqKeys[msg.sender];
        if (k.pkHash != bytes32(0)) revert PQKeyAlreadySet();
        if (pkHash == bytes32(0)) revert NoPQKey();
        k.pkHash = pkHash;
        k.registeredAt = uint64(block.number);
        emit PQKeyRegistered(msg.sender, pkHash);
    }

    function pqRotateMessage(address user, bytes32 nextPkHash) public view returns (bytes32) {
        return keccak256(
            abi.encode("KANARYA_VAULT_PQ_ROTATE", block.chainid, address(this), user, pqKeys[user].nonce, nextPkHash)
        );
    }

    /// @notice Replace a PQ key, authenticated by the CURRENT PQ key (Lamport one-time signature). Works in any
    ///         alarm state and may be relayed by anyone. The new key inherits the original registration age.
    function rotatePQKey(address user, bytes32 nextPkHash, bytes32[256] calldata sig, bytes32[256] calldata otherHalf)
        external
    {
        PQKey storage k = pqKeys[user];
        if (k.pkHash == bytes32(0) || nextPkHash == bytes32(0)) revert NoPQKey();
        if (!Lamport.verify(pqRotateMessage(user, nextPkHash), sig, otherHalf, k.pkHash)) revert BadPQSignature();
        k.pkHash = nextPkHash;
        k.nonce++;
        emit PQKeyRegistered(user, nextPkHash);
    }

    function pqMessage(address user, address token, uint256 amount, address to, bytes32 nextPkHash)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                "KANARYA_VAULT_PQ",
                block.chainid,
                address(this),
                user,
                pqKeys[user].nonce,
                token,
                amount,
                to,
                nextPkHash
            )
        );
    }

    /// @notice RED-mode exit, authenticated with a Lamport one-time signature. Anyone may relay it
    ///         (the user's ECDSA key is presumed compromised). Rotates the PQ key to `nextPkHash`.
    function withdrawPQ(
        address user,
        address token,
        uint256 amount,
        address to,
        bytes32 nextPkHash,
        bytes32[256] calldata sig,
        bytes32[256] calldata otherHalf
    ) external nonReentrant {
        if (hub.level(SCHEME) != Level.RED) revert NotRed();
        if (amount == 0) revert ZeroAmount();
        PQKey storage k = pqKeys[user];
        if (k.pkHash == bytes32(0)) revert NoPQKey();
        if (uint256(k.registeredAt) + PQ_KEY_MIN_AGE > hub.raisedAt(SCHEME)) revert PQKeyTooYoung();
        if (!Lamport.verify(pqMessage(user, token, amount, to, nextPkHash), sig, otherHalf, k.pkHash)) {
            revert BadPQSignature();
        }
        // PQ exits are still rate limited (1x, separate bucket) to bound damage from any undiscovered bug.
        uint256 used = pqWithdrawnInBlock[token][block.number];
        uint256 limit = perBlockLimit[token];
        if (used + amount > limit) revert BlockLimitExceeded(amount, limit > used ? limit - used : 0);

        uint256 bal = balanceOf[user][token];
        if (bal < amount) revert InsufficientBalance();

        // effects: rotate one-time key (inherits the original registration age: it is authenticated by the old key)
        k.pkHash = nextPkHash;
        k.nonce++;
        balanceOf[user][token] = bal - amount;
        totalDeposits[token] -= amount;
        pqWithdrawnInBlock[token][block.number] = used + amount;
        emit WithdrawnPQ(user, token, amount, to, nextPkHash);

        _send(token, to, amount);
    }

    // -------------------------------------------------------------- internal

    function _send(address token, address to, uint256 amount) internal {
        if (token == NATIVE) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert NativeTransferFailed();
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
    }
}
