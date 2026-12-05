// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAlarmHub, Scheme, Level} from "./interfaces/IAlarmHub.sol";

/// @title HoneypotRegistry
/// @notice Secret traps: ordinary-looking EOAs whose keys were generated in a ceremony and then destroyed.
///         Their public keys are exposed on-chain (they signed a few realistic transactions), so they look
///         like any other "exposed" wallet to a silent attacker. The only way to move their funds is to
///         break secp256k1. When their balance drops (or they gain code via an EIP-7702 delegation, which
///         also requires a signature), anyone can prove it here and the alarm goes RED.
///
/// Only a Merkle root of the trap list is published. Leaves are salted, so an attacker cannot test
/// candidate addresses against the root:
///     leaf = keccak256(bytes.concat(keccak256(abi.encode(addr, token, minBalance, salt))))   (OZ double hash)
///
/// `trip` is permissionless: the contract trusts the evidence (balance / code read on-chain), not the caller.
contract HoneypotRegistry is Ownable2Step {
    event HoneypotTripped(address indexed addr, address token, uint256 balanceNow);
    event RootUpdated(bytes32 indexed oldRoot, bytes32 indexed newRoot);

    IAlarmHub public immutable hub;
    Scheme public constant SCHEME = Scheme.SECP256K1;

    /// @notice Merkle root of the trap list. Addresses are never published.
    bytes32 public root;

    /// @notice leaf => tripped (a trap can only trip once)
    mapping(bytes32 => bool) public tripped;
    uint256 public trippedCount;

    error InvalidProof();
    error NotTripped();
    error AlreadyTripped();

    constructor(IAlarmHub hub_, address owner_, bytes32 root_) Ownable(owner_) {
        hub = hub_;
        root = root_;
        emit RootUpdated(bytes32(0), root_);
    }

    /// @notice MVP: owner. Production: timelock + multisig, and the new list must be a superset
    ///         (removing a live trap would let a drained trap be "forgotten").
    function setRoot(bytes32 newRoot) external onlyOwner {
        emit RootUpdated(root, newRoot);
        root = newRoot;
    }

    function leafOf(address addr, address token, uint256 minBalance, bytes32 salt) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(addr, token, minBalance, salt))));
    }

    /// @notice True if the trap's on-chain state shows it was spent from.
    function isTriggered(address addr, address token, uint256 minBalance) public view returns (bool, uint256) {
        uint256 bal = token == address(0) ? addr.balance : IERC20(token).balanceOf(addr);
        // EIP-7702: an EOA only gets code through a delegation authorization, which needs its signature.
        bool triggered = bal < minBalance || addr.code.length > 0;
        return (triggered, bal);
    }

    /// @notice Prove a trap was sprung. Raises SECP256K1 RED on the AlarmHub.
    function trip(address addr, address token, uint256 minBalance, bytes32 salt, bytes32[] calldata proof) external {
        bytes32 leaf = leafOf(addr, token, minBalance, salt);
        if (!MerkleProof.verifyCalldata(proof, root, leaf)) revert InvalidProof();
        if (tripped[leaf]) revert AlreadyTripped();
        (bool triggered, uint256 bal) = isTriggered(addr, token, minBalance);
        if (!triggered) revert NotTripped();

        tripped[leaf] = true;
        trippedCount++;
        emit HoneypotTripped(addr, token, bal);
        hub.raise(SCHEME, Level.RED, keccak256(abi.encode(leaf)));
    }
}
