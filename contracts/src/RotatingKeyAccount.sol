// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IAlarmHub, Scheme, Level} from "./interfaces/IAlarmHub.sol";
import {Lamport} from "./libraries/Lamport.sol";

/// @title RotatingKeyAccount
/// @notice A smart account that leaves nothing for a silent attacker to steal.
///
/// The account is controlled by `signer`, an address (= keccak(pubkey)), so the public key itself is NOT on-chain
/// until the signer signs. Every `execute` both spends the current key and installs `nextSigner` in the same
/// transaction. The just-revealed public key is therefore already useless when it becomes visible, and there is
/// never a live public key at rest on-chain: the "long-range / at-rest" attack on exposed balances is impossible.
/// Only a "spend-time" attack remains (breaking the key while the tx is in flight: < 1 s on Monad, ~0 once the
/// BTX encrypted mempool ships).
///
/// Keys come from one HD seed (m/44'/60'/0'/0/i); the user never notices the rotation.
///
/// Post-quantum mode: when the AlarmHub reports SECP256K1 = RED, plain ECDSA `execute` is disabled and the
/// account requires `executePQ`, which additionally needs a Lamport one-time signature against the pre-registered
/// `pqKeyHash` (rotated on every use). Anyone can relay (the relayer EOA only holds gas money).
contract RotatingKeyAccount is ReentrancyGuard {
    IAlarmHub public immutable hub;

    address public signer;
    uint256 public nonce;
    bytes32 public pqKeyHash;
    mapping(address => bool) public usedSigner;

    event Executed(uint256 indexed nonce, address indexed target, uint256 value, address indexed nextSigner);
    event ExecutedPQ(
        uint256 indexed nonce, address indexed target, uint256 value, address nextSigner, bytes32 nextPqKeyHash
    );
    event Received(address indexed from, uint256 amount);

    error BadSignature();
    error BadPQSignature();
    error SignerReused(address s);
    error ZeroSigner();
    error PQModeRequired();
    error CallFailed(bytes returnData);

    /// @notice Parameters of a PQ-mode call (struct keeps the external function under the stack limit).
    struct PQCall {
        address target;
        uint256 value;
        bytes data;
        address nextSigner;
        bytes32 nextPqKeyHash;
    }

    constructor(IAlarmHub hub_, address initialSigner, bytes32 initialPqKeyHash) {
        if (initialSigner == address(0)) revert ZeroSigner();
        hub = hub_;
        signer = initialSigner;
        pqKeyHash = initialPqKeyHash;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ----------------------------------------------------------------- digests

    function executeDigest(address target, uint256 value, bytes calldata data, address nextSigner)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), nonce, target, value, keccak256(data), nextSigner));
    }

    /// @dev Distinct domain tag so an ECDSA `execute` signature can never be reused in PQ mode and vice versa.
    function executePQDigest(
        address target,
        uint256 value,
        bytes calldata data,
        address nextSigner,
        bytes32 nextPqKeyHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "KANARYA_RKA_PQ",
                block.chainid,
                address(this),
                nonce,
                target,
                value,
                keccak256(data),
                nextSigner,
                nextPqKeyHash
            )
        );
    }

    // --------------------------------------------------------------- execution

    /// @notice ECDSA path. Disabled when SECP256K1 is RED.
    function execute(address target, uint256 value, bytes calldata data, address nextSigner, bytes calldata sig)
        external
        nonReentrant
        returns (bytes memory)
    {
        if (hub.level(Scheme.SECP256K1) == Level.RED) revert PQModeRequired();
        _checkEcdsa(executeDigest(target, value, data, nextSigner), sig);
        uint256 n = nonce;
        _rotate(nextSigner);
        emit Executed(n, target, value, nextSigner);
        return _call(target, value, data);
    }

    /// @notice Hybrid ECDSA + Lamport path. Mandatory in RED, allowed anytime.
    function executePQ(
        PQCall calldata c,
        bytes calldata sig,
        bytes32[256] calldata lamportSig,
        bytes32[256] calldata lamportOther
    ) external nonReentrant returns (bytes memory) {
        bytes32 d = executePQDigest(c.target, c.value, c.data, c.nextSigner, c.nextPqKeyHash);
        _checkEcdsa(d, sig);
        if (!Lamport.verify(d, lamportSig, lamportOther, pqKeyHash)) revert BadPQSignature();
        emit ExecutedPQ(nonce, c.target, c.value, c.nextSigner, c.nextPqKeyHash);
        pqKeyHash = c.nextPqKeyHash;
        _rotate(c.nextSigner);
        return _call(c.target, c.value, c.data);
    }

    // ---------------------------------------------------------------- internal

    function _checkEcdsa(bytes32 digest, bytes calldata sig) internal view {
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, sig);
        if (err != ECDSA.RecoverError.NoError || rec != signer) revert BadSignature();
    }

    function _rotate(address nextSigner) internal {
        if (nextSigner == address(0)) revert ZeroSigner();
        if (usedSigner[nextSigner] || nextSigner == signer) revert SignerReused(nextSigner);
        usedSigner[signer] = true;
        signer = nextSigner;
        nonce++;
    }

    function _call(address target, uint256 value, bytes calldata data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
    }
}
