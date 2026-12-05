// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {CanaryBase} from "./CanaryBase.sol";
import {IAlarmHub, Scheme} from "../interfaces/IAlarmHub.sol";
import {ModExp} from "../libraries/ModExp.sol";
import {ShortWeierstrass} from "../libraries/ShortWeierstrass.sol";

/// @title P256Canary
/// @notice secp256r1 (P-256) canaries: passkeys / WebAuthn / Secure Enclave keys, the curve behind Monad's
///         P-256 precompile at 0x0100 (EIP-7951; input hash||r||s||x||y, 160 bytes).
///         Claim = P-256 ECDSA signature over a digest bound to (chainid, this, id, msg.sender).
///         Verification uses OpenZeppelin's P256.verify, which calls the precompile and falls back to a Solidity
///         implementation where it is missing (e.g. a local anvil without RIP-7212).
///
/// Full-strength keys: try-and-increment hash-to-curve on y^2 = x^3 - 3x + b (p = 3 mod 4, cofactor 1).
contract P256Canary is CanaryBase {
    uint256 public constant MAX_COUNTER = 64;
    mapping(bytes32 => bool) public seedUsed;

    error NotOnCurve();
    error BadHashToCurve();
    error BadSignature();
    error SeedUsed();

    constructor(IAlarmHub hub_, address owner_, uint16 yellowThresholdBits_)
        CanaryBase(hub_, Scheme.P256, owner_, yellowThresholdBits_)
    {}

    function hashToX(bytes32 seed, uint256 counter) public pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(seed, counter))) % P256.P;
    }

    function _rhs(uint256 x) internal pure returns (uint256) {
        // x^3 + a*x + b with a = p - 3
        return
            addmod(addmod(mulmod(mulmod(x, x, P256.P), x, P256.P), mulmod(P256.A, x, P256.P), P256.P), P256.B, P256.P);
    }

    function createFullStrength(bytes32 seed, uint256 counter, uint256 y) external payable returns (uint256 id) {
        if (seedUsed[seed]) revert SeedUsed();
        if (counter >= MAX_COUNTER) revert BadHashToCurve();
        for (uint256 j; j < counter; j++) {
            if (ModExp.modexp(_rhs(hashToX(seed, j)), (P256.P - 1) / 2, P256.P) == 1) revert BadHashToCurve();
        }
        uint256 x = hashToX(seed, counter);
        if (y >= P256.P || y & 1 != 0) revert BadHashToCurve();
        if (mulmod(y, y, P256.P) != _rhs(x)) revert NotOnCurve();
        seedUsed[seed] = true;
        id = _create(256, true, abi.encode(x, y));
    }

    function claimDigest(uint256 id, address claimer) public view returns (bytes32) {
        return keccak256(abi.encode("KANARYA_CLAIM", block.chainid, address(this), id, claimer));
    }

    function claim(uint256 id, bytes32 r, bytes32 s) external {
        (uint256 x, uint256 y) = abi.decode(_get(id).pubKey, (uint256, uint256));
        if (!P256.verify(claimDigest(id, msg.sender), r, s, bytes32(x), bytes32(y))) revert BadSignature();
        _kill(id, msg.sender);
    }

    // ---------------------------------------------------------- graduated hooks

    function _fullBits() internal pure override returns (uint16) {
        return 256;
    }

    /// @dev share = abi.encode(x, y); P-256 has cofactor 1.
    function _validShare(bytes calldata share) internal pure override returns (bool) {
        if (share.length != 64) return false;
        return P256.isValidPublicKey(bytes32(share[0:32]), bytes32(share[32:64]));
    }

    /// @dev proof = r || s (64 bytes): P-256 ECDSA signature by the share's key over `digest`.
    function _verifyShareProof(bytes32 digest, bytes calldata share, bytes calldata proof)
        internal
        view
        override
        returns (bool)
    {
        if (proof.length != 64) return false;
        return
            P256.verify(
                digest, bytes32(proof[0:32]), bytes32(proof[32:64]), bytes32(share[0:32]), bytes32(share[32:64])
            );
    }

    function _addShares(bytes memory a, bytes memory b) internal view override returns (bytes memory) {
        (uint256 x1, uint256 y1) = abi.decode(a, (uint256, uint256));
        (uint256 x2, uint256 y2) = abi.decode(b, (uint256, uint256));
        (uint256 x3, uint256 y3) = ShortWeierstrass.add(x1, y1, x2, y2, P256.A, P256.P);
        return abi.encode(x3, y3);
    }
}
