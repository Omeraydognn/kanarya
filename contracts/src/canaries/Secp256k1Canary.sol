// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {CanaryBase} from "./CanaryBase.sol";
import {IAlarmHub, Scheme} from "../interfaces/IAlarmHub.sol";
import {ModExp} from "../libraries/ModExp.sol";
import {ShortWeierstrass} from "../libraries/ShortWeierstrass.sol";

/// @title Secp256k1Canary
/// @notice A canary is a secp256k1 public key P whose Ethereum address is
///         canaryAddr = address(uint160(uint256(keccak256(P.x || P.y)))).
///         Claiming requires an ECDSA signature by P's secret key over a digest bound to
///         (chainid, this contract, id, msg.sender). Copying the signature from the mempool is useless.
///
/// Full-strength canaries are created permissionlessly from a public seed with try-and-increment
/// hash-to-curve:   x_i = uint256(keccak256(abi.encodePacked(seed, uint256(i)))) mod p
///                  i* = first i such that x_i^3 + 7 is a quadratic residue mod p,  y = even sqrt.
/// The contract re-derives x, checks P is on the curve, and checks every i < i* was a non-residue
/// (Euler's criterion via the modexp precompile), so the point is the canonical one for that seed.
/// Nobody knows k with P = kG.
///
/// Graduated canaries (k in [0, 2^bits)) come from a multi-party round (see CanaryBase): every contributor submits
/// P_i = x||y and an ECDSA signature by k_i over shareDigest(round, contributor) as proof of possession; the
/// contract sums the shares with affine secp256k1 addition. Nobody knows k = sum(k_i).
contract Secp256k1Canary is CanaryBase {
    uint256 public constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 public constant B = 7;
    uint256 internal constant HALF_P_MINUS_1 = (P - 1) / 2;
    uint256 public constant MAX_COUNTER = 64; // P(64 consecutive non-residues) ~ 2^-64

    mapping(bytes32 => bool) public seedUsed;

    error NotOnCurve();
    error BadHashToCurve();
    error BadPubKey();
    error BadSignature();
    error SeedUsed();

    constructor(IAlarmHub hub_, address owner_, uint16 yellowThresholdBits_)
        CanaryBase(hub_, Scheme.SECP256K1, owner_, yellowThresholdBits_)
    {}

    // ------------------------------------------------------------------ creation

    /// @notice Permissionless full-strength canary from a public seed (nothing-up-my-sleeve).
    function createFullStrength(bytes32 seed, uint256 counter, uint256 y) external payable returns (uint256 id) {
        if (seedUsed[seed]) revert SeedUsed();
        if (counter >= MAX_COUNTER) revert BadHashToCurve();
        for (uint256 j; j < counter; j++) {
            // every earlier candidate must be a non-residue, so (seed -> point) is canonical
            if (_isResidue(_rhs(hashToX(seed, j)))) revert BadHashToCurve();
        }
        uint256 x = hashToX(seed, counter);
        if (y >= P || y & 1 != 0) revert BadHashToCurve();
        if (mulmod(y, y, P) != _rhs(x)) revert NotOnCurve();
        seedUsed[seed] = true;
        id = _create(256, true, abi.encodePacked(x, y));
    }

    // --------------------------------------------------------------------- claim

    /// @notice Claim with an ECDSA signature by the canary key over claimDigest(id, msg.sender).
    function claim(uint256 id, uint8 v, bytes32 r, bytes32 s) external {
        address expected = canaryAddress(id);
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(claimDigest(id, msg.sender), v, r, s);
        if (err != ECDSA.RecoverError.NoError || rec != expected) revert BadSignature();
        _kill(id, msg.sender);
    }

    // --------------------------------------------------------------------- views

    function claimDigest(uint256 id, address claimer) public view returns (bytes32) {
        return keccak256(abi.encode("KANARYA_CLAIM", block.chainid, address(this), id, claimer));
    }

    function canaryAddress(uint256 id) public view returns (address) {
        return address(uint160(uint256(keccak256(_get(id).pubKey))));
    }

    function hashToX(bytes32 seed, uint256 counter) public pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(seed, counter))) % P;
    }

    function isOnCurve(uint256 x, uint256 y) public pure returns (bool) {
        if (x >= P || y >= P) return false;
        return mulmod(y, y, P) == _rhs(x);
    }

    // ------------------------------------------------------------------ internal

    function _rhs(uint256 x) internal pure returns (uint256) {
        return addmod(mulmod(mulmod(x, x, P), x, P), B, P);
    }

    function _fullBits() internal pure override returns (uint16) {
        return 256;
    }

    /// @dev share = x || y (64 bytes), a curve point (secp256k1 has cofactor 1, so on-curve means in the group).
    function _validShare(bytes calldata share) internal pure override returns (bool) {
        if (share.length != 64) return false;
        (uint256 x, uint256 y) = abi.decode(share, (uint256, uint256));
        return isOnCurve(x, y);
    }

    /// @dev proof = r || s || v (65 bytes): ECDSA signature by the share's key over `digest` (raw, no prefix).
    ///      OZ ECDSA rejects malleable high-s signatures and v not in {27, 28}.
    function _verifyShareProof(bytes32 digest, bytes calldata share, bytes calldata proof)
        internal
        pure
        override
        returns (bool)
    {
        if (proof.length != 65) return false;
        (address rec, ECDSA.RecoverError err,) =
            ECDSA.tryRecover(digest, uint8(proof[64]), bytes32(proof[0:32]), bytes32(proof[32:64]));
        return err == ECDSA.RecoverError.NoError && rec == address(uint160(uint256(keccak256(share))));
    }

    function _addShares(bytes memory a, bytes memory b) internal view override returns (bytes memory) {
        (uint256 x1, uint256 y1) = abi.decode(a, (uint256, uint256));
        (uint256 x2, uint256 y2) = abi.decode(b, (uint256, uint256));
        (uint256 x3, uint256 y3) = ShortWeierstrass.add(x1, y1, x2, y2, 0, P);
        return abi.encodePacked(x3, y3);
    }

    function _isResidue(uint256 a) internal view returns (bool) {
        if (a == 0) return true;
        return ModExp.modexp(a, HALF_P_MINUS_1, P) == 1;
    }
}
