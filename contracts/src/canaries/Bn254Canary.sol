// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CanaryBase} from "./CanaryBase.sol";
import {IAlarmHub, Scheme} from "../interfaces/IAlarmHub.sol";
import {BN254} from "../libraries/BN254.sol";
import {ModExp} from "../libraries/ModExp.sol";

/// @title Bn254Canary
/// @notice Canary = a BN254 G1 point P. Claim = Schnorr proof of knowledge of k with P = k*G, bound to msg.sender:
///     c = uint256(keccak256(abi.encode(R, P, msg.sender, chainid, this, id))) mod n
///     accept iff  s*G == R + c*P     (ecMul 0x07, ecAdd 0x06)
/// A copied proof is useless to anyone else because c depends on msg.sender.
///
/// Full-strength canaries are created permissionlessly by try-and-increment hash-to-curve on y^2 = x^3 + 3
/// (x_i = keccak256(abi.encodePacked(seed, i)) mod p, y even, canonical i checked via Euler's criterion).
/// G1 has cofactor 1, so every curve point is in the prime-order group; nobody knows k.
/// BN254 security matters for pairing-based systems on Monad (zk verifiers, BTX encrypted mempool).
contract Bn254Canary is CanaryBase {
    using BN254 for BN254.G1;

    uint256 public constant MAX_COUNTER = 64;
    mapping(bytes32 => bool) public seedUsed;

    error NotOnCurve();
    error BadHashToCurve();
    error BadProof();
    error SeedUsed();

    constructor(IAlarmHub hub_, address owner_, uint16 yellowThresholdBits_)
        CanaryBase(hub_, Scheme.BN254, owner_, yellowThresholdBits_)
    {}

    function hashToX(bytes32 seed, uint256 counter) public pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(seed, counter))) % BN254.P;
    }

    function createFullStrength(bytes32 seed, uint256 counter, uint256 y) external payable returns (uint256 id) {
        if (seedUsed[seed]) revert SeedUsed();
        if (counter >= MAX_COUNTER) revert BadHashToCurve();
        for (uint256 j; j < counter; j++) {
            uint256 xj = hashToX(seed, j);
            uint256 rhs = addmod(mulmod(mulmod(xj, xj, BN254.P), xj, BN254.P), 3, BN254.P);
            if (ModExp.modexp(rhs, (BN254.P - 1) / 2, BN254.P) == 1) revert BadHashToCurve();
        }
        uint256 x = hashToX(seed, counter);
        if (y >= BN254.P || y & 1 != 0) revert BadHashToCurve();
        if (!BN254.isOnCurve(BN254.G1(x, y))) revert NotOnCurve();
        seedUsed[seed] = true;
        id = _create(254, true, abi.encode(x, y));
    }

    function pubKey(uint256 id) public view returns (BN254.G1 memory p) {
        (p.x, p.y) = abi.decode(_get(id).pubKey, (uint256, uint256));
    }

    function challenge(uint256 id, BN254.G1 memory r, address claimer) public view returns (uint256) {
        BN254.G1 memory p = pubKey(id);
        return uint256(keccak256(abi.encode(r.x, r.y, p.x, p.y, claimer, block.chainid, address(this), id))) % BN254.N;
    }

    function claim(uint256 id, BN254.G1 calldata r, uint256 s) external {
        if (s >= BN254.N) revert BadProof();
        BN254.G1 memory rm = r;
        if (!rm.isOnCurve() || (rm.x == 0 && rm.y == 0)) revert BadProof();
        uint256 c = challenge(id, rm, msg.sender);
        BN254.G1 memory lhs = BN254.generator().mul(s);
        BN254.G1 memory rhs = rm.add(pubKey(id).mul(c));
        if (!lhs.eq(rhs)) revert BadProof();
        _kill(id, msg.sender);
    }

    // ---------------------------------------------------------- graduated hooks

    function _fullBits() internal pure override returns (uint16) {
        return 254;
    }

    /// @dev share = abi.encode(x, y), on the curve and not the point at infinity (G1 has cofactor 1).
    function _validShare(bytes calldata share) internal pure override returns (bool) {
        if (share.length != 64) return false;
        (uint256 x, uint256 y) = abi.decode(share, (uint256, uint256));
        return (x != 0 || y != 0) && BN254.isOnCurve(BN254.G1(x, y));
    }

    /// @dev Schnorr proof of possession. proof = abi.encode(R.x, R.y, s);
    ///      c = keccak256(abi.encode(R.x, R.y, P.x, P.y, digest)) mod n; accept iff s*G == R + c*P.
    function _verifyShareProof(bytes32 digest, bytes calldata share, bytes calldata proof)
        internal
        view
        override
        returns (bool)
    {
        if (proof.length != 96) return false;
        (uint256 rx, uint256 ry, uint256 s) = abi.decode(proof, (uint256, uint256, uint256));
        if (s == 0 || s >= BN254.N || (rx == 0 && ry == 0) || !BN254.isOnCurve(BN254.G1(rx, ry))) return false;
        return _schnorrHolds(BN254.G1(rx, ry), s, share, digest);
    }

    function _schnorrHolds(BN254.G1 memory rp, uint256 s, bytes calldata share, bytes32 digest)
        internal
        view
        returns (bool)
    {
        BN254.G1 memory p;
        (p.x, p.y) = abi.decode(share, (uint256, uint256));
        uint256 c = shareChallenge(rp.x, rp.y, p.x, p.y, digest);
        return BN254.generator().mul(s).eq(rp.add(p.mul(c)));
    }

    function shareChallenge(uint256 rx, uint256 ry, uint256 px, uint256 py, bytes32 digest)
        public
        pure
        returns (uint256)
    {
        return uint256(keccak256(abi.encode(rx, ry, px, py, digest))) % BN254.N;
    }

    error SumIsInfinity();

    function _addShares(bytes memory a, bytes memory b) internal view override returns (bytes memory) {
        (uint256 x1, uint256 y1) = abi.decode(a, (uint256, uint256));
        (uint256 x2, uint256 y2) = abi.decode(b, (uint256, uint256));
        BN254.G1 memory r = BN254.G1(x1, y1).add(BN254.G1(x2, y2));
        if (r.x == 0 && r.y == 0) revert SumIsInfinity();
        return abi.encode(r.x, r.y);
    }
}
