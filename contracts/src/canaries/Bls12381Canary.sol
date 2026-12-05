// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CanaryBase} from "./CanaryBase.sol";
import {IAlarmHub, Scheme} from "../interfaces/IAlarmHub.sol";
import {ModExp} from "../libraries/ModExp.sol";

/// @title Bls12381Canary
/// @notice BLS12-381 G1 canaries. BLS12-381 secures Monad consensus today (roadmap P1) and many zk systems.
///
/// Full-strength keys are derived ENTIRELY ON-CHAIN with the standard RFC 9380 hash_to_curve, suite
/// BLS12381G1_XMD:SHA-256_SSWU_RO_ and DST = HASH_DST, message = the 32-byte seed. Anyone can recompute the key with
/// any RFC 9380 library (e.g. noble's bls12_381.G1.hashToCurve(seed, {DST})), so "nobody knows k" is verifiable:
///     (u0, u1) = hash_to_field(seed, 2)   expand_message_xmd(SHA-256 precompile 0x02), each 64 bytes mod p (0x05)
///     P = map_fp_to_g1(u0) + map_fp_to_g1(u1)       (EIP-2537 0x10 maps AND clears the cofactor, 0x0b adds)
/// Clearing the cofactor is multiplication by h_eff, a group homomorphism, so clear(Q0) + clear(Q1) equals the
/// RFC's clear(Q0 + Q1). The tests check the RFC 9380 Appendix J.9.1 vectors.
/// Claim = Schnorr proof of knowledge bound to msg.sender:
///     c = keccak256(abi.encode(R, P, msg.sender, chainid, this, id)) mod q
///     accept iff  MSM(G, s) == G1ADD(R, MSM(P, c))             (0x0c, 0x0b)
///
/// EIP-2537 encoding: an Fp element is 64 bytes (16 zero bytes + 48-byte big-endian value); a G1 point is 128 bytes
/// (x || y); the point at infinity is 128 zero bytes. MSM performs the subgroup check on its input points.
contract Bls12381Canary is CanaryBase {
    address internal constant G1ADD = address(0x0b);
    address internal constant G1MSM = address(0x0c);
    address internal constant MAP_FP_TO_G1 = address(0x10);

    /// Base field modulus p (381 bits), 48 bytes big-endian.
    bytes internal constant P_BYTES =
        hex"1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";
    /// Scalar field order q (r).
    uint256 public constant Q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// RFC 9380 domain separation tag for full-strength canary keys.
    bytes public constant HASH_DST = "KANARYA-V01-CS01-with-BLS12381G1_XMD:SHA-256_SSWU_RO_";

    /// G1 generator, EIP-2537 encoding.
    bytes public constant G1_GENERATOR = hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        hex"0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";

    /// Gas caps per precompile call. EIP-2537 precompiles burn ALL forwarded gas on invalid input, and Monad charges
    /// the gas limit, so never forward everything. (EIP-2537: g1add 375, map_fp_to_g1 5500, 1-point MSM 12000.)
    uint256 internal constant GAS_ADD = 10_000;
    uint256 internal constant GAS_MSM = 60_000;
    uint256 internal constant GAS_MAP = 40_000;

    mapping(bytes32 => bool) public seedUsed;

    error PrecompileFailed(address precompile);
    error BadProof();
    error BadPoint();
    error SeedUsed();
    error BadExpand();

    constructor(IAlarmHub hub_, address owner_, uint16 yellowThresholdBits_)
        CanaryBase(hub_, Scheme.BLS12_381, owner_, yellowThresholdBits_)
    {}

    // ----------------------------------------------------------------- creation

    /// @notice Permissionless: anyone can hatch a full-strength canary from any fresh seed.
    function createFullStrength(bytes32 seed) external payable returns (uint256 id) {
        if (seedUsed[seed]) revert SeedUsed();
        seedUsed[seed] = true;
        id = _create(255, true, hashToG1(seed));
    }

    // -------------------------------------------------------------------- claim

    function challenge(uint256 id, bytes memory r, address claimer) public view returns (uint256) {
        return uint256(keccak256(abi.encode(r, _get(id).pubKey, claimer, block.chainid, address(this), id))) % Q;
    }

    function claim(uint256 id, bytes calldata r, uint256 s) external {
        if (r.length != 128 || s == 0 || s >= Q) revert BadProof();
        uint256 c = challenge(id, r, msg.sender);
        bytes memory lhs = mul(G1_GENERATOR, s);
        bytes memory rhs = add(r, mul(_get(id).pubKey, c));
        if (keccak256(lhs) != keccak256(rhs)) revert BadProof();
        _kill(id, msg.sender);
    }

    // ------------------------------------------------------------ curve helpers

    /// @notice RFC 9380 hash_to_curve with this contract's DST.
    function hashToG1(bytes32 seed) public view returns (bytes memory) {
        return hashToCurve(abi.encodePacked(seed), HASH_DST);
    }

    /// @notice RFC 9380 hash_to_curve, suite BLS12381G1_XMD:SHA-256_SSWU_RO_, for any message and DST.
    function hashToCurve(bytes memory message, bytes memory dst) public view returns (bytes memory) {
        bytes memory uniform = expandMessageXmd(message, dst, 128);
        bytes memory q0 = _call(MAP_FP_TO_G1, _toFp(uniform, 0), 128, GAS_MAP);
        bytes memory q1 = _call(MAP_FP_TO_G1, _toFp(uniform, 64), 128, GAS_MAP);
        return add(q0, q1);
    }

    /// @notice RFC 9380 section 5.3.1 expand_message_xmd with SHA-256 (b_in_bytes = 32, s_in_bytes = 64).
    function expandMessageXmd(bytes memory message, bytes memory dst, uint16 lenInBytes)
        public
        pure
        returns (bytes memory out)
    {
        uint256 ell = (uint256(lenInBytes) + 31) / 32;
        if (ell > 255 || dst.length > 255) revert BadExpand();
        bytes memory dstPrime = abi.encodePacked(dst, uint8(dst.length));
        bytes32 b0 = sha256(abi.encodePacked(new bytes(64), message, lenInBytes, uint8(0), dstPrime));
        bytes32 bi = sha256(abi.encodePacked(b0, uint8(1), dstPrime));
        out = new bytes(ell * 32);
        assembly {
            mstore(add(out, 32), bi)
        }
        for (uint256 i = 2; i <= ell; i++) {
            bi = sha256(abi.encodePacked(b0 ^ bi, uint8(i), dstPrime));
            assembly {
                mstore(add(out, mul(i, 32)), bi)
            }
        }
        assembly {
            mstore(out, lenInBytes) // truncate to len_in_bytes
        }
    }

    /// @dev 64 bytes of `uniform` at `offset`, reduced mod p, as a 64-byte EIP-2537 Fp element.
    function _toFp(bytes memory uniform, uint256 offset) internal view returns (bytes memory) {
        bytes memory chunk = new bytes(64);
        for (uint256 i; i < 64; i++) {
            chunk[i] = uniform[offset + i];
        }
        bytes memory u48 = ModExp.modexpBytes(chunk, hex"01", P_BYTES); // 48 bytes, < p
        return abi.encodePacked(bytes16(0), u48);
    }

    function mul(bytes memory point, uint256 scalar) public view returns (bytes memory) {
        return _call(G1MSM, abi.encodePacked(point, scalar), 128, GAS_MSM);
    }

    function add(bytes memory a, bytes memory b) public view returns (bytes memory) {
        if (a.length != 128 || b.length != 128) revert BadExpand();
        return _call(G1ADD, abi.encodePacked(a, b), 128, GAS_ADD);
    }

    function _call(address pc, bytes memory input, uint256 outLen, uint256 gasCap)
        internal
        view
        returns (bytes memory out)
    {
        bool ok;
        (ok, out) = pc.staticcall{gas: gasCap}(input);
        if (!ok || out.length != outLen) revert PrecompileFailed(pc);
    }

    // ---------------------------------------------------------- graduated hooks

    function _fullBits() internal pure override returns (uint16) {
        return 255;
    }

    /// @dev share = 128-byte EIP-2537 G1 point, not infinity. MSM by 1 performs the on-curve and subgroup checks
    ///      (and returns the point itself); an invalid point makes the precompile fail.
    function _validShare(bytes calldata share) internal view override returns (bool) {
        if (share.length != 128 || keccak256(share) == keccak256(new bytes(128))) return false;
        (bool ok, bytes memory out) = G1MSM.staticcall{gas: GAS_MSM}(abi.encodePacked(share, uint256(1)));
        return ok && out.length == 128 && keccak256(out) == keccak256(share);
    }

    /// @dev Schnorr proof of possession. proof = R (128 bytes) || s (32 bytes);
    ///      c = keccak256(abi.encode(R, P, digest)) mod q; accept iff s*G == R + c*P.
    function _verifyShareProof(bytes32 digest, bytes calldata share, bytes calldata proof)
        internal
        view
        override
        returns (bool)
    {
        if (proof.length != 160) return false;
        bytes memory r = proof[0:128];
        uint256 s = uint256(bytes32(proof[128:160]));
        if (s == 0 || s >= Q) return false;
        uint256 c = shareChallenge(r, share, digest);
        // R must be a valid subgroup point: MSM(R, 1) == R (G1ADD alone does not check the subgroup)
        (bool ok, bytes memory rr) = G1MSM.staticcall{gas: GAS_MSM}(abi.encodePacked(r, uint256(1)));
        if (!ok || rr.length != 128 || keccak256(rr) != keccak256(r)) return false;
        return keccak256(mul(G1_GENERATOR, s)) == keccak256(add(r, mul(share, c)));
    }

    function shareChallenge(bytes memory r, bytes memory share, bytes32 digest) public pure returns (uint256) {
        return uint256(keccak256(abi.encode(r, share, digest))) % Q;
    }

    error SumIsInfinity();

    function _addShares(bytes memory a, bytes memory b) internal view override returns (bytes memory out) {
        out = add(a, b);
        if (keccak256(out) == keccak256(new bytes(128))) revert SumIsInfinity();
    }
}
