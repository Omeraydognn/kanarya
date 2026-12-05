// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {CanaryBase} from "./CanaryBase.sol";
import {IAlarmHub, Scheme} from "../interfaces/IAlarmHub.sol";
import {ModExp} from "../libraries/ModExp.sol";

/// @title Rsa2048Canary
/// @notice Canary #0 is the famous RSA-2048 challenge number (RSA Laboratories, 1991; 617 decimal digits, never
///         factored; source: https://en.wikipedia.org/wiki/RSA_numbers#RSA-2048). Nobody knows its factors, so it
///         is full-strength by construction. Revealing ANY non-trivial factor kills it and raises RSA2048 = RED.
///
/// A factor cannot be bound to msg.sender like a signature can, so claims use commit-reveal:
///   1. commit(keccak256(abi.encode(id, p, msg.sender, salt)))
///   2. at least one block later: reveal(id, p, salt)
/// A front-runner who copies `p` from a pending reveal has no matching commitment from an earlier block.
///
/// Verification: 1 < p < N and N mod p == 0, computed with the modexp precompile (0x05) as modexp(N, 1, p).
/// Graduated canaries are the unfactored RSA-1024 and RSA-1536 challenge numbers: a real ladder whose factors are
/// known to nobody. (Multi-party graduated rounds do not apply to RSA: moduli cannot be "added".)
contract Rsa2048Canary is CanaryBase {
    /// @notice RSA Factoring Challenge moduli (RSA Laboratories, 1991), big-endian. Each number was checked to appear
    ///         verbatim both on https://en.wikipedia.org/wiki/RSA_numbers and on RSA Laboratories' archived challenge
    ///         page; test/fixtures/rsa_challenges.json holds the decimal forms and the tests compare against it.
    ///         None of them has been factored (status 2026-12-05). RSA Labs generated them on a machine with no
    ///         network and destroyed the factors, so nobody knows them.
    bytes public constant RSA_2048 = hex"c7970ceedcc3b0754490201a7aa613cd73911081c790f5f1a8726f463550bb5b"
        hex"7ff0db8e1ea1189ec72f93d1650011bd721aeeacc2acde32a04107f0648c2813"
        hex"a31f5b0b7765ff8b44b4b6ffc93384b646eb09c7cf5e8592d40ea33c80039f35"
        hex"b4f14a04b51f7bfd781be4d1673164ba8eb991c2c4d730bbbe35f592bdef524a"
        hex"f7e8daefd26c66fc02c479af89d64d373f442709439de66ceb955f3ea37d5159"
        hex"f6135809f85334b5cb1813addc80cd05609f10ac6a95ad65872c909525bdad32"
        hex"bc729592642920f24c61dc5b3c3b7923e56b16a4d9d373d8721f24a3fc0f1b31"
        hex"31f55615172866bccc30f95054c824e733a5eb6817f7bc16399d48c6361cc7e5";

    bytes public constant RSA_1536 = hex"c43ea6f7ac84155e40f7028dbf6324fc90ee8498f07b176497884f51e244a7a4"
        hex"0e749a8e6929143510a8cfb2f82abb1a730b299032d91623984c49cc1af19303"
        hex"182d7541994dd46f2dc28e7c69ec9682577bcd6b5a6be7f55e67764f8e63c3c4"
        hex"335c1b84ccfd766f29ff042d4102ac23cf0b9aa2b2d395cadca95c4aecc970be"
        hex"ec6292a2fe95ef68593a2894c1393d6919fb1e1cfc7d4912ffb9f758e11cf4e5"
        hex"062b973cea95df1f6175f51167cfad93be8d24ab16719778ed128f67f9659725";

    bytes public constant RSA_1024 = hex"c05748bbfb5acd7e5a77dc03d9ec7d8bb957c1b95d9b206090d83fd1b67433ce"
        hex"83ead7376ccfd612c72901f4ce0a2e07e322d438ea4f34647555d62d04140e10"
        hex"84e999bb4cd5f947a76674009e2318549fd102c5f7596edc332a0ddee3a35518"
        hex"6b9a046f0f96a279c1448a9151549dc663da8a6e89cf8f511baed6450da2c1cb";

    mapping(address => mapping(bytes32 => uint256)) public commitBlock;

    error NoCommitment();
    error RevealTooEarly();
    error NotAFactor();
    error NotSupported();

    event Committed(address indexed who, bytes32 indexed commitment);

    constructor(IAlarmHub hub_, address owner_, uint16 yellowThresholdBits_)
        CanaryBase(hub_, Scheme.RSA2048, owner_, yellowThresholdBits_)
    {
        _create(2048, true, RSA_2048, 0); // id 0: full strength -> RED
        _create(1024, false, RSA_1024, 0); // id 1: graduated progress meter (YELLOW if >= threshold)
        _create(1536, false, RSA_1536, 0); // id 2
    }

    function commitment(uint256 id, bytes calldata p, address claimer, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(id, p, claimer, salt));
    }

    function commit(bytes32 c) external {
        commitBlock[msg.sender][c] = block.number;
        emit Committed(msg.sender, c);
    }

    function reveal(uint256 id, bytes calldata p, bytes32 salt) external {
        bytes32 c = commitment(id, p, msg.sender, salt);
        uint256 cb = commitBlock[msg.sender][c];
        if (cb == 0) revert NoCommitment();
        if (block.number <= cb) revert RevealTooEarly();
        delete commitBlock[msg.sender][c];
        if (!isFactor(_get(id).pubKey, p)) revert NotAFactor();
        _kill(id, msg.sender);
    }

    /// @notice True iff 1 < p < N and p divides N.
    function isFactor(bytes memory n, bytes calldata pRaw) public view returns (bool) {
        bytes memory p = _strip(pRaw);
        n = _strip(n);
        if (p.length == 0) return false;
        if (p.length == 1 && uint8(p[0]) <= 1) return false; // p > 1
        if (p.length > n.length) return false;
        if (p.length == n.length && _cmp(p, n) >= 0) return false; // p < N
        bytes memory r = ModExp.modexpBytes(n, hex"01", p);
        for (uint256 i; i < r.length; i++) {
            if (r[i] != 0) return false;
        }
        return true;
    }

    function modulus(uint256 id) external view returns (bytes memory) {
        return _get(id).pubKey;
    }

    // ------------------------------------------------------------------ helpers

    function _strip(bytes memory b) internal pure returns (bytes memory out) {
        uint256 i;
        while (i < b.length && b[i] == 0) i++;
        out = new bytes(b.length - i);
        for (uint256 j; j < out.length; j++) {
            out[j] = b[i + j];
        }
    }

    /// @dev same-length big-endian compare
    function _cmp(bytes memory a, bytes memory b) internal pure returns (int256) {
        for (uint256 i; i < a.length; i++) {
            if (a[i] != b[i]) return uint8(a[i]) < uint8(b[i]) ? -1 : int256(1);
        }
        return 0;
    }

    // ------------------------------------------- graduated rounds: not applicable

    function _fullBits() internal pure override returns (uint16) {
        return 0; // openGraduatedRound always reverts with BitsOutOfRange
    }

    function _validShare(bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _verifyShareProof(bytes32, bytes calldata, bytes calldata) internal pure override returns (bool) {
        return false;
    }

    function _addShares(bytes memory, bytes memory) internal pure override returns (bytes memory) {
        revert NotSupported();
    }
}
