// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IAlarmHub, Scheme, Level} from "../interfaces/IAlarmHub.sol";

/// @title CanaryBase
/// @notice Shared logic for bounty puzzles ("canaries") whose bounty can only be taken by someone
///         who actually breaks the underlying cryptographic assumption.
///
///  - fullStrength canaries: keys derived by hash-to-curve (nobody knows the secret). Death => RED.
///  - graduated canaries: reduced-difficulty keys (k in [0, 2^bits)). Death is a progress signal:
///    an event + barometer update; YELLOW only if bits >= yellowThresholdBits.
///
/// Graduated keys are created by a MULTI-PARTY ROUND so that nobody knows k:
///   1. The owner opens a round: difficulty `bits`, an allow-list of >= 2 contributors, and the bounty.
///   2. Each contributor picks k_i in [0, 2^bits / n) privately and submits the share P_i = k_i*G together
///      with a proof of possession of k_i (scheme-specific: an ECDSA signature / Schnorr proof over a digest
///      bound to chainid, this contract, the round and the contributor). The proof stops rogue-key attacks
///      (choosing P_n = K - sum(P_j) for a K whose discrete log you know).
///   3. The contract adds the shares on-chain; when the last one arrives, P = sum(P_i) becomes the canary.
///      k = sum(k_i) is known to nobody as long as ONE contributor discarded their k_i.
/// The contract cannot check k_i < 2^bits / n (that would need a range proof). A dishonest contributor can only
/// make the canary HARDER than labelled, never easier, which is why contributors are an allow-list chosen by
/// governance rather than open to anyone.
///
/// Claims are always bound to msg.sender (and chainid + contract address + id), so a solution seen
/// in the mempool cannot be front-run. Bounty payouts follow checks-effects-interactions and are
/// guarded by ReentrancyGuard. If the push payment fails, the bounty is credited for pull withdrawal
/// so the alarm can never be blocked by a reverting claimer.
abstract contract CanaryBase is Ownable2Step, ReentrancyGuard {
    struct Canary {
        Scheme scheme;
        uint16 bits;
        bool fullStrength;
        bool claimed;
        uint256 bounty;
        address claimer;
        uint64 diedAtBlock;
        bytes pubKey;
    }

    event CanaryCreated(uint256 indexed id, Scheme scheme, uint16 bits, uint256 bounty);
    event CanaryDied(uint256 indexed id, Scheme scheme, uint16 bits, address claimer);
    event CanaryFunded(uint256 indexed id, address indexed funder, uint256 amount, uint256 newBounty);
    event BountyCredited(address indexed claimer, uint256 amount);
    event YellowThresholdSet(uint16 bits);
    event GraduatedRoundOpened(uint256 indexed roundId, uint16 bits, address[] contributors, uint256 bounty);
    event ShareContributed(uint256 indexed roundId, address indexed contributor, bytes share);
    event GraduatedRoundFinalized(uint256 indexed roundId, uint256 indexed canaryId, bytes pubKey);
    event GraduatedRoundCancelled(uint256 indexed roundId, uint256 refunded);

    IAlarmHub public immutable hub;
    Scheme public immutable SCHEME;

    /// @notice A graduated canary with at least this many bits raises YELLOW when it dies.
    uint16 public yellowThresholdBits;

    struct Round {
        uint16 bits;
        bool finalized;
        bool cancelled;
        uint32 contributed;
        uint256 bounty;
        uint256 canaryId;
        bytes aggregate; // running sum of the shares received so far
        address[] contributors;
    }

    uint256 public constant MIN_CONTRIBUTORS = 2;
    uint256 public constant MAX_CONTRIBUTORS = 32;

    Canary[] internal _canaries;
    mapping(address => uint256) public pendingBounty;

    Round[] internal _rounds;
    /// @dev roundId => contributor => 0 not allowed, 1 allowed, 2 contributed
    mapping(uint256 => mapping(address => uint8)) internal _role;

    error UnknownCanary(uint256 id);
    error AlreadyClaimed(uint256 id);
    error ZeroValue();
    error NothingToWithdraw();
    error TransferFailed();
    error BitsOutOfRange();
    error BadContributors();
    error UnknownRound(uint256 roundId);
    error RoundClosed(uint256 roundId);
    error NotContributor(address who);
    error BadShare();
    error BadShareProof();

    constructor(IAlarmHub hub_, Scheme scheme_, address owner_, uint16 yellowThresholdBits_) Ownable(owner_) {
        hub = hub_;
        SCHEME = scheme_;
        yellowThresholdBits = yellowThresholdBits_;
    }

    // ------------------------------------------------------------------- funding

    /// @notice Anyone can add to a living canary's bounty.
    function fund(uint256 id) external payable {
        if (msg.value == 0) revert ZeroValue();
        Canary storage c = _get(id);
        if (c.claimed) revert AlreadyClaimed(id);
        c.bounty += msg.value;
        emit CanaryFunded(id, msg.sender, msg.value, c.bounty);
    }

    function withdrawPendingBounty() external nonReentrant {
        uint256 amt = pendingBounty[msg.sender];
        if (amt == 0) revert NothingToWithdraw();
        pendingBounty[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amt}("");
        if (!ok) revert TransferFailed();
    }

    // ------------------------------------------------------- graduated rounds

    /// @notice Open a multi-party round for a graduated canary. msg.value becomes its bounty.
    function openGraduatedRound(uint16 bits, address[] calldata contributors)
        external
        payable
        onlyOwner
        returns (uint256 roundId)
    {
        if (bits == 0 || bits >= _fullBits()) revert BitsOutOfRange();
        uint256 n = contributors.length;
        if (n < MIN_CONTRIBUTORS || n > MAX_CONTRIBUTORS) revert BadContributors();
        roundId = _rounds.length;
        for (uint256 i; i < n; i++) {
            address c = contributors[i];
            if (c == address(0) || _role[roundId][c] != 0) revert BadContributors();
            _role[roundId][c] = 1;
        }
        Round storage r = _rounds.push();
        r.bits = bits;
        r.bounty = msg.value;
        r.contributors = contributors;
        emit GraduatedRoundOpened(roundId, bits, contributors, msg.value);
    }

    /// @notice Submit your public share and the proof that you know its secret. The last share creates the canary.
    function contribute(uint256 roundId, bytes calldata share, bytes calldata proof) external returns (bool finalized) {
        Round storage r = _round(roundId);
        if (r.finalized || r.cancelled) revert RoundClosed(roundId);
        if (_role[roundId][msg.sender] != 1) revert NotContributor(msg.sender);
        if (!_validShare(share)) revert BadShare();
        if (!_verifyShareProof(shareDigest(roundId, msg.sender), share, proof)) revert BadShareProof();

        _role[roundId][msg.sender] = 2;
        r.aggregate = r.contributed == 0 ? share : _addShares(r.aggregate, share);
        r.contributed += 1;
        emit ShareContributed(roundId, msg.sender, share);

        if (r.contributed == r.contributors.length) {
            r.finalized = true;
            uint256 bounty = r.bounty;
            r.bounty = 0;
            r.canaryId = _create(r.bits, false, r.aggregate, bounty);
            emit GraduatedRoundFinalized(roundId, r.canaryId, r.aggregate);
            return true;
        }
    }

    /// @notice Abort an unfinished round (e.g. a contributor disappeared); the bounty returns to the owner.
    function cancelGraduatedRound(uint256 roundId) external onlyOwner nonReentrant {
        Round storage r = _round(roundId);
        if (r.finalized || r.cancelled) revert RoundClosed(roundId);
        r.cancelled = true;
        uint256 amt = r.bounty;
        r.bounty = 0;
        emit GraduatedRoundCancelled(roundId, amt);
        if (amt > 0) {
            (bool ok,) = owner().call{value: amt}("");
            if (!ok) revert TransferFailed();
        }
    }

    /// @notice What each contributor must prove possession over (bound to chain, contract, round and contributor).
    function shareDigest(uint256 roundId, address contributor) public view returns (bytes32) {
        return keccak256(abi.encode("KANARYA_GRADUATED_SHARE", block.chainid, address(this), roundId, contributor));
    }

    function roundCount() external view returns (uint256) {
        return _rounds.length;
    }

    function getRound(uint256 roundId) external view returns (Round memory) {
        return _round(roundId);
    }

    /// @return 0 not a contributor, 1 allowed (pending), 2 contributed
    function contributorStatus(uint256 roundId, address who) external view returns (uint8) {
        return _role[roundId][who];
    }

    function setYellowThresholdBits(uint16 bits) external onlyOwner {
        yellowThresholdBits = bits;
        emit YellowThresholdSet(bits);
    }

    // --------------------------------------------------------------------- views

    function canaryCount() external view returns (uint256) {
        return _canaries.length;
    }

    function getCanary(uint256 id) external view returns (Canary memory) {
        return _get(id);
    }

    /// @notice Sum of bounties of living full-strength canaries: "money nobody could take".
    function totalUnclaimedFullStrengthBounty() external view returns (uint256 total) {
        uint256 n = _canaries.length;
        for (uint256 i; i < n; i++) {
            Canary storage c = _canaries[i];
            if (c.fullStrength && !c.claimed) total += c.bounty;
        }
    }

    // ------------------------------------------------------------------ internal

    function _get(uint256 id) internal view returns (Canary storage) {
        if (id >= _canaries.length) revert UnknownCanary(id);
        return _canaries[id];
    }

    function _round(uint256 roundId) internal view returns (Round storage) {
        if (roundId >= _rounds.length) revert UnknownRound(roundId);
        return _rounds[roundId];
    }

    // ---------------------------------------------------- scheme-specific hooks

    /// @dev Bit size of the scalar field; graduated canaries must have fewer bits.
    function _fullBits() internal pure virtual returns (uint16);

    /// @dev Is `share` a valid public key encoding (on the curve, in the prime-order group, not infinity)?
    function _validShare(bytes calldata share) internal view virtual returns (bool);

    /// @dev Proof of possession of the secret of `share` over `digest`.
    function _verifyShareProof(bytes32 digest, bytes calldata share, bytes calldata proof)
        internal
        view
        virtual
        returns (bool);

    /// @dev Group addition of two valid encodings (reverts if the sum is the point at infinity).
    function _addShares(bytes memory a, bytes memory b) internal view virtual returns (bytes memory);

    function _create(uint16 bits, bool fullStrength, bytes memory pubKey) internal returns (uint256 id) {
        return _create(bits, fullStrength, pubKey, msg.value);
    }

    function _create(uint16 bits, bool fullStrength, bytes memory pubKey, uint256 bounty)
        internal
        returns (uint256 id)
    {
        id = _canaries.length;
        _canaries.push(
            Canary({
                scheme: SCHEME,
                bits: bits,
                fullStrength: fullStrength,
                claimed: false,
                bounty: bounty,
                claimer: address(0),
                diedAtBlock: 0,
                pubKey: pubKey
            })
        );
        emit CanaryCreated(id, SCHEME, bits, bounty);
    }

    /// @dev Must be called only after the break has been verified by the concrete contract.
    function _kill(uint256 id, address claimer) internal nonReentrant {
        Canary storage c = _get(id);
        if (c.claimed) revert AlreadyClaimed(id);

        // effects
        c.claimed = true;
        c.claimer = claimer;
        c.diedAtBlock = uint64(block.number);
        uint256 bounty = c.bounty;
        c.bounty = 0;
        emit CanaryDied(id, SCHEME, c.bits, claimer);

        // alarm (trusted hub, no value transfer)
        bytes32 evidence = keccak256(abi.encode(address(this), id, claimer));
        if (c.fullStrength) {
            hub.raise(SCHEME, Level.RED, evidence);
        } else if (yellowThresholdBits != 0 && c.bits >= yellowThresholdBits) {
            hub.raise(SCHEME, Level.YELLOW, evidence);
        }

        // interaction: push, fall back to pull
        if (bounty > 0) {
            (bool ok,) = claimer.call{value: bounty}("");
            if (!ok) {
                pendingBounty[claimer] += bounty;
                emit BountyCredited(claimer, bounty);
            }
        }
    }
}
