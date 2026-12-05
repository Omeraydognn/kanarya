// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AlarmHub} from "../src/AlarmHub.sol";
import {Scheme, Level} from "../src/interfaces/IAlarmHub.sol";
import {Bls12381Canary} from "../src/canaries/Bls12381Canary.sol";
import {CanaryBase} from "../src/canaries/CanaryBase.sol";

contract Bls12381CanaryHarness is Bls12381Canary {
    constructor(AlarmHub h, address o) Bls12381Canary(h, o, 160) {}

    function createFullStrengthUnsafe(bytes calldata pk) external returns (uint256) {
        return _create(255, true, pk);
    }
}

contract Bls12381CanaryTest is Test {
    AlarmHub hub;
    Bls12381CanaryHarness canary;
    address owner = address(0xA11CE);
    address alice = address(0xA1);
    address bob = address(0xB0B);

    function setUp() public {
        hub = new AlarmHub(owner, true);
        canary = new Bls12381CanaryHarness(hub, owner);
        vm.prank(owner);
        hub.setSource(address(canary), true);
    }

    function _pub(uint256 k) internal view returns (bytes memory) {
        return canary.mul(canary.G1_GENERATOR(), k);
    }

    function _prove(uint256 id, uint256 k, uint256 r, address claimer)
        internal
        view
        returns (bytes memory R, uint256 s)
    {
        R = canary.mul(canary.G1_GENERATOR(), r);
        uint256 c = canary.challenge(id, R, claimer);
        s = addmod(r, mulmod(c, k, canary.Q()), canary.Q());
    }

    function _graduated(uint16 bits, uint256 k) internal returns (uint256 id) {
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound(bits, cs);
        uint256 q = canary.Q();
        uint256 k0 = uint256(keccak256(abi.encode("split", k))) % (q - 1) + 1;
        if (k0 == k % q) k0 = k0 % (q - 1) + 1;
        uint256 k1 = (k % q + q - k0) % q;
        _contribute(roundId, cs[0], k0);
        _contribute(roundId, cs[1], k1);
        id = canary.getRound(roundId).canaryId;
    }

    function _shareProof(uint256 roundId, address c, uint256 ki, uint256 nonce)
        internal
        view
        returns (bytes memory share, bytes memory proof)
    {
        share = _pub(ki);
        bytes memory R = canary.mul(canary.G1_GENERATOR(), nonce);
        uint256 ch = canary.shareChallenge(R, share, canary.shareDigest(roundId, c));
        uint256 s = addmod(nonce, mulmod(ch, ki, canary.Q()), canary.Q());
        proof = abi.encodePacked(R, s);
    }

    function _contribute(uint256 roundId, address c, uint256 ki) internal {
        (bytes memory share, bytes memory proof) =
            _shareProof(roundId, c, ki, uint256(keccak256(abi.encode(ki, c))) % canary.Q());
        vm.prank(c);
        canary.contribute(roundId, share, proof);
    }

    function test_generatorAndOrder() public view {
        bytes memory g = canary.G1_GENERATOR();
        assertEq(keccak256(canary.mul(g, 1)), keccak256(g)); // on curve, in subgroup
        assertEq(keccak256(canary.mul(g, canary.Q())), keccak256(new bytes(128))); // q*G = infinity
        assertEq(keccak256(canary.add(g, g)), keccak256(canary.mul(g, 2)));
    }

    /// RFC 9380 Appendix J.9.1 vectors (BLS12381G1_XMD:SHA-256_SSWU_RO_), via the fixture produced by noble.
    function test_rfc9380Vectors() public view {
        string memory json = vm.readFile("test/fixtures/bls_h2c.json");
        bytes memory dst = bytes(vm.parseJsonString(json, ".quuxDst"));
        assertEq(keccak256(canary.hashToCurve("", dst)), keccak256(vm.parseJsonBytes(json, ".quux.empty")));
        assertEq(keccak256(canary.hashToCurve("abc", dst)), keccak256(vm.parseJsonBytes(json, ".quux.abc")));
        assertEq(
            keccak256(canary.hashToCurve("abcdef0123456789", dst)),
            keccak256(vm.parseJsonBytes(json, ".quux.abcdef0123456789"))
        );
        // RFC 9380 J.9.1, msg = "": P.x hard-coded independently of the fixture
        bytes memory p = canary.hashToCurve("", dst);
        bytes memory px = new bytes(48);
        for (uint256 i; i < 48; i++) {
            px[i] = p[16 + i];
        }
        assertEq(
            px, hex"052926add2207b76ca4fa57a8734416c8dc95e24501772c814278700eed6d1e4e8cf62d9c09db0fac349612b759e79a1"
        );
    }

    /// RFC 9380 K.1 expand_message_xmd(SHA-256) test vector: DST "QUUX-V01-CS02-with-expander-SHA256-128",
    /// msg "", len_in_bytes 0x20.
    function test_expandMessageXmdVector() public view {
        bytes memory out = canary.expandMessageXmd("", "QUUX-V01-CS02-with-expander-SHA256-128", 32);
        assertEq(out, hex"68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235");
    }

    function test_kanaryaKeyMatchesNoble() public view {
        string memory json = vm.readFile("test/fixtures/bls_h2c.json");
        bytes32 seed = vm.parseJsonBytes32(json, ".kanarya.seed");
        assertEq(keccak256(canary.hashToG1(seed)), keccak256(vm.parseJsonBytes(json, ".kanarya.point")));
        assertEq(string(canary.HASH_DST()), vm.parseJsonString(json, ".kanaryaDst"));
    }

    function test_onChainHashToG1() public {
        bytes32 seed = keccak256("KANARYA BLS12-381 full-strength canary #0");
        uint256 id = canary.createFullStrength(seed);
        Bls12381Canary.Canary memory c = canary.getCanary(id);
        assertTrue(c.fullStrength);
        assertEq(c.pubKey.length, 128);
        // point is in the prime-order subgroup: q*P = infinity
        assertEq(keccak256(canary.mul(c.pubKey, canary.Q())), keccak256(new bytes(128)));
        // deterministic
        assertEq(keccak256(canary.hashToG1(seed)), keccak256(c.pubKey));
        vm.expectRevert(Bls12381Canary.SeedUsed.selector);
        canary.createFullStrength(seed);
    }

    function test_graduatedClaim() public {
        uint256 k = 0xC0FFEE;
        uint256 id = _graduated(24, k);
        assertEq(keccak256(canary.getCanary(id).pubKey), keccak256(_pub(k))); // P = (k0 + k1) * G
        (bytes memory R, uint256 s) = _prove(id, k, 0x1234, alice);
        vm.prank(alice);
        canary.claim(id, R, s);
        assertTrue(canary.getCanary(id).claimed);
        assertEq(uint8(hub.level(Scheme.BLS12_381)), uint8(Level.NONE));
    }

    function test_fullStrengthDeathRaisesRed() public {
        uint256 k = 4242;
        uint256 id = canary.createFullStrengthUnsafe(_pub(k));
        (bytes memory R, uint256 s) = _prove(id, k, 77, alice);
        vm.prank(alice);
        canary.claim(id, R, s);
        assertEq(uint8(hub.level(Scheme.BLS12_381)), uint8(Level.RED));
    }

    function test_frontRunAndWrongKeyFail() public {
        uint256 k = 0xC0FFEE;
        uint256 id = _graduated(24, k);
        (bytes memory R, uint256 s) = _prove(id, k, 0x1234, alice);
        vm.prank(bob);
        vm.expectRevert(Bls12381Canary.BadProof.selector);
        canary.claim(id, R, s);
        (R, s) = _prove(id, k + 1, 0x1234, alice);
        vm.prank(alice);
        vm.expectRevert(Bls12381Canary.BadProof.selector);
        canary.claim(id, R, s);
    }

    function test_badInputs() public {
        uint256 id = _graduated(24, 5);
        vm.expectRevert(Bls12381Canary.BadProof.selector);
        canary.claim(id, hex"01", 1);
        bytes memory R = _pub(3);
        uint256 q = canary.Q();
        vm.expectRevert(Bls12381Canary.BadProof.selector);
        canary.claim(id, R, q);
    }

    function test_shareValidationAndProofs() public {
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        uint256 roundId = canary.openGraduatedRound(30, cs);
        (bytes memory share, bytes memory proof) = _shareProof(roundId, cs[0], 777, 99);
        // off-curve share
        bytes memory bad = canary.G1_GENERATOR();
        bad[127] = bytes1(uint8(bad[127]) ^ 1);
        vm.startPrank(cs[0]);
        vm.expectRevert(CanaryBase.BadShare.selector);
        canary.contribute(roundId, bad, proof);
        // infinity share
        vm.expectRevert(CanaryBase.BadShare.selector);
        canary.contribute(roundId, new bytes(128), proof);
        vm.stopPrank();
        // proof bound to contributor: cs[1] cannot reuse cs[0]'s proof
        vm.prank(cs[1]);
        vm.expectRevert(CanaryBase.BadShareProof.selector);
        canary.contribute(roundId, share, proof);
        // wrong secret
        (, bytes memory wrong) = _shareProof(roundId, cs[0], 778, 99);
        vm.prank(cs[0]);
        vm.expectRevert(CanaryBase.BadShareProof.selector);
        canary.contribute(roundId, share, wrong);
        vm.prank(cs[0]);
        canary.contribute(roundId, share, proof);
    }

    function test_roundBitsLimit() public {
        address[] memory cs = new address[](2);
        cs[0] = makeAddr("c0");
        cs[1] = makeAddr("c1");
        vm.prank(owner);
        vm.expectRevert(CanaryBase.BitsOutOfRange.selector);
        canary.openGraduatedRound(255, cs);
    }
}
