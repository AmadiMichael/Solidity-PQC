// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {XMSSPlusWOTSPlusC} from "src/XMSSPlusWOTSPlusC.sol";
import {WOTSPlusC} from "src/WOTS+C.sol";
import {WOTSPlusCSigs, ReferenceWOTSPlusC} from "test/WOTSPlusC.t.sol";

/// Test-side XMSS signer. Spec (H = 4; see test/vectors/gen_xmss_wotsplusc_vectors.py):
///   sk[L][i] = keccak256(privateSeed || uint256 L || uint256 i);  leaf[L] = compressed WOTS+C public key at leafIndex L
///   node at height h (1..H), index j = keccak256(publicSeed || uint256 h || uint256 j || left || right)
///   authPath[k] = sibling of node (L >> k) at level k
///   bit k of leafIndex picks the side at level k (0 = current node is the left child); leafIndex < 16
library XMSSSigs {
    uint256 internal constant H = 4;
    uint256 internal constant N = 16;

    function leafSecrets(bytes memory privateSeed, uint256 leafIndex) internal pure returns (bytes32[64] memory sk) {
        for (uint256 i; i < 64; i++) {
            sk[i] = keccak256(abi.encodePacked(privateSeed, leafIndex, i));
        }
    }

    function leafKey(bytes memory privateSeed, bytes32 seed, uint256 leafIndex) internal pure returns (bytes32) {
        return WOTSPlusCSigs.toPublicKey(leafSecrets(privateSeed, leafIndex), WOTSPlusCSigs.addr(seed, 0, 0, leafIndex));
    }

    function node(bytes32 seed, uint256 height, uint256 idx, bytes32 left, bytes32 right)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(seed, height, idx, left, right));
    }

    /// Node-hash encodings: CORRECT is the spec; the others are deliberately wrong, for negative tests.
    uint256 internal constant CORRECT = 0;
    uint256 internal constant UNTWEAKED = 1; // keccak256(left || right)
    uint256 internal constant HEIGHT_0_BASED = 2; // parent height counted from 0
    uint256 internal constant CHILD_INDEX = 3; // left child's index instead of the parent's
    uint256 internal constant NO_SEED = 4; // tweak without the public seed

    function nodeVariant(uint256 variant, bytes32 seed, uint256 height, uint256 idx, bytes32 left, bytes32 right)
        internal
        pure
        returns (bytes32)
    {
        if (variant == UNTWEAKED) return keccak256(abi.encodePacked(left, right));
        if (variant == HEIGHT_0_BASED) return node(seed, height - 1, idx, left, right);
        if (variant == CHILD_INDEX) return node(seed, height, 2 * idx, left, right);
        if (variant == NO_SEED) return keccak256(abi.encodePacked(height, idx, left, right));
        return node(seed, height, idx, left, right);
    }

    /// All nodes of tree level `level` (0 = leaves, H = root).
    function nodesAt(bytes32[16] memory leaves, bytes32 seed, uint256 level, uint256 variant)
        internal
        pure
        returns (bytes32[] memory cur)
    {
        cur = new bytes32[](N);
        for (uint256 j; j < N; j++) {
            cur[j] = leaves[j];
        }
        for (uint256 k; k < level; k++) {
            bytes32[] memory next = new bytes32[](cur.length / 2);
            for (uint256 j; j < next.length; j++) {
                next[j] = nodeVariant(variant, seed, k + 1, j, cur[2 * j], cur[2 * j + 1]);
            }
            cur = next;
        }
    }

    function nodesAt(bytes32[16] memory leaves, bytes32 seed, uint256 level) internal pure returns (bytes32[] memory) {
        return nodesAt(leaves, seed, level, CORRECT);
    }

    function root(bytes32[16] memory leaves, bytes32 seed) internal pure returns (bytes32) {
        return nodesAt(leaves, seed, H)[0];
    }

    function authPath(bytes32[16] memory leaves, bytes32 seed, uint256 leafIndex, uint256 variant)
        internal
        pure
        returns (bytes32[4] memory path)
    {
        for (uint256 k; k < H; k++) {
            path[k] = nodesAt(leaves, seed, k, variant)[(leafIndex >> k) ^ 1];
        }
    }

    function authPath(bytes32[16] memory leaves, bytes32 seed, uint256 leafIndex)
        internal
        pure
        returns (bytes32[4] memory)
    {
        return authPath(leaves, seed, leafIndex, CORRECT);
    }

    function merkleOk(bytes32 seed, bytes32 leaf, uint256 leafIndex, bytes32[4] memory path, bytes32 expectedRoot)
        internal
        pure
        returns (bool)
    {
        if (leafIndex >= N) return false;
        bytes32 cur = leaf;
        for (uint256 k; k < H; k++) {
            uint256 parent = leafIndex >> (k + 1);
            cur = (leafIndex >> k) & 1 == 0
                ? node(seed, k + 1, parent, cur, path[k])
                : node(seed, k + 1, parent, path[k], cur);
        }
        return cur == expectedRoot;
    }
}

/// Independent reference verifier for differential fuzzing.
library ReferenceXMSS {
    function verify(XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s, bytes32 messageHash, bytes32[66] memory sig)
        internal
        pure
        returns (bool)
    {
        bool merkle = XMSSSigs.merkleOk(s.publicSeed, s.compressedSigningPublicKey, s.leafIndex, s.authPath, s.root);
        bool wots = ReferenceWOTSPlusC.verify(
            s.publicSeed, s.root, 0, 0, s.leafIndex, s.compressedSigningPublicKey, messageHash, sig
        );
        return merkle && wots;
    }
}

contract XMSSPlusWOTSPlusCTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/xmss_wotsplusc.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 80;
    bytes internal constant PRIVATE_SEED_A = "sol-pqc xmss KAT private seed A";

    bytes32 internal seed;
    bytes32 internal root;
    bytes32 internal rootB;
    bytes32[16] internal leaves;

    bytes32 internal helloHash;
    /// Per-leaf (R, counter) for "hello world": the WOTS+C digest binds root and leafIndex, so each leaf grinds its own.
    bytes32[16] internal helloRs;
    bytes32[16] internal helloCounters;

    function setUp() public {
        string memory json = vm.readFile(VECTORS_PATH);
        seed = keccak256("sol-pqc xmss KAT public seed A");
        bytes32[] memory l = vm.parseJsonBytes32Array(json, ".keys.keyA.leaves");
        require(l.length == 16, "bad leaves");
        for (uint256 i; i < 16; i++) {
            leaves[i] = l[i];
        }
        root = XMSSSigs.root(leaves, seed);
        rootB = vm.parseJsonBytes32(json, ".keys.keyB.root");

        helloHash = keccak256("hello world");
        // Vectors 0..15 are leaf 0..15 signing "hello world".
        for (uint256 L; L < 16; L++) {
            helloRs[L] = vm.parseJsonBytes32(json, _vecKey(L, ".R"));
            helloCounters[L] = bytes32(vm.parseJsonUint(json, _vecKey(L, ".counter")));
        }
    }

    function _info(uint256 leafIndex) internal view returns (XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s) {
        s.root = root;
        s.publicSeed = seed;
        s.compressedSigningPublicKey = leaves[leafIndex];
        s.leafIndex = leafIndex;
        s.authPath = XMSSSigs.authPath(leaves, seed, leafIndex);
    }

    /// Leaf `leafIndex` signing "hello world".
    function _sign(uint256 leafIndex) internal view returns (bytes32[66] memory) {
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, helloRs[leafIndex], root, 0, 0, leafIndex, helloHash);
        return
            WOTSPlusCSigs.signWithCounter(XMSSSigs.leafSecrets(PRIVATE_SEED_A, leafIndex), c, helloCounters[leafIndex]);
    }

    function _verify(XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s, bytes32[66] memory sig)
        internal
        pure
        returns (bool)
    {
        return XMSSPlusWOTSPlusC.verify(s, keccak256("hello world"), sig);
    }

    /*//////////////////////////////////////////////////////////////
                        KNOWN-ANSWER TEST VECTORS
    //////////////////////////////////////////////////////////////*/

    /// Vectors from an independent pure-Python implementation (test/vectors/gen_xmss_wotsplusc_vectors.py).
    function test_knownAnswerVectors() public {
        string memory json = vm.readFile(VECTORS_PATH);

        uint256 count;
        uint256 failures;
        while (vm.keyExistsJson(json, _vecKey(count, ""))) {
            string memory name = vm.parseJsonString(json, _vecKey(count, ".name"));
            bytes32 messageHash = vm.parseJsonBytes32(json, _vecKey(count, ".messageHash"));
            bool expected = vm.parseJsonBool(json, _vecKey(count, ".valid"));

            if (vm.parseJsonBool(json, _vecKey(count, ".hasMessage"))) {
                bytes memory message = vm.parseJsonBytes(json, _vecKey(count, ".message"));
                assertEq(keccak256(message), messageHash, string.concat(name, ": messageHash != keccak256(message)"));
            }

            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _loadInfo(json, count);
            bytes32[66] memory signature = _load66(vm.parseJsonBytes32Array(json, _vecKey(count, ".signature")), name);

            if (XMSSPlusWOTSPlusC.verify(s, messageHash, signature) != expected) {
                failures++;
                emit log_named_string(expected ? "valid vector REJECTED" : "invalid vector ACCEPTED", name);
            }
            count++;
        }

        assertEq(count, EXPECTED_VECTOR_COUNT, "unexpected number of vectors (regenerate or update constant)");
        assertEq(failures, 0, "known-answer vectors failed (see logs)");
    }

    /// The Solidity test signer must produce exactly what the Python reference produces.
    function test_knownAnswerVectors_matchSolidityHelpers() public view {
        string memory json = vm.readFile(VECTORS_PATH);
        assertEq(vm.parseJsonUint(json, ".H"), XMSSSigs.H);

        for (uint256 L; L < 16; L++) {
            assertEq(XMSSSigs.leafKey(PRIVATE_SEED_A, seed, L), leaves[L], string.concat("leaf ", vm.toString(L)));
        }
        assertEq(vm.parseJsonBytes32(json, ".keys.keyA.root"), root, "root mismatch");
        assertEq(vm.parseJsonBytes32(json, ".keys.keyA.publicSeed"), seed, "seed mismatch");

        // The first 16 vectors are leaf 0..15 signing "hello world".
        for (uint256 v; v < 16; v++) {
            string memory name = vm.parseJsonString(json, _vecKey(v, ".name"));
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _loadInfo(json, v);
            assertEq(s.leafIndex, v, name);
            bytes32[4] memory path = XMSSSigs.authPath(leaves, seed, v);
            for (uint256 k; k < 4; k++) {
                assertEq(s.authPath[k], path[k], name);
            }
            bytes32[66] memory expectedSig = _load66(vm.parseJsonBytes32Array(json, _vecKey(v, ".signature")), name);
            bytes32[66] memory sig = _sign(v);
            for (uint256 i; i < 66; i++) {
                assertEq(sig[i], expectedSig[i], name);
            }
        }
    }

    /*//////////////////////////////////////////////////////////////
                           VALID SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_valid_everyLeaf() public view {
        for (uint256 L; L < 16; L++) {
            assertTrue(_verify(_info(L), _sign(L)), string.concat("leaf ", vm.toString(L)));
        }
    }

    /*//////////////////////////////////////////////////////////////
                             MERKLE LAYER
    //////////////////////////////////////////////////////////////*/

    /// For every leaf, only its own index (out of 0..15) is accepted.
    function test_leafIndex_onlyOwnIndexAccepted() public view {
        for (uint256 L; L < 16; L++) {
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
            bytes32[66] memory sig = _sign(L);
            for (uint256 idx; idx < 16; idx++) {
                s.leafIndex = idx;
                assertEq(
                    _verify(s, sig),
                    idx == L,
                    string.concat("leaf ", vm.toString(L), " with leafIndex ", vm.toString(idx))
                );
            }
        }
    }

    /// leafIndex >= 2^H must be rejected even when its low H bits are the right leaf
    /// (otherwise one signature is valid under many indices).
    function test_leafIndexOutOfRange_fails() public view {
        for (uint256 L; L < 16; L++) {
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
            bytes32[66] memory sig = _sign(L);
            uint256[5] memory bad = [L + 16, L + 32, L + 16 * 1000, L | (1 << 255), type(uint256).max - 15 + L];
            for (uint256 j; j < bad.length; j++) {
                s.leafIndex = bad[j];
                assertFalse(
                    _verify(s, sig),
                    string.concat("leaf ", vm.toString(L), " aliased by ", vm.toString(bytes32(bad[j])))
                );
            }
        }
    }

    function test_tamperedAuthPath_everyLeafEveryLevel() public view {
        for (uint256 L; L < 16; L++) {
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
            bytes32[66] memory sig = _sign(L);
            for (uint256 k; k < 4; k++) {
                bytes32 original = s.authPath[k];
                s.authPath[k] = original ^ bytes32(uint256(1));
                assertFalse(_verify(s, sig), string.concat("leaf ", vm.toString(L), " level ", vm.toString(k)));
                s.authPath[k] = original;
            }
        }
    }

    /// Leaves 0, 6 and 15, each against every other leaf's path. (Not all 16 leaves: EVM memory is never freed
    /// within a test, and 240 full verifications run out of gas.)
    function test_authPathOfOtherLeaf_fails() public view {
        bytes32[4][16] memory paths;
        for (uint256 M; M < 16; M++) {
            paths[M] = XMSSSigs.authPath(leaves, seed, M);
        }
        uint256[3] memory signers = [uint256(0), 6, 15];
        for (uint256 j; j < 3; j++) {
            uint256 L = signers[j];
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
            bytes32[66] memory sig = _sign(L);
            for (uint256 M; M < 16; M++) {
                if (M == L) continue;
                s.authPath = paths[M];
                assertFalse(_verify(s, sig), string.concat("leaf ", vm.toString(L), " with path of ", vm.toString(M)));
            }
        }
    }

    function test_authPathLevelsReversed_fails() public view {
        for (uint256 L; L < 16; L++) {
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
            bytes32[4] memory p = s.authPath;
            s.authPath = [p[3], p[2], p[1], p[0]];
            assertFalse(_verify(s, _sign(L)), string.concat("leaf ", vm.toString(L)));
        }
    }

    function test_wrongRoot_fails() public view {
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(6);
        bytes32[66] memory sig = _sign(6);

        bytes32[5] memory roots;
        roots[0] = bytes32(0);
        roots[1] = leaves[6]; // the leaf itself
        roots[2] = XMSSSigs.nodesAt(leaves, seed, 3)[0]; // level-3 node on leaf 6's path
        roots[3] = XMSSSigs.nodesAt(leaves, seed, 2)[1]; // level-2 node on leaf 6's path
        roots[4] = rootB; // another key's root
        for (uint256 j; j < roots.length; j++) {
            s.root = roots[j];
            assertFalse(_verify(s, sig), string.concat("wrong root accepted: ", vm.toString(j)));
        }
    }

    /// Trees over the right leaves with a mis-encoded node hash give self-consistent (root, path) pairs
    /// that must all be rejected: the node tweak is (publicSeed, parent height 1..H, parent index).
    function test_misEncodedTrees_fail() public view {
        string[5] memory names = ["correct", "untweaked", "height 0-based", "child index", "no seed"];
        for (uint256 L; L < 16; L++) {
            bytes32[66] memory sig = _sign(L);
            for (uint256 variant = 1; variant <= 4; variant++) {
                // For leaves 0 and 1 every parent on the path has index 0 (== 2 * 0), so the child-index tree
                // agrees with the correct one along the path: its root really does commit to that leaf.
                if (variant == XMSSSigs.CHILD_INDEX && L < 2) continue;
                XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
                s.root = XMSSSigs.nodesAt(leaves, seed, 4, variant)[0];
                s.authPath = XMSSSigs.authPath(leaves, seed, L, variant);
                assertFalse(_verify(s, sig), string.concat("leaf ", vm.toString(L), ": ", names[variant]));
            }
        }
    }

    /// The tree is tweaked with the public seed: the same leaves under another seed give another tree.
    function test_treeUnderOtherSeed_fails() public view {
        bytes32 otherSeed = keccak256("another seed");
        assertTrue(XMSSSigs.root(leaves, otherSeed) != root);
        for (uint256 L; L < 16; L++) {
            XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
            s.root = XMSSSigs.root(leaves, otherSeed);
            s.authPath = XMSSSigs.authPath(leaves, otherSeed, L);
            assertFalse(_verify(s, _sign(L)), string.concat("leaf ", vm.toString(L)));
        }
    }

    /*//////////////////////////////////////////////////////////////
                      KEY / SIGNATURE MISMATCH
    //////////////////////////////////////////////////////////////*/

    /// A signature by leaf L presented with any other leaf's key, path and index must be rejected.
    function test_signatureUnderOtherLeaf_fails() public view {
        for (uint256 L; L < 16; L++) {
            bytes32[66] memory sig = _sign(L);
            for (uint256 M; M < 16; M++) {
                if (M == L) continue;
                assertFalse(
                    _verify(_info(M), sig), string.concat("leaf ", vm.toString(L), " sig under leaf ", vm.toString(M))
                );
            }
        }
    }

    /// Leaf M's key with leaf L's path and index must be rejected (the Merkle proof binds the key).
    function test_otherLeafKey_withOwnPath_fails() public view {
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(6);
        bytes32[66] memory sig = _sign(6);
        for (uint256 M; M < 16; M++) {
            if (M == 6) continue;
            s.compressedSigningPublicKey = leaves[M];
            assertFalse(_verify(s, sig), string.concat("leaf key ", vm.toString(M)));
        }
    }

    /// WOTS+C binds (root, layer, tree, leafIndex): checked directly on the WOTS+C layer, a leaf's signature
    /// verifies only in its own tree position (layer 0, tree 0, leafIndex L), not at another index, tree or
    /// layer, under another root, or standalone.
    function test_wotsContextBinding_everyLeaf() public view {
        for (uint256 L; L < 16; L++) {
            bytes32[66] memory sig = _sign(L);
            bytes32 k = leaves[L];
            assertTrue(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, root, 0, 0, L, k), helloHash, sig),
                string.concat("leaf ", vm.toString(L))
            );
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, k), helloHash, sig), "standalone"
            );
            assertFalse(WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, rootB, 0, 0, L, k), helloHash, sig), "other root");
            assertFalse(WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, root, 0, 1, L, k), helloHash, sig), "tree 1");
            assertFalse(WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, root, 1, 0, L, k), helloHash, sig), "layer 1");
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, root, 0, 0, L ^ 1, k), helloHash, sig), "leafIndex ^ 1"
            );
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, root, 0, 0, L ^ 8, k), helloHash, sig), "leafIndex ^ 8"
            );
        }
    }

    /*//////////////////////////////////////////////////////////////
                         WOTS+C LAYER
    //////////////////////////////////////////////////////////////*/

    function test_wrongPublicSeed_fails() public view {
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(6);
        s.publicSeed = keccak256("another seed");
        assertFalse(_verify(s, _sign(6)));
    }

    function test_wrongMessage_fails() public view {
        assertFalse(XMSSPlusWOTSPlusC.verify(_info(6), keccak256("other message"), _sign(6)));
    }

    function test_tamperedSignature_everyIndex() public view {
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(11);
        bytes32[66] memory sig = _sign(11);
        for (uint256 i; i < 66; i++) {
            bytes32 original = sig[i];
            sig[i] = original ^ bytes32(uint256(1) << 7);
            assertFalse(_verify(s, sig), string.concat("tampered element accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_allZero_fails() public pure {
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s;
        bytes32[66] memory sig;
        assertFalse(XMSSPlusWOTSPlusC.verify(s, bytes32(0), sig));
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    function testFuzz_valid_anyLeaf(uint256 L) public view {
        L = bound(L, 0, 15);
        assertTrue(_verify(_info(L), _sign(L)));
    }

    function testFuzz_onlyCorrectLeafIndexAccepted(uint256 L, uint256 leafIndex) public view {
        L = bound(L, 0, 15);
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        s.leafIndex = leafIndex;
        assertEq(_verify(s, _sign(L)), leafIndex == L);
    }

    function testFuzz_tamperedAuthPath_fails(uint256 L, uint256 level, bytes32 value) public view {
        L = bound(L, 0, 15);
        level = bound(level, 0, 3);
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        vm.assume(value != s.authPath[level]);
        s.authPath[level] = value;
        assertFalse(_verify(s, _sign(L)));
    }

    function testFuzz_wrongRoot_fails(uint256 L, bytes32 otherRoot) public view {
        L = bound(L, 0, 15);
        vm.assume(otherRoot != root);
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        s.root = otherRoot;
        assertFalse(_verify(s, _sign(L)));
    }

    function testFuzz_tamperedSignature_fails(uint256 L, uint256 index, bytes32 value) public view {
        L = bound(L, 0, 15);
        index = bound(index, 0, 65);
        bytes32[66] memory sig = _sign(L);
        vm.assume(value != sig[index]);
        sig[index] = value;
        assertFalse(_verify(_info(L), sig));
    }

    function testFuzz_matchesReference_arbitraryInputs(
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s,
        bytes32 messageHash,
        bytes32[66] memory sig
    ) public pure {
        assertEq(XMSSPlusWOTSPlusC.verify(s, messageHash, sig), ReferenceXMSS.verify(s, messageHash, sig));
    }

    /// Arbitrary inputs almost never pass the Merkle check; also fuzz with a correct tree and random leafIndex/path mix.
    function testFuzz_matchesReference_realTree(uint256 L, uint256 leafIndex, uint256 pathFrom, uint256 mask)
        public
        view
    {
        L = bound(L, 0, 15);
        pathFrom = bound(pathFrom, 0, 15);
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        s.leafIndex = leafIndex % 64; // mostly in range, sometimes aliased
        s.authPath = XMSSSigs.authPath(leaves, seed, pathFrom);
        bytes32[66] memory sig = _sign(L);
        if (mask & 1 == 1) sig[mask % 66] = ~sig[mask % 66];
        assertEq(_verify(s, sig), ReferenceXMSS.verify(s, helloHash, sig));
    }

    /// Corrupt any subset of {signature elements, auth path levels, leafIndex, root, seed, leaf}: valid iff none.
    function testFuzz_partiallyValid(uint256 L, uint256 mask) public view {
        L = bound(L, 0, 15);
        mask &= (uint256(1) << 74) - 1;
        XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        bytes32[66] memory sig = _sign(L);
        for (uint256 i; i < 66; i++) {
            if ((mask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        for (uint256 k; k < 4; k++) {
            if ((mask >> (66 + k)) & 1 == 1) s.authPath[k] = ~s.authPath[k];
        }
        if ((mask >> 70) & 1 == 1) s.leafIndex ^= 1;
        if ((mask >> 71) & 1 == 1) s.root = ~s.root;
        if ((mask >> 72) & 1 == 1) s.publicSeed = ~s.publicSeed;
        if ((mask >> 73) & 1 == 1) s.compressedSigningPublicKey = ~s.compressedSigningPublicKey;

        bool result = _verify(s, sig);
        assertEq(result, ReferenceXMSS.verify(s, helloHash, sig));
        assertEq(result, mask == 0);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _vecKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", field);
    }

    function _loadInfo(string memory json, uint256 v)
        internal
        pure
        returns (XMSSPlusWOTSPlusC.SigningPublicKeyInfo memory s)
    {
        s.root = vm.parseJsonBytes32(json, _vecKey(v, ".root"));
        s.publicSeed = vm.parseJsonBytes32(json, _vecKey(v, ".publicSeed"));
        s.compressedSigningPublicKey = vm.parseJsonBytes32(json, _vecKey(v, ".compressedSigningPublicKey"));
        s.leafIndex = uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex")));
        bytes32[] memory p = vm.parseJsonBytes32Array(json, _vecKey(v, ".authPath"));
        require(p.length == 4, "bad auth path");
        for (uint256 k; k < 4; k++) {
            s.authPath[k] = p[k];
        }
    }

    function _load66(bytes32[] memory arr, string memory name) internal pure returns (bytes32[66] memory out) {
        require(arr.length == 66, string.concat(name, ": expected 66 elements"));
        for (uint256 i; i < 66; i++) {
            out[i] = arr[i];
        }
    }
}
