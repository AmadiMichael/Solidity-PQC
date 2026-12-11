// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {HypertreePlusWOTSPlusC} from "src/HypertreePlusWOTSPlusC.sol";
import {WOTSPlusCSigs, ReferenceWOTSPlusC} from "test/WOTSPlusC.t.sol";

/// Test-side hypertree helpers. Spec (H = 4 per layer; see test/vectors/gen_hypertree_vectors.py):
///   global leafIndex L, bottom tree t = L / 16; bottom key at WOTS+C address (0, t, L), top key at (1, 0, t)
///   sk[i] = keccak256(privateSeed || layer || tree || leafIndex || i)
///   node(layer, tree, h, j) = keccak256(seed || layer || tree || TREE_DS || h || j || left || right)
///     bottom tree t: layer 0, tree t for every node, j = global index (L >> h);  top tree: layer 1, tree 0, j = t >> h
///   bottomSig = WOTS+C at (0, t, L), root = topRoot, over messageHash
///   topSig    = WOTS+C at (1, 0, t) over bottomRoot (layer 1 signs it directly)
library HypertreeSigs {
    uint256 internal constant H = 4;
    uint256 internal constant N = 16;
    bytes32 internal constant TREE_DS = keccak256("TREE_NODE");

    function secrets(bytes memory privateSeed, uint256 layer, uint256 tree, uint256 leaf)
        internal
        pure
        returns (bytes32[64] memory sk)
    {
        for (uint256 i; i < 64; i++) {
            sk[i] = keccak256(abi.encodePacked(privateSeed, layer, tree, leaf, i));
        }
    }

    function leafKey(bytes memory privateSeed, bytes32 seed, uint256 layer, uint256 tree, uint256 leaf)
        internal
        pure
        returns (bytes32)
    {
        return WOTSPlusCSigs.toPublicKey(
            secrets(privateSeed, layer, tree, leaf), WOTSPlusCSigs.addr(seed, layer, tree, leaf)
        );
    }

    function node(bytes32 seed, uint256 layer, uint256 tree, uint256 h, uint256 j, bytes32 l, bytes32 r)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(seed, layer, tree, TREE_DS, h, j, l, r));
    }

    /// Auth path of leaf `local` in a 16-leaf tree whose first leaf has global index `first`.
    function authPath(
        bytes32[16] memory leaves,
        bytes32 seed,
        uint256 layer,
        uint256 tree,
        uint256 first,
        uint256 local
    ) internal pure returns (bytes32[4] memory path) {
        bytes32[16] memory level;
        for (uint256 i; i < 16; i++) {
            level[i] = leaves[i]; // copy: memory arrays are references
        }
        uint256 width = 16;
        for (uint256 h; h < H; h++) {
            path[h] = level[(local >> h) ^ 1];
            for (uint256 k; k < width / 2; k++) {
                level[k] = node(seed, layer, tree, h + 1, (first >> (h + 1)) + k, level[2 * k], level[2 * k + 1]);
            }
            width /= 2;
        }
    }

    function root(bytes32[16] memory leaves, bytes32 seed, uint256 layer, uint256 tree, uint256 first)
        internal
        pure
        returns (bytes32)
    {
        bytes32[4] memory p = authPath(leaves, seed, layer, tree, first, 0);
        return merkleRoot(seed, layer, tree, leaves[0], first, p);
    }

    function merkleRoot(bytes32 seed, uint256 layer, uint256 tree, bytes32 leaf, uint256 index, bytes32[4] memory path)
        internal
        pure
        returns (bytes32 cur)
    {
        cur = leaf;
        for (uint256 k; k < H; k++) {
            uint256 j = index >> (k + 1);
            cur = (index >> k) & 1 == 0
                ? node(seed, layer, tree, k + 1, j, cur, path[k])
                : node(seed, layer, tree, k + 1, j, path[k], cur);
        }
    }
}

/// Independent reference verifier for differential fuzzing.
library ReferenceHypertree {
    function verify(
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s,
        bytes32 messageHash,
        HypertreePlusWOTSPlusC.Signature memory sig
    ) internal pure returns (bool) {
        uint256 t = s.leafIndex / 16;
        return ReferenceWOTSPlusC.verify(
            s.publicSeed, s.topRoot, 0, t, s.leafIndex, s.bottomCompressedSigningPublicKey, messageHash, sig.bottomSig
        )
            && HypertreeSigs.merkleRoot(
                s.publicSeed, 0, t, s.bottomCompressedSigningPublicKey, s.leafIndex, s.bottomAuthPath
            ) == s.bottomRoot
            && ReferenceWOTSPlusC.verify(
            s.publicSeed, bytes32(0), 1, 0, t, s.topCompressedSigningPublicKey, s.bottomRoot, sig.topSig
        )
            && HypertreeSigs.merkleRoot(s.publicSeed, 1, 0, s.topCompressedSigningPublicKey, t, s.topAuthPath)
                == s.topRoot;
    }
}

contract HypertreePlusWOTSPlusCTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/hypertree.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 81;
    bytes internal constant PRIVATE_SEED_A = "sol-pqc hypertree KAT private seed A";
    uint256 internal constant HELLO_VECTORS = 10; // vectors 0..9: key A leaves signing "hello world"

    bytes32 internal seed;
    bytes32 internal topRoot;
    bytes32 internal topRootB;
    bytes32[16] internal topLeaves;
    mapping(uint256 => bytes32[16]) internal bottomLeaves;
    mapping(uint256 => bytes32) internal bottomRoots;
    uint256[] internal trees; // bottom trees available in the vectors

    /// "hello world" signers: leaf -> bottom (R, counter); tree -> top (R, counter).
    uint256[] internal helloLeaves;
    mapping(uint256 => bytes32) internal bottomR;
    mapping(uint256 => bytes32) internal bottomCounter;
    mapping(uint256 => bytes32) internal topR;
    mapping(uint256 => bytes32) internal topCounter;
    bytes32 internal helloHash;

    function setUp() public {
        string memory json = vm.readFile(VECTORS_PATH);
        seed = vm.parseJsonBytes32(json, ".keys.keyA.publicSeed");
        topRoot = vm.parseJsonBytes32(json, ".keys.keyA.topRoot");
        topRootB = vm.parseJsonBytes32(json, ".keys.keyB.topRoot");
        topLeaves = _load16(vm.parseJsonBytes32Array(json, ".keys.keyA.topLeaves"));
        trees = [uint256(0), 1, 3, 8, 15];
        for (uint256 i; i < trees.length; i++) {
            string memory p = string.concat(".keys.keyA.bottomTrees.tree", vm.toString(trees[i]));
            bottomLeaves[trees[i]] = _load16(vm.parseJsonBytes32Array(json, string.concat(p, ".leaves")));
            bottomRoots[trees[i]] = vm.parseJsonBytes32(json, string.concat(p, ".root"));
        }
        helloHash = keccak256("hello world");
        for (uint256 v; v < HELLO_VECTORS; v++) {
            require(vm.parseJsonBytes32(json, _vecKey(v, ".messageHash")) == helloHash, "vector order changed");
            uint256 L = uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex")));
            helloLeaves.push(L);
            bottomR[L] = vm.parseJsonBytes32(json, _vecKey(v, ".bottomR"));
            bottomCounter[L] = bytes32(vm.parseJsonUint(json, _vecKey(v, ".bottomCounter")));
            topR[L / 16] = vm.parseJsonBytes32(json, _vecKey(v, ".topR"));
            topCounter[L / 16] = bytes32(vm.parseJsonUint(json, _vecKey(v, ".topCounter")));
        }
    }

    /// Public key info for key A leaf L (its tree must be one of `trees`).
    function _info(uint256 L) internal view returns (HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s) {
        uint256 t = L / 16;
        s.topRoot = topRoot;
        s.bottomRoot = bottomRoots[t];
        s.publicSeed = seed;
        s.leafIndex = L;
        s.topCompressedSigningPublicKey = topLeaves[t];
        s.bottomCompressedSigningPublicKey = bottomLeaves[t][L % 16];
        s.topAuthPath = HypertreeSigs.authPath(topLeaves, seed, 1, 0, 0, t);
        s.bottomAuthPath = HypertreeSigs.authPath(bottomLeaves[t], seed, 0, t, t * 16, L % 16);
    }

    /// Top signature of tree t over its bottom root.
    function _topSig(uint256 t) internal view returns (bytes32[66] memory) {
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, topR[t], bytes32(0), 1, 0, t, bottomRoots[t]);
        return WOTSPlusCSigs.signWithCounter(HypertreeSigs.secrets(PRIVATE_SEED_A, 1, 0, t), c, topCounter[t]);
    }

    /// Leaf L (one of `helloLeaves`) signing "hello world".
    function _sign(uint256 L) internal view returns (HypertreePlusWOTSPlusC.Signature memory sig) {
        uint256 t = L / 16;
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, bottomR[L], topRoot, 0, t, L, helloHash);
        sig.bottomSig =
            WOTSPlusCSigs.signWithCounter(HypertreeSigs.secrets(PRIVATE_SEED_A, 0, t, L), c, bottomCounter[L]);
        sig.topSig = _topSig(t);
    }

    function _verify(HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s, HypertreePlusWOTSPlusC.Signature memory sig)
        internal
        view
        returns (bool)
    {
        return HypertreePlusWOTSPlusC.verify(s, helloHash, sig);
    }

    /*//////////////////////////////////////////////////////////////
                        KNOWN-ANSWER TEST VECTORS
    //////////////////////////////////////////////////////////////*/

    /// Vectors from an independent pure-Python implementation (test/vectors/gen_hypertree_vectors.py).
    function test_knownAnswerVectors() public {
        string memory json = vm.readFile(VECTORS_PATH);
        uint256 count;
        uint256 failures;
        while (vm.keyExistsJson(json, _vecKey(count, ""))) {
            string memory name = vm.parseJsonString(json, _vecKey(count, ".name"));
            bytes32 messageHash = vm.parseJsonBytes32(json, _vecKey(count, ".messageHash"));
            if (vm.parseJsonBool(json, _vecKey(count, ".hasMessage"))) {
                bytes memory message = vm.parseJsonBytes(json, _vecKey(count, ".message"));
                assertEq(keccak256(message), messageHash, string.concat(name, ": messageHash != keccak256(message)"));
            }
            bool expected = vm.parseJsonBool(json, _vecKey(count, ".valid"));
            if (_runVector(json, count, messageHash) != expected) {
                failures++;
                emit log_named_string(expected ? "valid vector REJECTED" : "invalid vector ACCEPTED", name);
            }
            count++;
        }
        assertEq(count, EXPECTED_VECTOR_COUNT, "unexpected number of vectors (regenerate or update constant)");
        assertEq(failures, 0, "known-answer vectors failed (see logs)");
    }

    /// The Solidity helpers build the same top tree as the Python reference.
    function test_topTree_matchesPython() public view {
        bytes32[16] memory leaves;
        for (uint256 t; t < 16; t++) {
            leaves[t] = HypertreeSigs.leafKey(PRIVATE_SEED_A, seed, 1, 0, t);
            assertEq(leaves[t], topLeaves[t], string.concat("top leaf ", vm.toString(t)));
        }
        assertEq(HypertreeSigs.root(leaves, seed, 1, 0, 0), topRoot);
    }

    /// ... and the same bottom tree 3 (leaves 48..63).
    function test_bottomTree3_matchesPython() public view {
        bytes32[16] memory leaves;
        for (uint256 k; k < 16; k++) {
            leaves[k] = HypertreeSigs.leafKey(PRIVATE_SEED_A, seed, 0, 3, 48 + k);
            assertEq(leaves[k], bottomLeaves[3][k], string.concat("bottom leaf ", vm.toString(48 + k)));
        }
        assertEq(HypertreeSigs.root(leaves, seed, 0, 3, 48), bottomRoots[3]);
    }

    /// Every bottom root in the vectors is the root of its leaves.
    function test_bottomRoots_matchLeaves() public view {
        for (uint256 i; i < trees.length; i++) {
            uint256 t = trees[i];
            assertEq(HypertreeSigs.root(bottomLeaves[t], seed, 0, t, t * 16), bottomRoots[t], vm.toString(t));
        }
    }

    /// The Solidity signer and info builder reproduce the Python "hello world" vectors exactly.
    function test_helloVectors_matchSolidityHelpers() public view {
        string memory json = vm.readFile(VECTORS_PATH);
        for (uint256 v; v < HELLO_VECTORS; v++) {
            _checkHelloVector(json, v);
        }
    }

    function _checkHelloVector(string memory json, uint256 v) internal view {
        uint256 L = helloLeaves[v];
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory expected = _loadInfo(json, v);
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        assertEq(
            keccak256(abi.encode(s)), keccak256(abi.encode(expected)), string.concat("info of leaf ", vm.toString(L))
        );
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(L);
        HypertreePlusWOTSPlusC.Signature memory expectedSig = _loadSig(json, v);
        assertEq(
            keccak256(abi.encode(sig)),
            keccak256(abi.encode(expectedSig)),
            string.concat("sig of leaf ", vm.toString(L))
        );
    }

    /*//////////////////////////////////////////////////////////////
                           VALID SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_valid_helloLeaves() public view {
        for (uint256 i; i < helloLeaves.length; i++) {
            uint256 L = helloLeaves[i];
            assertTrue(_verify(_info(L), _sign(L)), string.concat("leaf ", vm.toString(L)));
        }
    }

    /// Both layers matter: the reference accepts each valid signature too (sanity check of the test helpers).
    function test_reference_acceptsHelloLeaves() public view {
        for (uint256 i; i < helloLeaves.length; i++) {
            uint256 L = helloLeaves[i];
            assertTrue(ReferenceHypertree.verify(_info(L), helloHash, _sign(L)), vm.toString(L));
        }
    }

    /*//////////////////////////////////////////////////////////////
                          LEAF INDEX BINDING
    //////////////////////////////////////////////////////////////*/

    /// Flipping any of the 8 index bits (position in the bottom tree, or which bottom tree) fails.
    function test_leafIndexBitFlipped_fails() public view {
        uint256[3] memory ls = [uint256(16), 50, 255];
        for (uint256 j; j < 3; j++) {
            HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(ls[j]);
            HypertreePlusWOTSPlusC.Signature memory sig = _sign(ls[j]);
            for (uint256 b; b < 8; b++) {
                s.leafIndex = ls[j] ^ (1 << b);
                assertFalse(_verify(s, sig), string.concat("leaf ", vm.toString(ls[j]), " bit ", vm.toString(b)));
            }
        }
    }

    function test_outOfRangeLeafIndex_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        uint256[5] memory bad = [uint256(50 + 256), 50 + 512, 50 + 4096, 50 | (1 << 255), type(uint256).max];
        for (uint256 i; i < bad.length; i++) {
            s.leafIndex = bad[i];
            assertFalse(_verify(s, sig), vm.toString(bad[i]));
        }
    }

    function testFuzz_leafIndex_onlyOwn(uint256 which, uint256 leafIndex) public view {
        uint256 L = helloLeaves[which % helloLeaves.length];
        if (leafIndex % 2 == 0) leafIndex = L ^ (1 << (leafIndex % 9)); // near misses (and L itself for bit 8 >= 256)
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        s.leafIndex = leafIndex;
        assertEq(_verify(s, _sign(L)), leafIndex == L);
    }

    /*//////////////////////////////////////////////////////////////
                             BOTTOM TREE
    //////////////////////////////////////////////////////////////*/

    function test_bottomAuthPathLevelCorrupted_fails() public view {
        uint256[3] memory ls = [uint256(7), 50, 240];
        for (uint256 j; j < 3; j++) {
            HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(ls[j]);
            HypertreePlusWOTSPlusC.Signature memory sig = _sign(ls[j]);
            for (uint256 k; k < 4; k++) {
                bytes32 original = s.bottomAuthPath[k];
                s.bottomAuthPath[k] = original ^ bytes32(uint256(1));
                assertFalse(_verify(s, sig), string.concat("leaf ", vm.toString(ls[j]), " level ", vm.toString(k)));
                s.bottomAuthPath[k] = original;
            }
        }
    }

    function test_bottomAuthPathOfOtherLeaf_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        for (uint256 k; k < 16; k++) {
            if (48 + k == 50) continue;
            s.bottomAuthPath = HypertreeSigs.authPath(bottomLeaves[3], seed, 0, 3, 48, k);
            assertFalse(_verify(s, sig), string.concat("path of leaf ", vm.toString(48 + k)));
        }
    }

    /// The same position (2) in other bottom trees: same shape, different tree.
    function test_bottomAuthPathOfOtherTree_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        for (uint256 i; i < trees.length; i++) {
            uint256 t = trees[i];
            if (t == 3) continue;
            s.bottomAuthPath = HypertreeSigs.authPath(bottomLeaves[t], seed, 0, t, t * 16, 2);
            assertFalse(_verify(s, sig), string.concat("tree ", vm.toString(t)));
        }
    }

    function test_bottomRootOfOtherTree_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        for (uint256 i; i < trees.length; i++) {
            if (trees[i] == 3) continue;
            s.bottomRoot = bottomRoots[trees[i]];
            assertFalse(_verify(s, sig), string.concat("tree ", vm.toString(trees[i])));
        }
    }

    /// Bottom-tree nodes are tweaked with (layer 0, tree t): the same leaves hashed as another tree, or as the top
    /// layer, give a root whose (re-signed) top signature does not help.
    function test_bottomTreeBuiltWithOtherTweak_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        uint256[2][3] memory tweaks = [[uint256(0), 0], [uint256(1), 3], [uint256(0), 2]]; // (layer, tree)
        for (uint256 i; i < 3; i++) {
            s.bottomAuthPath = HypertreeSigs.authPath(bottomLeaves[3], seed, tweaks[i][0], tweaks[i][1], 48, 2);
            s.bottomRoot = HypertreeSigs.root(bottomLeaves[3], seed, tweaks[i][0], tweaks[i][1], 48);
            assertFalse(_verify(s, sig), vm.toString(i));
        }
    }

    /*//////////////////////////////////////////////////////////////
                              TOP TREE
    //////////////////////////////////////////////////////////////*/

    function test_topAuthPathLevelCorrupted_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(137);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(137);
        for (uint256 k; k < 4; k++) {
            bytes32 original = s.topAuthPath[k];
            s.topAuthPath[k] = original ^ bytes32(uint256(1) << 200);
            assertFalse(_verify(s, sig), string.concat("level ", vm.toString(k)));
            s.topAuthPath[k] = original;
        }
    }

    function test_topAuthPathOfOtherTree_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        for (uint256 t; t < 16; t++) {
            if (t == 3) continue;
            s.topAuthPath = HypertreeSigs.authPath(topLeaves, seed, 1, 0, 0, t);
            assertFalse(_verify(s, sig), string.concat("top path of ", vm.toString(t)));
        }
    }

    function test_wrongTopRoot_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        bytes32[4] memory roots = [topRootB, s.bottomRoot, s.topCompressedSigningPublicKey, bytes32(0)];
        for (uint256 i; i < 4; i++) {
            s.topRoot = roots[i];
            assertFalse(_verify(s, sig), vm.toString(i));
        }
    }

    /// Top-tree nodes are tweaked with (layer 1, tree 0).
    function test_topTreeBuiltWithOtherTweak_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        uint256[2][2] memory tweaks = [[uint256(0), 0], [uint256(1), 1]];
        for (uint256 i; i < 2; i++) {
            s.topAuthPath = HypertreeSigs.authPath(topLeaves, seed, tweaks[i][0], tweaks[i][1], 0, 3);
            s.topRoot = HypertreeSigs.root(topLeaves, seed, tweaks[i][0], tweaks[i][1], 0);
            assertFalse(_verify(s, sig), vm.toString(i));
        }
    }

    /*//////////////////////////////////////////////////////////////
                         WOTS+C SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_topSignatureOfOtherTree_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        for (uint256 i; i < trees.length; i++) {
            if (trees[i] == 3) continue;
            sig.topSig = _topSig(trees[i]);
            assertFalse(_verify(s, sig), string.concat("top sig of tree ", vm.toString(trees[i])));
        }
    }

    /// Leaf 16's bottom half (key, path, root, index, signature) grafted onto tree 3's top half.
    function test_bottomHalfFromOtherTree_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory o = _info(16);
        s.leafIndex = o.leafIndex;
        s.bottomRoot = o.bottomRoot;
        s.bottomCompressedSigningPublicKey = o.bottomCompressedSigningPublicKey;
        s.bottomAuthPath = o.bottomAuthPath;
        sig.bottomSig = _sign(16).bottomSig;
        assertFalse(_verify(s, sig));
    }

    function test_signaturesSwapped_fails() public view {
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(50);
        (sig.topSig, sig.bottomSig) = (sig.bottomSig, sig.topSig);
        assertFalse(_verify(_info(50), sig));
    }

    function test_keysSwapped_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        (s.topCompressedSigningPublicKey, s.bottomCompressedSigningPublicKey) =
        (s.bottomCompressedSigningPublicKey, s.topCompressedSigningPublicKey);
        assertFalse(_verify(s, _sign(50)));
    }

    /// Every 5th element (and R, counter) of each signature. (Not all 132: EVM memory is never freed in a test.)
    /// The top signature's R is skipped: layer 1 signs the bottom root directly, so R is not part of what it checks.
    function test_tamperedSignatures_fail() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(29);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(29);
        for (uint256 i; i < 66; i += (i < 60 ? 5 : 1)) {
            if (i > 60 && i < 64) continue;
            bytes32 original = sig.topSig[i];
            if (i != 64) {
                sig.topSig[i] = original ^ bytes32(uint256(1) << 7);
                assertFalse(_verify(s, sig), string.concat("top sig element ", vm.toString(i)));
                sig.topSig[i] = original;
            }
            original = sig.bottomSig[i];
            sig.bottomSig[i] = original ^ bytes32(uint256(1) << 7);
            assertFalse(_verify(s, sig), string.concat("bottom sig element ", vm.toString(i)));
            sig.bottomSig[i] = original;
        }
        assertTrue(_verify(s, sig));
    }

    function test_otherMessage_fails() public view {
        assertFalse(HypertreePlusWOTSPlusC.verify(_info(50), keccak256("other message"), _sign(50)));
        assertFalse(HypertreePlusWOTSPlusC.verify(_info(50), bytes32(0), _sign(50)));
    }

    function testFuzz_otherMessage_fails(uint256 which, bytes32 messageHash) public view {
        vm.assume(messageHash != helloHash);
        uint256 L = helloLeaves[which % helloLeaves.length];
        assertFalse(HypertreePlusWOTSPlusC.verify(_info(L), messageHash, _sign(L)));
    }

    function test_wrongPublicSeed_fails() public view {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(50);
        s.publicSeed = keccak256("another seed");
        assertFalse(_verify(s, _sign(50)));
    }

    function test_allZero_fails() public pure {
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s;
        HypertreePlusWOTSPlusC.Signature memory sig;
        assertFalse(HypertreePlusWOTSPlusC.verify(s, bytes32(0), sig));
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    /// Corrupt exactly one field (any signature element, path level, root, key, seed or index): always rejected,
    /// matching the reference.
    function testFuzz_singleCorruption_fails(uint256 which, uint256 field) public view {
        uint256 L = helloLeaves[which % helloLeaves.length];
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(L);
        field = bound(field, 0, 146);
        if (field == 64) field = 65; // top signature R is unused at layer 1
        _corrupt(s, sig, field);
        assertFalse(_verify(s, sig));
        assertFalse(ReferenceHypertree.verify(s, helloHash, sig));
    }

    /// Corrupt any subset of the fields: valid iff none, and always matching the reference.
    function testFuzz_matchesReference_partiallyValid(uint256 which, uint256 mask) public view {
        mask &= (uint256(1) << 147) - 1;
        uint256 L = helloLeaves[which % helloLeaves.length];
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s = _info(L);
        HypertreePlusWOTSPlusC.Signature memory sig = _sign(L);
        for (uint256 f; f < 147; f++) {
            if ((mask >> f) & 1 == 1) _corrupt(s, sig, f);
        }
        bool result = _verify(s, sig);
        assertEq(result, ReferenceHypertree.verify(s, helloHash, sig));
        // Top signature R (field 64) is unused at layer 1, so corrupting only it keeps the signature valid.
        assertEq(result, mask & ~(uint256(1) << 64) == 0);
    }

    function testFuzz_matchesReference_arbitraryInputs(
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s,
        bytes32 messageHash,
        HypertreePlusWOTSPlusC.Signature memory sig
    ) public pure {
        assertEq(HypertreePlusWOTSPlusC.verify(s, messageHash, sig), ReferenceHypertree.verify(s, messageHash, sig));
    }

    /// Fields: 0..65 top sig, 66..131 bottom sig, 132..135 top path, 136..139 bottom path, 140 topRoot,
    /// 141 bottomRoot, 142 seed, 143 leafIndex ^ 1, 144 leafIndex ^ 16, 145 top key, 146 bottom key.
    function _corrupt(
        HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s,
        HypertreePlusWOTSPlusC.Signature memory sig,
        uint256 f
    ) internal pure {
        if (f < 66) {
            sig.topSig[f] = ~sig.topSig[f];
        } else if (f < 132) {
            sig.bottomSig[f - 66] = ~sig.bottomSig[f - 66];
        } else if (f < 136) {
            s.topAuthPath[f - 132] = ~s.topAuthPath[f - 132];
        } else if (f < 140) {
            s.bottomAuthPath[f - 136] = ~s.bottomAuthPath[f - 136];
        } else if (f == 140) {
            s.topRoot = ~s.topRoot;
        } else if (f == 141) {
            s.bottomRoot = ~s.bottomRoot;
        } else if (f == 142) {
            s.publicSeed = ~s.publicSeed;
        } else if (f == 143) {
            s.leafIndex ^= 1;
        } else if (f == 144) {
            s.leafIndex ^= 16;
        } else if (f == 145) {
            s.topCompressedSigningPublicKey = ~s.topCompressedSigningPublicKey;
        } else {
            s.bottomCompressedSigningPublicKey = ~s.bottomCompressedSigningPublicKey;
        }
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _runVector(string memory json, uint256 v, bytes32 messageHash) internal pure returns (bool) {
        return HypertreePlusWOTSPlusC.verify(_loadInfo(json, v), messageHash, _loadSig(json, v));
    }

    function _loadInfo(string memory json, uint256 v)
        internal
        pure
        returns (HypertreePlusWOTSPlusC.SigningPublicKeyInfo memory s)
    {
        s.topRoot = vm.parseJsonBytes32(json, _vecKey(v, ".topRoot"));
        s.bottomRoot = vm.parseJsonBytes32(json, _vecKey(v, ".bottomRoot"));
        s.publicSeed = vm.parseJsonBytes32(json, _vecKey(v, ".publicSeed"));
        s.leafIndex = uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex")));
        s.topCompressedSigningPublicKey = vm.parseJsonBytes32(json, _vecKey(v, ".topCompressedSigningPublicKey"));
        s.bottomCompressedSigningPublicKey = vm.parseJsonBytes32(json, _vecKey(v, ".bottomCompressedSigningPublicKey"));
        s.topAuthPath = _load4(vm.parseJsonBytes32Array(json, _vecKey(v, ".topAuthPath")));
        s.bottomAuthPath = _load4(vm.parseJsonBytes32Array(json, _vecKey(v, ".bottomAuthPath")));
    }

    function _loadSig(string memory json, uint256 v)
        internal
        pure
        returns (HypertreePlusWOTSPlusC.Signature memory sig)
    {
        sig.topSig = _load66(vm.parseJsonBytes32Array(json, _vecKey(v, ".topSig")));
        sig.bottomSig = _load66(vm.parseJsonBytes32Array(json, _vecKey(v, ".bottomSig")));
    }

    function _vecKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", field);
    }

    function _load4(bytes32[] memory a) internal pure returns (bytes32[4] memory out) {
        require(a.length == 4, "expected 4 elements");
        for (uint256 i; i < 4; i++) {
            out[i] = a[i];
        }
    }

    function _load16(bytes32[] memory a) internal pure returns (bytes32[16] memory out) {
        require(a.length == 16, "expected 16 elements");
        for (uint256 i; i < 16; i++) {
            out[i] = a[i];
        }
    }

    function _load66(bytes32[] memory a) internal pure returns (bytes32[66] memory out) {
        require(a.length == 66, "expected 66 elements");
        for (uint256 i; i < 66; i++) {
            out[i] = a[i];
        }
    }
}
