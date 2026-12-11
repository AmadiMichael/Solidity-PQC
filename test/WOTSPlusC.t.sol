// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {WOTSPlusC} from "src/WOTS+C.sol";
import {
    COUNTER_HASH_DOMAIN_SEPARATOR,
    CHAIN_STEPS_DOMAIN_SEPARATOR,
    LEAF_COMPRESSION_DOMAIN_SEPARATOR,
    TREE_NODE_DOMAIN_SEPARATOR
} from "src/Constants.sol";

/// Test-side signer. Spec (w = 16, 64 chains, S = 600; see test/vectors/gen_wotsplusc_vectors.py).
/// A key lives at an address (layer, tree, leafIndex); standalone keys use (0, 0, 0) and root = 0.
///   F(i, s, x)  = keccak256(seed || layer || tree || CHAIN_DS || leafIndex || i || s || x)   (absolute step s)
///   sk[i]       = keccak256(privateSeed || i);  top[i] = F-chain of sk[i], steps 0..14
///   publicKey   = keccak256(seed || layer || tree || LEAF_DS || leafIndex || top[0] || ... || top[63])
///   signature   = 64 chain values || R || counter   (bytes32[66])
///   digest      = layer == 1 ? messageHash : keccak256(R || root || leafIndex || messageHash)
///   counterHash = keccak256(seed || layer || tree || COUNTER_DS || leafIndex || digest || counter)
///   digits      = 64 nibbles of counterHash, most-significant first; valid only if they sum to S
library WOTSPlusCSigs {
    uint256 internal constant LEN = 64;
    uint256 internal constant MAX = 15;
    uint256 internal constant S = 600;
    bytes32 internal constant COUNTER_DS = keccak256("COUNTER_HASH");
    bytes32 internal constant CHAIN_DS = keccak256("CHAIN_STEPS");
    bytes32 internal constant LEAF_DS = keccak256("LEAF_COMPRESSION");

    /// A key's address plus everything the counter hash depends on except the counter.
    struct Ctx {
        bytes32 seed;
        bytes32 R;
        bytes32 root;
        uint256 layer;
        uint256 tree;
        uint256 leafIndex;
        bytes32 messageHash;
    }

    function addr(bytes32 seed, uint256 layer, uint256 tree, uint256 leafIndex) internal pure returns (Ctx memory) {
        return Ctx(seed, bytes32(0), bytes32(0), layer, tree, leafIndex, bytes32(0));
    }

    function copy(Ctx memory c) internal pure returns (Ctx memory) {
        return Ctx(c.seed, c.R, c.root, c.layer, c.tree, c.leafIndex, c.messageHash);
    }

    function F(Ctx memory c, uint256 i, uint256 s, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(c.seed, c.layer, c.tree, CHAIN_DS, c.leafIndex, i, s, x));
    }

    function chain(Ctx memory c, uint256 i, bytes32 x, uint256 start, uint256 steps) internal pure returns (bytes32) {
        for (uint256 s = start; s < start + steps; s++) {
            x = F(c, i, s, x);
        }
        return x;
    }

    function deriveSecrets(bytes memory privateSeed) internal pure returns (bytes32[64] memory sk) {
        for (uint256 i; i < LEN; i++) {
            sk[i] = keccak256(abi.encodePacked(privateSeed, i));
        }
    }

    function toTops(bytes32[64] memory sk, Ctx memory c) internal pure returns (bytes32[64] memory tops) {
        for (uint256 i; i < LEN; i++) {
            tops[i] = chain(c, i, sk[i], 0, MAX);
        }
    }

    function compress(Ctx memory c, bytes32[64] memory tops) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(c.seed, c.layer, c.tree, LEAF_DS, c.leafIndex, tops));
    }

    function toPublicKey(bytes32[64] memory sk, Ctx memory c) internal pure returns (bytes32) {
        return compress(c, toTops(sk, c));
    }

    function digest(Ctx memory c) internal pure returns (bytes32) {
        if (c.layer == 1) return c.messageHash;
        return keccak256(abi.encodePacked(c.R, c.root, c.leafIndex, c.messageHash));
    }

    function digits(Ctx memory c, bytes32 counter) internal pure returns (uint256[64] memory d, uint256 sum) {
        uint256 v =
            uint256(keccak256(abi.encodePacked(c.seed, c.layer, c.tree, COUNTER_DS, c.leafIndex, digest(c), counter)));
        for (uint256 i; i < LEN; i++) {
            d[i] = (v >> (4 * (LEN - 1 - i))) & 15;
            sum += d[i];
        }
    }

    /// Signs with the given counter whether or not its digits sum to S.
    function signWithCounter(bytes32[64] memory sk, Ctx memory c, bytes32 counter)
        internal
        pure
        returns (bytes32[66] memory sig)
    {
        (uint256[64] memory d,) = digits(c, counter);
        for (uint256 i; i < LEN; i++) {
            sig[i] = chain(c, i, sk[i], 0, d[i]);
        }
        sig[64] = c.R;
        sig[65] = counter;
    }

    /// Smallest counter >= 0 whose digits sum to S (expensive: ~19k hashes on average).
    /// Reuses one buffer for every try: EVM memory is never freed, so allocating per try runs out of gas.
    function grind(Ctx memory c) internal pure returns (bytes32) {
        bytes memory buf = abi.encodePacked(c.seed, c.layer, c.tree, COUNTER_DS, c.leafIndex, digest(c), bytes32(0));
        for (uint256 n;; n++) {
            assembly {
                mstore(add(buf, 224), n) // counter = last 32 of the 224 data bytes
            }
            uint256 v = uint256(keccak256(buf));
            uint256 sum;
            for (uint256 i; i < LEN; i++) {
                sum += (v >> (4 * i)) & 15;
            }
            if (sum == S) return bytes32(n);
        }
    }
}

/// Independent reference verifier for differential fuzzing.
library ReferenceWOTSPlusC {
    function verify(
        bytes32 seed,
        bytes32 root,
        uint256 layer,
        uint256 tree,
        uint256 leafIndex,
        bytes32 pk,
        bytes32 messageHash,
        bytes32[66] memory sig
    ) internal pure returns (bool) {
        return verifyCtx(WOTSPlusCSigs.Ctx(seed, sig[64], root, layer, tree, leafIndex, messageHash), pk, sig);
    }

    function verifyCtx(WOTSPlusCSigs.Ctx memory c, bytes32 pk, bytes32[66] memory sig) internal pure returns (bool) {
        (uint256[64] memory d, uint256 sum) = WOTSPlusCSigs.digits(c, sig[65]);
        if (sum != 600) return false;
        bytes32[64] memory tops;
        for (uint256 i; i < 64; i++) {
            tops[i] = WOTSPlusCSigs.chain(c, i, sig[i], d[i], 15 - d[i]);
        }
        return WOTSPlusCSigs.compress(c, tops) == pk;
    }
}

contract WOTSPlusCTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/wotsplusc.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 82;

    bytes32 internal seed;
    bytes32[64] internal sk;
    bytes32[64] internal tops;
    bytes32 internal pk;

    /// Valid standalone (root = layer = tree = leafIndex = 0) key A signatures: grinding in fuzz runs is too slow.
    bytes32[] internal validHashes;
    bytes32[] internal validRs;
    bytes32[] internal validCounters;

    /// Key A's secrets at other addresses, each with its valid "hello world" (or bottom root) vector.
    WOTSPlusCSigs.Ctx internal treeCtx; // XMSS leaf: layer 0, tree 0, leafIndex 5
    bytes32 internal treeCounter;
    bytes32 internal treePk;
    WOTSPlusCSigs.Ctx internal htCtx; // hypertree bottom: layer 0, tree 3, leafIndex 50
    bytes32 internal htCounter;
    bytes32 internal htPk;
    WOTSPlusCSigs.Ctx internal topCtx; // hypertree top: layer 1, tree 0, leafIndex 7
    bytes32 internal topCounter;
    bytes32 internal topPk;

    function setUp() public {
        seed = keccak256("sol-pqc wotsplusc KAT public seed A");
        sk = WOTSPlusCSigs.deriveSecrets("sol-pqc wotsplusc KAT private seed A");
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        tops = WOTSPlusCSigs.toTops(sk, standalone);
        pk = WOTSPlusCSigs.compress(standalone, tops);

        string memory json = vm.readFile(VECTORS_PATH);
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            bytes32 keyName = keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key"))));
            WOTSPlusCSigs.Ctx memory c = _vecCtx(json, v);
            bytes32 counter = bytes32(vm.parseJsonUint(json, _vecKey(v, ".counter")));
            if (keyName == keccak256("keyA")) {
                validHashes.push(c.messageHash);
                validRs.push(c.R);
                validCounters.push(counter);
            } else if (keyName == keccak256("keyAleaf5")) {
                (treeCtx, treeCounter, treePk) = (c, counter, WOTSPlusCSigs.toPublicKey(sk, c));
            } else if (keyName == keccak256("keyAht")) {
                (htCtx, htCounter, htPk) = (c, counter, WOTSPlusCSigs.toPublicKey(sk, c));
            } else if (keyName == keccak256("keyAtop")) {
                (topCtx, topCounter, topPk) = (c, counter, WOTSPlusCSigs.toPublicKey(sk, c));
            }
        }
        require(treePk != bytes32(0) && htPk != bytes32(0) && topPk != bytes32(0), "context vectors not found");
    }

    function _ctx(uint256 idx) internal view returns (WOTSPlusCSigs.Ctx memory) {
        idx = idx % validHashes.length;
        return WOTSPlusCSigs.Ctx(seed, validRs[idx], bytes32(0), 0, 0, 0, validHashes[idx]);
    }

    /// A valid standalone key A signature: (messageHash, signature).
    function _valid(uint256 idx) internal view returns (bytes32 h, bytes32[66] memory sig) {
        idx = idx % validHashes.length;
        h = validHashes[idx];
        sig = WOTSPlusCSigs.signWithCounter(sk, _ctx(idx), validCounters[idx]);
    }

    function _verify(bytes32 h, bytes32[66] memory sig) internal view returns (bool) {
        return WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, pk), h, sig);
    }

    /// Verifies `sig` at context `c` (its root and address) with public key `publicKey`.
    function _verifyAt(WOTSPlusCSigs.Ctx memory c, bytes32 publicKey, bytes32[66] memory sig)
        internal
        pure
        returns (bool)
    {
        return WOTSPlusC.verify(
            WOTSPlusC.VerifyInputs(c.seed, c.root, c.layer, c.tree, c.leafIndex, publicKey), c.messageHash, sig
        );
    }

    function _digits(bytes32 h, bytes32[66] memory sig) internal view returns (uint256[64] memory d) {
        (d,) = WOTSPlusCSigs.digits(WOTSPlusCSigs.Ctx(seed, sig[64], bytes32(0), 0, 0, 0, h), sig[65]);
    }

    /*//////////////////////////////////////////////////////////////
                        KNOWN-ANSWER TEST VECTORS
    //////////////////////////////////////////////////////////////*/

    /// Vectors from an independent pure-Python implementation (test/vectors/gen_wotsplusc_vectors.py).
    /// Each failing vector is logged by name; the JSON also holds its `digits` and `digitSum`.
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

            bool result = _runVector(json, count, name);

            if (result != expected) {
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
        assertEq(vm.parseJsonUint(json, ".S"), WOTSPlusCSigs.S);
        assertEq(vm.parseJsonBytes32(json, ".keys.keyA.publicSeed"), seed, "keyA seed mismatch");
        assertEq(vm.parseJsonBytes32(json, ".keys.keyA.publicKey"), pk, "keyA compressed key mismatch");
        assertEq(vm.parseJsonBytes32(json, ".keys.keyAleaf5.publicKey"), treePk, "keyA@(0,0,5) key mismatch");
        assertEq(vm.parseJsonBytes32(json, ".keys.keyAht.publicKey"), htPk, "keyA@(0,3,50) key mismatch");
        assertEq(vm.parseJsonBytes32(json, ".keys.keyAtop.publicKey"), topPk, "keyA@(1,0,7) key mismatch");
        bytes32[] memory topsJson = vm.parseJsonBytes32Array(json, ".keyATops");
        assertEq(topsJson.length, 64);
        for (uint256 i; i < 64; i++) {
            assertEq(tops[i], topsJson[i], "keyA chain top mismatch vs Python reference");
        }

        uint256 checked;
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            bytes32 keyName = keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key"))));
            if (
                keyName != keccak256("keyA") && keyName != keccak256("keyAleaf5") && keyName != keccak256("keyAht")
                    && keyName != keccak256("keyAtop")
            ) continue;
            _checkVectorMatchesHelpers(json, v);
            checked++;
        }
        assertEq(checked, 12);
    }

    function _checkVectorMatchesHelpers(string memory json, uint256 v) internal view {
        string memory name = vm.parseJsonString(json, _vecKey(v, ".name"));
        WOTSPlusCSigs.Ctx memory c = _vecCtx(json, v);
        bytes32 counter = bytes32(vm.parseJsonUint(json, _vecKey(v, ".counter")));
        bytes32[66] memory expectedSig = _load66(vm.parseJsonBytes32Array(json, _vecKey(v, ".signature")), name);
        uint256[] memory expectedDigits = vm.parseJsonUintArray(json, _vecKey(v, ".digits"));

        (uint256[64] memory d, uint256 sum) = WOTSPlusCSigs.digits(c, counter);
        assertEq(sum, 600, name);
        for (uint256 i; i < 64; i++) {
            assertEq(d[i], expectedDigits[i], name);
        }
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, counter);
        for (uint256 i; i < 66; i++) {
            assertEq(sig[i], expectedSig[i], name);
        }
    }

    /// Solidity grinding finds the same (minimal) counter as the Python signer (the standalone vector with the
    /// smallest counter, to keep the test fast).
    function test_grind_matchesPython() public view {
        uint256 best;
        for (uint256 v = 1; v < validCounters.length; v++) {
            if (uint256(validCounters[v]) < uint256(validCounters[best])) best = v;
        }
        WOTSPlusCSigs.Ctx memory c = _ctx(best);
        bytes32 counter = WOTSPlusCSigs.grind(c);
        assertEq(counter, validCounters[best]);
        assertTrue(_verify(c.messageHash, WOTSPlusCSigs.signWithCounter(sk, c, counter)));
    }

    /// src/Constants.sol domain separators are the hashes of their names, and all distinct.
    function test_domainSeparators() public pure {
        assertEq(COUNTER_HASH_DOMAIN_SEPARATOR, keccak256("COUNTER_HASH"));
        assertEq(CHAIN_STEPS_DOMAIN_SEPARATOR, keccak256("CHAIN_STEPS"));
        assertEq(LEAF_COMPRESSION_DOMAIN_SEPARATOR, keccak256("LEAF_COMPRESSION"));
        assertEq(TREE_NODE_DOMAIN_SEPARATOR, keccak256("TREE_NODE"));
        bytes32[4] memory ds = [
            COUNTER_HASH_DOMAIN_SEPARATOR,
            CHAIN_STEPS_DOMAIN_SEPARATOR,
            LEAF_COMPRESSION_DOMAIN_SEPARATOR,
            TREE_NODE_DOMAIN_SEPARATOR
        ];
        for (uint256 i; i < 4; i++) {
            for (uint256 j = i + 1; j < 4; j++) {
                assertTrue(ds[i] != ds[j]);
            }
        }
    }

    /*//////////////////////////////////////////////////////////////
                         VALID SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_valid_allStandaloneKeyAPairs() public view {
        for (uint256 v; v < validHashes.length; v++) {
            (bytes32 h, bytes32[66] memory sig) = _valid(v);
            assertTrue(_verify(h, sig), vm.toString(h));
        }
    }

    function test_valid_xmssLeaf() public view {
        WOTSPlusCSigs.Ctx memory c = treeCtx;
        assertTrue(_verifyAt(c, treePk, WOTSPlusCSigs.signWithCounter(sk, c, treeCounter)));
    }

    function test_valid_hypertreeBottom() public view {
        WOTSPlusCSigs.Ctx memory c = htCtx;
        assertTrue(_verifyAt(c, htPk, WOTSPlusCSigs.signWithCounter(sk, c, htCounter)));
    }

    /// Layer 1 signs the message hash (a bottom root) directly, with no digest.
    function test_valid_layer1() public view {
        WOTSPlusCSigs.Ctx memory c = topCtx;
        assertEq(WOTSPlusCSigs.digest(c), c.messageHash);
        assertTrue(_verifyAt(c, topPk, WOTSPlusCSigs.signWithCounter(sk, c, topCounter)));
    }

    /*//////////////////////////////////////////////////////////////
                           DIGIT-SUM CHECK
    //////////////////////////////////////////////////////////////*/

    /// Honest chains for whatever digits a counter yields: accepted exactly when the digits sum to S.
    function test_sumCheck_honestChains_counters0to24() public view {
        WOTSPlusCSigs.Ctx memory c = _ctx(0);
        for (uint256 n; n < 25; n++) {
            (, uint256 sum) = WOTSPlusCSigs.digits(c, bytes32(n));
            bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, bytes32(n));
            assertEq(_verify(c.messageHash, sig), sum == 600, string.concat("counter ", vm.toString(n)));
        }
    }

    function testFuzz_sumCheck_honestChains(bytes32 messageHash, bytes32 R, bytes32 counter) public view {
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, R, bytes32(0), 0, 0, 0, messageHash);
        (, uint256 sum) = WOTSPlusCSigs.digits(c, counter);
        assertEq(_verify(messageHash, WOTSPlusCSigs.signWithCounter(sk, c, counter)), sum == 600);
    }

    /// Same at the hypertree-bottom address: the honest signer for any context is accepted iff the sum is S.
    function testFuzz_sumCheck_honestChains_anyAddress(
        bytes32 messageHash,
        bytes32 root,
        uint256 layer,
        uint256 tree,
        uint256 leafIndex,
        bytes32 counter
    ) public view {
        layer = bound(layer, 0, 3);
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, bytes32("R"), root, layer, tree, leafIndex, messageHash);
        (, uint256 sum) = WOTSPlusCSigs.digits(c, counter);
        bytes32 key = WOTSPlusCSigs.toPublicKey(sk, c);
        assertEq(_verifyAt(c, key, WOTSPlusCSigs.signWithCounter(sk, c, counter)), sum == 600);
    }

    /*//////////////////////////////////////////////////////////////
                     COUNTER / R / MESSAGE BINDING
    //////////////////////////////////////////////////////////////*/

    function test_counterChanged_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        uint256 counter = uint256(sig[65]);
        for (uint256 delta = 1; delta <= 16; delta++) {
            sig[65] = bytes32(counter + delta);
            assertFalse(_verify(h, sig), string.concat("counter +", vm.toString(delta)));
            if (counter >= delta) {
                sig[65] = bytes32(counter - delta);
                assertFalse(_verify(h, sig), string.concat("counter -", vm.toString(delta)));
            }
        }
    }

    function testFuzz_counterChanged_fails(uint256 idx, bytes32 counter) public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        vm.assume(counter != sig[65]);
        sig[65] = counter;
        assertFalse(_verify(h, sig));
    }

    function test_RChanged_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        bytes32 R = sig[64];
        for (uint256 b; b < 256; b += 17) {
            sig[64] = R ^ bytes32(uint256(1) << b);
            assertFalse(_verify(h, sig), string.concat("R bit ", vm.toString(b)));
        }
        sig[64] = sig[65];
        sig[65] = R;
        assertFalse(_verify(h, sig), "R and counter swapped");
    }

    function testFuzz_RChanged_fails(uint256 idx, bytes32 R) public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        vm.assume(R != sig[64]);
        sig[64] = R;
        assertFalse(_verify(h, sig));
    }

    /// Each valid pair's (R, counter) must not validate any other pair's message with the same chain values.
    function test_signatureOfOtherMessage_fails() public view {
        for (uint256 a; a < validHashes.length; a++) {
            (, bytes32[66] memory sig) = _valid(a);
            for (uint256 b; b < validHashes.length; b++) {
                if (validHashes[a] == validHashes[b]) continue;
                assertFalse(_verify(validHashes[b], sig));
            }
        }
    }

    function testFuzz_differentMessage_fails(uint256 idx, bytes32 other) public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        vm.assume(other != h);
        assertFalse(_verify(other, sig));
    }

    /// Two valid signatures under one key have equal digit sums, so neither's digits dominate the other's.
    /// (First 4 pairs only: EVM memory is never freed within a test, so all ordered pairs run out of gas.)
    function test_forwardForgery_betweenValidPairs_fails() public view {
        uint256 pairs;
        for (uint256 a; a < 4; a++) {
            for (uint256 b; b < 4; b++) {
                if (a == b) continue;
                _assertForwardForgeryFails(a, b);
                pairs++;
            }
        }
        assertGt(pairs, 0);
    }

    /// Forward-hash pair a's chains towards pair b's digits, take b's (R, counter): must not verify for b.
    function _assertForwardForgeryFails(uint256 a, uint256 b) internal view {
        (bytes32 ha, bytes32[66] memory forged) = _valid(a);
        uint256[64] memory da = _digits(ha, forged);
        (bytes32 hb, bytes32[66] memory sigB) = _valid(b);
        uint256[64] memory db = _digits(hb, sigB);
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        bool needsBackwards;
        for (uint256 i; i < 64; i++) {
            if (db[i] >= da[i]) forged[i] = WOTSPlusCSigs.chain(standalone, i, forged[i], da[i], db[i] - da[i]);
            else needsBackwards = true;
        }
        (forged[64], forged[65]) = (sigB[64], sigB[65]);
        assertTrue(needsBackwards, "equal-sum digit vectors cannot dominate each other");
        assertFalse(_verify(hb, forged));
    }

    /*//////////////////////////////////////////////////////////////
               CONTEXT BINDING: ROOT, LAYER, TREE, LEAF INDEX
    //////////////////////////////////////////////////////////////*/

    function test_standaloneSignature_inOtherContext_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        assertFalse(WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, treeCtx.root, 0, 0, 0, pk), h, sig), "with a root");
        for (uint256 i = 1; i < 8; i++) {
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, i, pk), h, sig),
                string.concat("leafIndex ", vm.toString(i))
            );
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, i, 0, pk), h, sig),
                string.concat("tree ", vm.toString(i))
            );
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), i, 0, 0, pk), h, sig),
                string.concat("layer ", vm.toString(i))
            );
        }
    }

    /// The hypertree-bottom signature verifies in its own context only: changing any one of root, layer, tree
    /// or leafIndex fails.
    function test_hypertreeBottomSignature_otherContexts_fail() public view {
        WOTSPlusCSigs.Ctx memory c = htCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, htCounter);
        for (uint256 k; k < 4; k++) {
            for (uint256 delta = 1; delta < 6; delta++) {
                WOTSPlusCSigs.Ctx memory o = WOTSPlusCSigs.copy(c);
                if (k == 0) o.root = bytes32(uint256(o.root) ^ delta);
                if (k == 1) o.layer += delta;
                if (k == 2) o.tree = (o.tree + delta) % 16;
                if (k == 3) o.leafIndex ^= delta;
                assertFalse(
                    _verifyAt(o, htPk, sig), string.concat("field ", vm.toString(k), " delta ", vm.toString(delta))
                );
            }
        }
        assertFalse(_verifyAt(WOTSPlusCSigs.addr(seed, 0, 0, 0), htPk, sig), "standalone");
    }

    function testFuzz_hypertreeBottomSignature_onlyOwnContext(
        bytes32 root,
        uint256 layer,
        uint256 tree,
        uint256 leafIndex
    ) public view {
        WOTSPlusCSigs.Ctx memory c = htCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, htCounter);
        // Bias towards the real context so near-misses (one field off) are exercised often.
        if (uint256(root) % 2 == 0) root = c.root;
        if (layer % 3 != 0) layer = c.layer + (layer % 3 == 1 ? 0 : 1);
        if (tree % 3 != 0) tree = c.tree;
        if (leafIndex % 3 != 0) leafIndex = c.leafIndex;
        bool own = root == c.root && layer == c.layer && tree == c.tree && leafIndex == c.leafIndex;
        assertEq(
            WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, root, layer, tree, leafIndex, htPk), c.messageHash, sig), own
        );
    }

    function test_xmssLeafSignature_otherContexts_fail() public view {
        WOTSPlusCSigs.Ctx memory c = treeCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, treeCounter);
        assertFalse(
            WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, treePk), c.messageHash, sig),
            "standalone"
        );
        for (uint256 i; i < 16; i++) {
            if (i == c.leafIndex) continue;
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, c.root, 0, 0, i, treePk), c.messageHash, sig),
                string.concat("leafIndex ", vm.toString(i))
            );
        }
        assertFalse(
            WOTSPlusC.verify(
                WOTSPlusC.VerifyInputs(seed, keccak256("another root"), 0, 0, 5, treePk), c.messageHash, sig
            )
        );
    }

    /// The same secrets give a different public key at every address.
    function test_publicKey_dependsOnAddress() public view {
        bytes32[7] memory keys = [
            pk,
            treePk,
            htPk,
            topPk,
            WOTSPlusCSigs.toPublicKey(sk, WOTSPlusCSigs.addr(seed, 1, 0, 0)),
            WOTSPlusCSigs.toPublicKey(sk, WOTSPlusCSigs.addr(seed, 0, 1, 0)),
            WOTSPlusCSigs.toPublicKey(sk, WOTSPlusCSigs.addr(seed, 0, 0, 1))
        ];
        for (uint256 i; i < keys.length; i++) {
            for (uint256 j = i + 1; j < keys.length; j++) {
                assertTrue(keys[i] != keys[j], string.concat(vm.toString(i), " == ", vm.toString(j)));
            }
        }
    }

    /// In the hypertree-bottom signature, replacing any one chain value with one tweaked for another layer, tree or
    /// leafIndex (same secret, same digit) must be rejected.
    function test_chainTweakedWithOtherAddress_everyChain() public view {
        WOTSPlusCSigs.Ctx memory c = htCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, htCounter);
        (uint256[64] memory d,) = WOTSPlusCSigs.digits(c, htCounter);
        WOTSPlusCSigs.Ctx[3] memory others = [WOTSPlusCSigs.copy(c), WOTSPlusCSigs.copy(c), WOTSPlusCSigs.copy(c)];
        others[0].layer = 1;
        others[1].tree = 2;
        others[2].leafIndex = 51;
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            for (uint256 k; k < 3; k++) {
                sig[i] = WOTSPlusCSigs.chain(others[k], i, sk[i], 0, d[i]);
                assertFalse(
                    _verifyAt(c, htPk, sig),
                    string.concat("address field ", vm.toString(k), " changed, chain ", vm.toString(i))
                );
            }
            sig[i] = original;
        }
        assertTrue(_verifyAt(c, htPk, sig));
    }

    /*//////////////////////////////////////////////////////////////
                              LAYER 1
    //////////////////////////////////////////////////////////////*/

    /// A layer-0 signature is not valid at layer 1 (different digest, and different chain/key tweaks).
    function test_layer0Signature_atLayer1_fails() public view {
        WOTSPlusCSigs.Ctx memory c = htCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, htCounter);
        WOTSPlusCSigs.Ctx memory o = WOTSPlusCSigs.copy(c);
        o.layer = 1;
        assertFalse(_verifyAt(o, htPk, sig));
        assertFalse(_verifyAt(o, WOTSPlusCSigs.toPublicKey(sk, o), sig));
    }

    function test_layer1Signature_otherContexts_fail() public view {
        WOTSPlusCSigs.Ctx memory c = topCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, topCounter);
        WOTSPlusCSigs.Ctx[5] memory others = [
            WOTSPlusCSigs.copy(c),
            WOTSPlusCSigs.copy(c),
            WOTSPlusCSigs.copy(c),
            WOTSPlusCSigs.copy(c),
            WOTSPlusCSigs.copy(c)
        ];
        others[0].layer = 0;
        others[1].layer = 2;
        others[2].tree = 1;
        others[3].leafIndex = 8;
        others[4].messageHash = keccak256("other bottom root");
        for (uint256 k; k < 5; k++) {
            assertFalse(_verifyAt(others[k], topPk, sig), vm.toString(k));
        }
    }

    /// Honest layer-1 signer over the digest form keccak256(R || root || leafIndex || messageHash) instead of the
    /// message hash itself: only counters whose digest-form digits sum to S give honest-looking signatures; they
    /// must still be rejected unless the raw-hash digits also happen to sum to S.
    function test_layer1_digestFormSigner_counters0to24() public view {
        WOTSPlusCSigs.Ctx memory c = topCtx;
        WOTSPlusCSigs.Ctx memory digestForm = WOTSPlusCSigs.copy(c);
        digestForm.layer = 0; // makes the helper hash the digest form; chains are re-tweaked to layer 1 below
        for (uint256 n; n < 25; n++) {
            (uint256[64] memory d,) = WOTSPlusCSigs.digits(digestForm, bytes32(n));
            (, uint256 rawSum) = WOTSPlusCSigs.digits(c, bytes32(n));
            (uint256[64] memory rawDigits,) = WOTSPlusCSigs.digits(c, bytes32(n));
            bytes32[66] memory sig;
            bool same = true;
            for (uint256 i; i < 64; i++) {
                sig[i] = WOTSPlusCSigs.chain(c, i, sk[i], 0, d[i]);
                if (d[i] != rawDigits[i]) same = false;
            }
            (sig[64], sig[65]) = (c.R, bytes32(n));
            assertEq(_verifyAt(c, topPk, sig), same && rawSum == 600, string.concat("counter ", vm.toString(n)));
        }
    }

    /*//////////////////////////////////////////////////////////////
                    PUBLIC KEY / SEED BINDING
    //////////////////////////////////////////////////////////////*/

    function test_publicSeedChanged_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        assertFalse(
            WOTSPlusC.verify(WOTSPlusC.VerifyInputs(keccak256("another seed"), bytes32(0), 0, 0, 0, pk), h, sig)
        );
    }

    function testFuzz_differentPublicSeed_fails(uint256 idx, bytes32 otherSeed) public view {
        vm.assume(otherSeed != seed);
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        assertFalse(WOTSPlusC.verify(WOTSPlusC.VerifyInputs(otherSeed, bytes32(0), 0, 0, 0, pk), h, sig));
    }

    /// Every 5th bit (EVM memory is never freed within a test, so all 256 run out of gas).
    function test_tamperedPublicKey_manyBits() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(1);
        for (uint256 b; b < 256; b += 5) {
            bytes32 publicKey = pk ^ bytes32(uint256(1) << b);
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, publicKey), h, sig),
                string.concat("tampered pk accepted, bit ", vm.toString(b))
            );
        }
    }

    function testFuzz_wrongPublicKey_fails(uint256 idx, bytes32 otherKey) public view {
        vm.assume(otherKey != pk);
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        assertFalse(WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, otherKey), h, sig));
    }

    /*//////////////////////////////////////////////////////////////
                      PUBLIC KEY COMPRESSION
    //////////////////////////////////////////////////////////////*/

    function test_compression_isDomainSeparatedHashOfAllTops() public view {
        bytes memory packed = abi.encodePacked(seed, uint256(0), uint256(0), keccak256("LEAF_COMPRESSION"), uint256(0));
        for (uint256 i; i < 64; i++) {
            packed = bytes.concat(packed, tops[i]);
        }
        assertEq(packed.length, 32 * 69);
        assertEq(keccak256(packed), pk);
    }

    /// Keys built from the right tops but compressed differently must be rejected.
    function test_otherCompressions_fail() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        bytes32[64] memory t = tops;
        bytes32 fold = t[0];
        for (uint256 i = 1; i < 64; i++) {
            fold = keccak256(abi.encodePacked(fold, t[i]));
        }
        bytes32[9] memory keys = [
            fold,
            keccak256(abi.encodePacked(t)),
            keccak256(abi.encodePacked(seed, uint256(0), uint256(0), uint256(0), t)),
            keccak256(abi.encodePacked(seed, uint256(0), uint256(0), keccak256("TREE_NODE"), uint256(0), t)),
            keccak256(abi.encodePacked(seed, uint256(0), uint256(0), keccak256("CHAIN_STEPS"), uint256(0), t)),
            WOTSPlusCSigs.compress(WOTSPlusCSigs.addr(seed, 0, 0, 1), t),
            WOTSPlusCSigs.compress(WOTSPlusCSigs.addr(seed, 1, 0, 0), t),
            WOTSPlusCSigs.compress(WOTSPlusCSigs.addr(keccak256("another seed"), 0, 0, 0), t),
            bytes32(0)
        ];
        for (uint256 j; j < keys.length; j++) {
            assertFalse(
                WOTSPlusC.verify(WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, keys[j]), h, sig), vm.toString(j)
            );
        }
    }

    function test_compression_isOrderSensitive() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        bytes32[64] memory t = tops;
        for (uint256 i; i < 63; i++) {
            (t[i], t[i + 1]) = (t[i + 1], t[i]);
            assertFalse(
                WOTSPlusC.verify(
                    WOTSPlusC.VerifyInputs(seed, bytes32(0), 0, 0, 0, WOTSPlusCSigs.compress(standalone, t)), h, sig
                ),
                string.concat("swapped tops accepted at ", vm.toString(i))
            );
            (t[i], t[i + 1]) = (t[i + 1], t[i]);
        }
    }

    /*//////////////////////////////////////////////////////////////
                       WOTS+ TWEAK BINDING
    //////////////////////////////////////////////////////////////*/

    function test_wrongStepIndex_everyChain() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        uint256[64] memory d = _digits(h, sig);
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            bytes32 x = sk[i];
            for (uint256 s = 1; s <= d[i]; s++) {
                x = WOTSPlusCSigs.F(standalone, i, s, x);
            }
            sig[i] = x;
            assertFalse(_verify(h, sig), string.concat("wrong step index accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_wrongChainIndex_everyChain() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        uint256[64] memory d = _digits(h, sig);
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(standalone, (i + 1) % 64, sk[i], 0, d[i]);
            assertFalse(_verify(h, sig), string.concat("wrong chain index accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    /// Chain steps hashed with another domain separator (or none) must be rejected, chain by chain.
    function test_chainDomainSeparator_everyChain() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        uint256[64] memory d = _digits(h, sig);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            bytes32 x = sk[i];
            bytes32 y = sk[i];
            for (uint256 s; s < d[i]; s++) {
                x = keccak256(
                    abi.encodePacked(seed, uint256(0), uint256(0), keccak256("COUNTER_HASH"), uint256(0), i, s, x)
                );
                y = keccak256(abi.encodePacked(seed, uint256(0), uint256(0), uint256(0), i, s, y));
            }
            sig[i] = x;
            assertFalse(_verify(h, sig), string.concat("wrong domain separator accepted at ", vm.toString(i)));
            sig[i] = y;
            assertFalse(_verify(h, sig), string.concat("no domain separator accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    /*//////////////////////////////////////////////////////////////
                        CHAIN MANIPULATION
    //////////////////////////////////////////////////////////////*/

    function test_tamperedSignature_everyIndex() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(1);
        for (uint256 i; i < 66; i++) {
            bytes32 original = sig[i];
            sig[i] = original ^ bytes32(uint256(1) << 100);
            assertFalse(_verify(h, sig), string.concat("tampered element accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_chainAdvanced_everyIndex() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(2);
        uint256[64] memory d = _digits(h, sig);
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 15) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.F(standalone, i, d[i], original);
            assertFalse(_verify(h, sig), string.concat("advanced chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_chainOneStepShort_everyIndex() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(2);
        uint256[64] memory d = _digits(h, sig);
        WOTSPlusCSigs.Ctx memory standalone = WOTSPlusCSigs.addr(seed, 0, 0, 0);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(standalone, i, sk[i], 0, d[i] - 1);
            assertFalse(_verify(h, sig), string.concat("short chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_signatureFromOtherKey_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        bytes32[66] memory other = WOTSPlusCSigs.signWithCounter(WOTSPlusCSigs.deriveSecrets("other"), _ctx(0), sig[65]);
        assertFalse(_verify(h, other));
    }

    function test_allZero_fails() public pure {
        bytes32[66] memory sig;
        assertFalse(
            WOTSPlusC.verify(WOTSPlusC.VerifyInputs(bytes32(0), bytes32(0), 0, 0, 0, bytes32(0)), bytes32(0), sig)
        );
        assertFalse(
            WOTSPlusC.verify(WOTSPlusC.VerifyInputs(bytes32(0), bytes32(0), 1, 0, 0, bytes32(0)), bytes32(0), sig)
        );
        assertFalse(
            WOTSPlusC.verify(
                WOTSPlusC.VerifyInputs(bytes32(0), bytes32(0), 0, 0, 0, bytes32(0)), bytes32(type(uint256).max), sig
            )
        );
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    function testFuzz_tamperedSignature_fails(uint256 idx, uint256 index, bytes32 replacement) public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        index = bound(index, 0, 65);
        vm.assume(replacement != sig[index]);
        sig[index] = replacement;
        assertFalse(_verify(h, sig));
    }

    function testFuzz_matchesReference_arbitraryInputs(
        WOTSPlusCSigs.Ctx memory c,
        bytes32 publicKey,
        bytes32[66] memory signature
    ) public pure {
        c.layer = c.layer % 4; // exercise layer 1 often
        c.R = signature[64];
        assertEq(_verifyAt(c, publicKey, signature), ReferenceWOTSPlusC.verifyCtx(c, publicKey, signature));
    }

    function testFuzz_matchesReference_partiallyValid(uint256 idx, uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 66) - 1;
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        for (uint256 i; i < 66; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        bool result = _verify(h, sig);
        assertEq(result, ReferenceWOTSPlusC.verify(seed, bytes32(0), 0, 0, 0, pk, h, sig));
        assertEq(result, corruptMask == 0);
    }

    /// Same, on the hypertree-bottom signature, also corrupting the context fields.
    function testFuzz_matchesReference_partiallyValid_hypertreeBottom(uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 70) - 1;
        WOTSPlusCSigs.Ctx memory c = htCtx;
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, htCounter);
        for (uint256 i; i < 66; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        if ((corruptMask >> 66) & 1 == 1) c.root = ~c.root;
        if ((corruptMask >> 67) & 1 == 1) c.layer ^= 1;
        if ((corruptMask >> 68) & 1 == 1) c.tree ^= 1;
        if ((corruptMask >> 69) & 1 == 1) c.leafIndex ^= 1;
        c.R = sig[64];
        bool result = _verifyAt(c, htPk, sig);
        assertEq(result, ReferenceWOTSPlusC.verifyCtx(c, htPk, sig));
        assertEq(result, corruptMask == 0);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _vecCtx(string memory json, uint256 v) internal pure returns (WOTSPlusCSigs.Ctx memory c) {
        string memory keyPath = string.concat(".keys.", vm.parseJsonString(json, _vecKey(v, ".key")));
        c.seed = vm.parseJsonBytes32(json, string.concat(keyPath, ".publicSeed"));
        c.R = vm.parseJsonBytes32(json, _vecKey(v, ".R"));
        c.root = vm.parseJsonBytes32(json, _vecKey(v, ".root"));
        c.layer = vm.parseJsonUint(json, _vecKey(v, ".layer"));
        c.tree = vm.parseJsonUint(json, _vecKey(v, ".tree"));
        c.leafIndex = uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex")));
        c.messageHash = vm.parseJsonBytes32(json, _vecKey(v, ".messageHash"));
    }

    function _runVector(string memory json, uint256 v, string memory name) internal pure returns (bool) {
        string memory keyPath = string.concat(".keys.", vm.parseJsonString(json, _vecKey(v, ".key")));
        bytes32[66] memory sig = _load66(vm.parseJsonBytes32Array(json, _vecKey(v, ".signature")), name);
        return _verifyAt(_vecCtx(json, v), vm.parseJsonBytes32(json, string.concat(keyPath, ".publicKey")), sig);
    }

    function _vecKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", field);
    }

    function _load66(bytes32[] memory arr, string memory name) internal pure returns (bytes32[66] memory out) {
        require(arr.length == 66, string.concat(name, ": expected 66 elements"));
        for (uint256 i; i < 66; i++) {
            out[i] = arr[i];
        }
    }
}
