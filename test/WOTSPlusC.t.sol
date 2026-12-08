// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {WOTSPlusC} from "src/WOTS+C.sol";

/// Test-side signer. Spec (w = 16, 64 chains, S = 600; see test/vectors/gen_wotsplusc_vectors.py):
///   F(seed, L, i, s, x) = keccak256(abi.encodePacked(seed, uint256 L, uint256 i, uint256 s, x))
///                         L = leafIndex (0 outside a tree), i = chain, s = absolute step
///   sk[i] = keccak256(privateSeed || uint256(i));  top[i] = F-chain of sk[i], steps 0..14, at the key's leafIndex
///   publicKey = compressed tops: acc = top[0]; acc = keccak256(acc || top[i]) for i = 1..63
///   signature = 64 chain values || R || counter   (bytes32[66])
///   digest = keccak256(R || root || leafIndex || messageHash)       (root = leafIndex = 0 outside a tree)
///   hash   = keccak256(publicSeed || publicKey || digest || counter)
///   digits = 64 nibbles of hash, most-significant first; valid only if they sum to S
library WOTSPlusCSigs {
    uint256 internal constant LEN = 64;
    uint256 internal constant MAX = 15;
    uint256 internal constant S = 600;

    /// Everything the digit hash depends on except the counter.
    struct Ctx {
        bytes32 seed;
        bytes32 pk;
        bytes32 R;
        bytes32 root;
        uint256 leafIndex;
        bytes32 messageHash;
    }

    function F(bytes32 seed, uint256 leaf, uint256 i, uint256 s, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, leaf, i, s, x));
    }

    function chain(bytes32 seed, uint256 leaf, uint256 i, bytes32 x, uint256 start, uint256 steps)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 s = start; s < start + steps; s++) {
            x = F(seed, leaf, i, s, x);
        }
        return x;
    }

    function deriveSecrets(bytes memory privateSeed) internal pure returns (bytes32[64] memory sk) {
        for (uint256 i; i < LEN; i++) {
            sk[i] = keccak256(abi.encodePacked(privateSeed, i));
        }
    }

    function toTops(bytes32[64] memory sk, bytes32 seed, uint256 leaf) internal pure returns (bytes32[64] memory tops) {
        for (uint256 i; i < LEN; i++) {
            tops[i] = chain(seed, leaf, i, sk[i], 0, MAX);
        }
    }

    function compress(bytes32[64] memory tops) internal pure returns (bytes32 acc) {
        acc = tops[0];
        for (uint256 i = 1; i < LEN; i++) {
            acc = keccak256(abi.encodePacked(acc, tops[i]));
        }
    }

    function toPublicKey(bytes32[64] memory sk, bytes32 seed, uint256 leaf) internal pure returns (bytes32) {
        return compress(toTops(sk, seed, leaf));
    }

    function digits(Ctx memory c, bytes32 counter) internal pure returns (uint256[64] memory d, uint256 sum) {
        bytes32 digest = keccak256(abi.encodePacked(c.R, c.root, c.leafIndex, c.messageHash));
        uint256 v = uint256(keccak256(abi.encodePacked(c.seed, c.pk, digest, counter)));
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
            sig[i] = chain(c.seed, c.leafIndex, i, sk[i], 0, d[i]);
        }
        sig[64] = c.R;
        sig[65] = counter;
    }

    /// Smallest counter >= 0 whose digits sum to S (expensive: ~19k hashes on average).
    /// Reuses one buffer for every try: EVM memory is never freed, so allocating per try runs out of gas.
    function grind(Ctx memory c) internal pure returns (bytes32) {
        bytes32 digest = keccak256(abi.encodePacked(c.R, c.root, c.leafIndex, c.messageHash));
        bytes memory buf = abi.encodePacked(c.seed, c.pk, digest, bytes32(0));
        for (uint256 n;; n++) {
            assembly {
                mstore(add(buf, 128), n) // counter = last 32 of the 128 data bytes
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
        uint256 leafIndex,
        bytes32 pk,
        bytes32 messageHash,
        bytes32[66] memory sig
    ) internal pure returns (bool) {
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, pk, sig[64], root, leafIndex, messageHash);
        (uint256[64] memory d, uint256 sum) = WOTSPlusCSigs.digits(c, sig[65]);
        bytes32[64] memory tops;
        for (uint256 i; i < 64; i++) {
            tops[i] = WOTSPlusCSigs.chain(seed, leafIndex, i, sig[i], d[i], 15 - d[i]);
        }
        return sum == 600 && WOTSPlusCSigs.compress(tops) == pk;
    }
}

contract WOTSPlusCTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/wotsplusc.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 55;

    bytes32 internal seed;
    bytes32[64] internal sk;
    bytes32[64] internal tops;
    bytes32 internal pk;
    /// Key A's secrets used at leafIndex 5: chain hashes bind the leafIndex, so it is a different public key.
    bytes32 internal pk5;

    /// Valid standalone (root = leafIndex = 0) key A signatures from the vectors: grinding in fuzz runs is too slow.
    bytes32[] internal validHashes;
    bytes32[] internal validRs;
    bytes32[] internal validCounters;

    /// The valid in-tree vector (root set, leafIndex 5).
    bytes32 internal treeRoot;
    uint256 internal treeIndex;
    bytes32 internal treeR;
    bytes32 internal treeCounter;

    function setUp() public {
        seed = keccak256("sol-pqc wotsplusc KAT public seed A");
        sk = WOTSPlusCSigs.deriveSecrets("sol-pqc wotsplusc KAT private seed A");
        tops = WOTSPlusCSigs.toTops(sk, seed, 0);
        pk = WOTSPlusCSigs.compress(tops);
        pk5 = WOTSPlusCSigs.toPublicKey(sk, seed, 5);

        string memory json = vm.readFile(VECTORS_PATH);
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            bytes32 keyName = keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key"))));
            if (keyName != keccak256("keyA") && keyName != keccak256("keyAleaf5")) continue;
            bytes32 root = vm.parseJsonBytes32(json, _vecKey(v, ".root"));
            uint256 idx = uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex")));
            bytes32 R = vm.parseJsonBytes32(json, _vecKey(v, ".R"));
            bytes32 counter = bytes32(vm.parseJsonUint(json, _vecKey(v, ".counter")));
            if (keyName == keccak256("keyA") && root == bytes32(0) && idx == 0) {
                validHashes.push(vm.parseJsonBytes32(json, _vecKey(v, ".messageHash")));
                validRs.push(R);
                validCounters.push(counter);
            } else if (keyName == keccak256("keyAleaf5") && idx == 5) {
                (treeRoot, treeIndex, treeR, treeCounter) = (root, idx, R, counter);
            }
        }
        require(treeRoot != bytes32(0), "tree vector not found");
    }

    function _ctx(uint256 idx) internal view returns (WOTSPlusCSigs.Ctx memory) {
        idx = idx % validHashes.length;
        return WOTSPlusCSigs.Ctx(seed, pk, validRs[idx], bytes32(0), 0, validHashes[idx]);
    }

    /// A valid standalone key A signature: (messageHash, signature).
    function _valid(uint256 idx) internal view returns (bytes32 h, bytes32[66] memory sig) {
        idx = idx % validHashes.length;
        h = validHashes[idx];
        sig = WOTSPlusCSigs.signWithCounter(sk, _ctx(idx), validCounters[idx]);
    }

    function _verify(bytes32 h, bytes32[66] memory sig) internal view returns (bool) {
        return WOTSPlusC.verify(seed, bytes32(0), 0, pk, h, sig);
    }

    function _digits(bytes32 h, bytes32[66] memory sig) internal view returns (uint256[64] memory d) {
        (d,) = WOTSPlusCSigs.digits(WOTSPlusCSigs.Ctx(seed, pk, sig[64], bytes32(0), 0, h), sig[65]);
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

            bool result = _runVector(json, count, messageHash, name);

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
        assertEq(vm.parseJsonBytes32(json, ".keys.keyAleaf5.publicKey"), pk5, "keyA@leafIndex5 compressed key mismatch");
        bytes32[] memory topsJson = vm.parseJsonBytes32Array(json, ".keyATops");
        assertEq(topsJson.length, 64);
        for (uint256 i; i < 64; i++) {
            assertEq(tops[i], topsJson[i], "keyA chain top mismatch vs Python reference");
        }

        uint256 checked;
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            if (keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key")))) != keccak256("keyA")) continue;

            string memory name = vm.parseJsonString(json, _vecKey(v, ".name"));
            WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(
                seed,
                pk,
                vm.parseJsonBytes32(json, _vecKey(v, ".R")),
                vm.parseJsonBytes32(json, _vecKey(v, ".root")),
                uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex"))),
                vm.parseJsonBytes32(json, _vecKey(v, ".messageHash"))
            );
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
            checked++;
        }
        assertGt(checked, 0);
    }

    /// Solidity grinding finds the same (minimal) counter as the Python signer (vector 0: empty message).
    function test_grind_matchesPython() public view {
        string memory json = vm.readFile(VECTORS_PATH);
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(
            seed,
            pk,
            vm.parseJsonBytes32(json, _vecKey(0, ".R")),
            bytes32(0),
            0,
            vm.parseJsonBytes32(json, _vecKey(0, ".messageHash"))
        );
        bytes32 counter = WOTSPlusCSigs.grind(c);
        assertEq(uint256(counter), vm.parseJsonUint(json, _vecKey(0, ".counter")));
        assertTrue(_verify(c.messageHash, WOTSPlusCSigs.signWithCounter(sk, c, counter)));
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

    function test_valid_inTree() public view {
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, pk5, treeR, treeRoot, treeIndex, keccak256("hello world"));
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, treeCounter);
        assertTrue(WOTSPlusC.verify(seed, treeRoot, treeIndex, pk5, c.messageHash, sig));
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
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, pk, R, bytes32(0), 0, messageHash);
        (, uint256 sum) = WOTSPlusCSigs.digits(c, counter);
        assertEq(_verify(messageHash, WOTSPlusCSigs.signWithCounter(sk, c, counter)), sum == 600);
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
    /// (First 4 pairs only: EVM memory is never freed within a test, so all 90 ordered pairs run out of gas.)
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
        bool needsBackwards;
        for (uint256 i; i < 64; i++) {
            if (db[i] >= da[i]) forged[i] = WOTSPlusCSigs.chain(seed, 0, i, forged[i], da[i], db[i] - da[i]);
            else needsBackwards = true;
        }
        (forged[64], forged[65]) = (sigB[64], sigB[65]);
        assertTrue(needsBackwards, "equal-sum digit vectors cannot dominate each other");
        assertFalse(_verify(hb, forged));
    }

    /*//////////////////////////////////////////////////////////////
                       ROOT / LEAF INDEX BINDING
    //////////////////////////////////////////////////////////////*/

    function test_standaloneSignature_withRootOrIndex_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        assertFalse(WOTSPlusC.verify(seed, treeRoot, 0, pk, h, sig), "with a root");
        for (uint256 i = 1; i < 20; i++) {
            assertFalse(WOTSPlusC.verify(seed, bytes32(0), i, pk, h, sig), string.concat("leafIndex ", vm.toString(i)));
        }
    }

    function test_treeSignature_wrongContext_fails() public view {
        bytes32 h = keccak256("hello world");
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, pk5, treeR, treeRoot, treeIndex, h);
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, treeCounter);
        assertFalse(WOTSPlusC.verify(seed, bytes32(0), 0, pk5, h, sig), "standalone");
        assertFalse(WOTSPlusC.verify(seed, treeRoot, 0, pk5, h, sig), "leafIndex 0");
        assertFalse(WOTSPlusC.verify(seed, bytes32(0), treeIndex, pk5, h, sig), "root 0");
        for (uint256 i; i < 16; i++) {
            if (i == treeIndex) continue;
            assertFalse(WOTSPlusC.verify(seed, treeRoot, i, pk5, h, sig), string.concat("leafIndex ", vm.toString(i)));
        }
        assertFalse(WOTSPlusC.verify(seed, keccak256("another root"), treeIndex, pk5, h, sig), "another root");
    }

    function testFuzz_treeSignature_onlyOwnContext(bytes32 root, uint256 leafIndex) public view {
        bytes32 h = keccak256("hello world");
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, pk5, treeR, treeRoot, treeIndex, h);
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, treeCounter);
        assertEq(WOTSPlusC.verify(seed, root, leafIndex, pk5, h, sig), root == treeRoot && leafIndex == treeIndex);
    }

    /// Chain hashes bind the leafIndex: the same secrets give a different public key at every leafIndex.
    function test_publicKey_dependsOnLeafIndex() public view {
        assertTrue(pk5 != pk);
        for (uint256 L = 1; L < 8; L++) {
            assertTrue(WOTSPlusCSigs.toPublicKey(sk, seed, L) != pk, string.concat("leafIndex ", vm.toString(L)));
        }
    }

    /// In the leafIndex-5 tree signature, replacing any one chain value with one tweaked for another leafIndex
    /// (same secret, same digit) must be rejected.
    function test_chainTweakedWithOtherLeafIndex_everyChain() public view {
        bytes32 h = keccak256("hello world");
        WOTSPlusCSigs.Ctx memory c = WOTSPlusCSigs.Ctx(seed, pk5, treeR, treeRoot, treeIndex, h);
        bytes32[66] memory sig = WOTSPlusCSigs.signWithCounter(sk, c, treeCounter);
        (uint256[64] memory d,) = WOTSPlusCSigs.digits(c, treeCounter);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(seed, 0, i, sk[i], 0, d[i]);
            assertFalse(
                WOTSPlusC.verify(seed, treeRoot, treeIndex, pk5, h, sig),
                string.concat("leafIndex 0 chain at ", vm.toString(i))
            );
            sig[i] = WOTSPlusCSigs.chain(seed, 6, i, sk[i], 0, d[i]);
            assertFalse(
                WOTSPlusC.verify(seed, treeRoot, treeIndex, pk5, h, sig),
                string.concat("leafIndex 6 chain at ", vm.toString(i))
            );
            sig[i] = original;
        }
        assertTrue(WOTSPlusC.verify(seed, treeRoot, treeIndex, pk5, h, sig));
    }

    /*//////////////////////////////////////////////////////////////
                    PUBLIC KEY / SEED BINDING
    //////////////////////////////////////////////////////////////*/

    function test_publicSeedChanged_fails() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        assertFalse(WOTSPlusC.verify(keccak256("another seed"), bytes32(0), 0, pk, h, sig));
    }

    function testFuzz_differentPublicSeed_fails(uint256 idx, bytes32 otherSeed) public view {
        vm.assume(otherSeed != seed);
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        assertFalse(WOTSPlusC.verify(otherSeed, bytes32(0), 0, pk, h, sig));
    }

    function test_tamperedPublicKey_everyBit() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(1);
        for (uint256 b; b < 256; b++) {
            bytes32 publicKey = pk ^ bytes32(uint256(1) << b);
            assertFalse(
                WOTSPlusC.verify(seed, bytes32(0), 0, publicKey, h, sig),
                string.concat("tampered pk accepted, bit ", vm.toString(b))
            );
        }
    }

    function testFuzz_wrongPublicKey_fails(uint256 idx, bytes32 otherKey) public view {
        vm.assume(otherKey != pk);
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        assertFalse(WOTSPlusC.verify(seed, bytes32(0), 0, otherKey, h, sig));
    }

    /*//////////////////////////////////////////////////////////////
                      PUBLIC KEY COMPRESSION
    //////////////////////////////////////////////////////////////*/

    function test_compression_isSequentialFold() public view {
        bytes32 acc = tops[0];
        for (uint256 i = 1; i < 64; i++) {
            acc = keccak256(abi.encodePacked(acc, tops[i]));
        }
        assertEq(acc, pk);
    }

    /// Keys built from the right tops but compressed differently must be rejected.
    /// (The digit hash also binds the key, so a different key also changes the digits.)
    function test_otherCompressions_fail() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        bytes32[64] memory reversed;
        for (uint256 i; i < 64; i++) {
            reversed[i] = tops[63 - i];
        }
        bytes32[5] memory keys =
            [keccak256(abi.encodePacked(tops)), WOTSPlusCSigs.compress(reversed), tops[0], tops[63], bytes32(0)];
        for (uint256 j; j < keys.length; j++) {
            assertFalse(WOTSPlusC.verify(seed, bytes32(0), 0, keys[j], h, sig), vm.toString(j));
        }
    }

    function test_compression_isOrderSensitive() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        bytes32[64] memory t = tops;
        for (uint256 i; i < 63; i++) {
            (t[i], t[i + 1]) = (t[i + 1], t[i]);
            assertFalse(
                WOTSPlusC.verify(seed, bytes32(0), 0, WOTSPlusCSigs.compress(t), h, sig),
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
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            bytes32 x = sk[i];
            for (uint256 s = 1; s <= d[i]; s++) {
                x = WOTSPlusCSigs.F(seed, 0, i, s, x);
            }
            sig[i] = x;
            assertFalse(_verify(h, sig), string.concat("wrong step index accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_wrongChainIndex_everyChain() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(0);
        uint256[64] memory d = _digits(h, sig);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(seed, 0, (i + 1) % 64, sk[i], 0, d[i]);
            assertFalse(_verify(h, sig), string.concat("wrong chain index accepted at ", vm.toString(i)));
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
        for (uint256 i; i < 64; i++) {
            if (d[i] == 15) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.F(seed, 0, i, d[i], original);
            assertFalse(_verify(h, sig), string.concat("advanced chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_chainOneStepShort_everyIndex() public view {
        (bytes32 h, bytes32[66] memory sig) = _valid(2);
        uint256[64] memory d = _digits(h, sig);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(seed, 0, i, sk[i], 0, d[i] - 1);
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
        assertFalse(WOTSPlusC.verify(bytes32(0), bytes32(0), 0, bytes32(0), bytes32(0), sig));
        assertFalse(WOTSPlusC.verify(bytes32(0), bytes32(0), 0, bytes32(0), bytes32(type(uint256).max), sig));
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
        bytes32 publicSeed,
        bytes32 root,
        uint256 leafIndex,
        bytes32 publicKey,
        bytes32 messageHash,
        bytes32[66] memory signature
    ) public pure {
        assertEq(
            WOTSPlusC.verify(publicSeed, root, leafIndex, publicKey, messageHash, signature),
            ReferenceWOTSPlusC.verify(publicSeed, root, leafIndex, publicKey, messageHash, signature)
        );
    }

    function testFuzz_matchesReference_partiallyValid(uint256 idx, uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 66) - 1;
        (bytes32 h, bytes32[66] memory sig) = _valid(idx);
        for (uint256 i; i < 66; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        bool result = _verify(h, sig);
        assertEq(result, ReferenceWOTSPlusC.verify(seed, bytes32(0), 0, pk, h, sig));
        assertEq(result, corruptMask == 0);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _runVector(string memory json, uint256 v, bytes32 messageHash, string memory name)
        internal
        pure
        returns (bool)
    {
        string memory keyPath = string.concat(".keys.", vm.parseJsonString(json, _vecKey(v, ".key")));
        bytes32[66] memory sig = _load66(vm.parseJsonBytes32Array(json, _vecKey(v, ".signature")), name);
        return WOTSPlusC.verify(
            vm.parseJsonBytes32(json, string.concat(keyPath, ".publicSeed")),
            vm.parseJsonBytes32(json, _vecKey(v, ".root")),
            uint256(vm.parseJsonBytes32(json, _vecKey(v, ".leafIndex"))),
            vm.parseJsonBytes32(json, string.concat(keyPath, ".publicKey")),
            messageHash,
            sig
        );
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
