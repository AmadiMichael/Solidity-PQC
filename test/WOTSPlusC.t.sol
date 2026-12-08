// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {WOTSPlusC} from "src/WOTS+C.sol";

/// Test-side signer. Spec (w = 16, 64 chains, S = 600; see test/vectors/gen_wotsplusc_vectors.py):
///   F(seed, i, s, x) = keccak256(abi.encodePacked(seed, uint256 i, uint256 s, x))   (absolute step s)
///   sk[i]  = keccak256(privateSeed || uint256(i));  top[i] = F-chain of sk[i], steps 0..14
///   publicKey = compressed tops: acc = top[0]; acc = keccak256(acc || top[i]) for i = 1..63
///   verify(publicSeed, publicKey, messageHash, sig)
///   digest = keccak256(abi.encodePacked(publicSeed, uint256(0), uint256(0), messageHash, bytes32 counter))
///   digits = 64 nibbles of digest, most-significant first; valid only if they sum to S
///   sig[i] = F-chain of sk[i], steps 0..digit-1;  sig[64] = counter
library WOTSPlusCSigs {
    uint256 internal constant LEN = 64;
    uint256 internal constant MAX = 15;
    uint256 internal constant S = 600;

    function F(bytes32 seed, uint256 i, uint256 s, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, i, s, x));
    }

    function chain(bytes32 seed, uint256 i, bytes32 x, uint256 start, uint256 steps) internal pure returns (bytes32) {
        for (uint256 s = start; s < start + steps; s++) {
            x = F(seed, i, s, x);
        }
        return x;
    }

    function deriveSecrets(bytes memory privateSeed) internal pure returns (bytes32[64] memory sk) {
        for (uint256 i; i < LEN; i++) {
            sk[i] = keccak256(abi.encodePacked(privateSeed, i));
        }
    }

    function toTops(bytes32[64] memory sk, bytes32 seed) internal pure returns (bytes32[64] memory tops) {
        for (uint256 i; i < LEN; i++) {
            tops[i] = chain(seed, i, sk[i], 0, MAX);
        }
    }

    function compress(bytes32[64] memory tops) internal pure returns (bytes32 acc) {
        acc = tops[0];
        for (uint256 i = 1; i < LEN; i++) {
            acc = keccak256(abi.encodePacked(acc, tops[i]));
        }
    }

    function toPublicKey(bytes32[64] memory sk, bytes32 seed) internal pure returns (bytes32) {
        return compress(toTops(sk, seed));
    }

    function digits(bytes32 seed, bytes32 messageHash, bytes32 counter)
        internal
        pure
        returns (uint256[64] memory d, uint256 sum)
    {
        uint256 v = uint256(keccak256(abi.encodePacked(seed, uint256(0), uint256(0), messageHash, counter)));
        for (uint256 i; i < LEN; i++) {
            d[i] = (v >> (4 * (LEN - 1 - i))) & 15;
            sum += d[i];
        }
    }

    /// Signs with the given counter whether or not its digits sum to S.
    function signWithCounter(bytes32[64] memory sk, bytes32 seed, bytes32 messageHash, bytes32 counter)
        internal
        pure
        returns (bytes32[65] memory sig)
    {
        (uint256[64] memory d,) = digits(seed, messageHash, counter);
        for (uint256 i; i < LEN; i++) {
            sig[i] = chain(seed, i, sk[i], 0, d[i]);
        }
        sig[64] = counter;
    }

    /// Smallest counter >= 0 whose digits sum to S (expensive: ~19k digests on average).
    function grind(bytes32 seed, bytes32 messageHash) internal pure returns (bytes32 counter) {
        for (uint256 c;; c++) {
            (, uint256 sum) = digits(seed, messageHash, bytes32(c));
            if (sum == S) return bytes32(c);
        }
    }
}

/// Independent reference verifier for differential fuzzing.
library ReferenceWOTSPlusC {
    function verify(bytes32 seed, bytes32 pk, bytes32 messageHash, bytes32[65] memory sig)
        internal
        pure
        returns (bool)
    {
        (uint256[64] memory d, uint256 sum) = WOTSPlusCSigs.digits(seed, messageHash, sig[64]);
        bytes32[64] memory tops;
        for (uint256 i; i < 64; i++) {
            tops[i] = WOTSPlusCSigs.chain(seed, i, sig[i], d[i], 15 - d[i]);
        }
        return sum == 600 && WOTSPlusCSigs.compress(tops) == pk;
    }
}

contract WOTSPlusCTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/wotsplusc.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 39;

    bytes32 internal seed;
    bytes32[64] internal sk;
    bytes32[64] internal tops;
    bytes32 internal pk;

    /// Valid (messageHash, counter) pairs for key A, taken from the vectors (grinding in fuzz runs is too slow).
    bytes32[] internal validHashes;
    bytes32[] internal validCounters;

    function setUp() public {
        seed = keccak256("sol-pqc wotsplusc KAT public seed A");
        sk = WOTSPlusCSigs.deriveSecrets("sol-pqc wotsplusc KAT private seed A");
        tops = WOTSPlusCSigs.toTops(sk, seed);
        pk = WOTSPlusCSigs.compress(tops);

        string memory json = vm.readFile(VECTORS_PATH);
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            if (keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key")))) != keccak256("keyA")) continue;
            validHashes.push(vm.parseJsonBytes32(json, _vecKey(v, ".messageHash")));
            validCounters.push(bytes32(vm.parseJsonUint(json, _vecKey(v, ".counter"))));
        }
    }

    function _valid(uint256 idx) internal view returns (bytes32 h, bytes32[65] memory sig) {
        idx = idx % validHashes.length;
        h = validHashes[idx];
        sig = WOTSPlusCSigs.signWithCounter(sk, seed, h, validCounters[idx]);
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

            string memory keyPath = string.concat(".keys.", vm.parseJsonString(json, _vecKey(count, ".key")));
            bytes32 publicSeed = vm.parseJsonBytes32(json, string.concat(keyPath, ".publicSeed"));
            bytes32 publicKey = vm.parseJsonBytes32(json, string.concat(keyPath, ".publicKey"));
            bytes32[65] memory signature = _load65(json, _vecKey(count, ".signature"), name);

            if (WOTSPlusC.verify(publicSeed, publicKey, messageHash, signature) != expected) {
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
            bytes32 h = vm.parseJsonBytes32(json, _vecKey(v, ".messageHash"));
            bytes32 counter = bytes32(vm.parseJsonUint(json, _vecKey(v, ".counter")));
            bytes32[65] memory expectedSig = _load65(json, _vecKey(v, ".signature"), name);
            uint256[] memory expectedDigits = vm.parseJsonUintArray(json, _vecKey(v, ".digits"));

            (uint256[64] memory d, uint256 sum) = WOTSPlusCSigs.digits(seed, h, counter);
            assertEq(sum, 600, name);
            bytes32[65] memory sig = WOTSPlusCSigs.signWithCounter(sk, seed, h, counter);
            for (uint256 i; i < 64; i++) {
                assertEq(d[i], expectedDigits[i], name);
            }
            for (uint256 i; i < 65; i++) {
                assertEq(sig[i], expectedSig[i], name);
            }
            checked++;
        }
        assertGt(checked, 0);
    }

    /// Solidity grinding finds the same (minimal) counter as the Python signer.
    function test_grind_matchesPython() public view {
        bytes32 c = WOTSPlusCSigs.grind(seed, keccak256(""));
        assertEq(uint256(c), 3078);
        assertTrue(WOTSPlusC.verify(seed, pk, keccak256(""), WOTSPlusCSigs.signWithCounter(sk, seed, keccak256(""), c)));
    }

    /*//////////////////////////////////////////////////////////////
                         VALID SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_valid_allKeyAPairs() public view {
        for (uint256 v; v < validHashes.length; v++) {
            (bytes32 h, bytes32[65] memory sig) = _valid(v);
            assertTrue(WOTSPlusC.verify(seed, pk, h, sig), vm.toString(h));
        }
    }

    /*//////////////////////////////////////////////////////////////
                           DIGIT-SUM CHECK
    //////////////////////////////////////////////////////////////*/

    /// Honest chains for whatever digits a counter yields: accepted exactly when the digits sum to S.
    function test_sumCheck_honestChains_counters0to24() public view {
        bytes32 h = keccak256("hello world");
        for (uint256 c; c < 25; c++) {
            (, uint256 sum) = WOTSPlusCSigs.digits(seed, h, bytes32(c));
            bytes32[65] memory sig = WOTSPlusCSigs.signWithCounter(sk, seed, h, bytes32(c));
            assertEq(WOTSPlusC.verify(seed, pk, h, sig), sum == 600, string.concat("counter ", vm.toString(c)));
        }
    }

    function testFuzz_sumCheck_honestChains(bytes32 messageHash, bytes32 counter) public view {
        (, uint256 sum) = WOTSPlusCSigs.digits(seed, messageHash, counter);
        bytes32[65] memory sig = WOTSPlusCSigs.signWithCounter(sk, seed, messageHash, counter);
        assertEq(WOTSPlusC.verify(seed, pk, messageHash, sig), sum == 600);
    }

    /*//////////////////////////////////////////////////////////////
                     COUNTER / MESSAGE BINDING
    //////////////////////////////////////////////////////////////*/

    function test_counterChanged_fails() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        bytes32 counter = sig[64];
        for (uint256 delta = 1; delta <= 16; delta++) {
            sig[64] = bytes32(uint256(counter) + delta);
            assertFalse(WOTSPlusC.verify(seed, pk, h, sig));
            sig[64] = bytes32(uint256(counter) - (uint256(counter) >= delta ? delta : 0));
            if (sig[64] != counter) assertFalse(WOTSPlusC.verify(seed, pk, h, sig));
        }
    }

    /// Each valid pair's counter must not validate any other pair's message with the same chain values.
    function test_counterOfOtherMessage_fails() public view {
        for (uint256 a; a < validHashes.length; a++) {
            (, bytes32[65] memory sig) = _valid(a);
            for (uint256 b; b < validHashes.length; b++) {
                if (validHashes[a] == validHashes[b]) continue;
                assertFalse(WOTSPlusC.verify(seed, pk, validHashes[b], sig));
            }
        }
    }

    function testFuzz_differentMessage_fails(uint256 idx, bytes32 other) public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        vm.assume(other != h);
        assertFalse(WOTSPlusC.verify(seed, pk, other, sig));
    }

    /// Two valid signatures under one key have equal digit sums, so neither's digits dominate the other's:
    /// forward-hashing one towards the other always leaves some chain that would need to go backwards.
    function test_forwardForgery_betweenValidPairs_fails() public view {
        uint256 pairs;
        for (uint256 a; a < validHashes.length; a++) {
            (uint256[64] memory da,) = WOTSPlusCSigs.digits(seed, validHashes[a], validCounters[a]);
            (, bytes32[65] memory sig) = _valid(a);
            for (uint256 b; b < validHashes.length; b++) {
                if (a == b) continue;
                (uint256[64] memory db,) = WOTSPlusCSigs.digits(seed, validHashes[b], validCounters[b]);
                bytes32[65] memory forged = sig;
                bool needsBackwards;
                for (uint256 i; i < 64; i++) {
                    if (db[i] >= da[i]) forged[i] = WOTSPlusCSigs.chain(seed, i, sig[i], da[i], db[i] - da[i]);
                    else needsBackwards = true;
                }
                forged[64] = validCounters[b];
                assertTrue(needsBackwards, "equal-sum digit vectors cannot dominate each other");
                assertFalse(WOTSPlusC.verify(seed, pk, validHashes[b], forged));
                pairs++;
            }
        }
        assertGt(pairs, 0);
    }

    /*//////////////////////////////////////////////////////////////
                         WOTS+ TWEAK BINDING
    //////////////////////////////////////////////////////////////*/

    function test_publicSeedChanged_fails() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        assertFalse(WOTSPlusC.verify(keccak256("another seed"), pk, h, sig));
    }

    function testFuzz_differentPublicSeed_fails(uint256 idx, bytes32 otherSeed) public view {
        vm.assume(otherSeed != seed);
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        assertFalse(WOTSPlusC.verify(otherSeed, pk, h, sig));
    }

    function test_wrongStepIndex_everyChain() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        (uint256[64] memory d,) = WOTSPlusCSigs.digits(seed, h, sig[64]);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            bytes32 x = sk[i];
            for (uint256 s = 1; s <= d[i]; s++) {
                x = WOTSPlusCSigs.F(seed, i, s, x);
            }
            sig[i] = x;
            assertFalse(
                WOTSPlusC.verify(seed, pk, h, sig), string.concat("wrong step index accepted at ", vm.toString(i))
            );
            sig[i] = original;
        }
    }

    function test_wrongChainIndex_everyChain() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        (uint256[64] memory d,) = WOTSPlusCSigs.digits(seed, h, sig[64]);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(seed, (i + 1) % 64, sk[i], 0, d[i]);
            assertFalse(
                WOTSPlusC.verify(seed, pk, h, sig), string.concat("wrong chain index accepted at ", vm.toString(i))
            );
            sig[i] = original;
        }
    }

    /*//////////////////////////////////////////////////////////////
                        CHAIN MANIPULATION
    //////////////////////////////////////////////////////////////*/

    function test_tamperedSignature_everyIndex() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(1);
        for (uint256 i; i < 65; i++) {
            bytes32 original = sig[i];
            sig[i] = original ^ bytes32(uint256(1) << 100);
            assertFalse(
                WOTSPlusC.verify(seed, pk, h, sig), string.concat("tampered element accepted at ", vm.toString(i))
            );
            sig[i] = original;
        }
    }

    /// Flipping any single bit of the compressed public key must be rejected.
    function test_tamperedPublicKey_everyBit() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(1);
        for (uint256 b; b < 256; b++) {
            bytes32 publicKey = pk ^ bytes32(uint256(1) << b);
            assertFalse(
                WOTSPlusC.verify(seed, publicKey, h, sig), string.concat("tampered pk accepted, bit ", vm.toString(b))
            );
        }
    }

    function testFuzz_wrongPublicKey_fails(uint256 idx, bytes32 otherKey) public view {
        vm.assume(otherKey != pk);
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        assertFalse(WOTSPlusC.verify(seed, otherKey, h, sig));
    }

    /*//////////////////////////////////////////////////////////////
                      PUBLIC KEY COMPRESSION
    //////////////////////////////////////////////////////////////*/

    /// The compressed key is the sequential fold over the 64 tops, matching the Python reference.
    function test_compression_isSequentialFold() public view {
        bytes32 acc = tops[0];
        for (uint256 i = 1; i < 64; i++) {
            acc = keccak256(abi.encodePacked(acc, tops[i]));
        }
        assertEq(acc, pk);
    }

    /// Keys built from the right tops but compressed differently must be rejected.
    function test_otherCompressions_fail() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);

        assertFalse(WOTSPlusC.verify(seed, keccak256(abi.encodePacked(tops)), h, sig), "flat hash of tops accepted");

        bytes32[64] memory reversed;
        for (uint256 i; i < 64; i++) {
            reversed[i] = tops[63 - i];
        }
        assertFalse(WOTSPlusC.verify(seed, WOTSPlusCSigs.compress(reversed), h, sig), "reverse fold accepted");

        assertFalse(WOTSPlusC.verify(seed, tops[0], h, sig), "first top alone accepted");
        assertFalse(WOTSPlusC.verify(seed, tops[63], h, sig), "last top alone accepted");
        assertFalse(WOTSPlusC.verify(seed, bytes32(0), h, sig), "zero key accepted");

        bytes32 acc = tops[1];
        for (uint256 i = 2; i < 64; i++) {
            acc = keccak256(abi.encodePacked(acc, tops[i]));
        }
        assertFalse(WOTSPlusC.verify(seed, acc, h, sig), "fold without top 0 accepted");

        acc = tops[0];
        for (uint256 i = 1; i < 63; i++) {
            acc = keccak256(abi.encodePacked(acc, tops[i]));
        }
        assertFalse(WOTSPlusC.verify(seed, acc, h, sig), "fold without top 63 accepted");
    }

    /// Swapping any two adjacent tops before folding gives a key the signature must not verify against.
    function test_compression_isOrderSensitive() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        bytes32[64] memory t = tops;
        for (uint256 i; i < 63; i++) {
            (t[i], t[i + 1]) = (t[i + 1], t[i]);
            assertFalse(
                WOTSPlusC.verify(seed, WOTSPlusCSigs.compress(t), h, sig),
                string.concat("swapped tops accepted at ", vm.toString(i))
            );
            (t[i], t[i + 1]) = (t[i + 1], t[i]);
        }
    }

    /// Advancing any chain one step keeps the digit sum but must still be rejected.
    function test_chainAdvanced_everyIndex() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(2);
        (uint256[64] memory d,) = WOTSPlusCSigs.digits(seed, h, sig[64]);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 15) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.F(seed, i, d[i], original);
            assertFalse(
                WOTSPlusC.verify(seed, pk, h, sig), string.concat("advanced chain accepted at ", vm.toString(i))
            );
            sig[i] = original;
        }
    }

    function test_chainOneStepShort_everyIndex() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(2);
        (uint256[64] memory d,) = WOTSPlusCSigs.digits(seed, h, sig[64]);
        for (uint256 i; i < 64; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusCSigs.chain(seed, i, sk[i], 0, d[i] - 1);
            assertFalse(WOTSPlusC.verify(seed, pk, h, sig), string.concat("short chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_signatureFromOtherKey_fails() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        bytes32[65] memory other = WOTSPlusCSigs.signWithCounter(WOTSPlusCSigs.deriveSecrets("other"), seed, h, sig[64]);
        assertFalse(WOTSPlusC.verify(seed, pk, h, other));
    }

    function test_allZero_publicKeyAndSignature_fails() public pure {
        bytes32[65] memory sig;
        assertFalse(WOTSPlusC.verify(bytes32(0), bytes32(0), bytes32(0), sig));
        assertFalse(WOTSPlusC.verify(bytes32(0), bytes32(0), bytes32(type(uint256).max), sig));
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    function testFuzz_tamperedSignature_fails(uint256 idx, uint256 index, bytes32 replacement) public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        index = bound(index, 0, 64);
        vm.assume(replacement != sig[index]);
        sig[index] = replacement;
        assertFalse(WOTSPlusC.verify(seed, pk, h, sig));
    }

    function testFuzz_matchesReference_arbitraryInputs(
        bytes32 publicSeed,
        bytes32 publicKey,
        bytes32 messageHash,
        bytes32[65] memory signature
    ) public pure {
        assertEq(
            WOTSPlusC.verify(publicSeed, publicKey, messageHash, signature),
            ReferenceWOTSPlusC.verify(publicSeed, publicKey, messageHash, signature)
        );
    }

    function testFuzz_matchesReference_partiallyValid(uint256 idx, uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 65) - 1;
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        for (uint256 i; i < 65; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        bool result = WOTSPlusC.verify(seed, pk, h, sig);
        assertEq(result, ReferenceWOTSPlusC.verify(seed, pk, h, sig));
        assertEq(result, corruptMask == 0);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _vecKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", field);
    }

    function _load65(string memory json, string memory key, string memory name)
        internal
        pure
        returns (bytes32[65] memory out)
    {
        bytes32[] memory arr = vm.parseJsonBytes32Array(json, key);
        require(arr.length == 65, string.concat(name, ": expected 65 elements"));
        for (uint256 i; i < 65; i++) {
            out[i] = arr[i];
        }
    }
}
