// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {WOTSPlusC} from "src/WOTS+C.sol";

/// Test-side signer. Spec (w = 16, 64 chains, S = 600; see test/vectors/gen_wotsplusc_vectors.py):
///   F(seed, i, s, x) = keccak256(abi.encodePacked(seed, uint256 i, uint256 s, x))   (absolute step s)
///   sk[i]  = keccak256(privateSeed || uint256(i));  pk[i] = F-chain of sk[i], steps 0..14;  pk[64] = publicSeed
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

    function toPublicKey(bytes32[64] memory sk, bytes32 seed) internal pure returns (bytes32[65] memory pk) {
        for (uint256 i; i < LEN; i++) {
            pk[i] = chain(seed, i, sk[i], 0, MAX);
        }
        pk[64] = seed;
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
    function verify(bytes32[65] memory pk, bytes32 messageHash, bytes32[65] memory sig) internal pure returns (bool) {
        (uint256[64] memory d, uint256 sum) = WOTSPlusCSigs.digits(pk[64], messageHash, sig[64]);
        bool ok = sum == 600;
        for (uint256 i; i < 64; i++) {
            if (WOTSPlusCSigs.chain(pk[64], i, sig[i], d[i], 15 - d[i]) != pk[i]) ok = false;
        }
        return ok;
    }
}

contract WOTSPlusCTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/wotsplusc.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 36;

    bytes32 internal seed;
    bytes32[64] internal sk;
    bytes32[65] internal pk;

    /// Valid (messageHash, counter) pairs for key A, taken from the vectors (grinding in fuzz runs is too slow).
    bytes32[] internal validHashes;
    bytes32[] internal validCounters;

    function setUp() public {
        seed = keccak256("sol-pqc wotsplusc KAT public seed A");
        sk = WOTSPlusCSigs.deriveSecrets("sol-pqc wotsplusc KAT private seed A");
        pk = WOTSPlusCSigs.toPublicKey(sk, seed);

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

            bytes32[65] memory publicKey =
                _load65(json, string.concat(".keys.", vm.parseJsonString(json, _vecKey(count, ".key"))), name);
            bytes32[65] memory signature = _load65(json, _vecKey(count, ".signature"), name);

            if (WOTSPlusC.verify(publicKey, messageHash, signature) != expected) {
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

        bytes32[65] memory pkJson = _load65(json, ".keys.keyA", "keyA");
        for (uint256 i; i < 65; i++) {
            assertEq(pk[i], pkJson[i], "keyA mismatch vs Python reference");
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
        assertTrue(WOTSPlusC.verify(pk, keccak256(""), WOTSPlusCSigs.signWithCounter(sk, seed, keccak256(""), c)));
    }

    /*//////////////////////////////////////////////////////////////
                         VALID SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_valid_allKeyAPairs() public view {
        for (uint256 v; v < validHashes.length; v++) {
            (bytes32 h, bytes32[65] memory sig) = _valid(v);
            assertTrue(WOTSPlusC.verify(pk, h, sig), vm.toString(h));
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
            assertEq(WOTSPlusC.verify(pk, h, sig), sum == 600, string.concat("counter ", vm.toString(c)));
        }
    }

    function testFuzz_sumCheck_honestChains(bytes32 messageHash, bytes32 counter) public view {
        (, uint256 sum) = WOTSPlusCSigs.digits(seed, messageHash, counter);
        bytes32[65] memory sig = WOTSPlusCSigs.signWithCounter(sk, seed, messageHash, counter);
        assertEq(WOTSPlusC.verify(pk, messageHash, sig), sum == 600);
    }

    /*//////////////////////////////////////////////////////////////
                     COUNTER / MESSAGE BINDING
    //////////////////////////////////////////////////////////////*/

    function test_counterChanged_fails() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        bytes32 counter = sig[64];
        for (uint256 delta = 1; delta <= 16; delta++) {
            sig[64] = bytes32(uint256(counter) + delta);
            assertFalse(WOTSPlusC.verify(pk, h, sig));
            sig[64] = bytes32(uint256(counter) - (uint256(counter) >= delta ? delta : 0));
            if (sig[64] != counter) assertFalse(WOTSPlusC.verify(pk, h, sig));
        }
    }

    /// Each valid pair's counter must not validate any other pair's message with the same chain values.
    function test_counterOfOtherMessage_fails() public view {
        for (uint256 a; a < validHashes.length; a++) {
            (, bytes32[65] memory sig) = _valid(a);
            for (uint256 b; b < validHashes.length; b++) {
                if (validHashes[a] == validHashes[b]) continue;
                assertFalse(WOTSPlusC.verify(pk, validHashes[b], sig));
            }
        }
    }

    function testFuzz_differentMessage_fails(uint256 idx, bytes32 other) public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        vm.assume(other != h);
        assertFalse(WOTSPlusC.verify(pk, other, sig));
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
                assertFalse(WOTSPlusC.verify(pk, validHashes[b], forged));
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
        bytes32[65] memory publicKey = pk;
        publicKey[64] = keccak256("another seed");
        assertFalse(WOTSPlusC.verify(publicKey, h, sig));
    }

    function testFuzz_differentPublicSeed_fails(uint256 idx, bytes32 otherSeed) public view {
        vm.assume(otherSeed != seed);
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        bytes32[65] memory publicKey = pk;
        publicKey[64] = otherSeed;
        assertFalse(WOTSPlusC.verify(publicKey, h, sig));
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
            assertFalse(WOTSPlusC.verify(pk, h, sig), string.concat("wrong step index accepted at ", vm.toString(i)));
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
            assertFalse(WOTSPlusC.verify(pk, h, sig), string.concat("wrong chain index accepted at ", vm.toString(i)));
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
            assertFalse(WOTSPlusC.verify(pk, h, sig), string.concat("tampered element accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_tamperedPublicKey_everyIndex() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(1);
        bytes32[65] memory publicKey = pk;
        for (uint256 i; i < 65; i++) {
            bytes32 original = publicKey[i];
            publicKey[i] = original ^ bytes32(uint256(1) << 200);
            assertFalse(WOTSPlusC.verify(publicKey, h, sig), string.concat("tampered pk accepted at ", vm.toString(i)));
            publicKey[i] = original;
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
            assertFalse(WOTSPlusC.verify(pk, h, sig), string.concat("advanced chain accepted at ", vm.toString(i)));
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
            assertFalse(WOTSPlusC.verify(pk, h, sig), string.concat("short chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_signatureFromOtherKey_fails() public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(0);
        bytes32[65] memory other = WOTSPlusCSigs.signWithCounter(WOTSPlusCSigs.deriveSecrets("other"), seed, h, sig[64]);
        assertFalse(WOTSPlusC.verify(pk, h, other));
    }

    function test_allZero_publicKeyAndSignature_fails() public pure {
        bytes32[65] memory publicKey;
        bytes32[65] memory sig;
        assertFalse(WOTSPlusC.verify(publicKey, bytes32(0), sig));
        assertFalse(WOTSPlusC.verify(publicKey, bytes32(type(uint256).max), sig));
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    function testFuzz_tamperedSignature_fails(uint256 idx, uint256 index, bytes32 replacement) public view {
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        index = bound(index, 0, 64);
        vm.assume(replacement != sig[index]);
        sig[index] = replacement;
        assertFalse(WOTSPlusC.verify(pk, h, sig));
    }

    function testFuzz_matchesReference_arbitraryInputs(
        bytes32[65] memory publicKey,
        bytes32 messageHash,
        bytes32[65] memory signature
    ) public pure {
        assertEq(
            WOTSPlusC.verify(publicKey, messageHash, signature),
            ReferenceWOTSPlusC.verify(publicKey, messageHash, signature)
        );
    }

    function testFuzz_matchesReference_partiallyValid(uint256 idx, uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 65) - 1;
        (bytes32 h, bytes32[65] memory sig) = _valid(idx);
        for (uint256 i; i < 65; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        bool result = WOTSPlusC.verify(pk, h, sig);
        assertEq(result, ReferenceWOTSPlusC.verify(pk, h, sig));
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
