// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {WOTSPlus} from "src/WOTS+.sol";

/// Test-side signer. Spec (w = 16, see test/vectors/gen_wotsplus_vectors.py):
///   F(seed, i, s, x) = keccak256(abi.encodePacked(seed, uint256 i, uint256 s, x))
///                      i = chain index, s = absolute step (the hash taking position s -> s + 1)
///   sk[i]  = keccak256(privateSeed || uint256(i))
///   pk[i]  = F-chain of sk[i] through steps 0..14;  pk[67] = publicSeed
///   digits = 64 message nibbles ++ 3 checksum nibbles, most-significant nibble first
///   sig[i] = F-chain of sk[i] through steps 0..digit-1
library WOTSPlusSigs {
    uint256 internal constant LEN1 = 64;
    uint256 internal constant LEN = 67;
    uint256 internal constant MAX = 15;

    function F(bytes32 seed, uint256 i, uint256 s, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, i, s, x));
    }

    /// Hashes `x`, which sits at position `start` of chain `i`, forward `steps` times.
    function chain(bytes32 seed, uint256 i, bytes32 x, uint256 start, uint256 steps) internal pure returns (bytes32) {
        for (uint256 s = start; s < start + steps; s++) {
            x = F(seed, i, s, x);
        }
        return x;
    }

    function deriveSecrets(bytes memory privateSeed) internal pure returns (bytes32[67] memory sk) {
        for (uint256 i; i < LEN; i++) {
            sk[i] = keccak256(abi.encodePacked(privateSeed, i));
        }
    }

    function toPublicKey(bytes32[67] memory sk, bytes32 seed) internal pure returns (bytes32[68] memory pk) {
        for (uint256 i; i < LEN; i++) {
            pk[i] = chain(seed, i, sk[i], 0, MAX);
        }
        pk[67] = seed;
    }

    function nibble(bytes32 messageHash, uint256 i) internal pure returns (uint256) {
        return (uint256(messageHash) >> (4 * (LEN1 - 1 - i))) & 15;
    }

    function checksum(bytes32 messageHash) internal pure returns (uint256 c) {
        for (uint256 i; i < LEN1; i++) {
            c += MAX - nibble(messageHash, i);
        }
    }

    function digits(bytes32 messageHash) internal pure returns (uint256[67] memory d) {
        for (uint256 i; i < LEN1; i++) {
            d[i] = nibble(messageHash, i);
        }
        uint256 c = checksum(messageHash);
        for (uint256 j; j < 3; j++) {
            d[LEN1 + j] = (c >> (4 * (2 - j))) & 15;
        }
    }

    function signHash(bytes32[67] memory sk, bytes32 seed, bytes32 messageHash)
        internal
        pure
        returns (bytes32[67] memory sig)
    {
        uint256[67] memory d = digits(messageHash);
        for (uint256 i; i < LEN; i++) {
            sig[i] = chain(seed, i, sk[i], 0, d[i]);
        }
    }

    function fromNibbles(uint256[64] memory n) internal pure returns (bytes32) {
        uint256 v;
        for (uint256 i; i < LEN1; i++) {
            v |= n[i] << (4 * (LEN1 - 1 - i));
        }
        return bytes32(v);
    }
}

/// Independent reference verifier for differential fuzzing.
library ReferenceWOTSPlus {
    function verify(bytes32[68] memory pk, bytes32 messageHash, bytes32[67] memory sig)
        internal
        pure
        returns (bool ok)
    {
        uint256[67] memory d = WOTSPlusSigs.digits(messageHash);
        ok = true;
        for (uint256 i; i < 67; i++) {
            if (WOTSPlusSigs.chain(pk[67], i, sig[i], d[i], 15 - d[i]) != pk[i]) ok = false;
        }
    }
}

contract WOTSPlusTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/wotsplus.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 40;

    bytes32 internal seed;
    bytes32[67] internal sk;
    bytes32[68] internal pk;

    function setUp() public {
        seed = keccak256("WOTSPlusTest public seed");
        sk = WOTSPlusSigs.deriveSecrets("WOTSPlusTest private seed");
        pk = WOTSPlusSigs.toPublicKey(sk, seed);
    }

    function _sign(bytes32 h) internal view returns (bytes32[67] memory) {
        return WOTSPlusSigs.signHash(sk, seed, h);
    }

    /*//////////////////////////////////////////////////////////////
                        KNOWN-ANSWER TEST VECTORS
    //////////////////////////////////////////////////////////////*/

    /// Vectors from an independent pure-Python implementation (test/vectors/gen_wotsplus_vectors.py).
    /// Each failing vector is logged by name; the JSON also holds its expected `digits` and `checksum`.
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

            bytes32[68] memory publicKey = _loadPublicKey(json, vm.parseJsonString(json, _vecKey(count, ".key")));
            bytes32[67] memory signature = _toFixed(vm.parseJsonBytes32Array(json, _vecKey(count, ".signature")), name);

            if (WOTSPlus.verify(publicKey, messageHash, signature) != expected) {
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

        bytes32 seedA = keccak256("sol-pqc wotsplus KAT public seed A");
        bytes32[67] memory skA = WOTSPlusSigs.deriveSecrets("sol-pqc wotsplus KAT private seed A");
        bytes32[68] memory pkA = WOTSPlusSigs.toPublicKey(skA, seedA);
        bytes32[68] memory pkJson = _loadPublicKey(json, "keyA");
        for (uint256 i; i < 68; i++) {
            assertEq(pkA[i], pkJson[i], "keyA mismatch vs Python reference");
        }

        uint256 checked;
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            if (keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key")))) != keccak256("keyA")) continue;

            string memory name = vm.parseJsonString(json, _vecKey(v, ".name"));
            bytes32 h = vm.parseJsonBytes32(json, _vecKey(v, ".messageHash"));
            bytes32[67] memory expectedSig = _toFixed(vm.parseJsonBytes32Array(json, _vecKey(v, ".signature")), name);
            uint256[] memory expectedDigits = vm.parseJsonUintArray(json, _vecKey(v, ".digits"));

            assertEq(WOTSPlusSigs.checksum(h), vm.parseJsonUint(json, _vecKey(v, ".checksum")), name);
            uint256[67] memory d = WOTSPlusSigs.digits(h);
            bytes32[67] memory sig = WOTSPlusSigs.signHash(skA, seedA, h);
            for (uint256 i; i < 67; i++) {
                assertEq(d[i], expectedDigits[i], name);
                assertEq(sig[i], expectedSig[i], name);
            }
            checked++;
        }
        assertGt(checked, 0);
    }

    /*//////////////////////////////////////////////////////////////
                          VALID SIGNATURES
    //////////////////////////////////////////////////////////////*/

    function test_valid_allZeroDigest_maxChecksum() public view {
        bytes32 h = bytes32(0);
        assertEq(WOTSPlusSigs.checksum(h), 960);
        assertTrue(WOTSPlus.verify(pk, h, _sign(h)));
    }

    function test_valid_allOnesDigest_zeroChecksum() public view {
        bytes32 h = bytes32(type(uint256).max);
        assertEq(WOTSPlusSigs.checksum(h), 0);
        bytes32[67] memory sig = _sign(h);
        for (uint256 i; i < 64; i++) {
            assertEq(sig[i], pk[i]);
        }
        assertTrue(WOTSPlus.verify(pk, h, sig));
    }

    function test_valid_edgeDigests() public view {
        bytes32[6] memory digests = [
            bytes32(0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef),
            bytes32(0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210),
            bytes32(uint256(0xf)),
            bytes32(uint256(0xf) << 252),
            bytes32(0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5),
            keccak256("")
        ];
        for (uint256 i; i < digests.length; i++) {
            assertTrue(WOTSPlus.verify(pk, digests[i], _sign(digests[i])), vm.toString(digests[i]));
        }
    }

    /// Every digit value 0..15 at every chain position verifies (exercises every start step of every chain).
    function test_valid_everyDigitValue() public view {
        for (uint256 v; v < 16; v++) {
            uint256[64] memory n;
            for (uint256 i; i < 64; i++) {
                n[i] = (v + i) % 16;
            }
            bytes32 h = WOTSPlusSigs.fromNibbles(n);
            assertTrue(WOTSPlus.verify(pk, h, _sign(h)), string.concat("rotation ", vm.toString(v)));
        }
    }

    function test_valid_distinctChecksumDigits() public view {
        uint256[64] memory n;
        for (uint256 i; i < 44; i++) {
            n[i] = 15;
        }
        n[63] = 9;
        bytes32 h = WOTSPlusSigs.fromNibbles(n);
        assertEq(WOTSPlusSigs.checksum(h), 0x123);
        uint256[67] memory d = WOTSPlusSigs.digits(h);
        assertEq(d[64], 1);
        assertEq(d[65], 2);
        assertEq(d[66], 3);
        assertTrue(WOTSPlus.verify(pk, h, _sign(h)));
    }

    function test_nibbleOrder_isMostSignificantFirst() public view {
        bytes32 h = bytes32(uint256(0xf) << 252);
        bytes32[67] memory sig = _sign(h);
        assertEq(sig[0], pk[0], "nibble 0 should be the highest 4 bits");
        assertEq(sig[63], sk[63], "nibble 63 should be the lowest 4 bits");
        assertTrue(WOTSPlus.verify(pk, h, sig));
    }

    /*//////////////////////////////////////////////////////////////
                       WOTS+ TWEAK BINDING
    //////////////////////////////////////////////////////////////*/

    /// pk[67] is the public seed: changing it (chain tops unchanged) must reject.
    function test_publicSeedChanged_fails() public view {
        bytes32 h = keccak256("seed");
        bytes32[68] memory publicKey = pk;
        publicKey[67] = keccak256("another seed");
        assertFalse(WOTSPlus.verify(publicKey, h, _sign(h)));
    }

    /// Same secrets under a different public seed give a different, independent key.
    function test_sameSecretsOtherSeed() public view {
        bytes32 otherSeed = keccak256("other seed");
        bytes32[68] memory otherPk = WOTSPlusSigs.toPublicKey(sk, otherSeed);
        bytes32 h = keccak256("x");
        for (uint256 i; i < 67; i++) {
            assertTrue(otherPk[i] != pk[i]);
        }
        assertTrue(WOTSPlus.verify(otherPk, h, WOTSPlusSigs.signHash(sk, otherSeed, h)));
        assertFalse(WOTSPlus.verify(pk, h, WOTSPlusSigs.signHash(sk, otherSeed, h)));
        assertFalse(WOTSPlus.verify(otherPk, h, _sign(h)));
    }

    /// Chains built with untweaked keccak256 (Plain WOTS) must not verify.
    function test_plainKeccakChains_fail() public view {
        bytes32 h = keccak256("plain");
        uint256[67] memory d = WOTSPlusSigs.digits(h);
        bytes32[67] memory sig;
        bytes32[68] memory publicKey;
        for (uint256 i; i < 67; i++) {
            bytes32 x = sk[i];
            for (uint256 s; s < 15; s++) {
                if (s == d[i]) sig[i] = x;
                x = keccak256(abi.encodePacked(x));
            }
            if (d[i] == 15) sig[i] = x;
            publicKey[i] = x;
        }
        publicKey[67] = seed;
        assertFalse(WOTSPlus.verify(publicKey, h, sig));
    }

    /// With all 67 secrets identical, the chain index tweak still makes every chain distinct, signing works,
    /// and moving a value between two chains with the same digit is rejected.
    function test_identicalSecrets_chainIndexSeparatesChains() public view {
        bytes32[67] memory same;
        for (uint256 i; i < 67; i++) {
            same[i] = keccak256("one secret");
        }
        bytes32[68] memory publicKey = WOTSPlusSigs.toPublicKey(same, seed);
        for (uint256 i; i < 67; i++) {
            for (uint256 j = i + 1; j < 67; j++) {
                assertTrue(publicKey[i] != publicKey[j], "chain tops collide");
            }
        }

        bytes32 h = keccak256("identical secrets");
        bytes32[67] memory sig = WOTSPlusSigs.signHash(same, seed, h);
        assertTrue(WOTSPlus.verify(publicKey, h, sig));

        uint256[67] memory d = WOTSPlusSigs.digits(h);
        uint256 swaps;
        for (uint256 a; a < 67; a++) {
            for (uint256 b = a + 1; b < 67; b++) {
                if (d[a] != d[b] || d[a] == 0) continue;
                (sig[a], sig[b]) = (sig[b], sig[a]);
                assertFalse(WOTSPlus.verify(publicKey, h, sig), "swapped chains accepted");
                (sig[a], sig[b]) = (sig[b], sig[a]);
                swaps++;
            }
        }
        assertGt(swaps, 0);
    }

    /// A value hashed with the step indices of a different depth must be rejected at every chain.
    function test_wrongStepIndex_everyChain() public view {
        bytes32 h = keccak256("step binding");
        uint256[67] memory d = WOTSPlusSigs.digits(h);
        bytes32[67] memory sig = _sign(h);
        for (uint256 i; i < 67; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            // Same number of hashes, but step indices start at 1 instead of 0.
            bytes32 x = sk[i];
            for (uint256 s = 1; s <= d[i]; s++) {
                x = WOTSPlusSigs.F(seed, i, s, x);
            }
            sig[i] = x;
            assertFalse(WOTSPlus.verify(pk, h, sig), string.concat("wrong step index accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    /// A value computed under another chain's index must be rejected at every chain.
    function test_wrongChainIndex_everyChain() public view {
        bytes32 h = keccak256("chain binding");
        uint256[67] memory d = WOTSPlusSigs.digits(h);
        bytes32[67] memory sig = _sign(h);
        for (uint256 i; i < 67; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusSigs.chain(seed, (i + 1) % 67, sk[i], 0, d[i]);
            assertFalse(WOTSPlus.verify(pk, h, sig), string.concat("wrong chain index accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    /*//////////////////////////////////////////////////////////////
                        GENERIC WOTS REJECTIONS
    //////////////////////////////////////////////////////////////*/

    function test_tamperedSignature_everyIndex() public view {
        bytes32 h = keccak256("tamper me");
        bytes32[67] memory sig = _sign(h);
        for (uint256 i; i < 67; i++) {
            bytes32 original = sig[i];
            sig[i] = original ^ bytes32(uint256(1));
            assertFalse(WOTSPlus.verify(pk, h, sig), string.concat("tampered element accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_tamperedPublicKey_everyIndex() public view {
        bytes32 h = keccak256("pk tamper");
        bytes32[67] memory sig = _sign(h);
        bytes32[68] memory publicKey = pk;
        for (uint256 i; i < 68; i++) {
            bytes32 original = publicKey[i];
            publicKey[i] = original ^ bytes32(uint256(1) << 200);
            assertFalse(WOTSPlus.verify(publicKey, h, sig), string.concat("tampered pk accepted at ", vm.toString(i)));
            publicKey[i] = original;
        }
    }

    function test_wrongMessage_everyNibbleChanged() public view {
        bytes32 h = keccak256("original message");
        bytes32[67] memory sig = _sign(h);
        for (uint256 i; i < 64; i++) {
            for (uint256 delta = 1; delta < 16; delta += 7) {
                bytes32 other = h ^ bytes32(delta << (4 * i));
                assertFalse(
                    WOTSPlus.verify(pk, other, sig),
                    string.concat("wrong message accepted, bit offset ", vm.toString(4 * i))
                );
            }
        }
    }

    /// Advancing a message chain one step (raising that nibble) without lowering the checksum must fail.
    function test_forwardForgery_everyMessageNibble() public view {
        bytes32[67] memory sig = _sign(bytes32(0));
        for (uint256 i; i < 64; i++) {
            uint256[64] memory n;
            n[i] = 1;
            bytes32[67] memory forged = sig;
            forged[i] = WOTSPlusSigs.F(seed, i, 0, sig[i]);
            assertFalse(
                WOTSPlus.verify(pk, WOTSPlusSigs.fromNibbles(n), forged),
                string.concat("forward forgery accepted, nibble ", vm.toString(i))
            );
        }
    }

    function test_checksumChainAdvanced_fails() public view {
        bytes32 h = keccak256("checksum advance");
        uint256[67] memory d = WOTSPlusSigs.digits(h);
        bytes32[67] memory sig = _sign(h);
        uint256 tried;
        for (uint256 i = 64; i < 67; i++) {
            if (d[i] == 15) continue;
            bytes32[67] memory bad = sig;
            bad[i] = WOTSPlusSigs.F(seed, i, d[i], sig[i]);
            assertFalse(WOTSPlus.verify(pk, h, bad));
            tried++;
        }
        assertGt(tried, 0);
    }

    function test_chainOneStepShort_everyIndex() public view {
        bytes32 h = keccak256("one short");
        uint256[67] memory d = WOTSPlusSigs.digits(h);
        bytes32[67] memory sig = _sign(h);
        for (uint256 i; i < 67; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSPlusSigs.chain(seed, i, sk[i], 0, d[i] - 1);
            assertFalse(WOTSPlus.verify(pk, h, sig), string.concat("short chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_signatureFromOtherKey_fails() public view {
        bytes32 h = keccak256("msg");
        assertFalse(WOTSPlus.verify(pk, h, WOTSPlusSigs.signHash(WOTSPlusSigs.deriveSecrets("other"), seed, h)));
    }

    function test_allZero_publicKeyAndSignature_fails() public pure {
        bytes32[68] memory publicKey;
        bytes32[67] memory sig;
        assertFalse(WOTSPlus.verify(publicKey, bytes32(0), sig));
        assertFalse(WOTSPlus.verify(publicKey, bytes32(type(uint256).max), sig));
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    function testFuzz_validSignature(bytes memory privateSeed, bytes32 publicSeed, bytes32 messageHash) public pure {
        bytes32[67] memory s = WOTSPlusSigs.deriveSecrets(privateSeed);
        assertTrue(
            WOTSPlus.verify(
                WOTSPlusSigs.toPublicKey(s, publicSeed), messageHash, WOTSPlusSigs.signHash(s, publicSeed, messageHash)
            )
        );
    }

    function testFuzz_validSignature_message(bytes memory message) public view {
        assertTrue(WOTSPlus.verify(pk, keccak256(message), _sign(keccak256(message))));
    }

    function testFuzz_differentMessage_fails(bytes32 signed, bytes32 other) public view {
        vm.assume(signed != other);
        assertFalse(WOTSPlus.verify(pk, other, _sign(signed)));
    }

    function testFuzz_differentPublicSeed_fails(bytes32 messageHash, bytes32 otherSeed) public view {
        vm.assume(otherSeed != seed);
        bytes32[68] memory publicKey = pk;
        publicKey[67] = otherSeed;
        assertFalse(WOTSPlus.verify(publicKey, messageHash, _sign(messageHash)));
    }

    function testFuzz_tamperedSignature_fails(bytes32 messageHash, uint256 index, bytes32 replacement) public view {
        index = bound(index, 0, 66);
        bytes32[67] memory sig = _sign(messageHash);
        vm.assume(replacement != sig[index]);
        sig[index] = replacement;
        assertFalse(WOTSPlus.verify(pk, messageHash, sig));
    }

    /// Forward-hash chains of a signature on `signed` towards any `target` with every nibble >= signed's.
    function testFuzz_forwardForgery_fails(bytes32 signed, bytes32 raise) public view {
        uint256[64] memory n;
        for (uint256 i; i < 64; i++) {
            uint256 a = WOTSPlusSigs.nibble(signed, i);
            uint256 b = WOTSPlusSigs.nibble(raise, i);
            n[i] = a > b ? a : b;
        }
        bytes32 target = WOTSPlusSigs.fromNibbles(n);
        vm.assume(target != signed);

        uint256[67] memory sd = WOTSPlusSigs.digits(signed);
        uint256[67] memory td = WOTSPlusSigs.digits(target);
        bytes32[67] memory forged = _sign(signed);
        for (uint256 i; i < 67; i++) {
            if (td[i] >= sd[i]) forged[i] = WOTSPlusSigs.chain(seed, i, forged[i], sd[i], td[i] - sd[i]);
        }
        assertFalse(WOTSPlus.verify(pk, target, forged));
    }

    function testFuzz_matchesReference_arbitraryInputs(
        bytes32[68] memory publicKey,
        bytes32 messageHash,
        bytes32[67] memory signature
    ) public pure {
        assertEq(
            WOTSPlus.verify(publicKey, messageHash, signature),
            ReferenceWOTSPlus.verify(publicKey, messageHash, signature)
        );
    }

    function testFuzz_matchesReference_partiallyValid(bytes32 messageHash, uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 67) - 1;
        bytes32[67] memory sig = _sign(messageHash);
        for (uint256 i; i < 67; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        bool result = WOTSPlus.verify(pk, messageHash, sig);
        assertEq(result, ReferenceWOTSPlus.verify(pk, messageHash, sig));
        assertEq(result, corruptMask == 0);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _vecKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", field);
    }

    function _loadPublicKey(string memory json, string memory keyName) internal pure returns (bytes32[68] memory out) {
        bytes32[] memory arr = vm.parseJsonBytes32Array(json, string.concat(".keys.", keyName));
        require(arr.length == 68, "bad public key length");
        for (uint256 i; i < 68; i++) {
            out[i] = arr[i];
        }
    }

    function _toFixed(bytes32[] memory arr, string memory name) internal pure returns (bytes32[67] memory out) {
        require(arr.length == 67, string.concat(name, ": bad signature length"));
        for (uint256 i; i < 67; i++) {
            out[i] = arr[i];
        }
    }
}
