// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {PlainWOTS} from "src/PlainWOTS.sol";

/// Test-side signer. Spec (w = 16, see test/vectors/gen_plainwots_vectors.py):
///   nibble i  = (uint256(h) >> 4(63 - i)) & 15 for i < 64   (most-significant nibble first, like Lamport)
///   checksum  = sum(15 - nibble_i)                         (0 ..= 960)
///   digit 64+j = (checksum >> 4(2 - j)) & 15 for j < 3      (most-significant nibble first)
///   sig[i]    = H^digit_i(sk[i]),  pk[i] = H^15(sk[i]),  H(x) = keccak256(abi.encodePacked(x))
library WOTSSigs {
    uint256 internal constant LEN1 = 64;
    uint256 internal constant LEN = 67;
    uint256 internal constant MAX = 15;

    function chain(bytes32 x, uint256 steps) internal pure returns (bytes32) {
        for (uint256 i; i < steps; i++) {
            x = keccak256(abi.encodePacked(x));
        }
        return x;
    }

    /// privateKey[i] = keccak256(seed || uint256(i)), same as the Python generator.
    function deriveKey(bytes memory seed) internal pure returns (bytes32[67] memory privateKey) {
        for (uint256 i; i < LEN; i++) {
            privateKey[i] = keccak256(abi.encodePacked(seed, i));
        }
    }

    function toPublicKey(bytes32[67] memory privateKey) internal pure returns (bytes32[67] memory publicKey) {
        for (uint256 i; i < LEN; i++) {
            publicKey[i] = chain(privateKey[i], MAX);
        }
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

    function signHash(bytes32[67] memory privateKey, bytes32 messageHash)
        internal
        pure
        returns (bytes32[67] memory signature)
    {
        uint256[67] memory d = digits(messageHash);
        for (uint256 i; i < LEN; i++) {
            signature[i] = chain(privateKey[i], d[i]);
        }
    }

    function sign(bytes32[67] memory privateKey, bytes memory message) internal pure returns (bytes32[67] memory) {
        return signHash(privateKey, keccak256(message));
    }

    function fromNibbles(uint256[64] memory n) internal pure returns (bytes32) {
        uint256 v;
        for (uint256 i; i < LEN1; i++) {
            v |= n[i] << (4 * (LEN1 - 1 - i));
        }
        return bytes32(v);
    }
}

/// Independent reference verifier for differential fuzzing: computes all digits up front.
library ReferenceWOTS {
    function verify(bytes32[67] memory publicKey, bytes32 messageHash, bytes32[67] memory signature)
        internal
        pure
        returns (bool ok)
    {
        uint256[67] memory d = WOTSSigs.digits(messageHash);
        ok = true;
        for (uint256 i; i < 67; i++) {
            if (WOTSSigs.chain(signature[i], 15 - d[i]) != publicKey[i]) ok = false;
        }
    }
}

contract PlainWOTSTest is Test {
    string internal constant VECTORS_PATH = "test/vectors/plainwots.json";
    uint256 internal constant EXPECTED_VECTOR_COUNT = 33;

    bytes32[67] internal sk;
    bytes32[67] internal pk;

    function setUp() public {
        sk = WOTSSigs.deriveKey("PlainWOTSTest default key");
        pk = WOTSSigs.toPublicKey(sk);
    }

    /*//////////////////////////////////////////////////////////////
                        KNOWN-ANSWER TEST VECTORS
    //////////////////////////////////////////////////////////////*/

    /// Vectors from an independent pure-Python implementation (test/vectors/gen_plainwots_vectors.py).
    /// Each failing vector is reported by name; the JSON also holds its expected `digits` and `checksum`.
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

            bytes32[67] memory publicKey = _loadPublicKey(json, vm.parseJsonString(json, _vecKey(count, ".key")));
            bytes32[67] memory signature = _toFixed(vm.parseJsonBytes32Array(json, _vecKey(count, ".signature")), name);

            if (PlainWOTS.verify(publicKey, messageHash, signature) != expected) {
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

        bytes32[67] memory skA = WOTSSigs.deriveKey("sol-pqc plainwots KAT key A");
        bytes32[67] memory pkA = _loadPublicKey(json, "keyA");
        bytes32[67] memory pkB = _loadPublicKey(json, "keyB");
        bytes32[67] memory pkASol = WOTSSigs.toPublicKey(skA);
        bytes32[67] memory pkBSol = WOTSSigs.toPublicKey(WOTSSigs.deriveKey("sol-pqc plainwots KAT key B"));
        for (uint256 i; i < 67; i++) {
            assertEq(pkASol[i], pkA[i], "keyA mismatch vs Python reference");
            assertEq(pkBSol[i], pkB[i], "keyB mismatch vs Python reference");
        }

        // Every keyA-valid vector: signature, digits and checksum must match.
        uint256 checked;
        for (uint256 v; vm.keyExistsJson(json, _vecKey(v, "")); v++) {
            if (!vm.parseJsonBool(json, _vecKey(v, ".valid"))) continue;
            if (keccak256(bytes(vm.parseJsonString(json, _vecKey(v, ".key")))) != keccak256("keyA")) continue;

            string memory name = vm.parseJsonString(json, _vecKey(v, ".name"));
            bytes32 h = vm.parseJsonBytes32(json, _vecKey(v, ".messageHash"));
            bytes32[67] memory expectedSig = _toFixed(vm.parseJsonBytes32Array(json, _vecKey(v, ".signature")), name);
            uint256[] memory expectedDigits = vm.parseJsonUintArray(json, _vecKey(v, ".digits"));

            assertEq(WOTSSigs.checksum(h), vm.parseJsonUint(json, _vecKey(v, ".checksum")), name);
            uint256[67] memory d = WOTSSigs.digits(h);
            bytes32[67] memory sig = WOTSSigs.signHash(skA, h);
            for (uint256 i; i < 67; i++) {
                assertEq(d[i], expectedDigits[i], name);
                assertEq(sig[i], expectedSig[i], name);
            }
            checked++;
        }
        assertGt(checked, 0);
    }

    /*//////////////////////////////////////////////////////////////
                          DETERMINISTIC CASES
    //////////////////////////////////////////////////////////////*/

    function test_valid_allZeroDigest_maxChecksum() public view {
        bytes32 h = bytes32(0);
        assertEq(WOTSSigs.checksum(h), 960);
        assertTrue(PlainWOTS.verify(pk, h, WOTSSigs.signHash(sk, h)));
    }

    function test_valid_allOnesDigest_zeroChecksum() public view {
        bytes32 h = bytes32(type(uint256).max);
        assertEq(WOTSSigs.checksum(h), 0);
        // Every digit is 15 except the checksum digits, so the signature is the public key + 3 raw secrets.
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        for (uint256 i; i < 64; i++) {
            assertEq(sig[i], pk[i]);
        }
        assertTrue(PlainWOTS.verify(pk, h, sig));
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
            assertTrue(PlainWOTS.verify(pk, digests[i], WOTSSigs.signHash(sk, digests[i])), vm.toString(digests[i]));
        }
    }

    /// Checksum with three distinct non-zero digits (0x123) exercises every checksum chain independently.
    function test_valid_distinctChecksumDigits() public view {
        uint256[64] memory n;
        for (uint256 i; i < 44; i++) {
            n[i] = 15;
        }
        n[63] = 9; // 19 zero nibbles (285) + (15 - 9) = 291 = 0x123
        bytes32 h = WOTSSigs.fromNibbles(n);
        assertEq(WOTSSigs.checksum(h), 0x123);
        uint256[67] memory d = WOTSSigs.digits(h);
        assertEq(d[64], 1, "checksum digits should be most-significant first");
        assertEq(d[65], 2);
        assertEq(d[66], 3);
        assertTrue(PlainWOTS.verify(pk, h, WOTSSigs.signHash(sk, h)));
    }

    /// Nibble order is most-significant first (consistent with Lamport): nibble 0 is the top 4 bits.
    /// A signature built least-significant-nibble first must be rejected.
    function test_nibbleOrder_isMostSignificantFirst() public view {
        bytes32 h = bytes32(uint256(0xf) << 252); // nibble 0 == 15, every other nibble 0
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        assertEq(sig[0], pk[0], "nibble 0 should be the highest 4 bits");
        assertEq(sig[63], sk[63], "nibble 63 should be the lowest 4 bits");
        assertTrue(PlainWOTS.verify(pk, h, sig));

        bytes32[67] memory lsbFirst;
        uint256 c;
        for (uint256 i; i < 64; i++) {
            uint256 n = (uint256(h) >> (4 * i)) & 15;
            c += 15 - n;
            lsbFirst[i] = WOTSSigs.chain(sk[i], n);
        }
        for (uint256 j; j < 3; j++) {
            lsbFirst[64 + j] = WOTSSigs.chain(sk[64 + j], (c >> (4 * j)) & 15);
        }
        assertFalse(PlainWOTS.verify(pk, h, lsbFirst), "least-significant-first signature accepted");
    }

    /// Corrupting any single signature element (message or checksum part) must be rejected.
    function test_tamperedSignature_everyIndex() public view {
        bytes32 h = keccak256("tamper me");
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        for (uint256 i; i < 67; i++) {
            bytes32 original = sig[i];
            sig[i] = original ^ bytes32(uint256(1));
            assertFalse(PlainWOTS.verify(pk, h, sig), string.concat("tampered element accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    /// Corrupting any public key element must be rejected.
    function test_tamperedPublicKey_everyIndex() public view {
        bytes32 h = keccak256("pk tamper");
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        bytes32[67] memory publicKey = pk;
        for (uint256 i; i < 67; i++) {
            bytes32 original = publicKey[i];
            publicKey[i] = original ^ bytes32(uint256(1) << 200);
            assertFalse(PlainWOTS.verify(publicKey, h, sig), string.concat("tampered pk accepted at ", vm.toString(i)));
            publicKey[i] = original;
        }
    }

    /// Changing any single message nibble to any other value must be rejected.
    function test_wrongMessage_everyNibbleChanged() public view {
        bytes32 h = keccak256("original message");
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        for (uint256 i; i < 64; i++) {
            for (uint256 delta = 1; delta < 16; delta += 7) {
                bytes32 other = h ^ bytes32(delta << (4 * i));
                assertFalse(
                    PlainWOTS.verify(pk, other, sig), string.concat("wrong message accepted, nibble ", vm.toString(i))
                );
            }
        }
    }

    /// Core WOTS attack: advancing any message chain forward (raising that nibble) without being able to
    /// lower the checksum chains must be rejected. Tried at every message nibble position.
    function test_forwardForgery_everyMessageNibble() public view {
        bytes32 h = bytes32(0); // all nibbles 0: every position can be advanced
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        for (uint256 i; i < 64; i++) {
            bytes32 forgedHash = bytes32(uint256(1) << (4 * (63 - i)));
            bytes32[67] memory forged = sig;
            forged[i] = keccak256(abi.encodePacked(sig[i]));
            assertFalse(
                PlainWOTS.verify(pk, forgedHash, forged),
                string.concat("forward forgery accepted, nibble ", vm.toString(i))
            );
        }
    }

    /// Advancing a checksum chain forward must be rejected.
    function test_checksumChainAdvanced_fails() public view {
        bytes32 h = keccak256("checksum advance");
        uint256[67] memory d = WOTSSigs.digits(h);
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        uint256 tried;
        for (uint256 i = 64; i < 67; i++) {
            if (d[i] == 15) continue;
            bytes32[67] memory bad = sig;
            bad[i] = keccak256(abi.encodePacked(sig[i]));
            assertFalse(
                PlainWOTS.verify(pk, h, bad), string.concat("advanced checksum chain accepted at ", vm.toString(i))
            );
            tried++;
        }
        assertGt(tried, 0);
    }

    /// Every chain one step short must be rejected.
    function test_chainOneStepShort_everyIndex() public view {
        bytes32 h = keccak256("one short");
        uint256[67] memory d = WOTSSigs.digits(h);
        bytes32[67] memory sig = WOTSSigs.signHash(sk, h);
        for (uint256 i; i < 67; i++) {
            if (d[i] == 0) continue;
            bytes32 original = sig[i];
            sig[i] = WOTSSigs.chain(sk[i], d[i] - 1);
            assertFalse(PlainWOTS.verify(pk, h, sig), string.concat("short chain accepted at ", vm.toString(i)));
            sig[i] = original;
        }
    }

    function test_signatureFromOtherKey_fails() public view {
        bytes32 h = keccak256("msg");
        assertFalse(PlainWOTS.verify(pk, h, WOTSSigs.signHash(WOTSSigs.deriveKey("other"), h)));
    }

    function test_publicKeyAsSignature_fails() public view {
        // Accepting pk as a signature would require every digit to be 15, which the checksum forbids.
        assertFalse(PlainWOTS.verify(pk, bytes32(type(uint256).max), pk));
        assertFalse(PlainWOTS.verify(pk, keccak256("x"), pk));
    }

    function test_allZero_publicKeyAndSignature_fails() public pure {
        bytes32[67] memory publicKey;
        bytes32[67] memory sig;
        assertFalse(PlainWOTS.verify(publicKey, bytes32(0), sig));
        assertFalse(PlainWOTS.verify(publicKey, bytes32(type(uint256).max), sig));
    }

    /*//////////////////////////////////////////////////////////////
                                 FUZZ
    //////////////////////////////////////////////////////////////*/

    function testFuzz_validSignature(bytes memory seed, bytes32 messageHash) public pure {
        bytes32[67] memory privateKey = WOTSSigs.deriveKey(seed);
        assertTrue(
            PlainWOTS.verify(WOTSSigs.toPublicKey(privateKey), messageHash, WOTSSigs.signHash(privateKey, messageHash))
        );
    }

    function testFuzz_validSignature_message(bytes memory message) public view {
        assertTrue(PlainWOTS.verify(pk, keccak256(message), WOTSSigs.sign(sk, message)));
    }

    function testFuzz_differentMessage_fails(bytes32 signed, bytes32 other) public view {
        vm.assume(signed != other);
        assertFalse(PlainWOTS.verify(pk, other, WOTSSigs.signHash(sk, signed)));
    }

    function testFuzz_tamperedSignature_fails(bytes32 messageHash, uint256 index, bytes32 replacement) public view {
        index = bound(index, 0, 66);
        bytes32[67] memory sig = WOTSSigs.signHash(sk, messageHash);
        vm.assume(replacement != sig[index]);
        sig[index] = replacement;
        assertFalse(PlainWOTS.verify(pk, messageHash, sig));
    }

    /// Given a signature on `signed`, forward-hash its chains to sign any `target` whose every nibble is
    /// >= the signed nibble. The checksum part cannot be lowered, so the forgery must fail.
    function testFuzz_forwardForgery_fails(bytes32 signed, bytes32 raise) public view {
        uint256[64] memory n;
        for (uint256 i; i < 64; i++) {
            uint256 a = WOTSSigs.nibble(signed, i);
            uint256 b = WOTSSigs.nibble(raise, i);
            n[i] = a > b ? a : b;
        }
        bytes32 target = WOTSSigs.fromNibbles(n);
        vm.assume(target != signed);

        bytes32[67] memory sig = WOTSSigs.signHash(sk, signed);
        bytes32[67] memory forged = sig;
        for (uint256 i; i < 64; i++) {
            forged[i] = WOTSSigs.chain(sig[i], n[i] - WOTSSigs.nibble(signed, i));
        }
        // Best an attacker can do for the checksum: advance chains only where the target digit is higher.
        uint256[67] memory sd = WOTSSigs.digits(signed);
        uint256[67] memory td = WOTSSigs.digits(target);
        for (uint256 i = 64; i < 67; i++) {
            if (td[i] >= sd[i]) forged[i] = WOTSSigs.chain(sig[i], td[i] - sd[i]);
        }
        assertFalse(PlainWOTS.verify(pk, target, forged));
    }

    /// Differential test against an independently structured verifier on arbitrary inputs.
    function testFuzz_matchesReference_arbitraryInputs(
        bytes32[67] memory publicKey,
        bytes32 messageHash,
        bytes32[67] memory signature
    ) public pure {
        assertEq(
            PlainWOTS.verify(publicKey, messageHash, signature), ReferenceWOTS.verify(publicKey, messageHash, signature)
        );
    }

    /// Differential test on valid signatures with a fuzzed set of corrupted elements.
    function testFuzz_matchesReference_partiallyValid(bytes32 messageHash, uint256 corruptMask) public view {
        corruptMask &= (uint256(1) << 67) - 1;
        bytes32[67] memory sig = WOTSSigs.signHash(sk, messageHash);
        for (uint256 i; i < 67; i++) {
            if ((corruptMask >> i) & 1 == 1) sig[i] = ~sig[i];
        }
        bool result = PlainWOTS.verify(pk, messageHash, sig);
        assertEq(result, ReferenceWOTS.verify(pk, messageHash, sig));
        assertEq(result, corruptMask == 0);
    }

    /*//////////////////////////////////////////////////////////////
                                HELPERS
    //////////////////////////////////////////////////////////////*/

    function _vecKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", field);
    }

    function _loadPublicKey(string memory json, string memory keyName)
        internal
        pure
        returns (bytes32[67] memory publicKey)
    {
        bytes32[] memory arr = vm.parseJsonBytes32Array(json, string.concat(".keys.", keyName));
        require(arr.length == 67, "bad public key length");
        for (uint256 i; i < 67; i++) {
            publicKey[i] = arr[i];
        }
    }

    function _toFixed(bytes32[] memory arr, string memory name) internal pure returns (bytes32[67] memory out) {
        require(arr.length == 67, string.concat(name, ": bad signature length"));
        for (uint256 i; i < 67; i++) {
            out[i] = arr[i];
        }
    }
}
