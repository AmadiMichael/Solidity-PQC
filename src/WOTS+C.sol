// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

/**
 *  WOTS+C changes the signing and verifying pattern. Instead of doing checksum hash chains,
 *  The hashed message when split into chunks must add up exactly to a fixed target S.
 *  The signer makes this happen by trying counters from 0. The correct counter is given to the verifier
 *  who just checks that the sum adds up.
 *
 *
 *  Signing:
 *      - Hash the message with a counter (starting from 0), address (chain and step set to 0) and public seed.
 *      - Split the hash into chunks called digits. The size of each digit is dependent on `w` as in previous schemes.
 *      - If they do not add up to S increment the counter and try again.
 *      - Once they do sign the digits with your private key just like in WOTS+ and put the counter in the signature.
 *
 *
 *  Verifying:
 *      - Get the counter from the signature.
 *      - Hash the expected public seed, chain, step, message, counter.
 *      - Split the digest into digits, here we use w=16.
 *      - Check that each digit add up to S.
 *      - Finish each chain from signature up to the expected top.
 */

import {
    COUNTER_HASH_DOMAIN_SEPARATOR,
    CHAIN_STEPS_DOMAIN_SEPARATOR,
    LEAF_COMPRESSION_DOMAIN_SEPARATOR
} from "src/Constants.sol";

library WOTSPlusC {
    uint256 constant S = 600;
    uint256 constant R_INDEX = 64;
    uint256 constant COUNTER_INDEX = 65;

    struct VerifyInputs {
        bytes32 publicSeed;
        bytes32 root;
        uint256 layer;
        uint256 tree;
        uint256 leafIndex;
        bytes32 publicKey;
    }

    /// @dev The second to last index of the signature is R, random value for the signature.
    /// @dev The last index of the signature is the counter that worked.
    /// @dev The leafIndex should be 0 if WOTS+C is not being used in a tree.
    /// @dev The root, layer and tree should be 0 if WOTS+C is not being used in a hypertree.
    function verify(VerifyInputs memory verifyInputs, bytes32 messageHash, bytes32[66] memory signature)
        internal
        pure
        returns (bool)
    {
        // Check valid signature.
        // Get digest.
        // If the layer is 1, then we are at the top tree signing a bottom root of layer 0
        // so no need to make a digest.
        bytes32 digest = verifyInputs.layer == 1
            ? messageHash
            : keccak256(abi.encodePacked(signature[R_INDEX], verifyInputs.root, verifyInputs.leafIndex, messageHash));
        // Get the counter hash.
        bytes32 counterHash = keccak256(
            abi.encodePacked(
                verifyInputs.publicSeed,
                verifyInputs.layer,
                verifyInputs.tree,
                COUNTER_HASH_DOMAIN_SEPARATOR,
                verifyInputs.leafIndex,
                digest,
                signature[COUNTER_INDEX]
            )
        );
        // Split into digits.
        uint256[] memory digits = new uint256[](64);
        uint256 sum = 0;
        for (uint256 i; i < 64; i++) {
            sum += digits[i] = (uint256(counterHash) >> (252 - (i * 4))) & 15;
        }
        if (sum != S) return false;

        // Check signature.
        bytes32[] memory publicKeys = new bytes32[](64);
        for (uint256 i; i < 64; i++) {
            bytes32 expectedTop = signature[i];
            for (uint256 j; j < 15 - digits[i]; j++) {
                expectedTop = keccak256(
                    abi.encodePacked(
                        verifyInputs.publicSeed,
                        verifyInputs.layer,
                        verifyInputs.tree,
                        CHAIN_STEPS_DOMAIN_SEPARATOR,
                        verifyInputs.leafIndex,
                        i,
                        digits[i] + j,
                        expectedTop
                    )
                );
            }
            publicKeys[i] = expectedTop;
        }

        bytes32 expectedPublicKey = keccak256(
            abi.encodePacked(
                verifyInputs.publicSeed,
                verifyInputs.layer,
                verifyInputs.tree,
                LEAF_COMPRESSION_DOMAIN_SEPARATOR,
                verifyInputs.leafIndex,
                publicKeys
            )
        );
        return verifyInputs.publicKey == expectedPublicKey;
    }
}
