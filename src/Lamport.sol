// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

// Lamport relies on the fact that a hash is easy to compute forward and should be impossible to reverse.
// Your public key are the hashes and verifying means revealing the preimages.

/**
 * How key generation works:
 *  - You create 256 pairs of 32 byte secrets. That's 512 secrets. This is your private key. Which is 32 byte * 512 secrets = 16KB
 *  - Hash each secret individually into 256 bits and arrange them in the same pair order as the step above.
 *    That's 512 hashes. This is your public key and should be made public. This is also 16KB.
 *
 *
 * Signing:
 *  - Hash the message into 256 bits.
 *  - For each bit of the message and its index, where the bit value is 0, you reveal the 0th secret of the corresponding index of the private key.
 *    where the bit value is 1, you reveal the 1st secret of the corresponding index of the private key.
 *  - The signature are the 256 revealed secrets. This is 8KB.
 *
 *
 * Verifying:
 *  - Hash the message into 256 bits.
 *  - For each revealed secret check that when hashed it corresponds to the public key in the same position. If all checks passes then the signature is correct.
 */

library Lamport {
    function verify(bytes32[2][256] memory publicKey, bytes32 messageHash, bytes32[256] memory signature)
        internal
        pure
        returns (bool)
    {
        for (uint256 i; i < 256; i++) {
            // Get the bit based on the index.
            uint256 bit = (uint256(messageHash) >> (255 - i)) & 1;

            // Exit early for invalid sigs.
            if (keccak256(abi.encodePacked(signature[i])) != publicKey[i][bit]) return false;
        }

        return true;
    }
}
