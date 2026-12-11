// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

// Plain WOTS is similar to Lamport sigs but has some differences.
// Instead of one secret from the private key signing one bit of the message hash,
// a secret can be hashed repeatedly (this is called a hash chain), `x` amount of times
// and each hash can be used as the secret for successive bits of the message hash.
// `x` is gotten from how many bits the Winternitz parameter, `w` can fit into.
// Each `x` bit is called a nibble.
// Also, the amount of secrets that will be needed is the message hash size i.e 256
// divided by `x` + `c` more secrets for the checksum.
// The checksum is important because hashes can be forward gotten which means if a nibble is 0,
// the signature of 1 up to the max value of that nibble can easily be gotten.
// The checksum works by creating a hash chain using the value from the sum of subtracting
// the value of each nibble by the max value of a nibble.
// So how many more secrets you'd need for `c` is basically the smallest amount of bits that can hold
// (the max value of `x` multiplied by the amount of secrets needed) all divided by the `x`.

/**
 * How key generation works:
 *  - Here let's use w=16. 16 values can be represented by 4 bits. So that means each secret can be hashed 4 times. `x` = 4.
 *  - secrets = 256 / 4 = 64.
 *  - `c` = max value of `x` * 64 = 960. This can fit in 12 bits / 4. which is 3 nibbles.
 *
 *  - In summary:
 *  -   w = 16
 *  -   x = 4
 *  -   secrets = 64
 *  -   c = 3
 *  -   privatekey = 67
 *
 *  - Generate 67 secrets.
 *  - In practice you can hash all 67 secrets 15 times to get 67 tops. These are your public key.
 *    It is around 2KB which is smaller than Lamports public key. This can all be hashed to get a 32 byte public key though.
 *
 * Signing:
 *  - Hash the message and split it into 64 `3` bit nibbles.
 *  - Compute the checksum by taking the sum of subtracting 15 from each nibble value.
 *    Write the checksum as 3 nibbles since that's `c which is the max nibble amount that it needs
 *  - This gives you 67 nibbles. Now you can sign it with your private key.
 *
 *  - For each nibble index, hash the corresponding index of your private key `nibble value` amount of times.
 *    So a value of 0 reveals the raw secret and a value of 15 is the top hash.
 *
 *
 * Verifying:
 *  - For each of the 67 signature values. Hashing it (15 - nibble value) amount of times should land at the corresponding top.
 */

library PlainWOTS {
    function verify(bytes32[67] memory publicKey, bytes32 messageHash, bytes32[67] memory signature)
        internal
        pure
        returns (bool)
    {
        uint256 checksum = 0;

        for (uint256 i; i < 67; i++) {
            (uint256 value, uint256 shiftBy) =
                i < 64 ? (uint256(messageHash), (252 - (i * 4))) : (checksum, (8 - ((i - 64) * 4)));

            uint256 nibble = (value >> shiftBy) & 15;
            uint256 check = 15 - nibble;

            bytes32 expectedTop = signature[i];
            for (uint256 j; j < check; j++) {
                expectedTop = keccak256(abi.encodePacked(expectedTop));
            }

            if (publicKey[i] != expectedTop) return false;

            if (i < 64) checksum += check;
        }

        return true;
    }
}
