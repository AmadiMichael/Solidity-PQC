// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

// WOTS+ is like Plain WOTS but with a few changes:
/**
 * 1) The hashed value is not just H(value). It is not H(publicseed, chain, step, value).
 *    Where publicSeed is a public value published with the public key, chain is the chain index,
 *    in the case of the Plain WOTS impl, from 0 to 66. And step is the how deep into the recursive hashes we are.
 *    in the case of the Plain WOTS impl, from 0 to 15.
 *
 *    This is relevant because with Plain WOTS, as more signatures are made with the same private key,
 *    more earlier steps are revealed and a forgery gets more likely. With this modification,
 *    even if 2 secrets are the same the chain and step index will never be the same so the hash won't be the same either.
 *
 * 2) The second change is that instead of storing 67 secrets like in Plain WOTS, we can have a single seed and then generate
 *    each chains preimage from it by hashing it with the chain's index. That way the private key becomes 32 bytes or less instead of ~ 2KB.
 *
 * So basically Plain WOTS is secure only as long as no one can invert a specific hash at any point in the system.
 * WOTS+ is secure as long as no one can invert a specific hash at its `specific spot`. This lets you use smaller hashes too.
 *
 */

library WOTSPlus {
    /// @dev The last index of the public key should be the public seed.
    function verify(bytes32[68] memory publicKey, bytes32 messageHash, bytes32[67] memory signature)
        internal
        pure
        returns (bool)
    {
        uint256 checksum = 0;

        for (uint256 i; i < 67; i++) {
            (uint256 value, uint256 shiftBy) =
                i < 64 ? (uint256(messageHash), (252 - (i * 4))) : (checksum, (8 - ((i - 64) * 4)));

            uint256 nibble = (uint256(value) >> shiftBy) & 15;
            uint256 check = 15 - nibble;

            bytes32 expectedTop = signature[i];
            for (uint256 j; j < check; j++) {
                // i is the chain, j is the step.
                expectedTop = keccak256(abi.encodePacked(publicKey[67], i, nibble + j, expectedTop));
            }
            if (publicKey[i] != expectedTop) return false;

            if (i < 64) checksum += check;
        }

        return true;
    }
}
