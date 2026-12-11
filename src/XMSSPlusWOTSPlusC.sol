// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

/**
 * This is XMSS + WOTS+C.
 *
 * This works by having a merkle tree where all the leaves are 32 bytes compressed WOTS+C public keys
 * which are generated from one seed secret.
 * This allows for having 2**height_of_the_tree possible signing keys all represented the root of the tree
 * which is not the public key.
 *
 * Signing:
 *  - Works as it does in WOTS+C
 *  - Extra inputs needed include:
 *      - Expected root (public key) and the public seed
 *      - The signing key leaf index
 *      - Merkle path (also called auth path)
 *
 *
 * Verifying:
 *  - Verify the signing public key is in the tree of the root public key.
 *  - Verify the WOTS+C signature.
 */

import {WOTSPlusC} from "src/WOTS+C.sol";

library XMSSPlusWOTSPlusC {
    uint256 constant S = 600;
    uint256 constant H = 4;

    struct SigningPublicKeyInfo {
        bytes32 root;
        bytes32 publicSeed;
        bytes32 compressedSigningPublicKey;
        uint256 leafIndex;
        bytes32[H] authPath;
    }

    /// @dev The second to last index of the signature is R, random value for the signature.
    /// @dev The last index of the signature is the counter that worked.
    function verify(SigningPublicKeyInfo memory s, bytes32 messageHash, bytes32[66] memory signature)
        internal
        pure
        returns (bool)
    {
        // Verify the WOTS+C signature.
        bool isValidSig = WOTSPlusC.verify(
            WOTSPlusC.VerifyInputs(s.publicSeed, s.root, 0, 0, s.leafIndex, s.compressedSigningPublicKey),
            messageHash,
            signature
        );
        if (!isValidSig) return false;

        // Check that `s.compressedSigningPublicKey` is in the tree with root `s.root` using `s.authPath` and `s.leafIndex`.
        return verifyMerkleTree(s.compressedSigningPublicKey, s.leafIndex, s.authPath, s.root, s.publicSeed);
    }

    /// @dev The encoding of a leaf is keccak(publicSeed, parentHeight, parentIdx, l, r).
    function verifyMerkleTree(
        bytes32 value,
        uint256 leafIndex,
        bytes32[H] memory path,
        bytes32 expectedRoot,
        bytes32 publicSeed
    ) private pure returns (bool) {
        uint256 index = leafIndex;
        bytes32 currentVal = value;
        for (uint256 i; i < H; i++) {
            uint256 parentHeight = i + 1;
            uint256 parentIdx = index / 2;
            currentVal = index % 2 == 0
                ? keccak256(abi.encodePacked(publicSeed, parentHeight, parentIdx, currentVal, path[i]))
                : keccak256(abi.encodePacked(publicSeed, parentHeight, parentIdx, path[i], currentVal));

            index /= 2;
        }

        return currentVal == expectedRoot;
    }
}
