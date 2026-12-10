// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

/**
 * Hypertrees
 *
 *  - Hypertrees improve on XMSS in that it supports the same huge size of one time keys
 *    without anyone having to build the tree or having to keep a cache of saved nodes.
 *    With a tree of height 22, that is about 4 million one time keys, you'd need to do billions
 *    of hashes before you get the public key and signing will need an auth path of 22 steps.
 *
 *    With hypertrees, instead of having a single tree of height 22, firstly you have a top tree of
 *    height 11. That is 2048 leaves instead of 4 million. The root of this tree is the public key.
 *    Each leaf is a WOTS+C public key and it is used to sign the root of a tree of its own called the
 *    bottom tree. This bottom tree is also of height 11 and its leaves are the one time signing WOTS+C keys
 *    that the owner will use.
 *
 *    This way, we only need to generate the leaves of a bottom tree only when we are using one of its 2048 leaves.
 *
 *    The benefit is that it is faster.
 */

import {WOTSPlusC} from "src/WOTS+C.sol";

library HypertreePlusWOTSPlusC {
    uint256 constant S = 600;
    uint256 constant H = 4; // We use height as 4 here.

    struct SigningPublicKeyInfo {
        bytes32 root;
        bytes32 publicSeed;
        bytes32 compressedSigningPublicKey;
        uint256 leafIndex;
        bytes32[H] topAuthPath;
        bytes32[H] bottomAuthPath;
    }

    struct Signature {
        /// The second to last index of the signature is R, random value for the signature.
        /// The last index of the signature is the counter that worked.
        bytes32[66] topSig;
        bytes32[66] bottomSig;
    }

    function verify(SigningPublicKeyInfo memory s, bytes32 messageHash, Signature memory sig)
        internal
        pure
        returns (bool)
    {
        // Verify the message signature.
        // WOTSPlusC.verify()
    }

    /// @dev The encoding of a leaf is keccak(publicSeed, parentHeight, parentIdx, l, r).
    function verifyMerkleTree(
        bytes32 value,
        uint256 layer,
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
            uint256 tree = index / (2 ** H);

            currentVal = index % 2 == 0
                ? keccak256(abi.encodePacked(publicSeed, layer, tree, parentHeight, parentIdx, currentVal, path[i]))
                : keccak256(abi.encodePacked(publicSeed, parentHeight, parentIdx, path[i], currentVal));

            index /= 2;
        }

        return currentVal == expectedRoot;
    }
}
