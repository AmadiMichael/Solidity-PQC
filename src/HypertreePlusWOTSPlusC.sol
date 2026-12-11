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
import {TREE_NODE_DOMAIN_SEPARATOR} from "src/Constants.sol";

library HypertreePlusWOTSPlusC {
    uint256 constant S = 600;
    uint256 constant H = 4; // We use height as 4 here.

    struct SigningPublicKeyInfo {
        bytes32 topRoot;
        bytes32 bottomRoot;
        bytes32 publicSeed;
        uint256 leafIndex;
        bytes32 topCompressedSigningPublicKey;
        bytes32 bottomCompressedSigningPublicKey;
        bytes32[H] topAuthPath;
        bytes32[H] bottomAuthPath;
    }

    struct Signature {
        /// The second to last index of the signature is R, random value for the signature.
        /// The last index of the signature is the counter that worked.
        bytes32[66] topSig;
        bytes32[66] bottomSig;
    }

    struct TreeNodeHashInputs {
        bytes32 value;
        uint256 layer;
        uint256 leafIndex;
        bytes32[H] path;
        bytes32 expectedRoot;
        bytes32 publicSeed;
    }

    function verify(SigningPublicKeyInfo memory s, bytes32 messageHash, Signature memory sig)
        internal
        pure
        returns (bool)
    {
        uint256 tree = s.leafIndex / (2 ** H);

        // Verify the message signature.
        bool isValid = WOTSPlusC.verify(
            WOTSPlusC.VerifyInputs(s.publicSeed, s.topRoot, 0, tree, s.leafIndex, s.bottomCompressedSigningPublicKey),
            messageHash,
            sig.bottomSig
        );
        if (!isValid) return false;

        // Verify the bottom compressed signing key is in the tree with root, bottomRoot.
        isValid = verifyMerkleTree(
            TreeNodeHashInputs(
                s.bottomCompressedSigningPublicKey, 0, s.leafIndex, s.bottomAuthPath, s.bottomRoot, s.publicSeed
            )
        );
        if (!isValid) return false;

        // Verify the bottomRoot is signed by the expected top leaf WOTS+C key.
        isValid = WOTSPlusC.verify(
            WOTSPlusC.VerifyInputs(s.publicSeed, bytes32(0), 1, 0, tree, s.topCompressedSigningPublicKey),
            s.bottomRoot,
            sig.topSig
        );
        if (!isValid) return false;

        // Verify the top compressed signing key is in the tree with root topRoot.
        isValid = verifyMerkleTree(
            TreeNodeHashInputs(s.topCompressedSigningPublicKey, 1, tree, s.topAuthPath, s.topRoot, s.publicSeed)
        );
        if (!isValid) return false;

        return true;
    }

    /// @dev The encoding of a leaf is keccak(publicSeed, parentHeight, parentIdx, l, r).
    function verifyMerkleTree(TreeNodeHashInputs memory treeNodeHashInputs) private pure returns (bool) {
        uint256 index = treeNodeHashInputs.leafIndex;
        bytes32 currentVal = treeNodeHashInputs.value;
        uint256 tree = index / (2 ** H);

        for (uint256 i; i < H; i++) {
            uint256 parentHeight = i + 1;
            uint256 parentIdx = index / 2;

            currentVal = index % 2 == 0
                ? keccak256(
                    abi.encodePacked(
                        treeNodeHashInputs.publicSeed,
                        treeNodeHashInputs.layer,
                        tree,
                        TREE_NODE_DOMAIN_SEPARATOR,
                        parentHeight,
                        parentIdx,
                        currentVal,
                        treeNodeHashInputs.path[i]
                    )
                )
                : keccak256(
                    abi.encodePacked(
                        treeNodeHashInputs.publicSeed,
                        treeNodeHashInputs.layer,
                        tree,
                        TREE_NODE_DOMAIN_SEPARATOR,
                        parentHeight,
                        parentIdx,
                        treeNodeHashInputs.path[i],
                        currentVal
                    )
                );

            index /= 2;
        }

        return currentVal == treeNodeHashInputs.expectedRoot;
    }
}
