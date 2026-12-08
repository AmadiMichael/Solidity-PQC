#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/XMSSPlusWOTSPlusC.sol.

Independent reference implementation; WOTS+C pieces are reused from gen_wotsplusc_vectors.py.

Scheme (H = 4, 16 leaves):
  - leaf L keypair      : sk[L][i] = keccak256(privateSeed || uint256(L) || uint256(i)), i < 64
                          top[L][i] = WOTS+C chain of sk[L][i] (steps 0..14, tweaked with publicSeed)
                          leaf[L]  = compressed WOTS+C public key (sequential fold of the 64 tops)
                          (all leaves share one publicSeed)
  - tree                : parent at height h (1..H), index j = keccak256(publicSeed || uint256(h) || uint256(j) || left || right)
                          where left/right are its children at height h - 1, index 2j / 2j + 1; root = public key
  - auth path           : authPath[k] = sibling of node (L >> k) at level k, bottom-up
  - verify              : leafIndex < 2^H; walk up from leaf using bit k of leafIndex at level k
                          (0 -> current node is the left child); result == root;
                          then WOTS+C verify(publicSeed, leaf, messageHash, signature)
  - WOTS+C signature    : exactly as test/vectors/gen_wotsplusc_vectors.py (digest does not include
                          the leaf index, so one ground counter per message works for every leaf)

Usage:  python3 test/vectors/gen_xmss_wotsplusc_vectors.py > test/vectors/xmss_wotsplusc.json
"""

import json
import os
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lamport_vectors import keccak256, u256, hx  # noqa: E402
from gen_wotsplusc_vectors import (  # noqa: E402
    S, MAX, LEN, chain, compress, digest, digits_of, grind, verify as wots_verify,
)

H = 4
NLEAVES = 1 << H


def leaf_secrets(private_seed, L):
    return [keccak256(private_seed + u256(L) + u256(i)) for i in range(LEN)]


def leaf_key(private_seed, seed, L):
    sk = leaf_secrets(private_seed, L)
    tops = [chain(seed, sk[i], i, 0, MAX) for i in range(LEN)]
    return sk, compress(tops)


def node(seed, height, idx, left, right):
    return keccak256(seed + u256(height) + u256(idx) + left + right)


def build_tree(leaves, seed, variant="correct"):
    """variant != "correct" builds deliberately mis-encoded trees for invalid vectors."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        h = len(levels)  # height of the parents being built
        nxt = []
        for j in range(len(prev) // 2):
            l, r = prev[2 * j], prev[2 * j + 1]
            if variant == "correct":
                nxt.append(node(seed, h, j, l, r))
            elif variant == "untweaked":
                nxt.append(keccak256(l + r))
            elif variant == "height0based":
                nxt.append(node(seed, h - 1, j, l, r))
            elif variant == "childIndex":
                nxt.append(node(seed, h, 2 * j, l, r))
            elif variant == "noSeed":
                nxt.append(keccak256(u256(h) + u256(j) + l + r))
            elif variant == "heightIdxSwapped":
                nxt.append(node(seed, j, h, l, r))
            else:
                raise ValueError(variant)
        levels.append(nxt)
    return levels  # levels[H] == [root]


def auth_path(levels, L):
    return [levels[k][(L >> k) ^ 1] for k in range(H)]


def merkle_ok(seed, leaf, L, path, root):
    if L >= NLEAVES:
        return False
    cur = leaf
    for k in range(H):
        parent = L >> (k + 1)
        cur = node(seed, k + 1, parent, cur, path[k]) if ((L >> k) & 1) == 0 else node(seed, k + 1, parent, path[k], cur)
    return cur == root


def verify(root, seed, leaf, L, path, mh, sig):
    return merkle_ok(seed, leaf, L, path, root) and wots_verify((seed, leaf), mh, sig)


def wots_sign(sk, seed, mh, c):
    ctr = u256(c)
    d = digits_of(digest(seed, mh, ctr))
    return [chain(seed, sk[i], i, 0, d[i]) for i in range(LEN)] + [ctr]


class Key:
    def __init__(self, name, private_seed, seed):
        self.name, self.private_seed, self.seed = name, private_seed, seed
        self.sks, self.leaves = zip(*(leaf_key(private_seed, seed, L) for L in range(NLEAVES)))
        self.levels = build_tree(self.leaves, seed)
        self.root = self.levels[H][0]


def main():
    A = Key("keyA", b"sol-pqc xmss KAT private seed A", keccak256(b"sol-pqc xmss KAT public seed A"))
    B = Key("keyB", b"sol-pqc xmss KAT private seed B", keccak256(b"sol-pqc xmss KAT public seed B"))

    messages = {
        "hello world": b"hello world",
        "empty message": b"",
        "multi-block message (300 bytes)": bytes(range(256)) + b"xmss" * 11,
        "other message": b"other message",
    }
    jobs = {(A.name, n): (A.seed, keccak256(m), S, 0, True) for n, m in messages.items()}
    jobs[(B.name, "key B message")] = (B.seed, keccak256(b"key B message"), S, 0, True)
    with Pool() as pool:
        ctr = dict(zip(jobs, pool.map(grind, list(jobs.values()))))

    vectors = []

    def add(name, key, leaf, L, path, mh, sig, valid, message=None, root=None, seed=None):
        root = key.root if root is None else root
        seed = key.seed if seed is None else seed
        assert verify(root, seed, leaf, L, path, mh, sig) == valid, f"reference self-check failed: {name}"
        vectors.append({
            "name": name,
            "root": hx(root),
            "publicSeed": hx(seed),
            "compressedSigningPublicKey": hx(leaf),
            "leafIndex": hx(u256(L)),
            "authPath": [hx(p) for p in path],
            "messageHash": hx(mh),
            "signature": [hx(s) for s in sig],
            "counter": int.from_bytes(sig[64], "big"),
            "valid": valid,
            "hasMessage": message is not None,
            "message": hx(message if message is not None else b""),
        })

    def honest(key, L, msg_name, message):
        mh = keccak256(message)
        sig = wots_sign(key.sks[L], key.seed, mh, ctr[(key.name, msg_name)])
        return key.leaves[L], L, auth_path(key.levels, L), mh, sig

    # ----- Valid. ------------------------------------------------------------
    for L in range(NLEAVES):
        add(f"valid/keyA/leaf {L}/hello world", A, *honest(A, L, "hello world", b"hello world"), True, b"hello world")
    for L, n in ((3, "empty message"), (10, "multi-block message (300 bytes)"), (6, "other message")):
        add(f"valid/keyA/leaf {L}/{n}", A, *honest(A, L, n, messages[n]), True, messages[n])
    add("valid/keyB/leaf 9/key B message", B, *honest(B, 9, "key B message", b"key B message"), True, b"key B message")

    # ----- Invalid: Merkle layer. --------------------------------------------
    for L in (5, 10, 6, 13):
        leaf, _, path, mh, sig = honest(A, L, "hello world", b"hello world")
        for k in range(H):
            add(f"invalid/leaf {L}: leafIndex bit {k} flipped ({L ^ (1 << k)})", A, leaf, L ^ (1 << k), path, mh, sig, False)

    for L in (0, 5, 15):
        leaf, _, path, mh, sig = honest(A, L, "hello world", b"hello world")
        for bad in (L + 16, L + 32, L | (1 << 255), (1 << 256) - NLEAVES + L):
            add(f"invalid/leaf {L}: out-of-range leafIndex {hex(bad)} aliasing it", A, leaf, bad, path, mh, sig, False)

    leaf, L, path, mh, sig = honest(A, 6, "hello world", b"hello world")
    for k in range(H):
        p = list(path)
        p[k] = bytes(x ^ y for x, y in zip(p[k], b"\x00" * 31 + b"\x01"))
        add(f"invalid/leaf 6: auth path level {k} corrupted", A, leaf, L, p, mh, sig, False)
    add("invalid/leaf 6: auth path levels reversed", A, leaf, L, list(reversed(path)), mh, sig, False)
    add("invalid/leaf 6: auth path of leaf 9", A, leaf, L, auth_path(A.levels, 9), mh, sig, False)
    add("invalid/leaf 6: siblings hashed in swapped order (index 6 ^ 15)", A, leaf, L ^ 15, path, mh, sig, False)

    # Trees over the right leaves but with a mis-encoded node hash: (root, auth path) are self-consistent.
    for variant, desc in (
        ("untweaked", "node = keccak256(left || right)"),
        ("noSeed", "node hash without public seed"),
        ("height0based", "parent height counted from 0"),
        ("childIndex", "left child index instead of parent index"),
        ("heightIdxSwapped", "height and index swapped"),
    ):
        lv = build_tree(A.leaves, A.seed, variant)
        add(f"invalid/leaf 6: tree built with {desc}", A, leaf, L, auth_path(lv, L), mh, sig, False, root=lv[H][0])
    lvB = build_tree(A.leaves, B.seed)
    add("invalid/leaf 6: tree tweaked with key B's public seed", A, leaf, L, auth_path(lvB, L), mh, sig, False, root=lvB[H][0])

    # Wrong root.
    add("invalid/leaf 6: root of key B", A, leaf, L, path, mh, sig, False, root=B.root)
    add("invalid/leaf 6: root = the leaf itself", A, leaf, L, path, mh, sig, False, root=leaf)
    add("invalid/leaf 6: root = level-3 node", A, leaf, L, path, mh, sig, False, root=A.levels[3][0])
    add("invalid/leaf 6: zero root", A, leaf, L, path, mh, sig, False, root=b"\x00" * 32)

    # ----- Invalid: key / signature mismatch. --------------------------------
    leaf9, L9, path9, _, _ = honest(A, 9, "hello world", b"hello world")
    add("invalid/signature by leaf 6, presented with leaf 9's key, path and index", A, leaf9, L9, path9, mh, sig, False)
    add("invalid/signature by leaf 6, presented with leaf 9's key and leaf 6's path/index", A, leaf9, L, path, mh, sig, False)
    leafB, _, pathB, mhB, sigB = honest(B, 6, "key B message", b"key B message")
    add("invalid/key B leaf 6 signature against key A root", A, leafB, 6, pathB, mhB, sigB, False)

    # ----- Invalid: WOTS+C layer (Merkle proof valid). -----------------------
    add("invalid/leaf 6: wrong public seed", A, leaf, L, path, mh, sig, False, seed=B.seed)
    mh2 = keccak256(b"other message")
    add("invalid/leaf 6: signature for 'hello world' checked against 'other message'", A, leaf, L, path, mh2, sig, False)
    bad = list(sig)
    bad[64] = u256(int.from_bytes(sig[64], "big") + 1)
    add("invalid/leaf 6: counter + 1", A, leaf, L, path, mh, bad, False)
    for i in (0, 63):
        bad = list(sig)
        bad[i] = bytes(x ^ y for x, y in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/leaf 6: WOTS+C element {i} corrupted", A, leaf, L, path, mh, bad, False)
    d = digits_of(digest(A.seed, mh, sig[64]))
    i = next(i for i in range(LEN) if d[i] < MAX)
    bad = list(sig)
    bad[i] = chain(A.seed, bad[i], i, d[i], 1)
    add(f"invalid/leaf 6: WOTS+C chain {i} advanced one step", A, leaf, L, path, mh, bad, False)

    out = {
        "H": H,
        "S": S,
        "keys": {k.name: {"root": hx(k.root), "publicSeed": hx(k.seed), "leaves": [hx(x) for x in k.leaves]} for k in (A, B)},
        "counters": {f"{k}/{n}": c for (k, n), c in ctr.items()},
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
