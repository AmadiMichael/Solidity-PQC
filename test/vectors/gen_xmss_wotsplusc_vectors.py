#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/XMSSPlusWOTSPlusC.sol.

Independent reference implementation; WOTS+C pieces are reused from gen_wotsplusc_vectors.py.

Scheme (H = 4, 16 leaves):
  - leaf L keypair      : sk[L][i] = keccak256(privateSeed || uint256(L) || uint256(i)), i < 64
                          leaf[L]  = compressed WOTS+C public key of those secrets at address
                                     (layer 0, tree 0, leafIndex L) (all leaves share one publicSeed)
  - tree                : node at height h (1..H), index j = keccak256(publicSeed || uint256(h) || uint256(j) || left || right)
                          where left/right are its children at height h - 1, index 2j / 2j + 1; root = public key
  - auth path           : authPath[k] = sibling of node (L >> k) at level k, bottom-up
  - verify              : leafIndex < 2^H; walk up from leaf using bit k of leafIndex at level k
                          (0 -> current node is the left child); result == root;
                          and WOTS+C verify(publicSeed, root, layer 0, tree 0, leafIndex, leaf, messageHash, signature)
  - WOTS+C signature    : as test/vectors/gen_wotsplusc_vectors.py, with root = the XMSS root and
                          address (0, 0, L) (so every leaf grinds its own counter).
                          R = keccak256("R" || message || uint256(L)) (deterministic for reproducibility)

Usage:  python3 test/vectors/gen_xmss_wotsplusc_vectors.py > test/vectors/xmss_wotsplusc.json
"""

import json
import os
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lamport_vectors import keccak256, u256, hx  # noqa: E402
from gen_wotsplusc_vectors import (  # noqa: E402
    S, MAX, LEN, chain, digits_for, grind, keygen, make_R, sign_digits, verify as wots_verify,
)

H = 4
NLEAVES = 1 << H
ZERO = b"\x00" * 32


def leaf_secrets(private_seed, L):
    return [keccak256(private_seed + u256(L) + u256(i)) for i in range(LEN)]


def leaf_key(private_seed, seed, L):
    sk = leaf_secrets(private_seed, L)
    return sk, keygen(sk, seed, (0, 0, L))[1]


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
    return merkle_ok(seed, leaf, L, path, root) and wots_verify(seed, root, (0, 0, L), leaf, mh, sig)


class Key:
    def __init__(self, name, private_seed, seed):
        self.name, self.private_seed, self.seed = name, private_seed, seed
        self.sks, self.leaves = zip(*(leaf_key(private_seed, seed, L) for L in range(NLEAVES)))
        self.levels = build_tree(self.leaves, seed)
        self.root = self.levels[H][0]


def main():
    A = Key("keyA", b"sol-pqc xmss KAT private seed A", keccak256(b"sol-pqc xmss KAT public seed A"))
    B = Key("keyB", b"sol-pqc xmss KAT private seed B", keccak256(b"sol-pqc xmss KAT public seed B"))
    keys = {A.name: A, B.name: B}

    messages = {
        "hello world": b"hello world",
        "empty message": b"",
        "multi-block message (300 bytes)": bytes(range(256)) + b"xmss" * 11,
        "other message": b"other message",
        "key B message": b"key B message",
    }
    # (key, leaf, message name) for every valid signature, plus WOTS+C contexts for invalid ones.
    signs = [(A.name, L, "hello world") for L in range(NLEAVES)]
    signs += [(A.name, 3, "empty message"), (A.name, 10, "multi-block message (300 bytes)"),
              (A.name, 6, "other message"), (B.name, 9, "key B message"), (B.name, 6, "key B message")]

    def job(key, L, name, root=None, addr=None):
        k = keys[key]
        root = k.root if root is None else root
        addr = (0, 0, L) if addr is None else addr
        mh = keccak256(messages[name])
        return (k.seed, addr, make_R(messages[name], u256(L)), root, mh, S, 0, "correct")

    jobs = {s: job(*s) for s in signs}
    # Leaf 6 "hello world" signed in the wrong WOTS+C context.
    jobs["standalone"] = job(A.name, 6, "hello world", root=ZERO, addr=(0, 0, 0))
    jobs["leafIndex7"] = job(A.name, 6, "hello world", addr=(0, 0, 7))
    jobs["tree1"] = job(A.name, 6, "hello world", addr=(0, 1, 6))
    jobs["layer1"] = job(A.name, 6, "hello world", addr=(1, 0, 6))
    jobs["rootB"] = job(A.name, 6, "hello world", root=B.root)

    with Pool() as pool:
        ctr = dict(zip(jobs, pool.map(grind, list(jobs.values()))))

    def wots_sign(key, L, name, c, root=None, addr=None):
        k = keys[key]
        root = k.root if root is None else root
        addr = (0, 0, L) if addr is None else addr
        R = make_R(messages[name], u256(L))
        mh = keccak256(messages[name])
        d = digits_for(k.seed, addr, R, root, mh, u256(c))
        return sign_digits(k.sks[L], k.seed, addr, d, R, u256(c))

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
            "R": hx(sig[64]),
            "counter": int.from_bytes(sig[65], "big"),
            "valid": valid,
            "hasMessage": message is not None,
            "message": hx(message if message is not None else b""),
        })

    def honest(key, L, name):
        k = keys[key]
        sig = wots_sign(key, L, name, ctr[(key, L, name)])
        return k.leaves[L], L, auth_path(k.levels, L), keccak256(messages[name]), sig

    # ----- Valid. ------------------------------------------------------------
    for L in range(NLEAVES):
        add(f"valid/keyA/leaf {L}/hello world", A, *honest(A.name, L, "hello world"), True, b"hello world")
    for L, n in ((3, "empty message"), (10, "multi-block message (300 bytes)"), (6, "other message")):
        add(f"valid/keyA/leaf {L}/{n}", A, *honest(A.name, L, n), True, messages[n])
    add("valid/keyB/leaf 9/key B message", B, *honest(B.name, 9, "key B message"), True, b"key B message")

    # ----- Invalid: Merkle layer. --------------------------------------------
    for L in (5, 10, 6, 13):
        leaf, _, path, mh, sig = honest(A.name, L, "hello world")
        for k in range(H):
            add(f"invalid/leaf {L}: leafIndex bit {k} flipped ({L ^ (1 << k)})", A, leaf, L ^ (1 << k), path, mh, sig, False)

    for L in (0, 5, 15):
        leaf, _, path, mh, sig = honest(A.name, L, "hello world")
        for bad in (L + 16, L + 32, L | (1 << 255), (1 << 256) - NLEAVES + L):
            add(f"invalid/leaf {L}: out-of-range leafIndex {hex(bad)} aliasing it", A, leaf, bad, path, mh, sig, False)

    leaf, L, path, mh, sig = honest(A.name, 6, "hello world")
    for k in range(H):
        p = list(path)
        p[k] = bytes(x ^ y for x, y in zip(p[k], b"\x00" * 31 + b"\x01"))
        add(f"invalid/leaf 6: auth path level {k} corrupted", A, leaf, L, p, mh, sig, False)
    add("invalid/leaf 6: auth path levels reversed", A, leaf, L, list(reversed(path)), mh, sig, False)
    add("invalid/leaf 6: auth path of leaf 9", A, leaf, L, auth_path(A.levels, 9), mh, sig, False)
    add("invalid/leaf 6: siblings hashed in swapped order (index 6 ^ 15)", A, leaf, L ^ 15, path, mh, sig, False)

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

    add("invalid/leaf 6: root of key B", A, leaf, L, path, mh, sig, False, root=B.root)
    add("invalid/leaf 6: root = the leaf itself", A, leaf, L, path, mh, sig, False, root=leaf)
    add("invalid/leaf 6: root = level-3 node", A, leaf, L, path, mh, sig, False, root=A.levels[3][0])
    add("invalid/leaf 6: zero root", A, leaf, L, path, mh, sig, False, root=ZERO)

    # ----- Invalid: key / signature mismatch. --------------------------------
    leaf9, L9, path9, _, _ = honest(A.name, 9, "hello world")
    add("invalid/signature by leaf 6, presented with leaf 9's key, path and index", A, leaf9, L9, path9, mh, sig, False)
    add("invalid/signature by leaf 6, presented with leaf 9's key and leaf 6's path/index", A, leaf9, L, path, mh, sig, False)
    leafB, _, pathB, mhB, sigB = honest(B.name, 6, "key B message")
    add("invalid/key B leaf 6 signature against key A root", A, leafB, 6, pathB, mhB, sigB, False)

    # ----- Invalid: WOTS+C context binding (Merkle proof valid). -------------
    add("invalid/leaf 6: WOTS+C signed standalone (root = leafIndex = 0)", A, leaf, L, path, mh,
        wots_sign(A.name, 6, "hello world", ctr["standalone"], root=ZERO, addr=(0, 0, 0)), False)
    add("invalid/leaf 6: WOTS+C signed with leafIndex 7", A, leaf, L, path, mh,
        wots_sign(A.name, 6, "hello world", ctr["leafIndex7"], addr=(0, 0, 7)), False)
    add("invalid/leaf 6: WOTS+C signed at tree 1", A, leaf, L, path, mh,
        wots_sign(A.name, 6, "hello world", ctr["tree1"], addr=(0, 1, 6)), False)
    add("invalid/leaf 6: WOTS+C signed at layer 1", A, leaf, L, path, mh,
        wots_sign(A.name, 6, "hello world", ctr["layer1"], addr=(1, 0, 6)), False)
    add("invalid/leaf 6: WOTS+C signed with key B's root", A, leaf, L, path, mh,
        wots_sign(A.name, 6, "hello world", ctr["rootB"], root=B.root), False)

    # ----- Invalid: WOTS+C layer (Merkle proof valid). -----------------------
    add("invalid/leaf 6: wrong public seed", A, leaf, L, path, mh, sig, False, seed=B.seed)
    mh2 = keccak256(b"other message")
    add("invalid/leaf 6: signature for 'hello world' checked against 'other message'", A, leaf, L, path, mh2, sig, False)
    bad = list(sig)
    bad[65] = u256(int.from_bytes(sig[65], "big") + 1)
    add("invalid/leaf 6: counter + 1", A, leaf, L, path, mh, bad, False)
    bad = list(sig)
    bad[64] = keccak256(b"another R")
    add("invalid/leaf 6: R replaced", A, leaf, L, path, mh, bad, False)
    for i in (0, 63):
        bad = list(sig)
        bad[i] = bytes(x ^ y for x, y in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/leaf 6: WOTS+C element {i} corrupted", A, leaf, L, path, mh, bad, False)
    d = digits_for(A.seed, (0, 0, L), sig[64], A.root, mh, sig[65])
    i = next(i for i in range(LEN) if d[i] < MAX)
    bad = list(sig)
    bad[i] = chain(A.seed, (0, 0, L), bad[i], i, d[i], 1)
    add(f"invalid/leaf 6: WOTS+C chain {i} advanced one step", A, leaf, L, path, mh, bad, False)

    out = {
        "H": H,
        "S": S,
        "keys": {k.name: {"root": hx(k.root), "publicSeed": hx(k.seed), "leaves": [hx(x) for x in k.leaves]} for k in (A, B)},
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
