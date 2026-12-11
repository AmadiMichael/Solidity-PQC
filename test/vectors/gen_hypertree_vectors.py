#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/HypertreePlusWOTSPlusC.sol.

Independent reference implementation; WOTS+C pieces are reused from gen_wotsplusc_vectors.py.

Scheme (H = 4 per layer, 2 layers: one top tree of 16 leaves, 16 bottom trees of 16 leaves each,
256 one-time signing keys in total). All integers are uint256 big-endian.

  - global leafIndex L in [0, 256); its bottom tree is t = L / 16
  - WOTS+C keys (see gen_wotsplusc_vectors.py), all under one publicSeed:
        bottom leaf L : address (layer 0, tree t, leafIndex L)
        top leaf t    : address (layer 1, tree 0, leafIndex t)
    test-side secrets: sk[i] = keccak256(privateSeed || layer || tree || leafIndex || i)
  - tree node (layer, tree, height h in 1..H, index j)
        = keccak256(publicSeed || layer || tree || TREE_DS || h || j || left || right)
    where TREE_DS = keccak256("TREE_NODE"), left/right are its children at height h - 1, and
        bottom tree t: layer 0, tree = t (the same for every node of the tree),
                       j = global index (L >> h for the ancestor of leaf L), so its root has j = t
        top tree     : layer 1, tree 0, j = t >> h
  - topRoot = public key; bottomRoot[t] = root of bottom tree t
  - signature of messageHash by leaf L (t = L / 16):
        bottomSig = WOTS+C signature at (0, t, L) with root = topRoot over messageHash
        topSig    = WOTS+C signature at (1, 0, t) over bottomRoot[t] (layer 1 signs it directly; root = 0)
  - verify(info, messageHash, sig): all four must hold
        WOTS+C(publicSeed, topRoot, 0, t, L, bottomKey, messageHash, bottomSig)
        bottomKey is leaf L of the bottom tree with root bottomRoot (bottomAuthPath, bits 0..3 of L)
        WOTS+C(publicSeed, any root, 1, 0, t, topKey, bottomRoot, topSig)
        topKey is leaf t of the top tree with root topRoot (topAuthPath, bits 0..3 of t)
    (a leafIndex >= 256 makes t >= 16, whose top-tree root index t >> 4 != 0, so it never verifies)
  - R: bottom = keccak256("R" || message || L), top = keccak256("R" || bottomRoot) (deterministic)

Usage:  python3 test/vectors/gen_hypertree_vectors.py > test/vectors/hypertree.json
"""

import json
import os
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lamport_vectors import keccak256, u256, hx  # noqa: E402
from gen_wotsplusc_vectors import (  # noqa: E402
    S, MAX, LEN, TREE_DS, chain, digits_for, grind, keygen, make_R, sign_digits, verify as wots_verify,
)

H = 4
N = 1 << H
ZERO = b"\x00" * 32


def secrets(private_seed, addr):
    layer, tree, leaf = addr
    return [keccak256(private_seed + u256(layer) + u256(tree) + u256(leaf) + u256(i)) for i in range(LEN)]


def key_job(args):
    private_seed, seed, addr = args
    return keygen(secrets(private_seed, addr), seed, addr)[1]


def node(seed, layer, tree, h, j, l, r, variant="correct"):
    if variant == "untweaked":
        return keccak256(l + r)
    if variant == "noDS":
        return keccak256(seed + u256(layer) + u256(tree) + u256(h) + u256(j) + l + r)
    if variant == "noSeed":
        return keccak256(u256(layer) + u256(tree) + TREE_DS + u256(h) + u256(j) + l + r)
    if variant == "height0based":
        h -= 1
    return keccak256(seed + u256(layer) + u256(tree) + TREE_DS + u256(h) + u256(j) + l + r)


def build(seed, layer, tree, leaves, first_index, variant="correct"):
    """levels[h][k] = node at height h, global index (first_index >> h) + k."""
    levels = [list(leaves)]
    for h in range(1, H + 1):
        prev = levels[-1]
        base = first_index >> h
        nxt = []
        for k in range(len(prev) // 2):
            j = base + k
            lay, tr = layer, tree
            if variant == "layerSwapped":
                lay = 1 - layer
            if variant == "treeZero":
                tr = 0
            if variant == "localIndex":
                j = k
            nxt.append(node(seed, lay, tr, h, j, prev[2 * k], prev[2 * k + 1], variant))
        levels.append(nxt)
    return levels


def auth_path(levels, local):
    return [levels[k][(local >> k) ^ 1] for k in range(H)]


def merkle_root(seed, layer, tree, leaf, index, path):
    cur = leaf
    for k in range(H):
        j = index >> (k + 1)
        if (index >> k) & 1 == 0:
            cur = node(seed, layer, tree, k + 1, j, cur, path[k])
        else:
            cur = node(seed, layer, tree, k + 1, j, path[k], cur)
    return cur


def verify(info, mh, top_sig, bottom_sig):
    seed, L = info["publicSeed"], info["leafIndex"]
    t = L // N
    return (
        wots_verify(seed, info["topRoot"], (0, t, L), info["bottomKey"], mh, bottom_sig)
        and merkle_root(seed, 0, t, info["bottomKey"], L, info["bottomAuthPath"]) == info["bottomRoot"]
        and wots_verify(seed, ZERO, (1, 0, t), info["topKey"], info["bottomRoot"], top_sig)
        and merkle_root(seed, 1, 0, info["topKey"], t, info["topAuthPath"]) == info["topRoot"]
    )


class Key:
    def __init__(self, name, private_seed, seed, bottom_trees, pool):
        self.name, self.private_seed, self.seed = name, private_seed, seed
        self.top_leaves = pool.map(key_job, [(private_seed, seed, (1, 0, t)) for t in range(N)])
        self.top_levels = build(seed, 1, 0, self.top_leaves, 0)
        self.top_root = self.top_levels[H][0]
        self.bottom = {}
        for t in bottom_trees:
            leaves = pool.map(key_job, [(private_seed, seed, (0, t, t * N + k)) for k in range(N)])
            self.bottom[t] = build(seed, 0, t, leaves, t * N)
            assert self.bottom[t][H] and len(self.bottom[t][H]) == 1

    def bottom_root(self, t):
        return self.bottom[t][H][0]

    def bottom_key(self, L):
        return self.bottom[L // N][0][L % N]

    def sk(self, addr):
        return secrets(self.private_seed, addr)


def main():
    messages = {
        "hello world": b"hello world",
        "empty message": b"",
        "multi-block message (300 bytes)": bytes(range(256)) + b"hypertree" * 4 + b"xxxxxxxx",
        "key B message": b"key B message",
        "other message": b"other message",
    }
    hello_leaves = [0, 7, 15, 16, 29, 50, 128, 137, 240, 255]
    with Pool() as pool:
        A = Key("keyA", b"sol-pqc hypertree KAT private seed A", keccak256(b"sol-pqc hypertree KAT public seed A"),
                sorted({L // N for L in hello_leaves}), pool)
        B = Key("keyB", b"sol-pqc hypertree KAT private seed B", keccak256(b"sol-pqc hypertree KAT public seed B"), [4], pool)
        keys = {"keyA": A, "keyB": B}

        signs = [("keyA", L, "hello world") for L in hello_leaves]
        signs += [("keyA", 50, "empty message"), ("keyA", 137, "multi-block message (300 bytes)"), ("keyB", 77, "key B message")]

        def bottom_job(k, L, name, root=None, addr=None):
            k = keys[k]
            return (k.seed, (0, L // N, L) if addr is None else addr, make_R(messages[name], u256(L)),
                    k.top_root if root is None else root, keccak256(messages[name]), S, 0, "correct")

        def top_job(k, t, addr=None):
            k = keys[k]
            br = k.bottom_root(t)
            return (k.seed, (1, 0, t) if addr is None else addr, make_R(br), ZERO, br, S, 0, "correct")

        jobs = {("bottom",) + s: bottom_job(*s) for s in signs}
        for k, L, _ in signs:
            jobs[("top", k, L // N)] = top_job(k, L // N)
        # Wrong-context signatures for leaf 50 (tree 3) / its top leaf 3.
        jobs["b:standalone"] = bottom_job("keyA", 50, "hello world", root=ZERO, addr=(0, 0, 0))
        jobs["b:bottomRootAsRoot"] = bottom_job("keyA", 50, "hello world", root=A.bottom_root(3))
        jobs["b:tree0"] = bottom_job("keyA", 50, "hello world", addr=(0, 0, 50))
        jobs["b:localLeaf"] = bottom_job("keyA", 50, "hello world", addr=(0, 3, 50 % N))
        jobs["b:layer1"] = bottom_job("keyA", 50, "hello world", addr=(1, 3, 50))
        jobs["t:layer0"] = top_job("keyA", 3, addr=(0, 0, 3))
        jobs["t:leaf4"] = top_job("keyA", 3, addr=(1, 0, 4))
        jobs["t:tree3"] = top_job("keyA", 3, addr=(1, 3, 3))
        ctr = dict(zip(jobs, pool.map(grind, list(jobs.values()))))

    def wsign(k, addr, R, root, mh, c):
        sk = k.sk(addr)
        d = digits_for(k.seed, addr, R, root, mh, u256(c))
        return sign_digits(sk, k.seed, addr, d, R, u256(c))

    def honest(kname, L, name):
        k = keys[kname]
        t = L // N
        mh = keccak256(messages[name])
        info = {
            "topRoot": k.top_root,
            "bottomRoot": k.bottom_root(t),
            "publicSeed": k.seed,
            "leafIndex": L,
            "topKey": k.top_leaves[t],
            "bottomKey": k.bottom_key(L),
            "topAuthPath": auth_path(k.top_levels, t),
            "bottomAuthPath": auth_path(k.bottom[t], L % N),
        }
        bsig = wsign(k, (0, t, L), make_R(messages[name], u256(L)), k.top_root, mh, ctr[("bottom", kname, L, name)])
        tsig = wsign(k, (1, 0, t), make_R(k.bottom_root(t)), ZERO, k.bottom_root(t), ctr[("top", kname, t)])
        return info, mh, tsig, bsig

    vectors = []

    def add(name, info, mh, tsig, bsig, valid, message=None):
        assert verify(info, mh, tsig, bsig) == valid, f"reference self-check failed: {name}"
        vectors.append({
            "name": name,
            "topRoot": hx(info["topRoot"]),
            "bottomRoot": hx(info["bottomRoot"]),
            "publicSeed": hx(info["publicSeed"]),
            "leafIndex": hx(u256(info["leafIndex"])),
            "topCompressedSigningPublicKey": hx(info["topKey"]),
            "bottomCompressedSigningPublicKey": hx(info["bottomKey"]),
            "topAuthPath": [hx(p) for p in info["topAuthPath"]],
            "bottomAuthPath": [hx(p) for p in info["bottomAuthPath"]],
            "messageHash": hx(mh),
            "topSig": [hx(x) for x in tsig],
            "bottomSig": [hx(x) for x in bsig],
            "topR": hx(tsig[64]),
            "topCounter": int.from_bytes(tsig[65], "big"),
            "bottomR": hx(bsig[64]),
            "bottomCounter": int.from_bytes(bsig[65], "big"),
            "valid": valid,
            "hasMessage": message is not None,
            "message": hx(message if message is not None else b""),
        })

    def mod(info, **kw):
        out = dict(info)
        out.update(kw)
        return out

    def flip(x):
        return bytes(a ^ b for a, b in zip(x, b"\x00" * 31 + b"\x01"))

    # ----- Valid. ------------------------------------------------------------
    for k, L, name in signs:
        add(f"valid/{k}/leaf {L} (tree {L // N})/{name}", *honest(k, L, name), True, messages[name])

    info, mh, tsig, bsig = honest("keyA", 50, "hello world")
    k = A

    # ----- Invalid: bottom tree. ---------------------------------------------
    for L in (50, 137):
        i2, m2, t2, b2 = honest("keyA", L, "hello world")
        for bit in range(8):
            add(f"invalid/leaf {L}: leafIndex bit {bit} flipped ({L ^ (1 << bit)})", mod(i2, leafIndex=L ^ (1 << bit)), m2, t2, b2, False)
        for bad in (L + 256, L + 512, L | (1 << 255)):
            add(f"invalid/leaf {L}: out-of-range leafIndex {hex(bad)}", mod(i2, leafIndex=bad), m2, t2, b2, False)
    for lvl in range(H):
        p = list(info["bottomAuthPath"])
        p[lvl] = flip(p[lvl])
        add(f"invalid/leaf 50: bottom auth path level {lvl} corrupted", mod(info, bottomAuthPath=p), mh, tsig, bsig, False)
    add("invalid/leaf 50: bottom auth path levels reversed", mod(info, bottomAuthPath=list(reversed(info["bottomAuthPath"]))), mh, tsig, bsig, False)
    add("invalid/leaf 50: bottom auth path of leaf 51", mod(info, bottomAuthPath=auth_path(k.bottom[3], 3)), mh, tsig, bsig, False)
    add("invalid/leaf 50: bottom auth path of leaf 18 (same position in tree 1)",
        mod(info, bottomAuthPath=auth_path(k.bottom[1], 2)), mh, tsig, bsig, False)
    add("invalid/leaf 50: bottom root of tree 1", mod(info, bottomRoot=k.bottom_root(1)), mh, tsig, bsig, False)
    add("invalid/leaf 50: bottom root = the leaf key itself", mod(info, bottomRoot=info["bottomKey"]), mh, tsig, bsig, False)

    leaves3 = k.bottom[3][0]
    for variant, desc in (
        ("untweaked", "node = keccak256(left || right)"),
        ("noDS", "nodes without domain separator"),
        ("noSeed", "nodes without public seed"),
        ("height0based", "heights counted from 0"),
        ("layerSwapped", "layer 1 in the node hash"),
        ("treeZero", "tree 0 in the node hash"),
        ("localIndex", "node index local to the tree instead of global"),
    ):
        lv = build(k.seed, 0, 3, leaves3, 3 * N, variant)
        br = lv[H][0]
        add(f"invalid/leaf 50: bottom tree built with {desc}",
            mod(info, bottomAuthPath=auth_path(lv, 50 % N), bottomRoot=br), mh, tsig, bsig, False)

    # ----- Invalid: top tree. ------------------------------------------------
    for lvl in range(H):
        p = list(info["topAuthPath"])
        p[lvl] = flip(p[lvl])
        add(f"invalid/leaf 50: top auth path level {lvl} corrupted", mod(info, topAuthPath=p), mh, tsig, bsig, False)
    add("invalid/leaf 50: top auth path of top leaf 4", mod(info, topAuthPath=auth_path(k.top_levels, 4)), mh, tsig, bsig, False)
    add("invalid/leaf 50: top root of key B", mod(info, topRoot=B.top_root), mh, tsig, bsig, False)
    add("invalid/leaf 50: top root = its bottom root", mod(info, topRoot=info["bottomRoot"]), mh, tsig, bsig, False)
    for variant, desc in (("layerSwapped", "layer 0 in the node hash"), ("noDS", "nodes without domain separator")):
        lv = build(k.seed, 1, 0, k.top_leaves, 0, variant)
        add(f"invalid/leaf 50: top tree built with {desc}", mod(info, topAuthPath=auth_path(lv, 3), topRoot=lv[H][0]), mh, tsig, bsig, False)

    # ----- Invalid: top WOTS+C (signs the bottom root). ----------------------
    i16, m16, t16, b16 = honest("keyA", 16, "hello world")
    add("invalid/leaf 50 with the top signature of tree 1", info, mh, t16, bsig, False)
    add("invalid/leaf 50 with top key, path and signature of tree 1",
        mod(info, topKey=i16["topKey"], topAuthPath=i16["topAuthPath"]), mh, t16, bsig, False)
    br3 = k.bottom_root(3)
    add("invalid/leaf 50: top signature made at layer 0 (digest form)", info, mh,
        wsign(k, (0, 0, 3), make_R(br3), ZERO, br3, ctr["t:layer0"]), bsig, False)
    add("invalid/leaf 50: top signature made at top leafIndex 4", info, mh,
        wsign(k, (1, 0, 4), make_R(br3), ZERO, br3, ctr["t:leaf4"]), bsig, False)
    add("invalid/leaf 50: top signature made at tree 3 of layer 1", info, mh,
        wsign(k, (1, 3, 3), make_R(br3), ZERO, br3, ctr["t:tree3"]), bsig, False)
    bad = list(tsig)
    bad[65] = u256(int.from_bytes(bad[65], "big") + 1)
    add("invalid/leaf 50: top counter + 1", info, mh, bad, bsig, False)
    bad = list(tsig)
    bad[0] = flip(bad[0])
    add("invalid/leaf 50: top signature element 0 corrupted", info, mh, bad, bsig, False)
    add("invalid/leaf 50: top and bottom keys swapped", mod(info, topKey=info["bottomKey"], bottomKey=info["topKey"]), mh, tsig, bsig, False)

    # ----- Invalid: bottom WOTS+C (signs the message). -----------------------
    R50 = make_R(b"hello world", u256(50))
    for jk, addr, root, desc in (
        ("b:standalone", (0, 0, 0), ZERO, "standalone (root = 0, address 0)"),
        ("b:bottomRootAsRoot", (0, 3, 50), k.bottom_root(3), "with the bottom root instead of the top root"),
        ("b:tree0", (0, 0, 50), k.top_root, "at tree 0"),
        ("b:localLeaf", (0, 3, 2), k.top_root, "with the leafIndex local to its tree (2)"),
        ("b:layer1", (1, 3, 50), k.top_root, "at layer 1"),
    ):
        add(f"invalid/leaf 50: bottom signature made {desc}", info, mh, tsig, wsign(k, addr, R50, root, mh, ctr[jk]), False)
    bad = list(bsig)
    bad[65] = u256(int.from_bytes(bad[65], "big") + 1)
    add("invalid/leaf 50: bottom counter + 1", info, mh, tsig, bad, False)
    bad = list(bsig)
    bad[64] = keccak256(b"another R")
    add("invalid/leaf 50: bottom R replaced", info, mh, tsig, bad, False)
    d = digits_for(k.seed, (0, 3, 50), bsig[64], k.top_root, mh, bsig[65])
    i = next(i for i in range(LEN) if d[i] < MAX)
    bad = list(bsig)
    bad[i] = chain(k.seed, (0, 3, 50), bad[i], i, d[i], 1)
    add(f"invalid/leaf 50: bottom chain {i} advanced one step", info, mh, tsig, bad, False)
    add("invalid/leaf 50: signature of 'hello world' checked against 'other message'", info, keccak256(b"other message"), tsig, bsig, False)
    add("invalid/leaf 50: top and bottom signatures swapped", info, mh, bsig, tsig, False)
    add("invalid/leaf 50: wrong public seed", mod(info, publicSeed=B.seed), mh, tsig, bsig, False)
    i51 = mod(info, leafIndex=51, bottomKey=k.bottom_key(51), bottomAuthPath=auth_path(k.bottom[3], 3))
    add("invalid/leaf 50's signature presented as leaf 51 (key, path, index)", i51, mh, tsig, bsig, False)
    iB, mB, tB, bB = honest("keyB", 77, "key B message")
    add("invalid/key B leaf 77 signature against key A's top root", mod(iB, topRoot=A.top_root), mB, tB, bB, False)

    out = {
        "H": H,
        "S": S,
        "keys": {
            kk.name: {
                "privateSeed": hx(kk.private_seed),
                "publicSeed": hx(kk.seed),
                "topRoot": hx(kk.top_root),
                "topLeaves": [hx(x) for x in kk.top_leaves],
                "bottomTrees": {f"tree{t}": {"root": hx(kk.bottom_root(t)), "leaves": [hx(x) for x in kk.bottom[t][0]]} for t in sorted(kk.bottom)},
            }
            for kk in (A, B)
        },
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
