#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/WOTS+C.sol.

Independent, dependency-free reference implementation of the WOTS+C variant in this repo:
no checksum chains; instead the signer grinds a counter until the 64 digits of a
context-bound hash sum to exactly S.

Every hash is tweaked with the key's address (layer, tree, leafIndex) and a domain separator:
  COUNTER_DS = keccak256("COUNTER_HASH"), CHAIN_DS = keccak256("CHAIN_STEPS"),
  LEAF_DS    = keccak256("LEAF_COMPRESSION")
Standalone keys use layer = tree = leafIndex = 0 (and root = 0); an XMSS leaf uses layer = tree = 0.

Scheme (w = 16, 64 chains, S = 600), all integers uint256 big-endian:
  - F(i, s, x)    = keccak256(seed || layer || tree || CHAIN_DS || leafIndex || i || s || x)
                    i = chain index, s = absolute step (the hash taking position s -> s + 1)
  - sk[i]         = keccak256(privateSeed || i)
  - top[i]        = F-chain of sk[i] through steps 0..14 (i < 64)
  - publicKey     = keccak256(seed || layer || tree || LEAF_DS || leafIndex || top[0] || ... || top[63])
  - signature     = 64 chain values || R || counter            (bytes32[66])
                    R = per-signature randomness (here: keccak256("R" || message || tag), deterministic)
  - digest        = messageHash                                         if layer == 1
                    keccak256(R || root || leafIndex || messageHash)    otherwise
  - counterHash   = keccak256(seed || layer || tree || COUNTER_DS || leafIndex || digest || counter)
  - digits        = 64 nibbles of counterHash, most-significant nibble first
  - valid iff sum(digits) == S and publicKey == compression of (F-chain of sig[i] through steps digits[i]..14)
  - signer: smallest counter >= 0 with sum(digits) == S; sig[i] = F-chain of sk[i] through steps 0..digits[i]-1

Grinding needs ~19k hashes per signature (P(sum = 600) ~ 5.2e-5), so this script uses all CPU cores.

Usage:  python3 test/vectors/gen_wotsplusc_vectors.py > test/vectors/wotsplusc.json
"""

import json
import os
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lamport_vectors import keccak256, u256, hx  # noqa: E402

S = 600
MAX = 15
LEN = 64
ZERO = b"\x00" * 32
COUNTER_DS = keccak256(b"COUNTER_HASH")
CHAIN_DS = keccak256(b"CHAIN_STEPS")
LEAF_DS = keccak256(b"LEAF_COMPRESSION")
TREE_DS = keccak256(b"TREE_NODE")
STANDALONE = (0, 0, 0)  # (layer, tree, leafIndex)


def F(seed, addr, i, s, x, variant="correct"):
    layer, tree, leaf = addr
    if variant == "chainNoDS":
        return keccak256(seed + u256(layer) + u256(tree) + u256(leaf) + u256(i) + u256(s) + x)
    if variant == "chainOldEncoding":
        return keccak256(seed + u256(leaf) + u256(i) + u256(s) + x)
    ds = COUNTER_DS if variant == "chainWrongDS" else CHAIN_DS
    return keccak256(seed + u256(layer) + u256(tree) + ds + u256(leaf) + u256(i) + u256(s) + x)


def chain(seed, addr, x, i, start, steps, step_offset=0, chain_index=None, variant="correct"):
    ci = i if chain_index is None else chain_index
    for s in range(start, start + steps):
        x = F(seed, addr, ci, s + step_offset, x, variant)
    return x


def compress(seed, addr, tops, variant="correct"):
    layer, tree, leaf = addr
    if variant == "sequentialFold":  # previous scheme
        acc = tops[0]
        for t in tops[1:]:
            acc = keccak256(acc + t)
        return acc
    if variant == "flat":
        return keccak256(b"".join(tops))
    if variant == "noDS":
        return keccak256(seed + u256(layer) + u256(tree) + u256(leaf) + b"".join(tops))
    ds = TREE_DS if variant == "wrongDS" else LEAF_DS
    return keccak256(seed + u256(layer) + u256(tree) + ds + u256(leaf) + b"".join(tops))


def secrets(private_seed):
    return [keccak256(private_seed + u256(i)) for i in range(LEN)]


def keygen(sk, seed, addr):
    """Returns (tops, compressedPublicKey) of secrets `sk` used at address `addr`."""
    tops = [chain(seed, addr, sk[i], i, 0, MAX) for i in range(LEN)]
    return tops, compress(seed, addr, tops)


def msg_digest(R, root, addr, mh, variant="correct"):
    layer, _, leaf = addr
    if variant == "forceDigest":  # digest form even at layer 1
        return keccak256(R + root + u256(leaf) + mh)
    if variant == "rawMessageHash":  # message hash used directly at a layer != 1
        return mh
    if layer == 1:
        return mh
    if variant == "digestNoRootIdx":
        return keccak256(R + mh)
    if variant == "digestNoR":
        return keccak256(root + u256(leaf) + mh)
    return keccak256(R + root + u256(leaf) + mh)


def counter_hash(seed, addr, dg, ctr, variant="correct"):
    layer, tree, leaf = addr
    if variant == "counterNoDS":
        return keccak256(seed + u256(layer) + u256(tree) + u256(leaf) + dg + ctr)
    if variant == "counterNoSeed":
        return keccak256(u256(layer) + u256(tree) + COUNTER_DS + u256(leaf) + dg + ctr)
    if variant == "counterNoAddress":
        return keccak256(seed + COUNTER_DS + dg + ctr)
    ds = CHAIN_DS if variant == "counterWrongDS" else COUNTER_DS
    return keccak256(seed + u256(layer) + u256(tree) + ds + u256(leaf) + dg + ctr)


def digits_of(h):
    v = int.from_bytes(h, "big")
    return [(v >> (4 * (LEN - 1 - i))) & 15 for i in range(LEN)]


def digits_for(seed, addr, R, root, mh, ctr, variant="correct"):
    return digits_of(counter_hash(seed, addr, msg_digest(R, root, addr, mh, variant), ctr, variant))


def grind(args):
    """Smallest counter >= start whose digits sum to target."""
    seed, addr, R, root, mh, target, start, variant = args
    dg = msg_digest(R, root, addr, mh, variant)
    c = start
    while True:
        if sum(digits_of(counter_hash(seed, addr, dg, u256(c), variant))) == target:
            return c
        c += 1


def sign_digits(sk, seed, addr, d, R, ctr, **kw):
    return [chain(seed, addr, sk[i], i, 0, d[i], **kw) for i in range(LEN)] + [R, ctr]


def verify(seed, root, addr, pk, mh, sig):
    d = digits_for(seed, addr, sig[64], root, mh, sig[65])
    if sum(d) != S:
        return False
    return compress(seed, addr, [chain(seed, addr, sig[i], i, d[i], MAX - d[i]) for i in range(LEN)]) == pk


def make_R(message, tag=b""):
    return keccak256(b"R" + message + tag)


def chain_plain(x, steps):
    for _ in range(steps):
        x = keccak256(x)
    return x


def main():
    seedA = keccak256(b"sol-pqc wotsplusc KAT public seed A")
    seedB = keccak256(b"sol-pqc wotsplusc KAT public seed B")
    skA = secrets(b"sol-pqc wotsplusc KAT private seed A")
    skB = secrets(b"sol-pqc wotsplusc KAT private seed B")
    skSame = [keccak256(b"one secret for every chain")] * LEN

    TREE_ROOT = keccak256(b"some XMSS root")
    HT_ROOT = keccak256(b"some hypertree top root")
    MAXU = (1 << 256) - 1
    A_TREE = (0, 0, 5)  # XMSS leaf 5
    A_MAX = (0, 0, MAXU)
    A_HT = (0, 3, 50)  # hypertree bottom layer, tree 3, leaf 50
    A_TOP = (1, 0, 7)  # hypertree top layer, leaf 7 (signs a bottom root directly)

    topsA, pkA = keygen(skA, seedA, STANDALONE)
    # name -> (seed, addr, publicKey, secrets or None)
    keys = {
        "A": (seedA, STANDALONE, pkA, skA),
        "B": (seedB, STANDALONE, keygen(skB, seedB, STANDALONE)[1], skB),
        "A2": (seedB, STANDALONE, keygen(skA, seedB, STANDALONE)[1], skA),
        "Aleaf5": (seedA, A_TREE, keygen(skA, seedA, A_TREE)[1], skA),
        "AleafMax": (seedA, A_MAX, keygen(skA, seedA, A_MAX)[1], skA),
        "Aht": (seedA, A_HT, keygen(skA, seedA, A_HT)[1], skA),
        "Atop": (seedA, A_TOP, keygen(skA, seedA, A_TOP)[1], skA),
        "Same": (seedA, STANDALONE, keygen(skSame, seedA, STANDALONE)[1], skSame),
        # Key A's tops, compressed wrongly / under the wrong seed.
        "AwrongSeed": (seedB, STANDALONE, pkA, None),
        "AsequentialFold": (seedA, STANDALONE, compress(seedA, STANDALONE, topsA, "sequentialFold"), None),
        "AflatHash": (seedA, STANDALONE, compress(seedA, STANDALONE, topsA, "flat"), None),
        "AcompressNoDS": (seedA, STANDALONE, compress(seedA, STANDALONE, topsA, "noDS"), None),
        "AcompressWrongDS": (seedA, STANDALONE, compress(seedA, STANDALONE, topsA, "wrongDS"), None),
        "AcompressLeaf1": (seedA, STANDALONE, compress(seedA, (0, 0, 1), topsA), None),
        "AcompressLayer1": (seedA, STANDALONE, compress(seedA, (1, 0, 0), topsA), None),
        "AreversedTops": (seedA, STANDALONE, compress(seedA, STANDALONE, list(reversed(topsA))), None),
        "AswappedTops": (seedA, STANDALONE, compress(seedA, STANDALONE, topsA[:1] + [topsA[2], topsA[1]] + topsA[3:]), None),
    }

    # (vector name, key, message, R tag, root)
    valid_specs = [
        ("valid/keyA/empty message", "A", b"", b"", ZERO),
        ("valid/keyA/hello world", "A", b"hello world", b"", ZERO),
        ("valid/keyA/single zero byte", "A", b"\x00", b"", ZERO),
        ("valid/keyA/multi-block message (300 bytes)", "A", bytes(range(256)) + b"wotsplusc" * 4 + b"xxxxxxxx", b"", ZERO),
        ("valid/keyA/utf-8 message", "A", "constant-sum ✓ σ".encode(), b"", ZERO),
        ("valid/keyA/hello world, different R", "A", b"hello world", b"second", ZERO),
        ("valid/keyAleaf5/hello world, XMSS leaf (root set, leafIndex 5)", "Aleaf5", b"hello world", b"", TREE_ROOT),
        ("valid/keyAleafMax/hello world, leafIndex 0xff..ff", "AleafMax", b"hello world", b"", TREE_ROOT),
        ("valid/keyAht/hello world, hypertree bottom (layer 0, tree 3, leafIndex 50)", "Aht", b"hello world", b"", HT_ROOT),
        ("valid/keyAtop/bottom root signed at layer 1 (tree 0, leafIndex 7)", "Atop", b"some bottom root", b"", ZERO),
        ("valid/keyB/key B message", "B", b"key B message", b"", ZERO),
        ("valid/keyA2/same secrets as A, other public seed", "A2", b"same secrets, other seed", b"", ZERO),
        ("valid/keySame/all 64 secrets identical", "Same", b"identical secrets", b"", ZERO),
    ]
    raw_specs = [
        ("valid/keyA/all-zero message hash", ZERO),
        ("valid/keyA/all-0xff message hash", b"\xff" * 32),
    ]

    h1 = keccak256(b"hello world")
    R1 = make_R(b"hello world")
    h2 = keccak256(b"forged target")
    R2 = make_R(b"forged target")
    hTop = keccak256(b"some bottom root")
    RTop = make_R(b"some bottom root")

    jobs = {}
    for name, k, m, tag, root in valid_specs:
        seed, addr, _, _ = keys[k]
        jobs[name] = (seed, addr, make_R(m, tag), root, keccak256(m), S, 0, "correct")
    for name, mh in raw_specs:
        jobs[name] = (seedA, STANDALONE, make_R(mh), ZERO, mh, S, 0, "correct")
    jobs["h2"] = (seedA, STANDALONE, R2, ZERO, h2, S, 0, "correct")
    for t in (599, 601, 480):
        jobs[f"sum{t}"] = (seedA, STANDALONE, R1, ZERO, h1, t, 0, "correct")
    for variant in ("counterNoDS", "counterWrongDS", "counterNoSeed", "counterNoAddress",
                    "digestNoRootIdx", "digestNoR", "rawMessageHash"):
        jobs[variant] = (seedA, A_HT, R1, HT_ROOT, h1, S, 0, variant)
    jobs["forceDigest"] = (seedA, A_TOP, RTop, ZERO, hTop, S, 0, "forceDigest")

    with Pool() as pool:
        ctr = dict(zip(jobs, pool.map(grind, list(jobs.values()))))
        c1 = ctr["valid/keyA/hello world"]
        ctr["h1second"] = pool.apply(grind, ((seedA, STANDALONE, R1, ZERO, h1, S, c1 + 1, "correct"),))

    vectors = []

    def add(name, key, root, addr, mh, sig, valid, message=None):
        seed, _, pk, _ = keys[key]
        assert verify(seed, root, addr, pk, mh, sig) == valid, f"reference self-check failed: {name}"
        d = digits_for(seed, addr, sig[64], root, mh, sig[65])
        vectors.append({
            "name": name,
            "key": "key" + key,
            "root": hx(root),
            "layer": addr[0],
            "tree": addr[1],
            "leafIndex": hx(u256(addr[2])),
            "messageHash": hx(mh),
            "signature": [hx(s) for s in sig],
            "R": hx(sig[64]),
            "counter": int.from_bytes(sig[65], "big"),
            "valid": valid,
            "hasMessage": message is not None,
            "message": hx(message if message is not None else b""),
            "digits": d,
            "digitSum": sum(d),
        })

    def honest(k, R, root, mh, c, variant="correct", addr=None):
        seed, kaddr, _, sk = keys[k]
        addr = kaddr if addr is None else addr
        d = digits_for(seed, addr, R, root, mh, u256(c), variant)
        return sign_digits(sk, seed, addr, d, R, u256(c))

    # ----- Valid. ------------------------------------------------------------
    for name, k, m, tag, root in valid_specs:
        mh = keccak256(m)
        add(name, k, root, keys[k][1], mh, honest(k, make_R(m, tag), root, mh, ctr[name]), True, m)
    for name, mh in raw_specs:
        add(name, "A", ZERO, STANDALONE, mh, honest("A", make_R(mh), ZERO, mh, ctr[name]), True)
    add("valid/keyA/hello world, second (non-minimal) valid counter", "A", ZERO, STANDALONE, h1,
        honest("A", R1, ZERO, h1, ctr["h1second"]), True, b"hello world")

    # ----- Invalid. ----------------------------------------------------------
    SA = STANDALONE
    good = honest("A", R1, ZERO, h1, c1)
    d1 = digits_for(seedA, SA, R1, ZERO, h1, u256(c1))

    # Sum check.
    for t in (599, 601, 480):
        add(f"invalid/honest chains, digit sum {t} != {S}", "A", ZERO, SA, h1, honest("A", R1, ZERO, h1, ctr[f"sum{t}"]), False)

    # Counter binding.
    for delta in (1, 2):
        bad = list(good)
        bad[65] = u256(c1 + delta)
        add(f"invalid/counter + {delta}", "A", ZERO, SA, h1, bad, False)
    bad = list(good)
    bad[65] = u256(ctr["h2"])
    add("invalid/counter of another message", "A", ZERO, SA, h1, bad, False)

    # R binding.
    bad = list(good)
    bad[64] = make_R(b"hello world", b"other")
    add("invalid/R replaced (counter kept)", "A", ZERO, SA, h1, bad, False)
    bad = list(good)
    bad[64], bad[65] = bad[65], bad[64]
    add("invalid/R and counter swapped", "A", ZERO, SA, h1, bad, False)

    # Context binding: (root, layer, tree, leafIndex).
    add("invalid/standalone signature checked with a root", "A", TREE_ROOT, SA, h1, good, False)
    add("invalid/standalone signature checked with leafIndex 1", "A", ZERO, (0, 0, 1), h1, good, False)
    add("invalid/standalone signature checked with tree 1", "A", ZERO, (0, 1, 0), h1, good, False)
    add("invalid/standalone signature checked with layer 1", "A", ZERO, (1, 0, 0), h1, good, False)
    tname = "valid/keyAleaf5/hello world, XMSS leaf (root set, leafIndex 5)"
    tsig = honest("Aleaf5", R1, TREE_ROOT, h1, ctr[tname])
    add("invalid/XMSS-leaf signature checked standalone (root = leafIndex = 0)", "Aleaf5", ZERO, SA, h1, tsig, False)
    add("invalid/XMSS-leaf signature checked with leafIndex 6", "Aleaf5", TREE_ROOT, (0, 0, 6), h1, tsig, False)
    add("invalid/XMSS-leaf signature checked with another root", "Aleaf5", keccak256(b"another root"), A_TREE, h1, tsig, False)
    hname = "valid/keyAht/hello world, hypertree bottom (layer 0, tree 3, leafIndex 50)"
    cht = ctr[hname]
    hsig = honest("Aht", R1, HT_ROOT, h1, cht)
    for addr, desc in (((0, 2, 50), "tree 2"), ((0, 0, 50), "tree 0"), ((0, 3, 51), "leafIndex 51"),
                       ((1, 3, 50), "layer 1"), ((2, 3, 50), "layer 2")):
        add(f"invalid/hypertree-bottom signature checked with {desc}", "Aht", HT_ROOT, addr, h1, hsig, False)
    add("invalid/hypertree-bottom signature checked with another root", "Aht", TREE_ROOT, A_HT, h1, hsig, False)
    pname = "valid/keyAtop/bottom root signed at layer 1 (tree 0, leafIndex 7)"
    psig = honest("Atop", RTop, ZERO, hTop, ctr[pname])
    for addr, desc in (((0, 0, 7), "layer 0"), ((1, 1, 7), "tree 1"), ((1, 0, 8), "leafIndex 8")):
        add(f"invalid/layer-1 signature checked with {desc}", "Atop", ZERO, addr, hTop, psig, False)
    add("invalid/layer-1 signature checked against another bottom root", "Atop", ZERO, A_TOP, keccak256(b"other bottom root"), psig, False)

    # Chains of the hypertree-bottom key tweaked wrongly (digits for the right context).
    dht = digits_for(seedA, A_HT, R1, HT_ROOT, h1, u256(cht))
    for addr, desc in (((1, 3, 50), "layer 1"), ((0, 2, 50), "tree 2"), ((0, 3, 0), "leafIndex 0"), (SA, "address 0")):
        add(f"invalid/hypertree-bottom key: chains tweaked with {desc}", "Aht", HT_ROOT, A_HT, h1,
            sign_digits(skA, seedA, addr, dht, R1, u256(cht)), False)
    for variant, desc in (("chainNoDS", "without domain separator"), ("chainWrongDS", "with the counter-hash domain separator"),
                          ("chainOldEncoding", "with the old (seed, leafIndex, i, step) encoding")):
        add(f"invalid/hypertree-bottom key: chains {desc}", "Aht", HT_ROOT, A_HT, h1,
            sign_digits(skA, seedA, A_HT, dht, R1, u256(cht), variant=variant), False)

    # Counter hash / digest encoding: honest chains for digits of a mis-encoded hash (ground so the sum is S).
    for variant, desc in (
        ("counterNoDS", "counter hash without domain separator"),
        ("counterWrongDS", "counter hash with the chain domain separator"),
        ("counterNoSeed", "counter hash without public seed"),
        ("counterNoAddress", "counter hash without layer, tree and leafIndex"),
        ("digestNoRootIdx", "digest without root and leafIndex"),
        ("digestNoR", "digest without R"),
        ("rawMessageHash", "message hash used directly at layer 0"),
    ):
        add(f"invalid/hypertree bottom: {desc}", "Aht", HT_ROOT, A_HT, h1, honest("Aht", R1, HT_ROOT, h1, ctr[variant], variant), False)
    add("invalid/layer 1: signed the digest of the message hash instead of the hash itself", "Atop", ZERO, A_TOP, hTop,
        honest("Atop", RTop, ZERO, hTop, ctr["forceDigest"], "forceDigest"), False)

    # Message binding.
    for bit in (0, 255):
        mh = (int.from_bytes(h1, "big") ^ (1 << bit)).to_bytes(32, "big")
        add(f"invalid/message hash bit {bit} flipped", "A", ZERO, SA, mh, good, False)
    add("invalid/signed with other key", "A", ZERO, SA, h1, sign_digits(skB, seedA, SA, d1, R1, u256(c1)), False)

    # Forward forgery.
    c2 = ctr["h2"]
    d2 = digits_for(seedA, SA, R2, ZERO, h2, u256(c2))
    assert any(b < a for a, b in zip(d1, d2))
    forged = [chain(seedA, SA, good[i], i, d1[i], d2[i] - d1[i]) if d2[i] >= d1[i] else good[i] for i in range(LEN)]
    add("invalid/forward forgery towards another valid (message, R, counter)", "A", ZERO, SA, h2, forged + [R2, u256(c2)], False)

    # Compressed public key binding.
    for k, desc in (
        ("AwrongSeed", "public seed replaced (compressed key unchanged)"),
        ("AsequentialFold", "key compressed by the old sequential fold"),
        ("AflatHash", "key compressed as plain keccak256 of all tops"),
        ("AcompressNoDS", "key compressed without domain separator"),
        ("AcompressWrongDS", "key compressed with the tree-node domain separator"),
        ("AcompressLeaf1", "key compressed with leafIndex 1"),
        ("AcompressLayer1", "key compressed with layer 1"),
        ("AreversedTops", "key compressed with tops reversed"),
        ("AswappedTops", "key compressed with tops 1 and 2 swapped"),
    ):
        add(f"invalid/{desc}", k, ZERO, SA, h1, good, False)

    # WOTS+ tweak binding.
    add("invalid/chains under other public seed", "A", ZERO, SA, h1, sign_digits(skA, seedB, SA, d1, R1, u256(c1)), False)
    add("invalid/plain keccak chains (no tweak)", "A", ZERO, SA, h1,
        [chain_plain(skA[i], d1[i]) for i in range(LEN)] + [R1, u256(c1)], False)
    add("invalid/step indices shifted by +1", "A", ZERO, SA, h1, sign_digits(skA, seedA, SA, d1, R1, u256(c1), step_offset=1), False)
    add("invalid/chain index i+1 used for chain i", "A", ZERO, SA, h1,
        [chain(seedA, SA, skA[i], i, 0, d1[i], chain_index=i + 1) for i in range(LEN)] + [R1, u256(c1)], False)

    hs = keccak256(b"identical secrets")
    sname = "valid/keySame/all 64 secrets identical"
    Rs = make_R(b"identical secrets")
    sigSame = honest("Same", Rs, ZERO, hs, ctr[sname])
    ds = digits_for(seedA, SA, Rs, ZERO, hs, u256(ctr[sname]))
    a, b = next((a, b) for a in range(LEN) for b in range(a + 1, LEN) if ds[a] == ds[b] and ds[a] != 0)
    sw = list(sigSame)
    sw[a], sw[b] = sw[b], sw[a]
    add(f"invalid/keySame: chains {a} and {b} (same digit) swapped", "Same", ZERO, SA, hs, sw, False)

    # Chain manipulation.
    i = next(i for i in range(LEN) if d1[i] < MAX)
    bad = list(good)
    bad[i] = F(seedA, SA, i, d1[i], bad[i])
    add(f"invalid/chain {i} advanced one step", "A", ZERO, SA, h1, bad, False)
    i = next(i for i in range(LEN) if d1[i] > 0)
    bad = list(good)
    bad[i] = chain(seedA, SA, skA[i], i, 0, d1[i] - 1)
    add(f"invalid/chain {i} one step short", "A", ZERO, SA, h1, bad, False)
    for i in (0, 31, 63):
        bad = list(good)
        bad[i] = bytes(x ^ y for x, y in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/element {i} corrupted", "A", ZERO, SA, h1, bad, False)
    i = next(i for i in range(LEN) if d1[i] < MAX)
    bad = list(good)
    bad[i] = topsA[i]
    add(f"invalid/public key top used as element {i}", "A", ZERO, SA, h1, bad, False)
    add("invalid/chain elements reversed", "A", ZERO, SA, h1, list(reversed(good[:LEN])) + good[LEN:], False)
    add("invalid/all-zero chain elements", "A", ZERO, SA, h1, [ZERO] * LEN + good[LEN:], False)

    out = {
        "S": S,
        "domainSeparators": {"counterHash": hx(COUNTER_DS), "chainSteps": hx(CHAIN_DS), "leafCompression": hx(LEAF_DS), "treeNode": hx(TREE_DS)},
        "keys": {"key" + k: {"publicSeed": hx(v[0]), "layer": v[1][0], "tree": v[1][1], "leafIndex": hx(u256(v[1][2])), "publicKey": hx(v[2])}
                 for k, v in keys.items()},
        "keyATops": [hx(t) for t in topsA],
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
