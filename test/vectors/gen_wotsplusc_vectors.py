#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/WOTS+C.sol.

Independent, dependency-free reference implementation of the WOTS+C variant in this repo:
no checksum chains; instead the signer grinds a counter until the 64 digits of a
key- and message-bound hash sum to exactly S.

Scheme (w = 16, 64 chains, S = 600):
  - F(seed, L, i, s, x) = keccak256(seed || uint256(L) || uint256(i) || uint256(s) || x)
                        L = leafIndex (0 outside a tree), i = chain index,
                        s = absolute step (the hash taking position s -> s + 1)
  - sk[i]             = keccak256(privateSeed || uint256(i))
  - top[i]            = F-chain of sk[i] through steps 0..14 (i < 64), with the key's leafIndex
                        (so the same secrets give a different public key at every leafIndex)
  - publicKey         = compressed tops: acc = top[0]; acc = keccak256(acc || top[i]) for i = 1..63
  - signature         = 64 chain values || R || counter            (bytes32[66])
                        R = per-signature randomness (here: keccak256("R" || message || tag), deterministic)
                        counter = big-endian uint256 as bytes32
  - digest            = keccak256(R || root || leafIndex || messageHash)
                        (root = leafIndex = 0 when WOTS+C is used on its own, outside a tree)
  - hash              = keccak256(publicSeed || publicKey || digest || counter)
  - digits            = 64 nibbles of hash, most-significant nibble first
  - valid iff sum(digits) == S and compress(F-chain of sig[i] through steps digits[i]..14) == publicKey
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


def F(seed, i, s, x, leaf=0, no_leaf=False):
    if no_leaf:  # old encoding, for an invalid vector
        return keccak256(seed + u256(i) + u256(s) + x)
    return keccak256(seed + u256(leaf) + u256(i) + u256(s) + x)


def chain(seed, x, i, start, steps, step_offset=0, chain_index=None, leaf=0, no_leaf=False):
    ci = i if chain_index is None else chain_index
    for s in range(start, start + steps):
        x = F(seed, ci, s + step_offset, x, leaf, no_leaf)
    return x


def compress(tops):
    acc = tops[0]
    for t in tops[1:]:
        acc = keccak256(acc + t)
    return acc


def keygen(private_seed, public_seed, leaf=0):
    """Returns (sk, tops, (publicSeed, compressedPublicKey)) for the key used at `leaf` (leafIndex)."""
    sk = [keccak256(private_seed + u256(i)) for i in range(LEN)]
    tops = [chain(public_seed, sk[i], i, 0, MAX, leaf=leaf) for i in range(LEN)]
    return sk, tops, (public_seed, compress(tops))


def msg_digest(R, root, leaf_index, mh, variant="correct"):
    if variant == "digestNoRootIdx":
        return keccak256(R + mh)
    if variant == "digestNoR":
        return keccak256(root + leaf_index + mh)
    return keccak256(R + root + leaf_index + mh)


def chain_hash(seed, pk, dg, ctr, variant="correct"):
    if variant == "hashNoSeed":
        return keccak256(pk + dg + ctr)
    if variant == "hashNoPk":
        return keccak256(seed + dg + ctr)
    return keccak256(seed + pk + dg + ctr)


def digits_of(h):
    v = int.from_bytes(h, "big")
    return [(v >> (4 * (LEN - 1 - i))) & 15 for i in range(LEN)]


def digits_for(seed, pk, R, root, idx, mh, ctr, variant="correct"):
    return digits_of(chain_hash(seed, pk, msg_digest(R, root, idx, mh, variant), ctr, variant))


def grind(args):
    """Smallest counter >= start whose digits sum to target."""
    seed, pk, R, root, idx, mh, target, start, variant = args
    dg = msg_digest(R, root, idx, mh, variant)
    c = start
    while True:
        if sum(digits_of(chain_hash(seed, pk, dg, u256(c), variant))) == target:
            return c
        c += 1


def sign_digits(sk, seed, d, R, ctr, **kw):
    return [chain(seed, sk[i], i, 0, d[i], **kw) for i in range(LEN)] + [R, ctr]


def verify(key, root, idx, mh, sig):
    seed, pk = key
    leaf = int.from_bytes(idx, "big")
    d = digits_for(seed, pk, sig[64], root, idx, mh, sig[65])
    if sum(d) != S:
        return False
    return compress([chain(seed, sig[i], i, d[i], MAX - d[i], leaf=leaf) for i in range(LEN)]) == pk


def make_R(message, tag=b""):
    return keccak256(b"R" + message + tag)


def main():
    seedA = keccak256(b"sol-pqc wotsplusc KAT public seed A")
    seedB = keccak256(b"sol-pqc wotsplusc KAT public seed B")
    skA, topsA, keyA = keygen(b"sol-pqc wotsplusc KAT private seed A", seedA)
    skB, _, keyB = keygen(b"sol-pqc wotsplusc KAT private seed B", seedB)
    _, _, keyA2 = keygen(b"sol-pqc wotsplusc KAT private seed A", seedB)
    _, _, keyA5 = keygen(b"sol-pqc wotsplusc KAT private seed A", seedA, leaf=5)
    _, _, keyAmax = keygen(b"sol-pqc wotsplusc KAT private seed A", seedA, leaf=(1 << 256) - 1)
    skSame = [keccak256(b"one secret for every chain")] * LEN
    topsSame = [chain(seedA, skSame[i], i, 0, MAX) for i in range(LEN)]
    keySame = (seedA, compress(topsSame))
    keys = {
        "A": keyA,
        "B": keyB,
        "A2": keyA2,
        # Key A's secrets used at leafIndex 5 / 2^256-1 (chain hashes bind the leafIndex).
        "Aleaf5": keyA5,
        "AleafMax": keyAmax,
        "Same": keySame,
        "AwrongSeed": (seedB, keyA[1]),
        "AflatHash": (seedA, keccak256(b"".join(topsA))),
        "AreversedFold": (seedA, compress(list(reversed(topsA)))),
        "AswappedTops": (seedA, compress(topsA[:1] + [topsA[2], topsA[1]] + topsA[3:])),
    }
    sk_of = {"A": skA, "B": skB, "A2": skA, "Aleaf5": skA, "AleafMax": skA, "Same": skSame}

    TREE_ROOT = keccak256(b"some XMSS root")
    TREE_IDX = u256(5)

    # (vector name, key, message or raw hash, R tag, root, leafIndex)
    valid_specs = [
        ("valid/keyA/empty message", "A", b"", b"", ZERO, ZERO),
        ("valid/keyA/hello world", "A", b"hello world", b"", ZERO, ZERO),
        ("valid/keyA/single zero byte", "A", b"\x00", b"", ZERO, ZERO),
        ("valid/keyA/multi-block message (300 bytes)", "A", bytes(range(256)) + b"wotsplusc" * 4 + b"xxxxxxxx", b"", ZERO, ZERO),
        ("valid/keyA/utf-8 message", "A", "constant-sum ✓ σ".encode(), b"", ZERO, ZERO),
        ("valid/keyA/hello world, different R", "A", b"hello world", b"second", ZERO, ZERO),
        ("valid/keyAleaf5/hello world, in a tree (root set, leafIndex 5)", "Aleaf5", b"hello world", b"", TREE_ROOT, TREE_IDX),
        ("valid/keyAleafMax/hello world, leafIndex 0xff..ff", "AleafMax", b"hello world", b"", TREE_ROOT, b"\xff" * 32),
        ("valid/keyB/key B message", "B", b"key B message", b"", ZERO, ZERO),
        ("valid/keyA2/same secrets as A, other public seed", "A2", b"same secrets, other seed", b"", ZERO, ZERO),
        ("valid/keySame/all 64 secrets identical", "Same", b"identical secrets", b"", ZERO, ZERO),
    ]
    raw_specs = [
        ("valid/keyA/all-zero message hash", ZERO),
        ("valid/keyA/all-0xff message hash", b"\xff" * 32),
    ]

    h1 = keccak256(b"hello world")
    R1 = make_R(b"hello world")
    h2 = keccak256(b"forged target")
    R2 = make_R(b"forged target")

    jobs = {}
    for name, k, m, tag, root, idx in valid_specs:
        seed, pk = keys[k]
        jobs[name] = (seed, pk, make_R(m, tag), root, idx, keccak256(m), S, 0, "correct")
    for name, mh in raw_specs:
        jobs[name] = (seedA, keyA[1], make_R(mh), ZERO, ZERO, mh, S, 0, "correct")
    jobs["h2"] = (seedA, keyA[1], R2, ZERO, ZERO, h2, S, 0, "correct")
    for t in (599, 601, 480):
        jobs[f"sum{t}"] = (seedA, keyA[1], R1, ZERO, ZERO, h1, t, 0, "correct")
    for variant in ("hashNoSeed", "hashNoPk", "digestNoRootIdx", "digestNoR"):
        jobs[variant] = (seedA, keyA5[1], R1, TREE_ROOT, TREE_IDX, h1, S, 0, variant)

    with Pool() as pool:
        ctr = dict(zip(jobs, pool.map(grind, list(jobs.values()))))
        c1 = ctr["valid/keyA/hello world"]
        ctr["h1second"] = pool.apply(grind, ((seedA, keyA[1], R1, ZERO, ZERO, h1, S, c1 + 1, "correct"),))

    vectors = []

    def add(name, key, root, idx, mh, sig, valid, message=None):
        assert verify(keys[key], root, idx, mh, sig) == valid, f"reference self-check failed: {name}"
        seed, pk = keys[key]
        d = digits_for(seed, pk, sig[64], root, idx, mh, sig[65])
        vectors.append({
            "name": name,
            "key": "key" + key,
            "root": hx(root),
            "leafIndex": hx(idx),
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

    def honest(k, R, root, idx, mh, c, variant="correct"):
        seed, pk = keys[k]
        d = digits_for(seed, pk, R, root, idx, mh, u256(c), variant)
        return sign_digits(sk_of[k], seed, d, R, u256(c), leaf=int.from_bytes(idx, "big"))

    # ----- Valid. ------------------------------------------------------------
    for name, k, m, tag, root, idx in valid_specs:
        mh = keccak256(m)
        add(name, k, root, idx, mh, honest(k, make_R(m, tag), root, idx, mh, ctr[name]), True, m)
    for name, mh in raw_specs:
        add(name, "A", ZERO, ZERO, mh, honest("A", make_R(mh), ZERO, ZERO, mh, ctr[name]), True)
    add("valid/keyA/hello world, second (non-minimal) valid counter", "A", ZERO, ZERO, h1,
        honest("A", R1, ZERO, ZERO, h1, ctr["h1second"]), True, b"hello world")

    # ----- Invalid. ----------------------------------------------------------
    c1 = ctr["valid/keyA/hello world"]
    good = honest("A", R1, ZERO, ZERO, h1, c1)
    d1 = digits_for(seedA, keyA[1], R1, ZERO, ZERO, h1, u256(c1))

    # Sum check.
    for t in (599, 601, 480):
        add(f"invalid/honest chains, digit sum {t} != {S}", "A", ZERO, ZERO, h1, honest("A", R1, ZERO, ZERO, h1, ctr[f"sum{t}"]), False)

    # Counter binding.
    for delta in (1, 2):
        bad = list(good)
        bad[65] = u256(c1 + delta)
        add(f"invalid/counter + {delta}", "A", ZERO, ZERO, h1, bad, False)
    bad = list(good)
    bad[65] = u256(ctr["h2"])
    add("invalid/counter of another message", "A", ZERO, ZERO, h1, bad, False)

    # R binding.
    bad = list(good)
    bad[64] = make_R(b"hello world", b"other")
    add("invalid/R replaced (counter kept)", "A", ZERO, ZERO, h1, bad, False)
    bad = list(good)
    bad[64], bad[65] = bad[65], bad[64]
    add("invalid/R and counter swapped", "A", ZERO, ZERO, h1, bad, False)

    # Root / leafIndex binding.
    add("invalid/standalone signature checked with a root", "A", TREE_ROOT, ZERO, h1, good, False)
    add("invalid/standalone signature checked with leafIndex 1", "A", ZERO, u256(1), h1, good, False)
    tree_name = "valid/keyAleaf5/hello world, in a tree (root set, leafIndex 5)"
    tree_sig = honest("Aleaf5", R1, TREE_ROOT, TREE_IDX, h1, ctr[tree_name])
    add("invalid/tree signature checked standalone (root = leafIndex = 0)", "Aleaf5", ZERO, ZERO, h1, tree_sig, False)
    add("invalid/tree signature checked with leafIndex 6", "Aleaf5", TREE_ROOT, u256(6), h1, tree_sig, False)
    add("invalid/tree signature checked with another root", "Aleaf5", keccak256(b"another root"), TREE_IDX, h1, tree_sig, False)

    # Chain hashes must bind the leafIndex: right digits for (root, leafIndex 5), but chains tweaked wrongly.
    c5 = ctr[tree_name]
    d5 = digits_for(seedA, keyA5[1], R1, TREE_ROOT, TREE_IDX, h1, u256(c5))
    add("invalid/leafIndex-5 key: chains tweaked with leafIndex 0", "Aleaf5", TREE_ROOT, TREE_IDX, h1,
        sign_digits(skA, seedA, d5, R1, u256(c5), leaf=0), False)
    add("invalid/leafIndex-5 key: chains tweaked with leafIndex 6", "Aleaf5", TREE_ROOT, TREE_IDX, h1,
        sign_digits(skA, seedA, d5, R1, u256(c5), leaf=6), False)
    add("invalid/leafIndex-5 key: chains without leafIndex in the hash", "Aleaf5", TREE_ROOT, TREE_IDX, h1,
        sign_digits(skA, seedA, d5, R1, u256(c5), no_leaf=True), False)

    # Hash / digest encoding: honest chains for digits from a mis-encoded hash (ground so the sum is S).
    for variant, desc in (
        ("hashNoSeed", "hash without public seed"),
        ("hashNoPk", "hash without public key"),
        ("digestNoRootIdx", "digest without root and leafIndex"),
        ("digestNoR", "digest without R"),
    ):
        add(f"invalid/{desc}", "Aleaf5", TREE_ROOT, TREE_IDX, h1, honest("Aleaf5", R1, TREE_ROOT, TREE_IDX, h1, ctr[variant], variant), False)

    # Message binding.
    for bit in (0, 255):
        mh = (int.from_bytes(h1, "big") ^ (1 << bit)).to_bytes(32, "big")
        add(f"invalid/message hash bit {bit} flipped", "A", ZERO, ZERO, mh, good, False)
    bad = sign_digits(skB, seedA, d1, R1, u256(c1))
    add("invalid/signed with other key", "A", ZERO, ZERO, h1, bad, False)

    # Forward forgery.
    c2 = ctr["h2"]
    d2 = digits_for(seedA, keyA[1], R2, ZERO, ZERO, h2, u256(c2))
    assert any(b < a for a, b in zip(d1, d2))
    forged = [chain(seedA, good[i], i, d1[i], d2[i] - d1[i]) if d2[i] >= d1[i] else good[i] for i in range(LEN)]
    add("invalid/forward forgery towards another valid (message, R, counter)", "A", ZERO, ZERO, h2, forged + [R2, u256(c2)], False)

    # Compressed public key binding.
    add("invalid/public seed replaced (compressed key unchanged)", "AwrongSeed", ZERO, ZERO, h1, good, False)
    add("invalid/key compressed as flat hash of all tops", "AflatHash", ZERO, ZERO, h1, good, False)
    add("invalid/key compressed by folding tops in reverse", "AreversedFold", ZERO, ZERO, h1, good, False)
    add("invalid/key compressed with tops 1 and 2 swapped", "AswappedTops", ZERO, ZERO, h1, good, False)

    # WOTS+ tweak binding.
    add("invalid/chains under other public seed", "A", ZERO, ZERO, h1, sign_digits(skA, seedB, d1, R1, u256(c1)), False)
    add("invalid/plain keccak chains (no tweak)", "A", ZERO, ZERO, h1,
        [chain_plain(skA[i], d1[i]) for i in range(LEN)] + [R1, u256(c1)], False)
    add("invalid/step indices shifted by +1", "A", ZERO, ZERO, h1, sign_digits(skA, seedA, d1, R1, u256(c1), step_offset=1), False)
    add("invalid/chain index i+1 used for chain i", "A", ZERO, ZERO, h1,
        [chain(seedA, skA[i], i, 0, d1[i], chain_index=i + 1) for i in range(LEN)] + [R1, u256(c1)], False)

    hs = keccak256(b"identical secrets")
    sname = "valid/keySame/all 64 secrets identical"
    Rs = make_R(b"identical secrets")
    sigSame = honest("Same", Rs, ZERO, ZERO, hs, ctr[sname])
    ds = digits_for(seedA, keySame[1], Rs, ZERO, ZERO, hs, u256(ctr[sname]))
    a, b = next((a, b) for a in range(LEN) for b in range(a + 1, LEN) if ds[a] == ds[b] and ds[a] != 0)
    sw = list(sigSame)
    sw[a], sw[b] = sw[b], sw[a]
    add(f"invalid/keySame: chains {a} and {b} (same digit) swapped", "Same", ZERO, ZERO, hs, sw, False)

    # Chain manipulation.
    i = next(i for i in range(LEN) if d1[i] < MAX)
    bad = list(good)
    bad[i] = F(seedA, i, d1[i], bad[i])
    add(f"invalid/chain {i} advanced one step", "A", ZERO, ZERO, h1, bad, False)
    i = next(i for i in range(LEN) if d1[i] > 0)
    bad = list(good)
    bad[i] = chain(seedA, skA[i], i, 0, d1[i] - 1)
    add(f"invalid/chain {i} one step short", "A", ZERO, ZERO, h1, bad, False)
    for i in (0, 31, 63):
        bad = list(good)
        bad[i] = bytes(x ^ y for x, y in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/element {i} corrupted", "A", ZERO, ZERO, h1, bad, False)
    i = next(i for i in range(LEN) if d1[i] < MAX)
    bad = list(good)
    bad[i] = topsA[i]
    add(f"invalid/public key top used as element {i}", "A", ZERO, ZERO, h1, bad, False)
    add("invalid/chain elements reversed", "A", ZERO, ZERO, h1, list(reversed(good[:LEN])) + good[LEN:], False)
    add("invalid/all-zero chain elements", "A", ZERO, ZERO, h1, [ZERO] * LEN + good[LEN:], False)

    out = {
        "S": S,
        "keys": {"key" + k: {"publicSeed": hx(v[0]), "publicKey": hx(v[1])} for k, v in keys.items()},
        "keyATops": [hx(t) for t in topsA],
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


def chain_plain(x, steps):
    for _ in range(steps):
        x = keccak256(x)
    return x


if __name__ == "__main__":
    main()
