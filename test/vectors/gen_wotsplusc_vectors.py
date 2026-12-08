#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/WOTS+C.sol.

Independent, dependency-free reference implementation of the WOTS+C variant in this repo:
no checksum chains; instead the signer grinds a counter until the 64 digits of a
seed-bound message digest sum to exactly S.

Scheme (w = 16, 64 chains, S = 600):
  - F(seed, i, s, x)  = keccak256(seed || uint256(i) || uint256(s) || x)   (same tweakable hash as WOTS+)
                        i = chain index, s = absolute step (the hash taking position s -> s + 1)
  - sk[i]             = keccak256(privateSeed || uint256(i))
  - top[i]            = F-chain of sk[i] through steps 0..14 (i < 64)
  - publicKey         = compressed tops: acc = top[0]; acc = keccak256(acc || top[i]) for i = 1..63
                        (verify takes publicSeed and this single bytes32)
  - counter           = bytes32, big-endian uint256 (signature[64])
  - digest            = keccak256(publicSeed || uint256(0) || uint256(0) || messageHash || counter)
  - digits            = 64 nibbles of digest, most-significant nibble first
  - valid iff sum(digits) == S and compress(F-chain of sig[i] through steps digits[i]..14) == publicKey
  - signer: smallest counter >= 0 with sum(digits) == S; sig[i] = F-chain of sk[i] through steps 0..digits[i]-1

Grinding needs ~19k digests per signature (P(sum = 600) ~ 5.2e-5), so this script uses all CPU cores.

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


def F(seed, i, s, x):
    return keccak256(seed + u256(i) + u256(s) + x)


def chain(seed, x, i, start, steps, step_offset=0, chain_index=None):
    ci = i if chain_index is None else chain_index
    for s in range(start, start + steps):
        x = F(seed, ci, s + step_offset, x)
    return x


def compress(tops):
    acc = tops[0]
    for t in tops[1:]:
        acc = keccak256(acc + t)
    return acc


def keygen(private_seed, public_seed):
    """Returns (sk, tops, (publicSeed, compressedPublicKey))."""
    sk = [keccak256(private_seed + u256(i)) for i in range(LEN)]
    tops = [chain(public_seed, sk[i], i, 0, MAX) for i in range(LEN)]
    return sk, tops, (public_seed, compress(tops))


def digest(seed, mh, ctr, bind_seed=True):
    prefix = seed if bind_seed else b""
    return keccak256(prefix + u256(0) + u256(0) + mh + ctr)


def digits_of(dg):
    v = int.from_bytes(dg, "big")
    return [(v >> (4 * (LEN - 1 - i))) & 15 for i in range(LEN)]


def grind(args):
    """Smallest counter >= start whose digest digits sum to target."""
    seed, mh, target, start, bind_seed = args
    c = start
    while True:
        if sum(digits_of(digest(seed, mh, u256(c), bind_seed))) == target:
            return c
        c += 1


def sign_digits(sk, seed, d, ctr, **kw):
    return [chain(seed, sk[i], i, 0, d[i], **kw) for i in range(LEN)] + [ctr]


def verify(key, mh, sig):
    seed, root = key
    d = digits_of(digest(seed, mh, sig[64]))
    if sum(d) != S:
        return False
    return compress([chain(seed, sig[i], i, d[i], MAX - d[i]) for i in range(LEN)]) == root


def main():
    seedA = keccak256(b"sol-pqc wotsplusc KAT public seed A")
    seedB = keccak256(b"sol-pqc wotsplusc KAT public seed B")
    skA, topsA, keyA = keygen(b"sol-pqc wotsplusc KAT private seed A", seedA)
    skB, _, keyB = keygen(b"sol-pqc wotsplusc KAT private seed B", seedB)
    _, _, keyA2 = keygen(b"sol-pqc wotsplusc KAT private seed A", seedB)
    skSame = [keccak256(b"one secret for every chain")] * LEN
    topsSame = [chain(seedA, skSame[i], i, 0, MAX) for i in range(LEN)]
    keys = {
        "A": keyA,
        "B": keyB,
        "A2": keyA2,
        "Same": (seedA, compress(topsSame)),
        # Key A's compressed key paired with the wrong public seed.
        "AwrongSeed": (seedB, keyA[1]),
        # Key A's tops compressed differently: flat hash of all tops, and fold in reverse order.
        "AflatHash": (seedA, keccak256(b"".join(topsA))),
        "AreversedFold": (seedA, compress(list(reversed(topsA)))),
        # Key A's tops with two adjacent tops swapped before folding.
        "AswappedTops": (seedA, compress(topsA[:1] + [topsA[2], topsA[1]] + topsA[3:])),
    }

    # ----- Every grind this script needs, run in parallel. ------------------
    valid_msgs = [
        ("A", "empty message", b""),
        ("A", "hello world", b"hello world"),
        ("A", "single zero byte", b"\x00"),
        ("A", "multi-block message (300 bytes)", bytes(range(256)) + b"wotsplusc" * 4 + b"xxxxxxxx"),
        ("A", "utf-8 message", "constant-sum ✓ σ".encode()),
        ("B", "key B message", b"key B message"),
        ("A2", "same secrets as A, other public seed", b"same secrets, other seed"),
        ("Same", "all 64 secrets identical", b"identical secrets"),
    ]
    valid_raw = [
        ("all-zero message hash", b"\x00" * 32),
        ("all-0xff message hash", b"\xff" * 32),
    ]
    seed_of = {"A": seedA, "B": seedB, "A2": seedB, "Same": seedA}
    sk_of = {"A": skA, "B": skB, "A2": skA, "Same": skSame}

    h1 = keccak256(b"hello world")
    h2 = keccak256(b"forged target")
    jobs = {}
    for key, name, m in valid_msgs:
        jobs[("valid", name)] = (seed_of[key], keccak256(m), S, 0, True)
    for name, mh in valid_raw:
        jobs[("valid", name)] = (seedA, mh, S, 0, True)
    jobs["h2"] = (seedA, h2, S, 0, True)
    jobs["sum599"] = (seedA, h1, S - 1, 0, True)
    jobs["sum601"] = (seedA, h1, S + 1, 0, True)
    jobs["sum480"] = (seedA, h1, 480, 0, True)
    jobs["noSeed"] = (seedA, h1, S, 0, False)

    with Pool() as pool:
        results = dict(zip(jobs, pool.map(grind, list(jobs.values()))))
        # A second, non-minimal valid counter for "hello world".
        c1 = results[("valid", "hello world")]
        results["h1second"] = pool.apply(grind, ((seedA, h1, S, c1 + 1, True),))

    vectors = []

    def add(name, key, mh, sig, valid, message=None):
        assert verify(keys[key], mh, sig) == valid, f"reference self-check failed: {name}"
        d = digits_of(digest(keys[key][0], mh, sig[64]))
        vectors.append({
            "name": name,
            "key": "key" + key,
            "messageHash": hx(mh),
            "signature": [hx(s) for s in sig],
            "counter": int.from_bytes(sig[64], "big"),
            "valid": valid,
            "hasMessage": message is not None,
            "message": hx(message if message is not None else b""),
            "digits": d,
            "digitSum": sum(d),
        })

    def honest(sk, seed, mh, c):
        ctr = u256(c)
        return sign_digits(sk, seed, digits_of(digest(seed, mh, ctr)), ctr)

    # ----- Valid. ------------------------------------------------------------
    for key, name, m in valid_msgs:
        mh = keccak256(m)
        add(f"valid/key{key}/{name}", key, mh,
            honest(sk_of[key], seed_of[key], mh, results[("valid", name)]), True, m)
    for name, mh in valid_raw:
        add(f"valid/keyA/{name}", "A", mh, honest(skA, seedA, mh, results[("valid", name)]), True)
    add("valid/keyA/hello world, second (non-minimal) valid counter", "A", h1,
        honest(skA, seedA, h1, results["h1second"]), True, b"hello world")

    # ----- Invalid. ----------------------------------------------------------
    c1 = results[("valid", "hello world")]
    good = honest(skA, seedA, h1, c1)
    d1 = digits_of(digest(seedA, h1, u256(c1)))

    # Sum check: chains are honest for the digest's digits, but the digit sum is not S.
    for tag, target in (("sum599", 599), ("sum601", 601), ("sum480", 480)):
        add(f"invalid/honest chains, digit sum {target} != {S}", "A", h1,
            honest(skA, seedA, h1, results[tag]), False)

    # Counter binding.
    for delta in (1, 2):
        bad = list(good)
        bad[64] = u256(c1 + delta)
        add(f"invalid/counter + {delta}", "A", h1, bad, False)
    c2 = results["h2"]
    bad = list(good)
    bad[64] = u256(c2)
    add("invalid/counter of another message", "A", h1, bad, False)

    # Digest must bind the public seed.
    cn = results["noSeed"]
    dn = digits_of(digest(seedA, h1, u256(cn), bind_seed=False))
    add("invalid/digest computed without public seed", "A", h1, sign_digits(skA, seedA, dn, u256(cn)), False)

    # Message binding.
    for bit in (0, 255):
        mh = (int.from_bytes(h1, "big") ^ (1 << bit)).to_bytes(32, "big")
        add(f"invalid/message hash bit {bit} flipped", "A", mh, good, False)
    add("invalid/signed with other key", "A", h1, honest(skB, seedA, h1, c1), False)

    # Forward forgery: valid (h2, c2) also sums to S, so it must have some digit below h1's.
    d2 = digits_of(digest(seedA, h2, u256(c2)))
    assert any(b < a for a, b in zip(d1, d2))
    forged = [chain(seedA, good[i], i, d1[i], d2[i] - d1[i]) if d2[i] >= d1[i] else good[i] for i in range(LEN)]
    add("invalid/forward forgery towards another valid (message, counter)", "A", h2, forged + [u256(c2)], False)

    # Compressed public key binding.
    add("invalid/public seed replaced (compressed key unchanged)", "AwrongSeed", h1, good, False)
    add("invalid/key compressed as flat hash of all tops", "AflatHash", h1, good, False)
    add("invalid/key compressed by folding tops in reverse", "AreversedFold", h1, good, False)
    add("invalid/key compressed with tops 1 and 2 swapped", "AswappedTops", h1, good, False)

    # WOTS+ tweak binding.
    add("invalid/chains under other public seed", "A", h1, sign_digits(skA, seedB, d1, u256(c1)), False)
    add("invalid/plain keccak chains (no tweak)", "A", h1,
        [chain_plain(skA[i], d1[i]) for i in range(LEN)] + [u256(c1)], False)
    add("invalid/step indices shifted by +1", "A", h1, sign_digits(skA, seedA, d1, u256(c1), step_offset=1), False)
    add("invalid/chain index i+1 used for chain i", "A", h1,
        [chain(seedA, skA[i], i, 0, d1[i], chain_index=i + 1) for i in range(LEN)] + [u256(c1)], False)

    hs = keccak256(b"identical secrets")
    cs = results[("valid", "all 64 secrets identical")]
    sigSame = honest(skSame, seedA, hs, cs)
    ds = digits_of(digest(seedA, hs, u256(cs)))
    a, b = next((a, b) for a in range(LEN) for b in range(a + 1, LEN) if ds[a] == ds[b] and ds[a] != 0)
    sw = list(sigSame)
    sw[a], sw[b] = sw[b], sw[a]
    add(f"invalid/keySame: chains {a} and {b} (same digit) swapped", "Same", hs, sw, False)

    # Chain manipulation.
    i = next(i for i in range(LEN) if d1[i] < MAX)
    bad = list(good)
    bad[i] = F(seedA, i, d1[i], bad[i])
    add(f"invalid/chain {i} advanced one step", "A", h1, bad, False)
    i = next(i for i in range(LEN) if d1[i] > 0)
    bad = list(good)
    bad[i] = chain(seedA, skA[i], i, 0, d1[i] - 1)
    add(f"invalid/chain {i} one step short", "A", h1, bad, False)
    for i in (0, 31, 63):
        bad = list(good)
        bad[i] = bytes(x ^ y for x, y in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/element {i} corrupted", "A", h1, bad, False)
    i = next(i for i in range(LEN) if d1[i] < MAX)
    bad = list(good)
    bad[i] = topsA[i]
    add(f"invalid/public key top used as element {i}", "A", h1, bad, False)
    add("invalid/chain elements reversed", "A", h1, list(reversed(good[:LEN])) + [good[64]], False)
    add("invalid/all-zero chain elements", "A", h1, [b"\x00" * 32] * LEN + [good[64]], False)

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
