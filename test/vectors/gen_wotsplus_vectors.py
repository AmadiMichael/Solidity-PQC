#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/WOTS+.sol.

Independent, dependency-free reference implementation of the WOTS+ variant in this repo
(tweakable hash, no bitmasks): every chain step is bound to (publicSeed, chain index, step index).
This is NOT RFC 8391 WOTS+ (which uses SHA2/SHAKE, a PRF and XOR bitmasks), so RFC vectors don't apply.

Scheme (w = 16, 64 message nibbles + 3 checksum nibbles = 67 chains):
  - F(seed, i, s, x)  = keccak256(seed || uint256(i) || uint256(s) || x)    (abi.encodePacked, 128 bytes)
                        i = chain index, s = absolute step: the hash taking position s -> s + 1
  - chain(x, i, a, b) = apply F with steps a, a+1, ..., a+b-1 starting from x (x is at position a)
  - sk[i]             = keccak256(privateSeed || uint256(i))
  - pk[i]             = chain(sk[i], i, 0, 15)            for i < 67;  pk[67] = publicSeed
  - digits            = 64 message nibbles ++ 3 checksum nibbles, both most-significant nibble first
                        (same digits as test/vectors/gen_plainwots_vectors.py)
  - sig[i]            = chain(sk[i], i, 0, digits[i])
  - verify            : chain(sig[i], i, digits[i], 15 - digits[i]) == pk[i] for all i < 67

Usage:  python3 test/vectors/gen_wotsplus_vectors.py > test/vectors/wotsplus.json
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lamport_vectors import keccak256, u256, hx  # noqa: E402
from gen_plainwots_vectors import digits_of, message_nibbles, checksum_of, from_nibbles  # noqa: E402

MAX = 15
LEN1 = 64
LEN = 67


def F(seed: bytes, i: int, s: int, x: bytes) -> bytes:
    return keccak256(seed + u256(i) + u256(s) + x)


def chain(seed, x, i, start, steps, step_offset=0, chain_index=None):
    ci = i if chain_index is None else chain_index
    for s in range(start, start + steps):
        x = F(seed, ci, s + step_offset, x)
    return x


def keygen(private_seed: bytes, public_seed: bytes):
    sk = [keccak256(private_seed + u256(i)) for i in range(LEN)]
    pk = [chain(public_seed, sk[i], i, 0, MAX) for i in range(LEN)] + [public_seed]
    return sk, pk


def sign_digits(sk, pub_seed, d, **kw):
    return [chain(pub_seed, sk[i], i, 0, d[i], **kw) for i in range(LEN)]


def sign(sk, pub_seed, h):
    return sign_digits(sk, pub_seed, digits_of(h))


def verify(pk, h, sig) -> bool:
    seed = pk[67]
    d = digits_of(h)
    return all(chain(seed, sig[i], i, d[i], MAX - d[i]) == pk[i] for i in range(LEN))


def main():
    seedA = keccak256(b"sol-pqc wotsplus KAT public seed A")
    seedB = keccak256(b"sol-pqc wotsplus KAT public seed B")
    skA, pkA = keygen(b"sol-pqc wotsplus KAT private seed A", seedA)
    skB, pkB = keygen(b"sol-pqc wotsplus KAT private seed B", seedB)
    # Same secrets as A, different public seed: every chain top differs.
    _, pkA2 = keygen(b"sol-pqc wotsplus KAT private seed A", seedB)
    # Degenerate key: all 67 secrets identical. Chain/step tweaks must still separate the chains.
    skSame = [keccak256(b"one secret for every chain")] * LEN
    pkSame = [chain(seedA, skSame[i], i, 0, MAX) for i in range(LEN)] + [seedA]
    assert len(set(pkSame[:LEN])) == LEN

    # Public key A with the seed slot replaced (chain tops unchanged).
    pkAwrongSeed = pkA[:LEN] + [seedB]

    keys = {"A": pkA, "B": pkB, "A2": pkA2, "Same": pkSame, "AwrongSeed": pkAwrongSeed}
    vectors = []

    def add(name, key, h, sig, valid, message=None):
        assert verify(keys[key], h, sig) == valid, f"reference self-check failed: {name}"
        d = digits_of(h)
        vectors.append({
            "name": name,
            "key": "key" + key,
            "messageHash": hx(h),
            "signature": [hx(s) for s in sig],
            "valid": valid,
            "hasMessage": message is not None,
            "message": hx(message if message is not None else b""),
            "digits": d,
            "checksum": checksum_of(d[:LEN1]),
        })

    # --- Valid. --------------------------------------------------------------
    for name, m in [
        ("empty message", b""),
        ("hello world", b"hello world"),
        ("single zero byte", b"\x00"),
        ("multi-block message (300 bytes)", bytes(range(256)) + b"wotsplus" * 5 + b"xxxx"),
        ("utf-8 message", "tweakable ✓ τ".encode()),
    ]:
        h = keccak256(m)
        add("valid/keyA/" + name, "A", h, sign(skA, seedA, h), True, m)

    raw = [
        ("all-zero digest (checksum 960 = max)", b"\x00" * 32),
        ("all-0xff digest (checksum 0)", b"\xff" * 32),
        ("nibble ramp 0x0123..ef", bytes.fromhex("0123456789abcdef" * 4)),
        ("nibble ramp 0xfedc..10", bytes.fromhex("fedcba9876543210" * 4)),
        ("only lowest nibble set", b"\x00" * 31 + b"\x0f"),
        ("only highest nibble set", b"\xf0" + b"\x00" * 31),
        ("alternating 0xa5", b"\xa5" * 32),
        ("checksum 0x123 (distinct checksum nibbles)", from_nibbles([15] * 44 + [0] * 19 + [9])),
    ]
    assert checksum_of(message_nibbles(raw[-1][1])) == 0x123
    for name, h in raw:
        add("valid/keyA/" + name, "A", h, sign(skA, seedA, h), True)

    h = keccak256(b"key B message")
    add("valid/keyB/key B message", "B", h, sign(skB, seedB, h), True, b"key B message")
    h = keccak256(b"same secrets, other seed")
    add("valid/keyA2/same secrets as A, other public seed", "A2", h, sign(skA, seedB, h), True)
    h = keccak256(b"identical secrets")
    add("valid/keySame/all 67 secrets identical", "Same", h, sign(skSame, seedA, h), True)

    # --- Invalid. ------------------------------------------------------------
    h = keccak256(b"hello world")
    d = digits_of(h)
    good = sign(skA, seedA, h)

    # WOTS+-specific: tweak binding.
    add("invalid/public seed slot replaced", "AwrongSeed", h, good, False)
    add("invalid/signed under other public seed", "A", h, sign(skA, seedB, h), False)
    add("invalid/plain keccak chains (no tweak)", "A", h,
        [chain_plain(skA[i], d[i]) for i in range(LEN)], False)
    add("invalid/step indices shifted by +1", "A", h, sign_digits(skA, seedA, d, step_offset=1), False)
    add("invalid/chain index i+1 used for chain i", "A", h,
        [chain(seedA, skA[i], i, 0, d[i], chain_index=i + 1) for i in range(LEN)], False)

    # Identical secrets: moving a value between two chains with the same non-zero digit must fail.
    hs = keccak256(b"identical secrets")
    ds = digits_of(hs)
    sigSame = sign(skSame, seedA, hs)
    a, b = next((a, b) for a in range(LEN) for b in range(a + 1, LEN) if ds[a] == ds[b] and ds[a] not in (0,))
    swapped = list(sigSame)
    swapped[a], swapped[b] = swapped[b], swapped[a]
    add(f"invalid/keySame: chains {a} and {b} (same digit) swapped", "Same", hs, swapped, False)

    # Generic WOTS checks.
    for i in (0, 31, 63):
        n = message_nibbles(h)
        n[i] ^= 0x1
        add(f"invalid/message nibble {i} changed", "A", from_nibbles(n), good, False)
    add("invalid/signed with other key", "A", h, sign(skB, seedA, h), False)

    k = next(i for i in range(LEN1) if d[i] < MAX)
    n = message_nibbles(h)
    n[k] += 1
    forged = list(good)
    forged[k] = F(seedA, k, d[k], forged[k])
    add(f"invalid/forward forgery: message nibble {k} +1, checksum unchanged", "A", from_nibbles(n), forged, False)

    zero_sig = sign(skA, seedA, b"\x00" * 32)
    target = keccak256(b"forged target")
    td = digits_of(target)
    forged = [chain(seedA, zero_sig[i], i, 0, td[i]) for i in range(LEN1)] + zero_sig[LEN1:]
    add("invalid/forgery from all-zero digest signature", "A", target, forged, False)

    for i in range(LEN1, LEN):
        if d[i] < MAX:
            bad = list(good)
            bad[i] = F(seedA, i, d[i], bad[i])
            add(f"invalid/checksum chain {i} advanced one step", "A", h, bad, False)

    for i in (next(i for i in range(LEN1) if d[i] > 0), next(i for i in range(LEN1, LEN) if d[i] > 0)):
        bad = list(good)
        bad[i] = chain(seedA, skA[i], i, 0, d[i] - 1)
        add(f"invalid/chain {i} one step short", "A", h, bad, False)

    for i in (0, 63, 64, 66):
        bad = list(good)
        bad[i] = bytes(x ^ y for x, y in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/element {i} corrupted", "A", h, bad, False)

    i = next(i for i in range(LEN) if d[i] < MAX)
    bad = list(good)
    bad[i] = pkA[i]
    add(f"invalid/public key top used as element {i}", "A", h, bad, False)

    add("invalid/signature reversed", "A", h, list(reversed(good)), False)
    add("invalid/all-zero signature", "A", h, [b"\x00" * 32] * LEN, False)

    out = {"keys": {"key" + k: [hx(p) for p in v] for k, v in keys.items()}, "vectors": vectors}
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


def chain_plain(x, steps):
    for _ in range(steps):
        x = keccak256(x)
    return x


if __name__ == "__main__":
    main()
