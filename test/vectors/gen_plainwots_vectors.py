#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/PlainWOTS.sol.

Independent, dependency-free reference implementation of plain Winternitz OTS
(no bitmasks / address tweaks). Keccak-256 is reused from gen_lamport_vectors.py.

Scheme (w = 16):
  - n = 64 message nibbles + 3 checksum nibbles = 67 chains
  - H(x)              = keccak256(x)              (x is 32 bytes)
  - privateKey[i]     = keccak256(seed || uint256(i))
  - publicKey[i]      = H^15(privateKey[i])
  - nibble i of h     = (uint256(h) >> (4 * (63 - i))) & 15 for i in [0, 64)   (most-significant nibble first)
  - checksum          = sum(15 - nibble_i for i in [0, 64))  (0 ..= 960)
  - checksum nibble j = (checksum >> (4 * (2 - j))) & 15    for j in [0, 3)    (most-significant nibble first)
  - digits            = 64 message nibbles ++ 3 checksum nibbles
  - signature[i]      = H^digits[i](privateKey[i])
  - verify: H^(15 - digits[i])(signature[i]) == publicKey[i] for all i

Usage:  python3 test/vectors/gen_plainwots_vectors.py > test/vectors/plainwots.json
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_lamport_vectors import keccak256, u256, hx  # noqa: E402

W = 16
MAX = W - 1
LEN1 = 64
LEN2 = 3
LEN = LEN1 + LEN2


def chain(x: bytes, steps: int) -> bytes:
    for _ in range(steps):
        x = keccak256(x)
    return x


def keygen(seed: bytes):
    sk = [keccak256(seed + u256(i)) for i in range(LEN)]
    pk = [chain(s, MAX) for s in sk]
    return sk, pk


def message_nibbles(h: bytes):
    v = int.from_bytes(h, "big")
    return [(v >> (4 * (LEN1 - 1 - i))) & 15 for i in range(LEN1)]


def checksum_of(nibbles):
    return sum(MAX - n for n in nibbles)


def digits_of(h: bytes):
    m = message_nibbles(h)
    c = checksum_of(m)
    assert 0 <= c <= LEN1 * MAX < 16 ** LEN2
    return m + [(c >> (4 * (LEN2 - 1 - j))) & 15 for j in range(LEN2)]


def sign_digits(sk, digits):
    return [chain(sk[i], digits[i]) for i in range(LEN)]


def sign(sk, h: bytes):
    return sign_digits(sk, digits_of(h))


def verify(pk, h: bytes, sig) -> bool:
    d = digits_of(h)
    return all(chain(sig[i], MAX - d[i]) == pk[i] for i in range(LEN))


def from_nibbles(nibbles) -> bytes:
    return sum(n << (4 * (LEN1 - 1 - i)) for i, n in enumerate(nibbles)).to_bytes(32, "big")


def vector(name, key, h, sig, valid, message=None):
    d = digits_of(h)
    return {
        "name": name,
        "key": key,
        "messageHash": hx(h),
        "signature": [hx(s) for s in sig],
        "valid": valid,
        "hasMessage": message is not None,
        "message": hx(message if message is not None else b""),
        # Debug aids (not consumed by the Solidity test).
        "digits": d,
        "checksum": checksum_of(d[:LEN1]),
    }


def main():
    skA, pkA = keygen(b"sol-pqc plainwots KAT key A")
    skB, pkB = keygen(b"sol-pqc plainwots KAT key B")
    keys = {"A": (skA, pkA), "B": (skB, pkB)}
    vectors = []

    def add(name, key, h, sig, valid, message=None):
        _, pk = keys[key]
        assert verify(pk, h, sig) == valid, f"reference self-check failed: {name}"
        vectors.append(vector(name, "key" + key, h, sig, valid, message))

    # --- Valid: real messages (cross-checks keccak256(message)). -------------
    messages = [
        ("empty message", b""),
        ("hello world", b"hello world"),
        ("single zero byte", b"\x00"),
        ("multi-block message (300 bytes)", bytes(range(256)) + b"plainwots" * 4 + b"xxxxxxxx"),
        ("utf-8 message", "winternitz ✓ ω".encode()),
    ]
    for name, m in messages:
        h = keccak256(m)
        add("valid/keyA/" + name, "A", h, sign(skA, h), True, m)

    # --- Valid: raw edge-case digests. ---------------------------------------
    raw = [
        ("all-zero digest (checksum 960 = max)", b"\x00" * 32),
        ("all-0xff digest (checksum 0)", b"\xff" * 32),
        ("nibble ramp 0x0123..ef", bytes.fromhex("0123456789abcdef" * 4)),
        ("nibble ramp 0xfedc..10", bytes.fromhex("fedcba9876543210" * 4)),
        ("only lowest nibble set", b"\x00" * 31 + b"\x0f"),
        ("only highest nibble set", b"\xf0" + b"\x00" * 31),
        ("alternating 0xa5", b"\xa5" * 32),
        # Checksum = 0x123 -> checksum digits [3, 2, 1] (all distinct, non-zero).
        ("checksum 0x123 (distinct checksum nibbles)", from_nibbles([15] * 44 + [0] * 19 + [9])),
    ]
    assert checksum_of(message_nibbles(raw[-1][1])) == 0x123
    for name, h in raw:
        add("valid/keyA/" + name, "A", h, sign(skA, h), True)

    hB = keccak256(b"key B message")
    add("valid/keyB/key B message", "B", hB, sign(skB, hB), True, b"key B message")

    # --- Invalid vectors. ----------------------------------------------------
    h = keccak256(b"hello world")
    d = digits_of(h)
    good = sign(skA, h)

    # Signature checked against a message that differs in one nibble.
    for i in (0, 31, 63):
        n = message_nibbles(h)
        n[i] ^= 0x1
        add(f"invalid/message nibble {i} changed", "A", from_nibbles(n), good, False)

    add("invalid/signed with other key", "A", h, sign(skB, h), False)

    # Least-significant-nibble-first ordering (wrong nibble order).
    v = int.from_bytes(h, "big")
    lsb_nibbles = [(v >> (4 * i)) & 15 for i in range(LEN1)]
    c = checksum_of(lsb_nibbles)
    lsb_digits = lsb_nibbles + [(c >> (4 * j)) & 15 for j in range(LEN2)]
    add("invalid/least-significant nibble first", "A", h, sign_digits(skA, lsb_digits), False)

    # Forward-chain forgery on a message nibble: bump nibble k by one, hash sig[k] once more,
    # keep checksum signature unchanged. The checksum must catch this.
    k = next(i for i in range(LEN1) if d[i] < MAX)
    n = message_nibbles(h)
    n[k] += 1
    forged = list(good)
    forged[k] = keccak256(forged[k])
    add(f"invalid/forward forgery: message nibble {k} +1, checksum unchanged", "A", from_nibbles(n), forged, False)

    # Classic full forgery: signature over the all-zero digest reveals every message secret.
    # Forward-hashing gives the message part for any target, but the checksum can't go down.
    zero_sig = sign(skA, b"\x00" * 32)
    target = keccak256(b"forged target")
    td = digits_of(target)
    forged = [chain(zero_sig[i], td[i]) for i in range(LEN1)] + zero_sig[LEN1:]
    add("invalid/forgery from all-zero digest signature", "A", target, forged, False)

    # Checksum signature advanced (digit increased) while message part is kept.
    for j in range(LEN2):
        i = LEN1 + j
        if d[i] < MAX:
            bad = list(good)
            bad[i] = keccak256(bad[i])
            add(f"invalid/checksum chain {i} advanced one step", "A", h, bad, False)

    # Each chain one step short (off-by-one) at a message index and a checksum index.
    for i in (next(i for i in range(LEN1) if d[i] > 0), next(i for i in range(LEN1, LEN) if d[i] > 0)):
        bad = list(good)
        bad[i] = chain(skA[i], d[i] - 1)
        add(f"invalid/chain {i} one step short", "A", h, bad, False)

    # Single element corrupted at the boundaries (first, last message, first/last checksum).
    for i in (0, 63, 64, 66):
        bad = list(good)
        bad[i] = bytes(a ^ b for a, b in zip(bad[i], b"\x00" * 31 + b"\x01"))
        add(f"invalid/element {i} corrupted", "A", h, bad, False)

    # Revealing the public key top instead of the chain value (where digit < 15).
    i = next(i for i in range(LEN) if d[i] < MAX)
    bad = list(good)
    bad[i] = pkA[i]
    add(f"invalid/public key top used as element {i}", "A", h, bad, False)

    add("invalid/signature reversed", "A", h, list(reversed(good)), False)
    add("invalid/all-zero signature", "A", h, [b"\x00" * 32] * LEN, False)

    out = {
        "keys": {"keyA": [hx(p) for p in pkA], "keyB": [hx(p) for p in pkB]},
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
