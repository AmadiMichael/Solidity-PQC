#!/usr/bin/env python3
"""
Generates known-answer test vectors for src/Lamport.sol.

This is an independent, dependency-free reference implementation (pure-Python
Keccak-256 + Lamport keygen/sign) so the Solidity verifier is checked against
something other than itself.

Scheme (must match src/Lamport.sol):
  - privateKey[i][b]  : 32-byte secret, i in [0,256), b in {0,1}
  - publicKey[i][b]   = keccak256(privateKey[i][b])
  - bit i of message  = (uint256(messageHash) >> (255 - i)) & 1   (MSB first)
  - signature[i]      = privateKey[i][bit i]

Deterministic secrets: privateKey[i][b] = keccak256(seed || uint256(i) || uint256(b))

Usage:  python3 test/vectors/gen_lamport_vectors.py > test/vectors/lamport.json
"""

import json
import sys

# ---------------------------------------------------------------- Keccak-256 --
# Original Keccak (pad10*1 with 0x01 domain byte), as used by the EVM.
# NOT hashlib.sha3_256, which uses the FIPS-202 0x06 domain byte.

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def _keccak_f(A):
    for rc in _RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = _rol(A[x][y], _ROT[x][y])
        A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        A[0][0] ^= rc
    return A


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            A[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        A = _keccak_f(A)
    out = b"".join(A[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


# Self-check against well-known Keccak-256 digests.
assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


# ------------------------------------------------------------------- Lamport --

def u256(n: int) -> bytes:
    return n.to_bytes(32, "big")


def keygen(seed: bytes):
    sk = [[keccak256(seed + u256(i) + u256(b)) for b in (0, 1)] for i in range(256)]
    pk = [[keccak256(sk[i][b]) for b in (0, 1)] for i in range(256)]
    return sk, pk


def bit_msb(h: bytes, i: int) -> int:
    return (int.from_bytes(h, "big") >> (255 - i)) & 1


def bit_lsb(h: bytes, i: int) -> int:
    return (int.from_bytes(h, "big") >> i) & 1


def sign(sk, h: bytes, bitfn=bit_msb):
    return [sk[i][bitfn(h, i)] for i in range(256)]


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def key_json(pk):
    return {"pk0": [hx(pk[i][0]) for i in range(256)], "pk1": [hx(pk[i][1]) for i in range(256)]}


def vector(name, key, h, sig, valid, message=None):
    v = {
        "name": name,
        "key": key,
        "messageHash": hx(h),
        "signature": [hx(s) for s in sig],
        "valid": valid,
        "hasMessage": message is not None,
        "message": hx(message if message is not None else b""),
    }
    return v


def main():
    vectors = []

    # Two independent keypairs.
    skA, pkA = keygen(b"sol-pqc lamport KAT key A")
    skB, pkB = keygen(b"sol-pqc lamport KAT key B")

    # --- Valid: real messages (also cross-checks keccak256(message)). -------
    messages = [
        ("empty message", b""),
        ("hello world", b"hello world"),
        ("single zero byte", b"\x00"),
        ("multi-block message (300 bytes)", bytes(range(256)) + b"lamport" * 6 + b"xx"),
        ("utf-8 message", "post-quantum ✓ λ".encode()),
    ]
    for name, m in messages:
        h = keccak256(m)
        vectors.append(vector("valid/keyA/" + name, "keyA", h, sign(skA, h), True, m))

    # --- Valid: raw edge-case digests (bit-pattern coverage). ---------------
    raw = [
        ("all zero bits", b"\x00" * 32),
        ("all one bits", b"\xff" * 32),
        ("alternating 1010", b"\xaa" * 32),
        ("alternating 0101", b"\x55" * 32),
        ("only MSB set", b"\x80" + b"\x00" * 31),
        ("only LSB set", b"\x00" * 31 + b"\x01"),
        ("byte-asymmetric", bytes(range(32))),
    ]
    for name, h in raw:
        vectors.append(vector("valid/keyA/" + name, "keyA", h, sign(skA, h), True))

    hB = keccak256(b"key B message")
    vectors.append(vector("valid/keyB/key B message", "keyB", hB, sign(skB, hB), True, b"key B message"))

    # --- Invalid vectors. ---------------------------------------------------
    h = keccak256(b"hello world")
    good = sign(skA, h)

    # Signature verified against a different message digest (one bit flipped,
    # at the first, a middle, and the last position).
    for i in (0, 127, 255):
        flipped = (int.from_bytes(h, "big") ^ (1 << (255 - i))).to_bytes(32, "big")
        vectors.append(vector(f"invalid/message bit {i} flipped", "keyA", flipped, good, False))

    # Signature from key B checked against key A.
    vectors.append(vector("invalid/signed with other key", "keyA", h, sign(skB, h), False))

    # Signature built with LSB-first bit order (wrong endianness).
    vectors.append(vector("invalid/LSB-first bit order", "keyA", h, sign(skA, h, bit_lsb), False))

    # Each element replaced with the *other* secret of its pair at a single index.
    for i in (0, 1, 128, 254, 255):
        bad = list(good)
        bad[i] = skA[i][1 - bit_msb(h, i)]
        vectors.append(vector(f"invalid/wrong secret of pair at index {i}", "keyA", h, bad, False))

    # Revealing the public-key hash instead of its preimage.
    bad = list(good)
    bad[42] = pkA[42][bit_msb(h, 42)]
    vectors.append(vector("invalid/public key hash used as signature element", "keyA", h, bad, False))

    # Two adjacent signature elements swapped.
    bad = list(good)
    bad[10], bad[11] = bad[11], bad[10]
    vectors.append(vector("invalid/adjacent elements swapped", "keyA", h, bad, False))

    # Whole signature reversed.
    vectors.append(vector("invalid/signature reversed", "keyA", h, list(reversed(good)), False))

    # Public key pairs swapped (pk[i][0] <-> pk[i][1]).
    swapped = [[pkA[i][1], pkA[i][0]] for i in range(256)]
    vectors.append(vector("invalid/public key pairs swapped", "keyASwapped", h, good, False))

    # All-zero signature against a real key.
    vectors.append(vector("invalid/all-zero signature", "keyA", h, [b"\x00" * 32] * 256, False))

    keys = {"keyA": key_json(pkA), "keyB": key_json(pkB), "keyASwapped": key_json(swapped)}
    json.dump({"keys": keys, "vectors": vectors}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
