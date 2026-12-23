#!/usr/bin/env python3
"""Writes frame_layout_vectors.json (or checks it with --check): the frame
layout committed by a block's transactions root. Shares no code with the Rust
crate; needs only the standard library. keccak-256 and RLP are written out.
"""
import json
import sys
from pathlib import Path

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    data = bytearray(data)
    data.append(0x01)
    while len(data) % rate:
        data.append(0)
    data[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(data), rate):
        block = data[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def _len_prefix(n, short, long_):
    if n < 56:
        return bytes([short + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([long_ + len(b)]) + b


def rlp_bytes(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    return _len_prefix(len(b), 0x80, 0xB7) + b


def rlp_int(n: int) -> bytes:
    return rlp_bytes(b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big"))


def rlp_list(items) -> bytes:
    payload = b"".join(items)
    return _len_prefix(len(payload), 0xC0, 0xF7) + payload


EMPTY_ROOT = "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
MAX_FRAME, MAX_FRAMES, MAX_RUNS = 10_000, 65_536, 4_096


def hx(b):
    return "0x" + b.hex()


def merkle(nodes):
    while len(nodes) > 1:
        nodes = [keccak256(nodes[i] + nodes[min(i + 1, len(nodes) - 1)]) for i in range(0, len(nodes), 2)]
    return nodes[0]


def layout_rlp(runs):
    return rlp_list([rlp_list([rlp_int(count), rlp_int(size)]) for count, size in runs])


def top_of(hashes, runs):
    roots, at = [], 0
    for count, size in runs:
        for _ in range(count):
            roots.append(merkle(hashes[at:at + size]))
            at += size
    assert at == len(hashes)
    return merkle(roots)


def committed(top, rlp):
    return keccak256(b"N42FRAMES1" + top + keccak256(rlp))


def body(n, start=0):
    return [keccak256((start + i).to_bytes(8, "big")) for i in range(n)]


def accepted(name, hashes, runs):
    rlp = layout_rlp(runs)
    case = {"name": name, "tx_hashes": [hx(h) for h in hashes], "layout": runs, "layout_rlp": hx(rlp)}
    if hashes:
        top = top_of(hashes, runs)
        case.update(top=hx(top), root=hx(committed(top, rlp)))
    else:
        case.update(top=None, root=EMPTY_ROOT)
    return case


def limits(name, tx_count, rlp, reason):
    return {"name": name, "tx_count": tx_count, "layout_rlp": hx(rlp), "reason": reason}


def with_body(name, hashes, rlp, root, reason):
    return {"name": name, "tx_hashes": [hx(h) for h in hashes], "layout_rlp": hx(rlp), "root": hx(root), "reason": reason}


def build():
    b13 = body(13)
    good = [[2, 5], [1, 3]]
    rlp, top = layout_rlp(good), top_of(b13, good)
    root = committed(top, rlp)
    a, b, c = body(3)
    swapped = b13[:]
    swapped[2], swapped[3] = swapped[3], swapped[2]
    changed = b13[:7] + [bytes([b13[7][0] ^ 1]) + b13[7][1:]] + b13[8:]
    return {
        "format": "N42 frame layout v1",
        "rule": "root = keccak256('N42FRAMES1' || top || keccak256(layout_rlp)); an empty block has Ethereum's empty root",
        "limits": {"frame_txs": MAX_FRAME, "frames": MAX_FRAMES, "runs": MAX_RUNS},
        "accepted": [
            accepted("empty block", [], []),
            accepted("one transaction", body(1), [[1, 1]]),
            accepted("one frame of three (odd leaf)", [a, b, c], [[1, 3]]),
            accepted("one frame of four, the last transaction twice: another root than three", [a, b, c, c], [[1, 4]]),
            accepted("two whole frames and a short one", b13, good),
            accepted("the same body cut elsewhere", b13, [[1, 5], [2, 4]]),
            accepted("a short frame in the middle (the shape of block 1605)", body(18), [[2, 5], [1, 3], [1, 5]]),
            accepted("five frames (odd node on two levels)", body(15), [[5, 3]]),
            accepted("frames of one", body(5), [[5, 1]]),
            accepted("sizes and counts of two RLP bytes", body(400), [[1, 200], [200, 1]]),
        ],
        "refused": [
            limits("a byte behind the list", 13, rlp + b"\0", "rlp"),
            limits("no bytes", 0, b"", "rlp"),
            limits("a leading zero in a count", 3, bytes.fromhex("c5c482000103"), "rlp"),
            limits("1 written in two bytes", 3, bytes.fromhex("c4c3810103"), "rlp"),
            limits("the long form of a short length", 3, bytes.fromhex("f803c20103"), "rlp"),
            limits("a run of three fields", 3, bytes.fromhex("c4c3010304"), "rlp"),
            limits("a run of one field", 3, bytes.fromhex("c2c101"), "rlp"),
            limits("count 0", 5, layout_rlp([[0, 5], [1, 4]]), "zero"),
            limits("size 0", 5, layout_rlp([[1, 5], [3, 0]]), "zero"),
            limits("a frame of 10,001", 10_001, layout_rlp([[1, 10_001]]), "frame_too_large"),
            limits("two runs of one size", 15, layout_rlp([[1, 5], [2, 5]]), "runs_not_merged"),
            limits("65,537 frames", 65_537, layout_rlp([[65_537, 1]]), "too_many_frames"),
            limits("a product past 64 bits", 5, layout_rlp([[2**64 - 1, 10_000]]), "too_many_frames"),
            limits("4,097 runs", 6_145, layout_rlp([[1, 1 + k % 2] for k in range(4_097)]), "too_many_runs"),
            limits("one transaction too few", 14, rlp, "coverage"),
            limits("one transaction too many", 12, rlp, "coverage"),
            limits("an empty layout for a body", 1, b"\xc0", "coverage"),
            with_body("a transaction's hash changed", changed, rlp, root, "root"),
            with_body("two transactions exchanged", swapped, rlp, root, "root"),
            with_body("the layout of another cut", b13, layout_rlp([[1, 5], [2, 4]]), root, "root"),
            with_body("the bare frame tree's root in the header", b13, rlp, top, "root"),
        ],
    }


if __name__ == "__main__":
    assert hx(keccak256(b"\x80")) == EMPTY_ROOT
    path = Path(__file__).with_name("frame_layout_vectors.json")
    text = json.dumps(build(), indent=1) + "\n"
    if "--check" in sys.argv:
        sys.exit(0 if path.read_text() == text else "the vector file differs")
    path.write_text(text)
