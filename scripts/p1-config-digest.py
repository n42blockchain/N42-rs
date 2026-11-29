#!/usr/bin/env python3
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Profile-1 configDigest (AM39, version 1): the reference encoding.

usage: p1-config-digest.py <genesis.json> [--check]

Prints configDigest = keccak256("N42P1CFG" || 0x01 || fields) for the genesis
`config`, in the order of the AM39 field table. --check also compares it with the
genesis `extraData` and exits 1 on a mismatch (the AM39 start-up refusal).
Pure Python (no keccak module needed), so it can serve as V12's independent check.
"""
import json
import sys

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56],
       [27, 20, 39, 8, 14]]
M = (1 << 64) - 1


def _f(a):
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & M) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = ROT[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << r) | (a[x][y] >> (64 - r))) & M if r else a[x][y]
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    p = bytearray(data) + b"\x01" + b"\x00" * ((-len(data) - 1) % rate)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        a = _f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def num(v):
    return int(v, 0) if isinstance(v, str) else int(v)


def u64(v):
    return num(v).to_bytes(8, "big")


def u256(v):
    return num(v).to_bytes(32, "big")


def fixed(v, n):
    b = bytes.fromhex(v[2:] if v.startswith("0x") else v)
    assert len(b) == n, f"expected {n} bytes, got {len(b)}"
    return b


def text(v):
    b = v.encode("ascii")
    return bytes([len(b)]) + b


FORK_BLOCKS = ["homesteadBlock", "eip150Block", "eip155Block", "eip158Block", "byzantiumBlock",
               "constantinopleBlock", "petersburgBlock", "istanbulBlock", "berlinBlock", "londonBlock",
               "mergeNetsplitBlock"]
FORK_TIMES = ["shanghaiTime", "cancunTime", "pragueTime", "osakaTime", "amsterdamTime"]
BLOBS = ["cancun", "prague", "osaka"]


REQUIRED = (["chainId", "n42Profile"] + FORK_BLOCKS + ["terminalTotalDifficulty", "terminalTotalDifficultyPassed"]
            + FORK_TIMES + ["blobSchedule", "consensus", "stateScheme", "hotstuff"])
REQUIRED_H = ["validators", "leaderTenure", "baseTimeoutMs", "maxTimeoutMs", "blockIntervalMs", "epochLength",
              "deferredExecutionDepth", "gasLimit", "maxBlockBytes", "committeePool", "devBlockReward",
              "devFaucetAddress"]


def encode(c):
    # Raw fields, no defaults: an omitted field refuses the genesis (AM39).
    missing = [k for k in REQUIRED if k not in c] + [f"hotstuff.{k}" for k in REQUIRED_H if k not in c.get("hotstuff", {})]
    if missing:
        sys.exit(f"refused: missing {', '.join(missing)}")
    h = c["hotstuff"]
    out = [b"N42P1CFG", b"\x01", u64(c["chainId"]), bytes([num(c["n42Profile"])])]
    out += [u64(c[k]) for k in FORK_BLOCKS]
    out += [u256(c["terminalTotalDifficulty"]), bytes([1 if c["terminalTotalDifficultyPassed"] else 0])]
    out += [u64(c[k]) for k in FORK_TIMES]
    assert sorted(c["blobSchedule"]) == sorted(BLOBS), "blobSchedule keys"
    for f in BLOBS:
        e = c["blobSchedule"][f]
        out += [u64(e["target"]), u64(e["max"]), u64(e["baseFeeUpdateFraction"])]
    out += [text(c["consensus"]), text(c["stateScheme"])]
    v = h["validators"]
    out.append(len(v).to_bytes(2, "big"))
    out += [fixed(x["address"], 20) + fixed(x["blsKey"], 48) for x in v]
    out += [u64(h[k]) for k in ["leaderTenure", "baseTimeoutMs", "maxTimeoutMs", "blockIntervalMs",
                                "epochLength", "deferredExecutionDepth", "gasLimit", "maxBlockBytes"]]
    p = h["committeePool"]
    out += [fixed(p["seedHex"], 32), u64(p["poolSize"]), u64(p["committeeSize"]), u64(p["rampBlocks"])]
    out += [u256(h["devBlockReward"]), fixed(h["devFaucetAddress"], 20)]
    return b"".join(out)


def main():
    g = json.load(open(sys.argv[1]))
    enc = encode(g["config"])
    d = "0x" + keccak256(enc).hex()
    print(f"encoding {len(enc)} bytes, configDigest {d}")
    if "--check" in sys.argv[2:]:
        ok = g.get("extraData", "0x").lower() == d
        print("extraData", "matches" if ok else f"MISMATCH ({g.get('extraData')}): refuse to start")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    main()
