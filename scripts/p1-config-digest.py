#!/usr/bin/env python3
# Copyright (c) 2017-2025 N42 Contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Profile-1 configDigest (AM39, version 1): the reference encoding.

usage: p1-config-digest.py <genesis.json> [--check]
       p1-config-digest.py --self-test

Prints configDigest = keccak256("N42P1CFG" || 0x01 || fields) for the genesis
`config`, in the order of the AM39 field table. --check also compares it with the
genesis `extraData` and exits 1 on a mismatch (the AM39 start-up refusal).
Pure Python (no keccak module needed), so it can serve as V12's independent check.

The AM39 integer and key rules apply: a string integer is "0", decimal digits
with no leading zero, or a lowercase "0x" and hex digits with no leading zero
("0x0" for zero); a JSON number literal is at most 2^53-1; a key twice in one
object, or a key that differs only in case from a key the standard names, refuses
the file. --self-test runs the rules' cases.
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


MAX_JSON_NUMBER = (1 << 53) - 1


class Refused(Exception):
    """The genesis is refused (AM39)."""


def num(v, bits):
    # bool is an int in Python; JSON true/false is not an integer.
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        raise Refused(f"{v!r} is not a canonical non-negative integer")
    if isinstance(v, int):
        if v < 0 or v > MAX_JSON_NUMBER:
            raise Refused(f"number literal {v} outside 0..2^53-1; write it as a string")
        n = v
    elif v.startswith("0x"):
        h = v[2:]
        if not h or any(c not in "0123456789abcdefABCDEF" for c in h) or (len(h) > 1 and h[0] == "0"):
            raise Refused(f"{v!r} is not canonical hex")
        n = int(h, 16)
    else:
        if not (v == "0" or (v and all(c in "0123456789" for c in v) and v[0] != "0")):
            raise Refused(f"{v!r} is not a canonical decimal")
        n = int(v, 10)
    if n.bit_length() > bits:
        raise Refused(f"{v!r} does not fit {bits} bits")
    return n


def u64(v):
    return num(v, 64).to_bytes(8, "big")


def u256(v):
    return num(v, 256).to_bytes(32, "big")


def fixed(v, n):
    b = bytes.fromhex(v[2:] if v.startswith("0x") else v)
    if len(b) != n:
        raise Refused(f"expected {n} bytes, got {len(b)}")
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
        raise Refused(f"refused: missing {', '.join(missing)}")
    h = c["hotstuff"]
    out = [b"N42P1CFG", b"\x01", u64(c["chainId"]), bytes([num(c["n42Profile"], 8)])]
    out += [u64(c[k]) for k in FORK_BLOCKS]
    if not isinstance(c["terminalTotalDifficultyPassed"], bool):
        raise Refused("terminalTotalDifficultyPassed must be a JSON bool")
    out += [u256(c["terminalTotalDifficulty"]), bytes([1 if c["terminalTotalDifficultyPassed"] else 0])]
    out += [u64(c[k]) for k in FORK_TIMES]
    if sorted(c["blobSchedule"]) != sorted(BLOBS):
        raise Refused(f"blobSchedule keys {sorted(c['blobSchedule'])}: exactly {', '.join(BLOBS)}")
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


# The keys the standard names at each level (AM39 key rule): a key that
# differs from one of them only in case refuses the file.
HEADER_KEYS = ["config", "nonce", "timestamp", "extraData", "gasLimit", "difficulty", "mixHash", "coinbase",
               "alloc", "number", "gasUsed", "parentHash", "baseFeePerGas", "excessBlobGas", "blobGasUsed",
               # Genesis-header fields gov5's decoder would read case-insensitively.
               "stateRoot", "transactionsTrie", "receiptTrie", "hash", "miners", "slotNumber"]
ACCOUNT_KEYS = ["balance", "nonce", "code", "storage"]


def level_keys(path):
    if path == "":
        return HEADER_KEYS
    if path == "config":
        return REQUIRED
    if path == "config.hotstuff":
        return REQUIRED_H
    if path == "config.hotstuff.committeePool":
        return ["seedHex", "poolSize", "committeeSize", "rampBlocks"]
    if path == "config.hotstuff.validators[]":
        return ["address", "blsKey"]
    if path == "config.blobSchedule":
        return BLOBS
    if path.startswith("config.blobSchedule.") and path.count(".") == 2:
        return ["target", "max", "baseFeeUpdateFraction"]
    if path.startswith("alloc.") and path.count(".") == 1:
        return ACCOUNT_KEYS
    return []


def _pairs(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise Refused(f"duplicate key {k!r} in one object")
        seen.add(k)
    return dict(pairs)


def _int(text):
    n = int(text)
    if abs(n) > MAX_JSON_NUMBER:
        raise Refused(f"JSON number {text} exceeds 2^53-1; write it as a string")
    return n


def _float(text):
    v = float(text)
    if abs(v) > MAX_JSON_NUMBER:
        raise Refused(f"JSON number {text} exceeds 2^53-1; write it as a string")
    return v


def _hex_key(k):
    h = k[2:] if k[:2].lower() == "0x" else k
    try:
        return int(h, 16) if h and all(c in "0123456789abcdefABCDEF" for c in h) else None
    except ValueError:
        return None


def _same_value_keys(value, path):
    # AM39 rule 3a: alloc keys are 20-byte addresses (0x optional, any case),
    # an account's storage keys 32-byte slots ("0x1" == "0x00..01"); two keys
    # naming the same address or slot are a duplicate.
    width = 20 if path == "alloc" else 32 if path.startswith("alloc.") and path.endswith(".storage") \
        and path.count(".") == 2 else None
    if width is None:
        return
    seen = {}
    for k in value:
        n = _hex_key(k)
        if n is None or n.bit_length() > 8 * width:
            continue
        if n in seen:
            raise Refused(f"{path}: keys {seen[n]!r} and {k!r} name the same {'address' if width == 20 else 'slot'}")
        seen[n] = k


def _case(value, path):
    if isinstance(value, dict):
        _same_value_keys(value, path)
        names = level_keys(path)
        for k, v in value.items():
            for spec in names:
                if spec != k and spec.lower() == k.lower():
                    raise Refused(f"{path or 'genesis'}: key {k!r} differs only in case from {spec!r}")
            _case(v, f"{path}.{k}" if path else k)
    elif isinstance(value, list):
        for v in value:
            _case(v, f"{path}[]")


def load(text):
    # The whole file: no key twice in one object, no number literal above
    # 2^53-1 (alloc included), no case variant of a named key.
    g = json.loads(text, object_pairs_hook=_pairs, parse_int=_int, parse_float=_float)
    _case(g, "")
    return g


def digest(text):
    g = load(text)
    enc = encode(g["config"])
    return "0x" + keccak256(enc).hex(), enc, g


def self_test():
    base = json.dumps({"config": {
        "chainId": 1144, "n42Profile": 1, **{k: 0 for k in FORK_BLOCKS}, "terminalTotalDifficulty": "0x0",
        "terminalTotalDifficultyPassed": True, **{k: 0 for k in FORK_TIMES},
        "blobSchedule": {f: {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716} for f in BLOBS},
        "consensus": "hotstuff", "stateScheme": "qmdb",
        "hotstuff": {"validators": [{"address": "0x" + "11" * 20, "blsKey": "0x" + "22" * 48}],
                     **{k: 1 for k in ["leaderTenure", "baseTimeoutMs", "maxTimeoutMs", "blockIntervalMs",
                                       "epochLength", "deferredExecutionDepth", "gasLimit", "maxBlockBytes"]},
                     "committeePool": {"seedHex": "0x" + "33" * 32, "poolSize": 1, "committeeSize": 1,
                                       "rampBlocks": 0},
                     "devBlockReward": "1000000000000000000", "devFaucetAddress": "0x" + "44" * 20}},
        "extraData": "0x"})

    def with_epoch(literal):
        return base.replace('"epochLength": 1', f'"epochLength": {literal}')

    accepted = ['"0"', '"0x0"', '"0xABcd"', "9007199254740991", "0", '"18446744073709551615"']
    refused = ['"00"', '"007"', '"0x00"', '"0x"', '"0X1f"', '"+1"', '"-1"', '" 1"', '"1.5"', '"1e3"', "1.5",
               "1e3", "-1", "9007199254740992", '"18446744073709551616"', "true"]
    for v in accepted:
        digest(with_epoch(v))
    assert digest(with_epoch('"0xABcd"'))[0] == digest(with_epoch(str(0xABCD)))[0]
    for v in refused:
        try:
            digest(with_epoch(v))
        except Refused:
            continue
        raise AssertionError(f"epochLength {v} accepted")
    # u256: strings above u64 pass, a literal of 2^53 does not, 2^256 does not.
    digest(base.replace('"1000000000000000000"', '"18446744073709551616"'))
    for v in ["9007199254740992", '"0x1' + "0" * 64 + '"']:
        try:
            digest(base.replace('"1000000000000000000"', v))
        except Refused:
            continue
        raise AssertionError(f"devBlockReward {v} accepted")
    for text in [base.replace('"chainId": 1144', '"chainId": 1144, "chainId": 1144'),
                 base.replace('"chainId": 1144', '"chainId": 1144, "ChainId": 1144'),
                 base.replace('"chainId": 1144', '"ChainId": 1144'),
                 base.replace('"extraData"', '"ExtraData"'),
                 base.replace('"target": 6,', '"target": 6, "target": 6,', 1),
                 base.replace('"n42Profile": 1', '"N42Profile": 1'),
                 base.replace('"epochLength": 1', '"EpochLength": 1'),
                 base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "55" * 20 + '": {"nonce": 9007199254740992}}'),
                 base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "55" * 20 + '": {"Balance": "0x1"}}'),
                 base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "55" * 20 + '": {}, "0x' + "55" * 20 + '": {}}'),
                 # rule 3a: an address case variant, a with/without-0x pair,
                 # a short/long slot spelling.
                 base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "aa" * 20 + '": {}, "0x' + "AA" * 20 + '": {}}'),
                 base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "aa" * 20 + '": {}, "' + "aa" * 20 + '": {}}'),
                 base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "aa" * 20
                              + '": {"storage": {"0x1": "0x2", "0x' + "0" * 63 + '1": "0x3"}}}')]:
        try:
            digest(text)
        except Refused:
            continue
        raise AssertionError(f"accepted: {text[:80]}")
    digest(base.replace('"extraData": "0x"', '"extraData": "0x", "alloc": {"0x' + "aa" * 20 + '": {"storage": {"0x1": "0x2", "0x2": "0x3"}}, "0x' + "bb" * 20 + '": {}}'))
    print("self-test passed")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    try:
        d, enc, g = digest(open(sys.argv[1]).read())
    except (Refused, KeyError) as e:
        msg = str(e)
        sys.exit(msg if msg.startswith("refused") else f"refused: {msg}")
    print(f"encoding {len(enc)} bytes, configDigest {d}")
    if "--check" in sys.argv[2:]:
        ok = g.get("extraData", "0x").lower() == d
        print("extraData", "matches" if ok else f"MISMATCH ({g.get('extraData')}): refuse to start")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    main()
