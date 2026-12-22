#!/usr/bin/env python3
"""AM45 vectors: Profile 1 effective pacemaker timers.

Independent of every client's code. Integer milliseconds throughout:

    base_eff   = max(base, sat(ceil(3 * I / 2)))   ceil(3I/2) = (3I + 1) // 2
    max_eff    = max(max, sat(5 * base_eff))
    sat(x)     = min(x, 2^64 - 1), every product computed exactly before it
    timeout(c) = min(base_eff * 2^floor(c / g), max_eff)   (AM33, with the effective values)
    g          = min(f + 1, 3), f = floor((n - 1) / 3)

Writes vectors.json next to this file (stable key order, 2-space indent, trailing newline).
"""
import json
import os


U64_MAX = 2**64 - 1


def sat(x):
    return min(x, U64_MAX)


def effective(i, base, mx):
    # Exact (unbounded) arithmetic, then saturate to u64::MAX. I = 0 gives ceil(0) = 0: base kept.
    base_eff = max(base, sat((3 * i + 1) // 2))
    return base_eff, max(mx, sat(5 * base_eff))


def group(n):
    return min((n - 1) // 3 + 1, 3)


def timeouts(base_eff, max_eff, g, upto=10):
    return [min(sat(base_eff * 2 ** (c // g)), max_eff) for c in range(upto + 1)]


# gov5's cases (params.Profile1EffectiveTimeoutsMs), verbatim as (base, max, I) -> (base_eff, max_eff).
GOV5 = [
    (6000, 30000, 8000, 12000, 60000),
    (20000, 30000, 8000, 20000, 100000),
    (12000, 90000, 8000, 12000, 90000),
    (1, 1, 7, 11, 55),
    (1, 1, 1, 2, 10),
    (6000, 30000, 0, 6000, 30000),
    (1, 1, U64_MAX, U64_MAX, U64_MAX),
    (U64_MAX // 4, 1, 0, U64_MAX // 4, U64_MAX),
]

CASES = [
    ("chain-94", 8000, 6000, 30000, "chain 94 today: one timeout and one TC per tenure at the raw values"),
    ("no-op", 8000, 12000, 60000, "next replay genesis: base >= ceil(3I/2) and max >= 5 base, unchanged"),
    ("odd-interval-7001", 7001, 6000, 30000, "3I/2 = 10501.5, rounds up to 10502"),
    ("odd-interval-1", 1, 1, 1, "3I/2 = 1.5, rounds up to 2"),
    ("base-exactly-1.5I", 4000, 6000, 30000, "base = 1.5 I exactly and max = 5 base: unchanged"),
    ("base-exactly-1.5I-low-max", 8000, 12000, 30000, "base = 1.5 I, kept; max < 5 base, raised to 5 base"),
    ("max-above-5x", 8000, 6000, 100000, "max already above 5 base_eff, kept"),
    ("standard-8s", 8000, 24000, 96000, "the standard genesis_8s: base kept, max 96000 < 5 base = 120000, raised"),
    ("interval-500", 500, 6000, 30000, "gov5 V8 shape: unchanged"),
    ("small-3", 3, 1, 2, "3I/2 = 4.5, rounds up to 5"),
    ("small-2", 2, 0, 0, "zero base and max: base_eff = 3, max_eff = 15"),
    ("interval-zero", 0, 6000, 30000, "I = 0: base kept; max = 5 base, kept"),
    ("interval-zero-low-max", 0, 6000, 20000, "I = 0: base kept; max raised to 5 base"),
    ("interval-u64-max", U64_MAX, 1, 1, "3I/2 saturates to u64::MAX, and so does 5 base_eff"),
    ("base-saturates-5x", 0, U64_MAX // 4, 1, "5 base overflows u64 and saturates"),
]

BACKOFF = [("chain-94", 4), ("chain-94", 7), ("odd-interval-7001", 4), ("small-3", 1), ("base-saturates-5x", 4)]


def main():
    by_name = {}
    cases = []
    for name, i, base, mx, note in CASES:
        be, me = effective(i, base, mx)
        by_name[name] = (be, me)
        cases.append({
            "name": name,
            "note": note,
            "blockIntervalMs": i,
            "baseTimeoutMs": base,
            "maxTimeoutMs": mx,
            "effectiveBaseMs": be,
            "effectiveMaxMs": me,
        })
    gov5 = []
    for base, mx, i, be_want, me_want in GOV5:
        be, me = effective(i, base, mx)
        assert (be, me) == (be_want, me_want), (base, mx, i, be, me)
        gov5.append({
            "baseTimeoutMs": base,
            "maxTimeoutMs": mx,
            "blockIntervalMs": i,
            "effectiveBaseMs": be,
            "effectiveMaxMs": me,
        })
    backoff = []
    for name, n in BACKOFF:
        be, me = by_name[name]
        g = group(n)
        backoff.append({
            "case": name,
            "n": n,
            "g": g,
            "effectiveBaseMs": be,
            "effectiveMaxMs": me,
            "timeoutMsByC": timeouts(be, me, g),
        })
    doc = {
        "vector": "AM45",
        "standard": "N42 mixed production standard, amendment AM45: Profile 1 effective pacemaker timers",
        "rules": [
            "base_eff = max(base, sat(ceil(3 * I / 2))), u64 ms, I = blockIntervalMs; I = 0 keeps base.",
            "max_eff = max(max, sat(5 * base_eff)).",
            "sat(x) = min(x, 2^64 - 1); ceil(3I/2) and 5 * base_eff are computed exactly (u128) before saturating.",
            "A no-op exactly when base >= ceil(3I/2) and max >= 5 * base.",
            "timeout(c) = min(base_eff * 2^floor(c / g), max_eff), g = min(f + 1, 3), f = floor((n - 1) / 3).",
            "The genesis keeps the raw values; the AM39 digest and the genesis hash read the raw values.",
        ],
        "gov5Cases": gov5,
        "cases": cases,
        "backoff": backoff,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
