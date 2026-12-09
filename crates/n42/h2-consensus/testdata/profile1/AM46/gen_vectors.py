#!/usr/bin/env python3
"""AM46 vectors: Profile 1 slot-anchored view timer.

Independent of every client's code. Integer milliseconds throughout, G in unix seconds:

    sP       = 0                              if P <= G
             = floor((P - G) * 1000 / I)      if I % 1000 == 0
             = ceil((P - G) * 1000 / I)       otherwise (AM27a)
    delta    = min(1000, floor(I / 4))
    s        = max(sP + 1, ceil((entry + delta - G * 1000) / I))
    anchor   = min(G * 1000 + s * I, entry + I);   I = 0: anchor = entry
    base_eff = base,  max_eff = max(max, sat(5 * base_eff)),  sat(x) = min(x, 2^64 - 1)
    timeout(c) = min(base_eff * 2^floor(c / g), max_eff),  g = min(floor((n - 1) / 3) + 1, 3)
    view entry by QC/TC:  deadline = anchor + timeout(c)
    restart:              deadline = anchor + base_eff  (entry = restart time, any c)
    re-broadcast arms, the return from catch-up, entry by QC/TC into a view this member already
    sent Timeout(v) in, and entry by f+1 Timeouts where the member signs its own Timeout(v) on joining:
    deadline = now + base_eff (not anchored)
    view 1 on a fresh genesis: the same anchor rule with P = G (sP = 0), no special case

Writes vectors.json next to this file (2-space indent, trailing newline).
"""
import json
import os

U64_MAX = 2**64 - 1
G = 1700000000
BASE, MAX, N = 6000, 30000, 4


def sat(x):
    return min(x, U64_MAX)


def effective(base, mx):
    return base, max(mx, sat(5 * base))


def group(n):
    return min((n - 1) // 3 + 1, 3)


def ceil_div(a, b):
    return -(-a // b)


def parent_slot(i, p):
    if p <= G:
        return 0
    off = (p - G) * 1000
    return off // i if i % 1000 == 0 else ceil_div(off, i)


def delta(i):
    return min(1000, i // 4)


def anchor(i, p, entry):
    if i == 0:
        return entry
    since = max(entry + delta(i) - G * 1000, 0)
    s = max(parent_slot(i, p) + 1, ceil_div(since, i))
    return min(G * 1000 + s * i, entry + i)


def timeout(c, base_eff, max_eff, g):
    return min(sat(base_eff * 2 ** (c // g)), max_eff)


# (name, I, P, entry, c, anchor, deadline): the ruled table of AM46 draft 3 (rows 1-15), row 16
# (entry = S - delta + 1, agreed by gov5 and n42-rs as a vector-only addition) and row 17 (ruling M1 of
# 2026-12-09: view 1 on a fresh genesis is anchored by the same rule with P = G). Each row is asserted.
ROWS = [
    ("happy-mid-slot", 8000, G + 800, 1700000801500, 0, 1700000808000, 1700000814000),
    ("entry-on-boundary-guard-next-slot", 8000, G + 800, 1700000808000, 0, 1700000816000, 1700000822000),
    ("tc-path-old-parent", 8000, G + 800, 1700000830500, 2, 1700000832000, 1700000844000),
    ("parent-in-local-future-cap", 8000, G + 800, 1700000799000, 0, 1700000807000, 1700000813000),
    ("parent-header-unknown", 8000, 0, 1700000801500, 0, 1700000808000, 1700000814000),
    ("non-whole-second-interval", 7001, G + 700, 1700000700500, 0, 1700000707101, 1700000713101),
    ("interval-zero", 0, G + 800, 1700000801500, 0, 1700000801500, 1700000807500),
    ("am27a-ceil-sp-entry-before-parent-slot-cap", 7001, G + 700, 1700000700050, 0, 1700000707051, 1700000713051),
    ("sub-second-several-slots-per-second-cap", 300, G + 800, 1700000800050, 0, 1700000800350, 1700000806350),
    ("sub-second-ceil-sp-no-cap", 300, G + 800, 1700000800120, 0, 1700000800400, 1700000806400),
    ("straddle-entry-S-minus-1ms", 8000, G + 800, 1700000807999, 0, 1700000815999, 1700000821999),
    ("entry-S-minus-delta", 8000, G + 800, 1700000807000, 0, 1700000808000, 1700000814000),
    ("entry-S-minus-delta-minus-1ms", 8000, G + 800, 1700000806999, 0, 1700000808000, 1700000814000),
    ("backoff-24s-tc-on-S", 8000, G + 800, 1700000832000, 4, 1700000840000, 1700000864000),
    ("backoff-24s-entry-S-minus-1ms", 8000, G + 800, 1700000831999, 4, 1700000839999, 1700000863999),
    ("entry-S-minus-delta-plus-1ms", 8000, G + 800, 1700000807001, 0, 1700000815001, 1700000821001),
    ("view-1-fresh-genesis-parent-is-genesis", 8000, G, 1700000002500, 0, 1700000008000, 1700000014000),
]

# Item 3: (name, I, base, max) -> AM46 effective (base_eff = base) beside AM45's for contrast.
DERIVATION = [
    ("chain-94", 8000, 6000, 30000),
    ("next-replay-genesis", 8000, 12000, 60000),
    ("base-large-max-low", 8000, 20000, 30000),
    ("standard-8s", 8000, 24000, 96000),
    ("interval-500", 500, 6000, 30000),
    ("interval-zero-low-max", 0, 6000, 20000),
    ("base-saturates-5x", 8000, U64_MAX // 4, 1),
]


def am45(i, base, mx):
    be = max(base, sat((3 * i + 1) // 2))
    return be, max(mx, sat(5 * be))


def main():
    base_eff, max_eff = effective(BASE, MAX)
    g = group(N)
    rows = []
    for k, (name, i, p, entry, c, want_a, want_d) in enumerate(ROWS, 1):
        a = anchor(i, p, entry)
        d = a + timeout(c, base_eff, max_eff, g)
        assert (a, d) == (want_a, want_d), (k, name, a, d)
        uncapped = None if i == 0 else G * 1000 + max(parent_slot(i, p) + 1,
                                                       ceil_div(max(entry + delta(i) - G * 1000, 0), i)) * i
        rows.append({
            "row": k,
            "name": name,
            "blockIntervalMs": i,
            "parentTime": p,
            "entryMs": entry,
            "c": c,
            "parentSlot": parent_slot(i, p) if i else None,
            "deltaMs": delta(i) if i else None,
            "uncappedAnchorMs": uncapped,
            "anchorMs": a,
            "timeoutMs": timeout(c, base_eff, max_eff, g),
            "deadlineMs": d,
        })
    derivation = []
    for name, i, base, mx in DERIVATION:
        be, me = effective(base, mx)
        b45, m45 = am45(i, base, mx)
        derivation.append({
            "name": name,
            "blockIntervalMs": i,
            "baseTimeoutMs": base,
            "maxTimeoutMs": mx,
            "effectiveBaseMs": be,
            "effectiveMaxMs": me,
            "am45EffectiveBaseMs": b45,
            "am45EffectiveMaxMs": m45,
        })
    assert derivation[0]["effectiveBaseMs"] == 6000 and derivation[0]["effectiveMaxMs"] == 30000
    # Restart: deadline = anchor + base_eff whatever c is (item 2); entry is the restart time.
    restart = []
    for c in (0, 2, 4, 8):
        entry = 1700000801500
        a = anchor(8000, G + 800, entry)
        restart.append({"blockIntervalMs": 8000, "parentTime": G + 800, "restartMs": entry, "c": c,
                        "anchorMs": a, "deadlineMs": a + base_eff})
    # Arms that are not anchored: deadline = now + base_eff. anchoredWouldBeMs is for contrast only.
    now = 1700000801500
    unanchored = []
    for arm in ("rebroadcast-rearmBase", "catch-up-arm-after-timeout", "announce-a-rearm", "return-from-catch-up"):
        unanchored.append({"arm": arm, "blockIntervalMs": 8000, "parentTime": G + 800, "nowMs": now,
                           "deadlineMs": now + base_eff,
                           "anchoredWouldBeMs": anchor(8000, G + 800, now) + base_eff})
    # n42-52 ruling (2026-12-08): entering v by QC or TC after this member already sent Timeout(v) (e.g. the
    # journalled highest timeout view above the restored view) arms now + base_eff, whatever c is.
    unanchored.append({"arm": "entry-into-timed-out-view", "blockIntervalMs": 8000, "parentTime": G + 800,
                       "nowMs": now, "c": 4, "deadlineMs": now + base_eff,
                       "anchoredWouldBeMs": anchor(8000, G + 800, now) + timeout(4, base_eff, max_eff, g)})
    # n42-52 ruling "Gap 2" (2026-12-09): entry into v by f+1 Timeouts where the member signs its own Timeout(v)
    # on joining is the "has sent Timeout(v)" arm: now + base_eff, whatever c is. (An f+1 entry WITHOUT signing a
    # Timeout is anchored like any other entry.)
    unanchored.append({"arm": "entry-by-f+1-timeouts-own-timeout-signed", "blockIntervalMs": 8000,
                       "parentTime": G + 800, "nowMs": now, "c": 4, "deadlineMs": now + base_eff,
                       "anchoredWouldBeMs": anchor(8000, G + 800, now) + timeout(4, base_eff, max_eff, g)})
    doc = {
        "vector": "AM46",
        "standard": "N42 mixed production standard, amendment AM46: Profile 1 slot-anchored view timer",
        "rules": [
            "sP = 0 if P <= G; floor((P - G) * 1000 / I) if I % 1000 == 0; ceil((P - G) * 1000 / I) otherwise (AM27a). Timestamp-derived only.",
            "delta = min(1000, floor(I / 4)); s = max(sP + 1, ceil((entry + delta - G * 1000) / I)).",
            "anchor = min(G * 1000 + s * I, entry + I); I = 0 gives anchor = entry.",
            "P is the header time (s) of the block certified by the highQC at entry; holding the QC without the header means P = 0, armed at once.",
            "View entry by QC or TC (view not timed out in): deadline = anchor + timeout(c).",
            "Restart: deadline = anchor + base_eff, entry = restart time, in all three clients.",
            "Re-broadcast arms (AM42 item 2 rearmBase, catch-up arm after Timeout, announce (a) re-arm) and the return from catch-up: now + base_eff, not anchored.",
            "Entry by QC or TC into a view this member already sent Timeout(v) in: now + base_eff, not anchored, whatever c is (n42-52 ruling).",
            "Entry into v by f+1 Timeouts where the member signs its own Timeout(v) on joining: now + base_eff, not anchored (n42-52 ruling, Gap 2); an f+1 entry without signing a Timeout is anchored.",
            "View 1 on a fresh genesis is anchored by the same rule with P = G (sP = 0); no special case (n42-52 ruling M1).",
            "base_eff = base; max_eff = max(max, sat(5 * base_eff)); timeout(c) = min(base_eff * 2^floor(c / g), max_eff), g = min(floor((n - 1) / 3) + 1, 3).",
            "The leader's proposal rule (A17 / AM27a) is unchanged: not before entry, no delta.",
        ],
        "constants": {"genesisTime": G, "baseTimeoutMs": BASE, "maxTimeoutMs": MAX, "n": N, "g": g,
                      "effectiveBaseMs": base_eff, "effectiveMaxMs": max_eff},
        "anchorRows": rows,
        "derivation": derivation,
        "restart": restart,
        "unanchoredArms": unanchored,
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
