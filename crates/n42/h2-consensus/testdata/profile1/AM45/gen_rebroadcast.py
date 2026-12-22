#!/usr/bin/env python3
"""AM45 / AM42 item 2 cadence vector: Timeout re-sends in a stalled view.

Independent of every client's code. Integer milliseconds, chain 94's effective timers:

    base_eff, max_eff = AM45(I = 8000, base = 6000, max = 30000) = (12000, 60000)
    timeout(c)        = min(base_eff * 2^floor(c / g), max_eff),  g = min(floor((n - 1) / 3) + 1, 3)

A member enters a view at t = 0 with count c (AM33: c as it stands on entry).
- First Timeout at t = timeout(c); c becomes c + 1 (AM33).
- While the view has no TC (and no QC), it re-sends its Timeout every base_eff after the first send:
  timeout(c) + k * base_eff, k = 1, 2, ...  The back-off schedule does not pace the re-sends.
- When a TC for the view forms (at any time T after the first send), the next view is entered at T and its timer
  is armed for timeout(c + 1): the back-off governs only the next views.
- A member that restarts into the stalled view (no TC) sends its Timeout first either at once (an AM42 item 1
  announce) or when its first timer after the restart, base_eff (AM33 (a)), expires; from that first send it re-sends
  every base_eff: offsets 0, base_eff, 2 base_eff, ... from the first send after the restart.

Writes rebroadcast.json next to this file.
"""
import json
import os

INTERVAL, BASE, MAX = 8000, 6000, 30000
SENDS = 6


def effective(i, base, mx):
    base_eff = max(base, (3 * i + 1) // 2)
    return base_eff, max(mx, 5 * base_eff)


def group(n):
    return min((n - 1) // 3 + 1, 3)


def timeout(c, base_eff, max_eff, g):
    return min(base_eff * 2 ** (c // g), max_eff)


def main():
    base_eff, max_eff = effective(INTERVAL, BASE, MAX)
    fleets = []
    for n in (4, 7):
        g = group(n)
        rows = []
        for c in range(11):
            first = timeout(c, base_eff, max_eff, g)
            rows.append({
                "cOnEntry": c,
                "viewTimerMs": first,
                "timeoutSendTimesMs": [first + k * base_eff for k in range(SENDS)],
                "cAfterFirstTimeout": c + 1,
                "nextViewTimerAfterTcMs": timeout(c + 1, base_eff, max_eff, g),
                "backoffPacedSendTimesMs": [first + k * timeout(c + 1, base_eff, max_eff, g) for k in range(SENDS)],
            })
        fleets.append({"n": n, "g": g, "views": rows})
    doc = {
        "vector": "AM45-rebroadcast",
        "standard": "N42 mixed production standard, AM42 item 2 with AM45's timers: Timeout re-sends at base_eff",
        "rules": [
            "base_eff, max_eff = AM45(blockIntervalMs, baseTimeoutMs, maxTimeoutMs); timeout(c) = min(base_eff * 2^floor(c / g), max_eff).",
            "A view entered with count c times out at timeout(c) after entry; the first Timeout goes out then and c becomes c + 1.",
            "While the view has no TC or QC, the member re-sends its Timeout every base_eff after its first send, whatever c is.",
            "A TC for the view enters the next view at once; that view's timer is timeout(c + 1).",
            "After a restart into the stalled view the first send is at once (AM42 item 1) or at base_eff (AM33 (a)); then every base_eff from that send.",
            "backoffPacedSendTimesMs is the superseded behaviour (re-sends paced by timeout(c + 1)), for contrast only.",
        ],
        "chain": {"blockIntervalMs": INTERVAL, "baseTimeoutMs": BASE, "maxTimeoutMs": MAX,
                  "effectiveBaseMs": base_eff, "effectiveMaxMs": max_eff},
        "fleets": fleets,
        "restart": {"firstTimerAfterRestartMs": base_eff,
                    "timeoutSendOffsetsFromFirstSendMs": [k * base_eff for k in range(SENDS)]},
    }
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rebroadcast.json")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
