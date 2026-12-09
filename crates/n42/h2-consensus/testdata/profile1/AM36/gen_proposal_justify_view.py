#!/usr/bin/env python3
"""AM36 item 5 in the engine: a proposal whose justify QC view is not below its view.

Independent of every client's code. The rule (n42-52 ruling, 2026-12-09, every mode, with or without
`n42Profile`):

    justify.view >= proposal.view  ->  rejected by the engine, explicitly, before voting and before any
                                       vote or commit-vote journal entry, on every path a proposal reaches it by
    justify.view <  proposal.view  ->  not rejected by this rule (the other rules decide)

A verified justify QC in a rejected proposal moves the node to qc.view + 1 when qc.view > the current
view; at or below it, raises the lock in place if above it, with no view move (n42-52 ruling A as amended,
2026-12-09); that effect is NOT pinned here. Rows assert "rejected, no vote" only. The note emitted into
the JSON below keeps the pre-amendment wording on purpose: changing it would change the pinned bytes.

Inputs are abstract, no byte-exact signatures: n = 4 validators, the proposal is signed by the correct
leader of its view, its justify QC is a VALID quorum QC (3 of 4 signers) for a block X, the proposed
block Y has parent X, its header (header view = the proposal's view where a profile records header
views) is known and its import is reported after the proposal. `nodeView` is the receiving member's view
when the proposal arrives: equal to the proposal's view ("current") or below it ("future").

Writes proposal_justify_view.json next to this file (2-space indent, trailing newline).
"""
import json
import os

V = 6
FAR = 40


def expected(proposal_view, justify_view):
    return "rejected" if justify_view >= proposal_view else "notRejectedByThisRule"


def rows():
    out = []
    for position, node_view in (("current", V), ("future", V - 2)):
        for label, justify_view in (
            ("view-1", V - 1),
            ("view", V),
            ("view+1", V + 1),
            ("farAbove", V + FAR),
        ):
            row = {
                "id": f"{position}/{label}",
                "position": position,
                "nodeView": node_view,
                "proposalView": V,
                "justifyView": justify_view,
                "expected": expected(V, justify_view),
            }
            if row["expected"] == "rejected":
                row["vote"] = False
            out.append(row)
    return out


def main():
    table = rows()
    # The ruled rows.
    by_id = {r["id"]: r for r in table}
    for position in ("current", "future"):
        assert by_id[f"{position}/view-1"]["expected"] == "notRejectedByThisRule"
        for label in ("view", "view+1", "farAbove"):
            assert by_id[f"{position}/{label}"]["expected"] == "rejected"
            assert by_id[f"{position}/{label}"]["vote"] is False
    doc = {
        "vector": "AM36-5-engine",
        "standard": "N42 mixed production standard, AM36 item 5 in the engine (n42-52 ruling A, 2026-12-09)",
        "rules": [
            "A proposal with justify.view >= proposal.view is rejected by the engine explicitly, in every mode "
            "(with or without n42Profile), before voting and before any vote or commit-vote journal entry, on every path a "
            "proposal reaches it by (gossip, rpc, direct streams, future-buffer replay).",
            "A proposal with justify.view < proposal.view is not rejected by this rule.",
            "AM38 item 6 (header view in (justify.view, proposal.view]) remains the second barrier.",
            "A verified justify QC in a rejected proposal moves the node to justify view + 1 when that view is at "
            "or above the node's current view and changes nothing otherwise; that effect is not pinned by this vector.",
        ],
        "inputs": {
            "validators": 4,
            "quorum": 3,
            "proposer": "the correct leader of proposalView",
            "justifyQc": "a valid quorum QC (3 of 4 signers) of justifyView for block X",
            "block": "Y, parent X; header known (header view = proposalView where recorded); import reported after the proposal",
            "nodeView": "the receiving member's view when the proposal arrives",
        },
        "expectations": {
            "rejected": "the engine refuses the proposal and casts no Round-1 vote, no commit vote, and writes no vote or commit-vote journal entry for it",
            "notRejectedByThisRule": "this rule does not refuse it",
        },
        "rows": table,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proposal_justify_view.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
