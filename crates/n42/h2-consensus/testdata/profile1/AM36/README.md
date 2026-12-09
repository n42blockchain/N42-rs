# AM36 item 5 in the engine: proposal justify view

Written by `gen_proposal_justify_view.py` in this directory (Python 3, standard library only, no client
code): `python3 -I gen_proposal_justify_view.py` rewrites `proposal_justify_view.json` and asserts every
ruled row. Compare by SHA-256 of the raw bytes (`SHA256SUMS`, `sha256sum -c SHA256SUMS`).

## Rule (`docs/MIXED_PRODUCTION_STANDARD.md`, AM36 item 5; n42-52 ruling A, 2026-12-09)

    justify.view >= proposal.view  ->  rejected by the engine, explicitly, in every mode, before voting
                                       and before any vote or commit-vote journal entry, on every ingress
    justify.view <  proposal.view  ->  not rejected by this rule

AM38 item 6 remains the second barrier. A verified justify QC in a rejected proposal moves the node to
qc.view + 1 when qc.view > the current view; at or below it, raises the lock in place if above it, with no
view move (n42-52 ruling A as amended, 2026-12-09). That effect is deliberately not pinned here, so the rows
assert "rejected, no vote" only. (The vector's own `notes` entry still carries the pre-amendment wording;
it is left as is so the pinned JSON bytes do not change.)

## File `proposal_justify_view.json`

Inputs are abstract (no byte-exact BLS): four validators, a proposal signed by the correct leader of its
view, a valid 3-of-4 quorum QC of `justifyView` for block X as its justify, block Y (parent X) with its
header known and its import reported after the proposal. `nodeView` is the member's view on arrival:
`current` (= the proposal's view) or `future` (two views below it).

| Row | justify view | Expected |
| --- | --- | --- |
| `*/view-1` | view - 1 | `notRejectedByThisRule` |
| `*/view` | view | `rejected`, `vote: false` |
| `*/view+1` | view + 1 | `rejected`, `vote: false` |
| `*/farAbove` | view + 40 | `rejected`, `vote: false` |

n42-rs replays it against its engine in every mode (Profile 1 with AM38 item 6 on and switched off; a
genesis without `n42Profile` under gov5 signing, gov5 signing with `vote_before_import`, native signing):
`crates/n42/h2-consensus/src/protocol/state_machine_justify_view_bound_tests.rs`,
`the_am36_proposal_justify_view_vector_replays_against_the_engine`.
