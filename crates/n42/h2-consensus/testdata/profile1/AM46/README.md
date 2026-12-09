# AM46: Profile 1 slot-anchored view timer

Written by `gen_vectors.py` in this directory (Python 3, standard library only, no client code):
`python3 -I gen_vectors.py` rewrites `vectors.json` and asserts every ruled row. Compare by SHA-256 of the raw
bytes (`SHA256SUMS`, `sha256sum -c SHA256SUMS`).

## Rule (`docs/MIXED_PRODUCTION_STANDARD.md`, AM46)

    sP       = 0 if P <= G;  floor((P - G) * 1000 / I) if I % 1000 == 0;  ceil((P - G) * 1000 / I) otherwise
    delta    = min(1000, floor(I / 4))
    s        = max(sP + 1, ceil((entry + delta - G * 1000) / I))
    anchor   = min(G * 1000 + s * I, entry + I)                  I = 0: anchor = entry
    deadline = anchor + timeout(c)                               view entry by QC or TC
             = anchor + base_eff                                 restart (entry = restart time, any c)
             = now + base_eff                                    re-broadcast arms, return from catch-up,
                                                                 entry into a view already timed out in,
                                                                 entry by f+1 Timeouts signing its own Timeout
    base_eff = base,  max_eff = max(max, sat(5 * base_eff)),  timeout(c) = min(base_eff * 2^floor(c / g), max_eff)

## File `vectors.json`

| Section | Content |
| --- | --- |
| `constants` | `G = 1700000000`, base 6000, max 30000, n = 4 (g = 2), effective 6000 / 30000 |
| `anchorRows` | rows 1-15 of the ruled AM46 table (draft 3, 96410c09) row 16 (`entry = S - delta + 1`, the first entry the guard moves; vector-only addition agreed by gov5 and n42-rs) and row 17 (ruling M1: view 1 on a fresh genesis, `P = G`, `sP = 0`, the same rule); `uncappedAnchorMs` shows where the `entry + I` cap engages |
| `derivation` | item 3: AM46 effective timers beside AM45's, for contrast |
| `restart` | first arm after a restart: `anchor + base_eff` for c = 0, 2, 4, 8 |
| `unanchoredArms` | AM42 item 2 `rearmBase`, the catch-up arm after Timeout, the announce (a) re-arm, the return from catch-up, entry by QC/TC into a view this member already sent Timeout(v) in (c = 4), and entry by f+1 Timeouts where the member signs its own Timeout(v) on joining (ruling Gap 2, c = 4): `now + base_eff`; `anchoredWouldBeMs` is for contrast only |

V13 (`../AM42/consensus_msg.json`) is not regenerated: its `baseEffMs` / `windowMs` are explicit inputs.

## AM46a (n42-52 ruling, 2026-12-09)

    m(c)     = min(timeout(c), ceil(timeout(c) * I / (2 * base_eff)))      integer ms, no floats
    deadline = max(entry + timeout(c), anchor + m(c))                      view entry by QC or TC
             = max(now + base_eff, anchor + m(0))                          restart

All three mains run AM46a since 2026-12-09, and the file carries AM46a's deadlines only: `am46aMarginMs`,
`am46aDeadlineMs` and `am46aTerm` on the anchor rows, and the section `am46a` (`rows`, `restart`). AM46's own
deadlines (`deadlineMs` on the anchor rows, the top-level `restart`, `am46DeadlineMs`) were removed;
`anchoredWouldBeMs` of the unanchored arms is the AM46a anchored deadline at the same instant and count. The AM46
formulas above (`anchor + timeout(c)`, `anchor + base_eff`) are history; the generator still asserts them for the
ruled rows.
