# AM45: Profile 1 effective pacemaker timers

Written by `gen_vectors.py` in this directory (Python 3, standard library only, no client code):
`python3 -I gen_vectors.py` rewrites `vectors.json`. Compare by SHA-256 of the raw bytes (`SHA256SUMS`,
`sha256sum -c SHA256SUMS`).

## Rule (`docs/MIXED_PRODUCTION_STANDARD.md`, AM45)

    base_eff   = max(base, sat(ceil(3 * I / 2)))      ceil(3I/2) = (3I + 1) // 2, exact
    max_eff    = max(max,  sat(5 * base_eff))         exact
    sat(x)     = min(x, 2^64 - 1)
    timeout(c) = min(sat(base_eff * 2^floor(c / g)), max_eff),   g = min(f + 1, 3),  f = floor((n - 1) / 3)

All values are u64 milliseconds; `I` is `blockIntervalMs`, `base` / `max` are `baseTimeoutMs` / `maxTimeoutMs`.
`I = 0` keeps `base`. The rule is a no-op exactly when `base >= ceil(3I/2)` and `max >= 5 * base`.

## File `vectors.json`

| Section | Content |
| --- | --- |
| `gov5Cases` | gov5's cases (`params.Profile1EffectiveTimeoutsMs`) verbatim, `(base, max, I) -> (base_eff, max_eff)`; the script asserts each |
| `cases` | named cases: chain 94, the no-op, odd `I` (7001, 1, 3), base exactly 1.5 I, max already above 5 base_eff, the standard 8 s genesis, `I = 0`, saturation |
| `backoff` | `timeout(c)` for `c = 0..10` with the effective values: chain 94 at n = 4 and 7, `I = 7001` at n = 4, a small case at n = 1, a saturating case |

The derivation (`gov5Cases`, `cases`) is normative for every u64 input. The `backoff` rows are normative only for
armable timers: one above 86,400,000 ms (one day) is derivation-only, and how a client arms it is out of scope. The
`base-saturates-5x` row is derivation-only.

## Effect on other vectors

gov5's V7 (`../gov5/V7/leader_schedule.json`) reports effective timers in `profiles`: V1's `genesis_8s.json`
(I = 8000, 24000 / 96000) now reads max 120000; the standard genesis (I = 500, 6000 / 30000) is unchanged. Regenerated
on gov5 `fix/p1-timer-floor` e5f2115c (SHA-256 `74b20675866c3a2697b7518a6d68bd83577b9d8b50de1c75039d8a9df7c16757`).
The AM33 vector is unaffected.

## File `rebroadcast.json` (AM42 item 2 with AM45's timers)

Written by `gen_rebroadcast.py` (`python3 -I gen_rebroadcast.py`). Chain 94 (12000 / 60000 effective) at n = 4 and
n = 7, for a view entered with count `c = 0..10`: the view timer `timeout(c)`, the Timeout send times while the view
has no TC (`timeout(c) + k * base_eff`, k = 0..5), `c` after the first timeout, and the next view's timer after a TC
(`timeout(c + 1)`). `restart` gives the first timer after a restart (base_eff, AM33 (a)) and the send offsets from the first send after a
restart into the stalled view (0, then every base_eff); that first send is at once when AM42 item 1 announces.
`backoffPacedSendTimesMs` is the superseded behaviour (re-sends paced by `timeout(c + 1)`), for contrast only.
