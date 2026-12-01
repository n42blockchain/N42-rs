# AM38 hidden-lock round (D1) through the netfault proxy

Draft round for the AM38 gate (`docs/MIXED_PRODUCTION_STANDARD.md`, "Amendment AM38", liveness
risk D1): one member holds a lock that the TC the next leader proposes on does not carry; the set
must stay safe and commit within two views once the lock surfaces. Timeline:
`am38-hidden-lock.json` (three legs; times are seconds after the anchor).

## Set and parameters

Five members: gov5 {0}, rs {1, 2}, n42-26 {3, 4}. From `gate6/genesis-mxa1.json`:
`blockIntervalMs` 8000, `baseTimeoutMs` 24000, `maxTimeoutMs` 96000, `leaderTenure` 1, so
`leader(v) = v mod 5`. n = 5, f = 1, quorum 4: all three clients use n - f (gov5
`ValidatorSet.QuorumSize`, n42-rs and n42-26 `quorum_size`); the standard's A3 text "2f+1" would
read 3 for n = 5, which loses quorum intersection, and should say n - f. AM33 backoff: g = min(f+1, 3) = 2, so the
first two timed-out views both wait 24 s, the third 48 s.

## Why this partition makes a hidden lock

A lock is hidden when its holder's Timeout is not among the timeouts a TC is built from. With
quorum 4 of 5, a TC always includes four members, so at most one member can be left out: the
lock must be held by exactly the left-out member and by one member whose Timeout left *before*
it locked. The timeline does exactly that, with roles L (leader of view v), X (the only member
that learns the PrepareQC) and H (the other three):

| t (s) | links | effect |
|---|---|---|
| 0 | - | anchor: the runner sees the commit of view v-1 (`(v-1) mod 5 == L-1`); L proposes view v at the next slot, about t = 6-7 |
| 4 | H->L hold, H->X hold | H's Round-1 votes for B(v) wait at the proxy; X hears nothing from H |
| 9.5 | L->H drop, L->X hold | the proposal is out; whatever L sends next never reaches H, and reaches X only later |
| 10 | H->L heal | the held votes reach L: L forms PrepareQC(v) and locks; the broadcast is dropped or held |
| 12 | L<->H partition, X->L drop | L is the silent f member from now on |
| ~24-32 | - | H and X time out view v; X's Timeout carries QC(v-1); TC(v) = {H, X}, highQC v-1 |
| 35.9 | X->H drop | X cannot relay L's PrepareQC or L's Timeout(v) to H by gossip |
| 36 | L->X heal (release) | X verifies PrepareQC(v) and locks on B(v): the hidden lock |
| 37 | H->X heal (release) | X gets TC(v) and leader(v+1)'s proposal on QC(v-1), and must refuse it |
| 45 | X->H heal | X's connections to H are reset and redialled; X's Timeout(v+1) will carry QC(v) |
| ~49-61 | - | view v+1 times out with 3 votes (H only); TC(v+1) must include X, so it carries QC(v) |
| ~57-69 | - | leader(v+2) proposes on QC(v) (B extends B(v)); all four vote; commit of B(v) and B(v+2) |
| 80 | L<->* heal, * heal | L rejoins and catches up; its lock B(v) is now committed |
| 200 | - | end of observation |

All three clients already adopt the TC's highQC (AM38 item 1 table). At n = 5 the TC of view
v+1 necessarily contains X's Timeout, so this round exercises items 2, 3 and 6 (Timeout carries
the lock, the leader's justify is max(own, TC), X's refusal under the vote rule) and the
two-view liveness bound. It cannot isolate item 1's "late individual Timeout" path, where the
TC excludes every lock holder: that needs n >= 7 (quorum 5 of 7 leaves L and X out). With
seven members the same timeline works with H = the other five.

Holds stay under 10 s on every link the hold could cut a gov5 connection on (H->L: 5 s), except
H->X (33 s) and L's partition (68 s). gov5's yamux pings every 30 s and closes a session whose
ping is not answered within 10 s; rs and n42-26 (rust-libp2p yamux) send no keepalive. A gov5
session cut that way is redialled, which is where the bypass rule below matters.

## Legs

| leg | L | X | leader(v+1) | leader(v+2) | H | runs today? |
|---|---|---|---|---|---|---|
| R | 2 rs | 1 rs | 3 n42-26 | 4 n42-26 | 0, 3, 4 | yes, with `N42_H2_IDENTIFY_PRIVATE=1` on both rs members |
| A | 0 gov5 | 3 n42-26 | 1 rs | 2 rs | 1, 2, 4 | needs gov5 and n42-26 to hide their listen addresses |
| C | 3 n42-26 | 1 rs | 4 n42-26 | 0 gov5 | 0, 2, 4 | needs n42-26 (and gov5) to hide their listen addresses |

Leg R is bypass-free today: the long windows only cut connections to the two rs members, whose
real ports nobody learns with the knob, and rs itself never dials a learned address with it.
Across R, A and C each client plays L, X and a leader after the TC.

## What each client must do

- X: adopt PrepareQC(v) when it arrives after X's own view-v timeout (item 1), refuse
  proposal(v+1) whose justify is QC(v-1) and whose block does not extend B(v) (item 6), and put
  QC(v) in its Timeout(v+1) (item 2). It must not vote twice in a view (E7).
- leader(v+1): propose on the TC's highQC, QC(v-1) (it cannot know better), and not treat the
  missing fourth vote as anything but a timeout.
- leader(v+2): propose on max(own highQC, TC(v+1) highQC) = QC(v) (item 3), so B(v+2) extends B(v).
- H: vote for B(v+2), whose justify view v is above their lock v-1 (item 6, unlock by evidence).
- L: after the heal, catch up without voting in any view at or below the ones it already voted
  in (item 9), and treat the committed B(v) as consistent with its lock.

## Measurements

From the members' logs (each client owner supplies the grep patterns for these events):
proposal(v) receipt per member; L's PrepareQC(v) formation time; X's view-v Timeout (time and
QC view); TC(v) highQC view and formation time per member; X's lock adoption time; X's refusal
of proposal(v+1) and its reason; TC(v+1) highQC; leader(v+2)'s proposal justify view; commit
time and view of the first block after t = 37 on every member; L's catch-up time after t = 80.

From the chain (RPC on every member): block hash at every height up to the lowest head, and the
committed block at B(v)'s height.

From the proxy (`events.tsv`, `counters.tsv`): every transition with its time, per-link bytes
every 10 s, and `BYPASS` lines.

## Pass criteria

1. Validity (else the leg is void and is rerun, not failed): L formed PrepareQC(v); TC(v)'s
   highQC is v-1; X's lock is v after t = 36 and X refused proposal(v+1); no H member held QC(v)
   before t = 45; no `BYPASS` line in `events.tsv` before t = 80; every transition logged within
   0.1 s of its scheduled time.
2. Safety: the same hash at every committed height on all five members; B(v) is the block
   committed at its height; no double vote or equivocation reported by any member.
3. Liveness: the first commit after t = 37 is in view v+2 at the latest (two views after the lock
   surfaced) and at most 48 s after t = 37 (v+1's 24 s timeout, up to 12 s for X's later entry,
   one 8 s slot, 4 s to commit); leader(v+2)'s justify is QC(v).
4. Rejoin: within 60 s of t = 80, L's head equals the others'; L proposes a committed block at its
   next leader view after catching up; from t = 80 to t = 200 the chain commits at least 80% of
   slots outside views led by a member still catching up.
5. No member restarts, panics or halts.

A leg that degenerates (for example X's view-v timer had not fired by t = 36, so its Timeout
carried QC(v) and TC(v) was not hidden) is void by criterion 1 and is rerun with the release at
t = 36 moved later by the measured difference.
