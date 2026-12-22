# Open issues (n42-rs, cross-client)

Items ruled open by the coordinator (n42-b2) that rs tracks. Each entry names its ruling and when it must close.

## Gate P2P-OPEN (n42-52 ruling 2026-12-09)

Chain 94 accepts NO external p2p peer (fleet firewall, RPC only) until a pin set that carries every item
below has passed its acceptance cell. None of it is needed for the cutover behind the fleet firewall;
all of it is needed before the network is opened. Priority (n42-52, main only, none for the cutover pins): justify-view fixes; gov5 verify-TC-before-record;
AM48 after its design review; then rows 2-3, 2a, 4, 5, 7. Each client fills its column: done / sha / n.a.
/ open. rs keeps this list; gov5 and n42-26 send their column entries (gov5's column as of 2026-12-09;
gov5's own entry: branch docs/open-issue-gossip-bls-cost).

| # | Item | gov5 | rs | n42-26 |
|---|------|------|----|--------|
| 1 | No certificate is recorded, journalled, forwarded, served or counted as an entry certificate unless verified; nothing is taken from a carrier that is itself rejected | done, gov5 main bf374fcf (verify before record, restore and forward; nothing taken from a rejected carrier) | clean (`rs-nonadvancing-tc-2026-12-09.md`); keep a test: open | done on main ba52533e and pin 104df49c (`n42-26-nonadvancing-tc-audit-20261209.md`); regression test open |
| 2 | Individual-signature carriers (Vote, CommitVote, Timeout) on gossip: bounded verification (off the engine lock, bounded in flight, per-peer rate limit); a failed BLS check feeds back to the forwarding peer's score where attributable. RULED (n42-52, 2026-12-09, rows 2-3 text = `rulings/P2P-OPEN-item2-gossip-verify-DRAFT.md` R1-R5; non-members forward nothing; implementation sha only after AM48 is final). Was in principle: verify-then-forward for Timeout / Vote / CommitVote on members, pre-BLS bounds in a fixed order, verification off the engine lock with bounded in-flight work, same-message batching; release N verifies before forwarding and before recording, release N+1 (all on N) penalises a forwarder of an invalid carrier. Draft: `rulings/P2P-OPEN-item2-gossip-verify-DRAFT.md` | waits for the rs draft | open: forward-then-verify on main and pin (Accept after stateless checks; BLS inline on the service loop; no peer scoring, gossip rate limit, failure memo or verify slots; a BLS failure is only logged), `reviews/rs-gossip-bls-cost-2026-12-09.md`; design draft `rulings/P2P-OPEN-item2-gossip-verify-DRAFT.md` (verify-then-forward recommended) | open: forward-then-verify; BLS on the consensus loop, no pool/batch/in-flight bound; no per-peer gossip limit; no score feedback on a BLS failure; Profile-1 topics may lack score params (to confirm). `n42-26-consensus-gossip-validation-ba52533e.md` |
| 2a | Gossip peer scoring exists on every client (prerequisite of item 2's penalty); score parameters for the Profile-1 topics | open | open: rs runs no peer scoring (no `with_peer_score`) | to confirm: Profile-1 topics may lack score params |
| 3 | Dedup identity of a carrier = its signed part (kind, view, sender), same on all three (the gossip id is shared); MUST (n42-52): the signed-identity dedup entry is recorded only AFTER the signature verified, so a forger cannot pre-empt an honest signer's message; see the Timeout dedup entry below | next pin set, with rs and n42-26 | open | open (message id and AM42 dedup hash the whole carrier incl. the unsigned high_tc) |
| 4 | Routing state (gov5 learnValidatorPeer / rotor map, and equivalents) updated only from verified messages | open: learnValidatorPeer runs before verification today | open | partly: proposer PeerId bound only after the proposal signature verifies (orchestrator/mod.rs ~6407); full audit open |
| 5 | Inbound peer admission: explicit decision allowlist vs open with scoring, per role (validator, follower, external) | open | open | open (static peers + firewall today) |
| 6 | AM48 (no lock above the view) and the justify-view fixes | justify-view: done, gov5 main 4d1330c9 (engine and every ingress; rule A strict >; AM36 vector 8e2bfe34 24/24); AM48 held | justify-view: done, main 81b8dfe2e (AM36 vector sha256 8e2bfe34...0789); AM48 held (design review in: SOUND WITH CHANGES; F1 closed on rs pin and main by test, `reviews/rs-f1-vote-order-across-restarts-2026-12-09.md`) | justify-view: PR #162 (head 0a8eb751, integration c8a6a55f, review merge, CI running); AM48 held |
| 7 | Adversarial cell: a non-member peer floods forged carriers / forged TCs / malformed piggybacks at a mixed committee under load; no stall beyond a stated bound, no state recorded from them | open | open | open |

## Candidate AM49: leader wait at TC entry (hidden lock; n42-52 record 2026-12-09)

OPEN, liveness only; not for the cutover pins; no code before the paper text (ePrint 2023/397) is read.
All three clients propose at once after entering a view by TC, on max(own lock, TC HighQC); none waits the
paper's ~Delta for the maximal lock (gov5 0d34b67b, n42-26 607328c0, rs c603986c0 = main fa0ba9c98). This is
AM38 "Liveness risk D1" as adopted (Jolteon-style recovery instead of `P_pc + Delta`); AM49 would amend it.
At n = 7, f = 2: if PrepareQC(w) reaches only honest H (and the 2 Byzantine), and the TC is built from the 2
Byzantine plus 3 other honest Timeouts, its HighQC is below w; H refuses the proposal and with the Byzantine
withholding only 4 votes remain, no QC. At most 2 such H; it needs Byzantine Timeouts or H's Timeout arriving
late (with f merely crashed the TC includes H). Bound after GST: H's Timeout carries its lock and every member
adopts late Timeouts' HighQC, so 1 lost view per occurrence (2 if H's Timeout loses the race), never forever.
Jolteon/Aptos and Flow avoid it with a different vote rule (timeouts sign hqc_view; vote iff justify >= max of
the TC's hqc views, no lock check); ours signs the view only, so that option is a wire change. Options:
(a) Delta wait at TC entry, (b) Jolteon timeouts + TC vote rule. Full comparison and code references:
`/data/n42-build/audit-notes/rulings/rulings-vs-paper-and-chains-20261209.md`.

## P1 CommitVote gate vs the includability verdict; lock on a block that later fails execution (n42-52, 2026-12-09)

(i) By design on all three: the includability check gates Round 1 only; the CommitVote waits for this node's own
successful import/execution plus AM35 durability (P1_INCLUDABILITY_DRAFT 3.1: "The CommitVote stays gated on the node's
own import (A13), as today"). gov5 commitVoteAttested (proposal.go ~771, main 0d34b67b); n42-26 BlockImportedWithParent +
AM35 fsync (proposal.rs:540-549, state_machine.rs:1323-1366, main 607328c0 = pin 675a9448); rs own execution + durability
(proposal.rs:866, main).
(ii) OPEN, next-pin-set work: a PrepareQC on a block that later fails execution on some client (cross-client validity
divergence). All three move the lock by rank only, never drop or refuse it, and withhold the CommitVote; gov5 clamps the
persisted lock to durable blocks; children fail Round 1 there (liveness cost, not safety). n42-26 notes that a node whose own
execution says Invalid while others commit has no E12 halt reason and would stall at that commit (reading, untested):
candidate item "explicit halt with a reason on committed-but-Invalid". Needs a mixed-cell test with an injected divergent
verdict. Background: P1_INCLUDABILITY_DRAFT section 11. Answers:
`/data/n42-build/audit-notes/rulings/OPEN-r2-gate-and-divergent-lock-DRAFT.md`.
(iii) Fixed on rs main c9f106796: the AM42 entry vote gated Round 1 on import instead of own execution + includability
(never a block found invalid; the pin c603986c0 keeps it by ruling, prepared fallback 80456a057).

## Leader extends check follow-ups (rs; review of b166a80cb, 2026-12-09)

`on_block_ready` refuses to sign a block whose parent is not the justify's block (main b166a80cb). The review
(`/data/n42-build/audit-notes/reviews/leader-extends-justify-review-2026-12-09.md`, APPROVE WITH NOTES) leaves three:
1. When the built block has no header, service.rs records `head` as its parent; take it from the block itself
   (`payload.parent_hash()`).
2. A refused leader waits for its timer; it could send its Timeout at once (`leader_cannot_build`, AM42 item 4).
3. The parent map keeps one entry per refused block (small leak); drop it on refusal.

## AM48 step 2 follow-ups (rs main 3706d0573; n42-52 second review, 2026-12-09)

Review: `/data/n42-build/audit-notes/reviews/am48-step2-second-review-n42-52-2026-12-09.md` (APPROVE WITH NOTES; F1 keyless
bad-carrier move and F2 Decide entry certificate fixed). The pin c603986c0 still moves V -> V+1 on a real QC(V) in a
bad-signature future Proposal, a bad-signature Timeout beyond the window or a PrepareQC with a mismatched view, inside the
window too (probe test/f1-keyless-carrier-pin 52728e5d4); liveness only, keyless, covered by the fleet firewall, no pin
change (manual known issues). The same rule applies to gov5 and n42-26 step-2 branches.
1. A wrong-proposer or bad-signature future Proposal carrying QC(V) is buffered without error or penalty and refused only
   on replay: a forged future proposal costs its sender nothing and takes a buffer slot. Bound the buffer per sender or
   penalise at ingress (P2P-OPEN row 2).
2. An honest Timeout/Proposal for a view whose validator set is not known exactly no longer moves the node on QC(V) until
   the set or another carrier arrives: epoch-boundary liveness edge; needs a test once sets can change.
3. The PrepareQC carrier's `qc.view == view` check is redundant for movement (review M7); kept, with a comment saying why.
Also deferred: the 1.2 SHOULDs on CommitVote(V) around leaving V and the AboveView carrier split (step 4, with B+); a
Decide above V whose entry write fails leaving C > V in memory (step 3, 1.5b).

## AM48 step 3 follow-ups (rs main 516e40184; reviews 2026-12-09)

Reviews: `/data/n42-build/audit-notes/reviews/am48-step3-review-2026-12-09.md` and
`am48-step3-second-review-n42-52-2026-12-09.md` (both APPROVE WITH NOTES; no safety finding, no honest start refusal on
H2-v4 / gov5-legacy / Profile 1; persistence format unchanged from c603986c0).
Pin-data items PASS (n42-52, 2026-12-09): `/data/n42-build/am48s3-results/RESULTS.md` (fresh 4-test-key mini-cell,
not the replay gate: SIGTERM, SIGKILL, SIGKILL right after the CommitVote before the Decide, planted L > V; nothing signed at
or below the pin watermarks, 0 ERROR) and the pin-written fixture
`crates/n42/h2-consensus/testdata/profile1/AM48/pin-c603986c0/` with `crates/n42/h2-node/tests/am48_pin_fixture.rs`
(main ad46e6358). Step 3 counts as done for a future pin set. Still open: a follower that becomes a member; a pin-written
checkpoint on disk with L = V (the fixture's L = V came from the vote log; its checkpoint held L = V - 1).
Open items, owner rs, each with a test to write:
a. Native profile: a pin-written commit-domain lock above V over a non-zero changes hash cannot be re-verified at start
   (cache empty), so the start is REFUSED. Not reachable on Profile 1. Fix or show unreachable before this code is deployed
   on any native-profile network. Test: native checkpoint with such a lock starts (or is shown unwritable).
   RULED as AM50 (n42-52, 2026-12-09; text by n42-26): a persisted lock that cannot be CHECKED from restored state (set
   unknown, or a native commit-domain signature over a non-zero changes hash with a well-formed bitmap), as opposed to
   checked-and-failed, is restored: enter max(V, lvv, lcvv, tv, entry, L.view+1), entry journalled first, nothing signed;
   keep L as the lock for the vote rule, marked unverified-at-restore (no adoption or gossip path treats it as verified;
   re-verified when its set is known; a later failed check stops the node with an ERROR); it may ride in an own Timeout,
   never as a proposal justify until verified; WARN + counter + tests. Checked-and-failed and a bitmap that does not fit a
   known set still refuse. Profile 1 never takes this path. rs: implement on main (own sha); gov5 takes it in its 1.5b.
   Design inputs for the rs implementation (n42-52, from the second review of n42-26 #170,
   `/data/n42-build/audit-notes/n42-26-pr170-second-review-n42-52-2026-12-09.md`): (1) persist the unverified-at-restore
   mark in the same record as L, so a second restart does not forget it; (2) a Decide for L's own block arrives as a stale
   view after entering L.view+1, so the re-verification must not depend on it (rs uses the hash persisted beside L, 1b);
   (3) node-level guard: a Profile-1 node that restores any unverified mark refuses the start (item 7 as code); (4) any
   stop latch gates every signing path, not only the event loop; (5) a FAIL verdict needs every input authoritative
   (AM50 1c d97cc5d8...e309).
b. A lock from a validator set other than the startup set (epochs are off in h2_validator) may be refused at start. No rs
   chain changes its set this way today (h2_validator runs with epoch_length 0); revisit with epoch support. Test: a lock
   signed by a previous set.
c. Native only: a C that failed verification and fell back stays as last_committed_qc and is treated as already verified by
   jump_by_carried_qc / adopt_qc_by, so a relay of that exact QC could enter C+1 unverified (corrupted-record class). Do not
   treat an unverified stored C as held. Test: fallen-back C relayed back does not move the node without verification.
d. A SAVE refusal skips that commit's forkchoice update. Test: the next successful save sends it.
e. Add a direct test for max over L and C at restart (a "min" mutation is caught only by the vote-order table).

## Swapped justify in a relayed proposal (known issue; P2P-OPEN row 3; 2026-12-09)

The proposer's signature covers (view, block, changes_hash), not the justify (rs quorum.rs:38-57). A relay that first sends
the honest leader's Proposal(V) with its justify replaced by a valid stale QC makes the node keep that justify (R4d
same_pending, proposal.rs:747; pin :641); the genuine copy raises the lock but does not replace it, extends_justify refuses,
and no Round-1 vote is cast in V. Liveness only (a vote withheld, never a wrong one); pin c603986c0 and main both exposed
(probes test/swapped-justify-pin 6efc8913b, -main 0ca4fda71); gov5's pin the same. Firewall-covered at the cutover.
RULED (n42-52, 2026-12-09, all three; gov5's version judged safe): the proposer's signature fixes (view, block); the justify
is unsigned, so a node keeps, per (view, block), up to 4 VERIFIED justifies that each passed the full proposal rule on
arrival (proposer + signature, justify verified against its view's set, justify.view < view, rank against the lock),
preferring the highest justify view; it casts Round 1 with the one the block's parent matches; a swap happens only before
any Round-1 vote in that view; extends, vote order, floor and has-voted are re-run at cast time; the Vote's signed and
journalled bytes do not change. Buffer: at most 4 copies per (view, sender, block), evict the lowest justify view; drop a
buffered Proposal whose justify view is below the current lock. Tests: "two stale alternatives, genuine last" and "32 stale
copies then the genuine one". rs: MERGED c3f90959e (reviews: audit-notes/reviews/swapped-justify-review-2026-12-09.md,
swapped-justify-second-review-n42-52-2026-12-09.md). Follow-ups, owner rs, a later small sha: (1) pin epoch_length 0 in
the engine with a test that fails if it changes (h2_validator builds EpochManager::new; the chain-94 genesis epochLength
200 reaches only view_after_tc), or return the current set from known_validator_set_for_view when membership is fixed;
(2) a test that fails when an alternative justify is not verified (reviewer probe rv_forged_alternative_is_refused); the
"swap after Round-1 vote" guard is an equivalent mutant, keep it with a comment; (3) P2P-OPEN row 2: a small cache keyed
on (signed proposal, QC digest) checked before verifying, so byte-identical copies stop paying signature and aggregate
verifications. Residual (open): an honest copy buffered while its set is unknown can be displaced; unreachable while the
engine's epoch length is 0.

## POP on genesis validator keys (next-genesis hardening)

- Ruled 2026-12-06 by n42-b2, from the rs independent review of the light client proof v1 verifier.
- Today no client carries or verifies a proof of possession for the Profile-1 genesis validator keys (gov5: a
  validator entry is address plus BLS pubkey, nothing checks a POP at load; n42-26: `ValidatorInfo` has no POP
  field; rs: `validator/set.rs:57-61` checks subgroup and duplicates only). The POP ciphersuite DST is used for
  signing only. So one rogue key in a genesis set (chosen as a function of the others) could forge a QC alone,
  in consensus and in the light client (`docs/spec/LIGHT_CLIENT_PROOF_V1.md` §1 states the assumption).
- **Required before any validator key is generated by a party other than us.** Chain 94's four keys were generated
  by us, so it is not affected.
- To do then: carry a POP per validator key in the genesis file, verify it at genesis load in every client and in
  `LightClientPins::new`, with a shared vector (valid POP, POP of another key, rogue-key set).
- Proposal: `docs/spec/GENESIS_KEY_POP_DRAFT.md` (draft 1, 2026-12-06).

## Bundle-started node serves the pivot block with an empty transaction list

- Ruled 2026-12-07 by n42-b2, from mx7702b cell 3 (chain 4351, bundle P = HEIGHT 183 with 40 transactions).
- Before its first new commit, an rs node cold-started from a CP1 bundle answers `eth_getBlockByNumber` at
  `latest` / `safe` / `finalized` with block P and an empty transaction list, while by number (`0xb7`) it returns
  -32010. The bundle's `block.rlp` holds P's full body.
- Fix in normal development, not in the cutover pin: answer -32010 or the full body, never an empty list. Not a
  cross-client divergence. Operators: do not serve public RPC from a bundle-started node before its first new commit.

## mx7702b follow-ups (rs, normal development; recorded 2026-12-07)

Pin c603986c0 is not affected (n42-b2). Evidence: `/data/n42-build/mx7702b/rs-run.md`.

- **Silent vote drops (with AM42 transport).** In VIEW 816 gov5 m0's gossip vote never reached the rs leader m2,
  and m2 logged nothing. Log the silent returns on the vote path (`voting.rs` not-leader and no-collector returns)
  and gossip vote delivery (message id, topic, source peer), so a lost vote can be placed.
  *Logging added (branch `feat/vote-drop-logging`), all at debug, log-only:* each line names kind (`vote` /
  `commit_vote`), view, voter and block hash.
  - `n42.h2.net.vote` -- "gossip vote received": gossipsub message id, topic, propagation source peer and the
    validation verdict (accept / ignore / reject), for every vote or commit vote that decoded on a consensus topic.
  - `n42.h2.node.vote` -- "vote handed to the engine" (with `direct` and the current view) or "vote dropped:
    duplicate of a copy already delivered by the other path".
  - `n42::cl::voting` -- the engine's silent returns on a received vote: "not the leader for this view", "no collector for this
    view (this leader has not proposed)", "stale, outside the late window or for a view this node did not lead",
    "stale, voter not in the view's validator set", "future view, not buffered (duplicate, bad signature or buffer
    cap)", "beyond the future-view window". Signature failures and view mismatches already surface as
    "engine rejected a peer input" on `n42.h2.node` (debug); a stale vote therefore logs twice.
    Still silent: the return for a vote kept unauthenticated and the branches after a QC view jump (a vote
    rarely reaches them), and gossip bytes that do not decode (no "gossip vote received" line).
  Turn on with `RUST_LOG=info,n42.h2.net.vote=debug,n42.h2.node.vote=debug,n42::cl::voting=debug` on
  `h2_validator` (`RUST_LOG_V` in `scripts/devnet-fleet.sh`, whose default `n42=debug` already includes them).
  Open: place the next lost vote with these lines.
- **Log filters lost on EL restart.** `eth_getFilterChanges` answers -32000 "filter not found" after a restart.
- **Abandoned block by hash.** rs answers null for a block that consensus abandoned; gov5 serves it. Align the
  behaviour (documented either way).
- **Build-ahead at a tenure start.** The next leader builds as soon as the parent commits, so its first block can be
  nearly empty (HEIGHT 153 and 552 carried 0-1 tx under load). Wait for the slot before sealing, or rebuild.
- **Stall test shape (AM42).** "Late joiner collects the quorum over gossip" was not exercised; it becomes a required
  test with the `/rpc/consensus_msg/1` transport.

## AM42 transport follow-ups (rs; recorded 2026-12-08)

From the coordinator's review of the AM42 merge (`/rpc/consensus_msg/1/ssz_snappy`, branch `fix/am42-followups`).
F1, F2 and nits (a)-(c) are fixed on that branch; these stay open.

- **A Timeout or TC whose high QC view is at or above its own view (held, 2026-12-09).** All three clients
  accept it today (gossip accepts, the engine counts it and raises the lock to the verified QC, TC verification
  accepts it). n42-52 is comparing this with the HotStuff-2 paper and other implementations of the family (at
  least one enforces hqc_round < round on timeouts; our Timeout signature does not cover the high QC) before the
  standard says anything; until then no client adds or removes a check and no vector pins it. If it stays valid,
  note that the V14-1 view-report path neither offers nor takes such a TC, so it could only travel by NewView or
  gossip (liveness, rare).
- **Timeout dedup identity covers unsigned fields (n42-52 ruling 2026-12-09: next pin set, low priority).**
  A Timeout's signature covers only (kind, view, sender), but rs's gossip message id (gov5's `MsgID`,
  `n42_h2_net::message_id`) and the AM42 delivered-set key (`consensus_msgs::envelope_id`) hash the whole
  envelope, including the unsigned `high_qc` and `high_tc`. A relay can re-send a peer's Timeout with a
  different piggyback past duplicate suppression; the engine still counts each sender once per view, so the
  cost is bandwidth and signature checks (on rpc also bounded by the per-peer (kind, view) rate limit). Ruled:
  the dedup identity of a Timeout becomes its signed part (kind, view, sender). Same finding on n42-26.
  Related ruling, no change: a piggyback that fails to decode or names view 2^64-1 makes the whole message
  malformed (stateless AM36: gossip Reject, the forwarding peer penalised); "the carrying message is still
  processed" applies to a well-formed piggyback whose aggregate is merely invalid or stale.
- **F3: receiver pre-check vs the engine's set lookup.** The receiver builds its BLS check with
  `ConsensusEngine::timeout_signature_check`, which reads `validator_set_for_view` (falls back to the current set
  for a view it does not know exactly), while the engine's future-view path uses `known_validator_set_for_view`
  (refuses to aggregate without an exact set). Harmless while the Profile-1 set is static (AM5: the genesis set for
  every view). **Must be fixed before any epoch change exists**: the pre-check must use the exact set for the view,
  and answer `0` without a state change (as the engine buffers) when it is not known. (Since 2026-12-09 the
  receiver answers `2` before that check when the set is not known exactly; what remains is the same class one
  step earlier: AM36's checks against the set use `ReceiveContext::validator_count`, the current set's size, not
  the size of the view's committee. Same condition, same deadline.)
- **Fresh peer ids buy BLS checks.** Each new libp2p identity gets its own 16-key budget, so a peer that
  reconnects under fresh ids buys 16 BLS checks per id, bounded only by the connection rate and caps
  (`N42_H2_MAX_INBOUND`, `N42_H2_MAX_OUTBOUND`, 32 checks in flight). A per-IP or a global per-window check budget
  would close it.
- **A departed peer's mark can be cleared by a late request.** `admit` removes a peer from `departed` on any
  request; a request that the transport delivers after the disconnect event re-marks the entries as a connected
  peer's, so they are no longer the first evicted under pressure. They still expire with the window.
- **The engine's second BLS check on the loop is deferred.** An rpc Timeout verified on the blocking pool is
  verified again by the engine when handed over (`accept_envelope`), on the event loop. Passing the verified fact
  into the engine (or a verified-timeout entry point) would remove one pairing per rpc delivery from the loop.
- **Flaky test: fixed (2026-12-09).** `over_sync_v11_a_member_behind_pulls_the_gap_and_its_top_is_anchored_by_commit_qc`
  failed about 1 in 41 runs: an identify race (the member pulled before identify had told it the peer speaks sync
  v1.1, so `transport.rs` fell back to `/1`). The test now holds the member's drain until
  `speaks_commit_qc(server)` is true; 300 of 300 runs passed. Test-only change.
- **Result 2 for a receiver that is not ready (n42-52 ruling, 2026-12-09): done; one gap stays open.** The rpc
  receiver (`crates/n42/h2-node/src/consensus_msgs.rs`, `ReceiveContext::{ready, committee_known}`) answers 2
  when the loop or engine is not started (i; before the rate limit and decode, no budget entry) or, after the
  rate limit (the request counts as one request of its peer), decode and the stateless AM36 checks and before the checks against a committee (sender index, bitmaps, signature)
  (the order n42-52 pinned on 2026-12-09), when the committee of the view a Timeout's header names is not known exactly (ii; other kinds keep their AM36 verdict;
  `known_validator_set_for_view(view) == None`, never the current set's fallback). V13's `receiver_not_ready` and
  `view_in_an_epoch_without_committee` steps are replayed by `the_v13_cases_give_their_results`. On Profile 1
  (ii) never fires (`epoch_length == 0`, every view known). (i) is always "ready" in the node today: every
  transport event is handled inside `step`, after the engine is built and restored, and from then on it verifies
  and uses a Timeout (also while the view clock waits for a mesh peer and while catching up, which answer 0).
  Still open, liveness only: before the first `step` no answer is given at all. With the swarm on the loop
  (default) it is not polled, so nothing connects; off the loop (`N42_GOSSIP_OFF_LOOP=1`) a request waits in the
  pump's queue for the first step, and a sender whose request timed out meanwhile counts a send failure (three
  in a row skip the peer for 4 x `base_eff`). Answering 2 there would need a readiness flag in the h2-net pump.

## Leader may propose with its lock at or above its own view (rs; recorded 2026-12-09)

- From the independent review of `fix/proposal-justify-view-bound` (F4, low, pre-existing). `on_block_ready`
  (`crates/n42/h2-consensus/src/protocol/proposal.rs`, `let justify_qc = self.round_state.locked_qc().clone()`)
  signs a proposal justified by its lock without checking `locked_qc.view < view`. Since AM36 item 5 is enforced
  in the engine (n42-52 ruling A, 2026-12-09) every peer refuses such a proposal, so the leader would sign (and
  journal its self-vote for) a view that cannot be certified.
- Not changed on that branch. Follow-up: guard proposing with `locked_qc.view >= view` (do not propose, report).
  AM48 will make L > V impossible; whether L == V can occur at proposal time (e.g. a lock raised to the current
  view by a late Timeout's high QC before the leader proposes) is to be examined.

## Queued after N7 (rs; recorded 2026-12-10, n42-52 checklist before the switch to feature work)

None of these blocks feature work. Each is main work that runs beside it.

- **Cross-client validity-divergence cell (next pin set).** A mixed cell where one client accepts a block that another
  refuses (validity divergence, not a signing fault). It must show that the refusing members withhold the vote
  without dropping or refusing the lock, and that the chain resumes when the block is re-proposed or timed out.
  Same rules as the "P1 CommitVote gate vs the includability verdict" section. It runs at the next pin set, on a fresh
  genesis, never on live keys.
- **Follower-to-member restart coverage (AM48 step 3).** Step 3 was proven on members only. Open: a node that ran
  as a follower restarts as a member with that same datadir. Test: the restore takes no lock from follower-observed
  QCs as its own, the first Vote / CommitVote is above every watermark, and a node with no signing history starts with
  a floor only. Owner rs; mini-cell plus a unit test in `h2-node`.
- **Next wire version (not reachable on the H2-v4 pins; recorded so the next wire draft carries them).**
  1. The proposer signature covers the whole Proposal (justify_qc, prepare_qc, tx_root_hash, validator_changes and
     proposer, besides view, block and changes hash). This retires the swapped-justify buffer (section above) and the
     4-alternatives rule.
  2. The block hash commits to the validator changes, so a relay cannot attach a different change set to a signed
     block. Today `validator_changes` is rejected on H2-v4, and Profile 1 runs a fixed set.
- **Small follow-up sha (owner rs).** Three items, listed in the swapped-justify section: (1) pin epoch_length 0 with
  a test; (2) the forged-alternative test `rv_forged_alternative_is_refused`; (3) a dedup cache before verification
  (P2P-OPEN row 2). Also: the Timeout dedup identity becomes the signed part, kind, view and sender (AM42 transport
  follow-ups; P2P-OPEN row 3).
- **AM50 / 1b / 1c on native** with n42-52's five design inputs (AM50 section above); **AM48 steps 4-5**; **V14-1**
  next steps (Q4 QC domain tag, Q5 view-report rebase).

## Committed block without a body: no standing re-fetch (rs; recorded 2026-12-16, cross-client check of an n42-26 finding)

Source: n42-26 lost a block body when a bounded inbound queue overflowed under an empty-block storm; consensus kept
committing by Decide while its execution-layer head stayed stuck until restart. Reading of rs main (cc2b5d4fe) and
the chain-94 pin c603986c0 (same behaviour on both; code reading only, not tested):

1. **No drop on the inbound gossip path; back-pressure instead.** Every gossip event (bodies and consensus messages)
   goes through one bounded channel, `INBOUND_CAPACITY` 4096, filled with `send().await` (`h2-net/src/pump.rs`:50,
   :261 main / :257 pin); while it waits the swarm is not polled. The TCP body channel's inbound sink (8) also blocks;
   only its outbound per-peer queue (4) drops. The body store is bounded and evicts the oldest body.
2. **A committed block whose body is not held can stay unexecuted until something new is heard.** On commit,
   `handle_output` keeps the commit (`commit_when_imported`) and imports the lowest unimported ancestor whose body is
   here; it does not fetch (`h2-node/src/service.rs` ~4867-4894 main). Fetch-by-hash (`block_by_hash`, all peers,
   at most once per 750 ms per hash; a failed reply is only logged, no retry) is triggered by a driver
   `PayloadMissing`, a body past its grace (asked once, the entry is removed first), a held child with a missing
   parent, or the current view's proposal. Range sync (`consider_catch_up`) pulls only when the (f+1)-th highest
   peer height is above the EL head; peer heights come from the connect-time status and from headers heard, and
   the commit feeds the pull's anchor only when the block's number is already known. So with no new header and no
   reconnect, nothing re-triggers a fetch; in a live chain the next gossiped block re-triggers a pull and a parent
   fetch. Fix (owner rs, main): a periodic re-fetch while committed height > EL head (by hash for a known commit,
   by range otherwise), with backoff, plus a test that drops one committed body and expects the EL head to catch up
   without a new block.
3. **One peer can stall the shared inbound pump.** Before the 4096 queue only decode, field/index and view-staleness
   checks run (stale messages are still queued); signatures are checked in the engine; no per-peer gossip limit and
   no peer scoring (P2P-OPEN rows 2 / 2a / 7). A single peer sending distinct message ids can fill the queue; under
   back-pressure that stalls the pump for everyone rather than dropping. Covered by P2P-OPEN (gate before the network
   is opened).

Operator line (n7 runbook, rs): a member whose EL head stays below the committed height for more than 60 s while
the chain commits is restarted under the restart rules in force (R5, R6).

## One unauthenticated peer can halt the chain while it floods (rs; recorded 2026-12-16, measured)

Measured (perf/rs/DROPBODY-PUMP-RESULTS.md; test branch test/drop-body-pump-flood d289613e7): one unauthenticated
peer at 5000 msg/s (invalid-signature Timeouts and Votes) halts the chain in chain-94 mode (Profile 1, swarm inline in
the consensus loop) for as long as it floods: 0 commits over 72 s, 42 timeouts, on the pin c603986c0 and on main
c64e91ad5. The chain resumes 6.5-7.7 s after the flood stops. No safety effect. Mechanism: a member's loop handles
~3k msg/s; members re-forward the flood, their outbound gossip queues overflow and real proposals and votes are
dropped. At 500 / 1500 msg/s (main) the chain keeps committing, with up to 0.35 / 0.94 s per view on signature checks.
R7 (consensus ports reachable only from the members' addresses) is load-bearing until the fix below runs.
Fix (owner rs, main; design note to the coordinator first): verify before forward, per-peer inbound rate and
in-flight bounds with disconnect, an outbound queue that never drops own proposals / votes for relayed traffic,
and refusing consensus gossip from non-members when the genesis carries the member list. P2P-OPEN rows 2 / 2a / 7.

## A lagging follower can refuse a committed frame block: its layout was evicted (rs; recorded 2026-12-16; BENCH-ONLY: N42_FRAME_BLOCKS)

Cause found (2026-12-16, traced bench run, branch perf/carried-fields-fix): the refused header differs from the canonical
one in transactionsRoot only; the carried execution fields were canonical. A member more than 64 blocks behind converts a
frame block whose frame-layout claim is no longer in memory (frame_blocks.rs:708, LAYOUTS_KEPT = 64 newest), falls back
to an MPT transactions root, and no header variant matches; a restart empties the table, hence the post-restart refusal.
The executed_fields / exec-on-parent-output explanation below was the first hypothesis and is superseded. Frame blocks
are refused on Profile 1 (N42_FRAME_BLOCKS), so chain 94 is not exposed; main's
profile_1_refuses_the_follower_direct_import_knobs guards the follower knobs (it covers three knobs; the race path itself
needs N42_FOLLOWER_DIRECT_IMPORT, default off -- N42_FOLLOWER_EXEC_ON_PARENT_OUTPUT defaults on and only cannot be set).
Fix (perf queue): keep a layout until its block is canonical or below finalized, under a hard cap, and re-request a
missing layout instead of rooting a frame block by MPT.

Seen once (perf leg SP7A, 7 rs members each with its own EL, deferred execution depth 2, perf knobs; perf/rs/BISECT.md):
no chain split -- canonical hashes agree on all seven ELs at every height -- but one lagging member's EL refused
committed block 1040 with "execution payload cannot reconstruct a block: no gov5 header variant hashes to the payload's
block hash", on every retry. 1040 carries 1038's execution. On that member 1037's direct import timed out waiting for its
parent and 1037 landed by the ordinary engine path; 1038's execution on its parent's output (follower_import.rs,
N42_FOLLOWER_EXEC_ON_PARENT_OUTPUT, default on) had already run before 1037 landed, and 1038 was executed again by the
ordinary path. 1039 (carrying 1037, executed once) passed. Suspected cause: executed_fields keeps the last write per half
(state root / receipts), so one stale half of the early execution can survive. The differing field is not named (the leg
kept no datadirs). Effect is liveness of that member only: it refuses, it never accepts a wrong block.
Paths (follower_import.rs exec-on-parent-output, payload_serve.rs direct import, executed_fields) are byte-identical
on main and the pin c603986c0. Profile 1 headers carry deferred execution fields (depth from
config.hotstuff.deferredExecutionDepth, mandatory on Profile 1), so the reconstruction path is live on chain 94.
Scope (corrected 2026-12-16, coordinator ruling): BENCH-ONLY. The racing path (import_foreign_block, with its 3 s
PARENT_WAIT and the execution on the parent's output) is wired only under N42_FOLLOWER_DIRECT_IMPORT=1
(bin/n42/src/main.rs:1399, default off), which a Profile-1 start refuses (crates/n42/qmdb-reth/src/profile1.rs
ALLOWED_ENV); an earlier version of this entry called the path live on chain 94, which was wrong. Evidence on a fresh
Profile-1 cell with the pin binary c603986c0: 6/6 clean restarts after log-carrying blocks recovered and voted above
their journals, and 10/10 forced lags (an EL stopped 5-30 s under load) produced no refusal. On a bench cell (pin binary,
perf env, depth 2) the race reproduced and the member stayed stuck even after a restart (perf/rs/cfrace-report.txt);
the on-disk record of the carried block was canonical, so that post-restart refusal sits in the restore or
reconstruction path of the bench configuration. Never seen in any rehearsal. The fix belongs to the perf queue.
Next (perf queue): name the field with the traced build (test/carried-fields-race, N42_FIELDS_TRACE), including whether the member
recovers alone or needs a restart and whether a restart clears executed_fields; then the fix on main.

## Committed-head vote rule follow-ups (rs; recorded 2026-12-17, review of fix/committed-head-vote-rule)

Non-blocking; the rule itself is on that branch (`/data/n42-build/audit-notes/n42-rs-committed-head-vote-rule-review-opus-2026-12-17.md`).
- FIXED (branch `fix/committed-head-followups-1-2`): start passed the checkpoint's `last_committed_qc` to
  `sync_safety` unverified (`learn_restored_commit`), so a corrupt checkpoint QC could halt through sync_safety.
  Coordinator ruling 2026-12-17: a restored commit QC (any view) that fails the full check (commit domain, the
  genesis set, BLS, quorum, bitmap; `persistence::check_restored_commit`) is corrupt local consensus state and
  the node refuses to start: `h2_validator` checks it right after `store.load`, before anything is written,
  logs one ERROR naming the checkpoint file ("rebuild under R5") and exits 4. The service refuses to run on it
  too (fatal `restored_commit_corrupt` on the first step and the journal replay). Only the local file reaches
  it. The AM48 1.5b repair refusal is kept for embedders that skip the check.
- FIXED (branch `fix/committed-head-followups-1-2`): cannot persist the safety halt. `safety_halt::persist`
  returns every error, the directory fsync's included. At runtime a halt whose evidence cannot be written stays
  up halted in memory (never signs), retries the write every 5 s and logs an ERROR once a minute until it lands
  (no exit: a supervisor must not restart it unhalted). At start, with no evidence file, `check_writable` must
  pass or `h2_validator` exits 5. Exit codes 3/4/5 go in `RestartPreventExitStatus` (docs/OPERATOR_FAULTS.md).
  An evidence file present at start still blocks.
- Gov5Legacy commit message has no chain binding (`quorum.rs` ~89-94: `"commit" || view || hash`): a QC from a
  replay chain with the same keys passes the restored-commit load check (matters for rehearsal copies: same keys,
  same fork point). H2-v4 binds `(chain_id, genesis_hash)`. Non-blocking.
- No test runs `h2_validator` itself through the real `store.load` + start ordering (the check before the vote
  floor, journal and repair); `tests/am48_restart_repair.rs` follows the path with the same functions. Non-blocking.
- Sync-placed commits do not advance committed-head.bin (two-writer rule, L2): after a long catch-up and a restart
  before the first live commit, C falls back to the older marker on the same chain until the pull re-places it.
- The leader retry on a waiting reservation (service.rs ~5724) keys only on the rule's verdict and ignores other
  refusal reasons (`may_propose_in`), so it re-runs the preamble each step instead of noting the refusal.
- `fill_committed_head_links` takes a header from `block_headers` first; when that one fails the hash check the
  execution layer is never asked and the backoff repeats.
Order set by the coordinator 2026-12-17.
