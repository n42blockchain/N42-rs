# Profile 1: a commit vote means a durable block (AM35)

Plan item E4 (`docs/PLAN_P1_REMAINING_2026_11.md`), standard amendment AM35
(`docs/MIXED_PRODUCTION_STANDARD.md`). Branch `fix/p1-durable-commit-vote`.

## The finding

An all-Rust profile-1 set (4 validators, 4 execution layers, main `d8a5e54d2`) killed with SIGKILL all
at once halted for good. The execution layer kept up to 8 canonical blocks in memory
(`QMDB_PERSISTENCE_THRESHOLD = 8`): the set had committed 35, every layer had persisted 28, blocks 29..35
existed nowhere, and every member's highest QC named block 35 ("the block our highest QC certifies is not
imported; asking for it", for ever). With `--engine.persistence-threshold 0
--engine.memory-block-buffer-target 0` the same kill recovered, but reth saves asynchronously after the
forkchoice update, so the window does not close: the threshold alone is not the fix.

## The rule

A member sends its commit (R2) vote for block B only once (a) its lock, B's PrepareQC, and (b) B's block
data, and every ancestor's, are durable. Then a commit QC, or a lock held by f+1 members, always names a
block those members can serve after any of them restart together. The leader's own commit vote waits the
same way. No profile-1 mode may defer or skip the durable write.

## Why a journal and not the execution layer's write

The vote is for a block that is not canonical yet. This client's execution layer persists only canonical
blocks, and a block becomes canonical when consensus commits it (`ExecutionDriver::commit`, the forkchoice
`head`), which is after its commit QC -- under deferred execution and without it. Waiting for the execution
layer's persisted height would deadlock: the commit QC needs the vote, the vote needs the persist, the
persist needs the forkchoice, the forkchoice needs the commit QC.

Two ways out were weighed:

1. **Forkchoice the block before its commit** (head only, at import), so reth persists it, and gate the
   vote on a "persisted by hash" reading from the layer. Costs a forkchoice and a full execution-layer
   save (MDBX, static files, QMDB) on the commit-vote path of every block (n42-26 measured 15-20 ms empty,
   0.1-0.5 s full for that route), makes the execution layer's head run ahead of consensus, and turns
   every block that is voted but not committed (a timeout, a re-proposal) into a disk reorg through
   `remove_blocks_above` and a QMDB rewind. It also has to be ordered against the asynchronous commit
   forkchoices, or a late commit for the parent arrives after the child's forkchoice.
2. **A node-local block journal** (chosen). The validator already holds B's wire body (gov5's RLP, what
   peers are served) when it votes. It appends that body to `<datadir>/block-journal/<number>-<hash>.blk`
   (written to a temporary name, fsync, rename, directory fsync), then the vote log writes and syncs the
   lock as it already did before every signature, then the vote goes out. Nothing in the execution layer
   changes, nothing is made canonical early, and the cost is one small file write per block.

The journal is not a second chain database: it holds only blocks above the execution layer's persisted
height (pruned on every commit at `n42Engine_persistedBlock`), normally one or two files.

## How it works

- **Engine** (`n42-h2-consensus`). `VoteRules::commit_vote_needs_durable_block()` (profile 1). A
  follower's commit vote, already held until the own import (A13), is also held until
  `ConsensusEvent::BlockDurable(B)`; the leader's own commit vote, cast when it forms the PrepareQC, is
  held the same way (`held_leader_commit`). The leader's vote also waits for its own execution layer's
  VALID on the block (`ConsensusEvent::OwnBlockVerdict`, `protocol/own_verdict.rs`): the proposal and the
  Round-1 vote go out before that answer, the commit vote does not. The two may come in either order. An
  INVALID drops the vote, and this node casts no later vote on the block and proposes nothing on it until
  it restarts; if the lock is on that block it stays there and the leader times its view out without a
  proposal. An error, a timeout or SYNCING is no verdict. A commit by the others is applied as usual. When it holds a vote for this reason the engine emits
  `EngineOutput::DurabilityWanted(B)`.
- **The lock on disk** (n42-26's pitfall (a)). The lock reaches disk in two places: the vote log record
  written before every signature (`record_vote` / `record_commit_vote(view, lock)`) and the checkpoint
  written at each commit (`checkpoint_from`). gov5's V6 lock rule raises the in-memory lock as soon as a
  valid PrepareQC arrives, before this node has made the block durable, and a later R1 vote (next view)
  would then have written that lock. Both writers now take `ConsensusEngine::persistable_lock()`: the lock
  when its block is durable here (or the lock is genesis), else the higher of the highest lock that was
  (`durable_lock`, seeded from the restored lock at start-up) and the committed QC -- never below the
  committed QC (AM35 item 6). A timeout certificate's high QC raises only the in-memory lock and so
  reaches disk the same way. So a restart never holds a lock on a block
  it cannot serve. Writing the lower lock is safe because only a commit vote has to survive a restart with
  its lock, and this node commit-votes only on a durable block -- whose lock is then the persistable one.
  Off profile 1 `persistable_lock()` is the lock. Tests:
  `profile1_the_vote_log_never_carries_a_lock_on_a_block_not_durable_here`, and the persistable-lock
  assertions in `profile1_commit_vote_waits_for_the_durable_block`.
- **Service** (`n42-h2-node`, `H2Service::make_durable`). On `DurabilityWanted(B)` it walks from B down
  the parent links it holds: a block already journalled, the genesis block, or one at or below the
  execution layer's persisted height ends the walk; every other block on the way is journalled, ancestors
  first, from the body store (or, for an own block taken elided, from the layer). Then it reports
  `BlockDurable(B)`. The journal's directory is synced into the datadir at every open. A
  body or header not here yet leaves B pending, tried again on the next drain; a failed write keeps the vote held (and says so at error level). A node without a datadir keeps no vote
  log either and answers at once.
- **Restart** (`H2Service::restore_block_journal`, run by `h2_validator` before its loop). Replay is
  keyed by hash (n42-26's pitfall (b)): every journalled block the execution layer does not hold *by hash*
  is executed again, lowest first. One above the layer's head is imported as a pulled block (newPayload,
  then a head-only forkchoice: neither safe nor finalized); one at or below the head -- a block that lost
  its height to the committed chain, or one the layer dropped -- is executed back in with newPayload
  only, no forkchoice, which would move the head back. Either way its body, header and parent are
  remembered so it is served and built on. This happens before the node serves, votes or builds. Test:
  `a_restart_replays_a_journalled_block_by_hash_when_the_layer_has_another_at_its_height`.
- **The entry certificate's QC at a restart** (ruling 49). The vote log also holds the certificate the current
  view was entered by, and its QC can be above the lock on disk, precisely because its block was never durable
  here. The restart raises the lock to it only when the block and every ancestor are proven durable and
  verified on this node: journalled and, after the replay, executed with the verdict that releases Round 1
  (`imported_event`), down to a block of the execution layer's canonical chain at or below its persisted
  block, by hash, or genesis. Otherwise the restored lock stands and the QC is logged
  (`crates/n42/h2-node/src/service_entry_lock.rs`). Without the condition a power cut after a `PrepareQC` and
  before the body reached any disk could leave more than f members locked on a block nobody has. This is for a
  `PrepareQC`. A `CommitQC` raises the lock at every restart whether or not its block is held here: the verified
  CP1 anchor (`cp1_anchor::lock_from_anchor`), and an entry QC that verifies in the commit domain, whatever domain
  the record names (`cp1_anchor::lock_from_entry_commit`; it holds the anchor's lock when the anchor file is gone
  or damaged). A quorum made that block durable before it signed, so its body exists, and the lock goes out as the
  HighQC like any other. The block of a restored lock that is not here is asked for by hash as soon as a peer is
  connected, then after pauses from 750 ms doubling to 30 s, until it is imported, the lock is on another block, a
  commit at or above its height is known, the execution layer calls it INVALID, or the node halts
  (`service_lock_fetch.rs`). Before, only a leader asked for it, and not again for five minutes
  (`BODY_BOOKKEEPING_TTL`), also when no peer had been connected.
- **When that raised lock is lost again.** It reaches the lock on disk only once its block is durable here; until
  then every restart takes it from the anchor file or the entry record. The record keeps one certificate, the one
  that enters the highest view, so without a usable anchor file any later entry takes the `CommitQC` away: a
  `PrepareQC` of a later view (the ordinary case, no fault needed), a TC with a lower HighQC, or a JC, which has no
  QC. This is harmless for safety. A member writes its lock before it signs a commit vote and signs only for a
  durable block, so a lock that can be lost is one this member never commit-voted for, and the at least f+1 honest
  members behind the `CommitQC` have theirs on disk and refuse a lower justify. After a bundle start the
  voters may be earlier lives of the same keys, without that lock on disk; there the second guard is
  `committed-head.bin`, which `n42-init-snapshot` writes from the bundle's `CommitQC` and profile 1 reads at every
  start: nothing that conflicts with it is endorsed. So neither the anchor file nor `committed-head.bin` is
  redundant because of the entry record; do not remove them.
- **What the entry rule does not cover.**
  Test on a whole set: `tests/lost_body_restart.rs`.
  With `N42_SETTLEMENT_TAGS=legacy` `h2_validator` does not report the layer's persisted block to this check, so a
  `PrepareQC` raises the lock only when the journal reaches down to genesis: safe (the restored lock stands), but
  the lock is then practically never raised from a `PrepareQC` entry.
- **A certificate that did not raise the lock is not sent on** (ruling 52, `ConsensusEngine::withheld_entry`).
  While the QC of a restored certificate, or the HighQC of a restored TC, is not proven, neither it nor the QC
  inside it leaves the node, from process start on (so the replay is covered): the `view_cert/1` reply offers the
  next best certificate, no signed view report is sent, and a Timeout, a `NewView` and a proposal carry the lock.
  A TC is held back whole and never altered. The member still enters the view with it.
  A restored TC whose HighQC is not above the restored lock is still sent on: it brings nobody a lock that this
  node's own Timeouts do not already carry or exceed. Exempt is a QC that
  verifies in the commit domain: it is the lock (above). The withholding ends when a peer's message makes that very
  QC the lock, when the next view entry replaces the certificate, or when the block is found here after all; a
  higher lock on another block does not end it. Once ended it stays ended for this certificate. For the last one
  the service (`recheck_withheld_entry`, on its drains) looks for the block in its own execution layer (not one that
  came with a snapshot) and then asks its peers for it by hash, after pauses that double from 750 ms to 30 s and
  start again with a newly connected peer. It journals the block once it is imported, repeats the proof above at
  most twice a second and raises the lock. The certificate's QC has to verify for that: a restored certificate that does
  not verify is dropped at the start, neither withheld nor sent. The work stops while the node is halted. Nobody is asked any more once the block's import was refused
  (until it is imported after all) or a commit at or above its height is known.
- **Members behind one that has no certificate to show** (ruling 52 (e), `protocol/views_behind.rs`). With f
  members away the rest need every Timeout. A member that does not abstain answers a valid Timeout for a view `w`
  it has left with its own Timeout for `w` when it can show no QC or TC that leads past `w`: it withholds one, or
  it joined f + 1 Timeouts (a join certificate is not sent as a `view_cert/1`), or it holds a TC whose own step ends
  at or below `w` with a HighQC of exactly `w`, which only raises a lock in place (`VIEW_CERT_V1.md` R2). `w` is above its lock (and so
  above its last commit vote) and its vote floor, at most 50 views back, and covered by both vote watermarks. The
  HighQC is the durable lock; the same message goes out again when asked again, at most once per base timeout. At
  most four views an interval (one base timeout), so the own view always has room in a receiver's budget: the own
  view's Timeout goes first and is not counted, then the views not answered yet, the highest first; the others wait
  for a later interval. It
  goes to every connected peer over `consensus_msg` as well as over gossip, so one asking member is enough for all
  of `w`, and a client that drops far lower views from gossip still gets it. A receiver counts
  it beside a Timeout for a higher view from the same sender. A member with a certificate to show answers as before
  and signs nothing for it.
- **Pruning** (on every `BlockCommitted(C)`), also by hash: the walk from C by parent hash names the
  committed chain; its journalled blocks at or below the layer's persisted height go (the layer holds
  them), and so do journalled blocks at or below C's height that are not on it (siblings no certificate
  can commit any more). A journalled block above C stays.
- **Execution layer** (`bin/n42`, vendored `reth-node-builder`). On a profile-1 genesis the engine tree
  runs at persistence threshold 0 and buffer target 0 (`profile1_tree_config`), so committed blocks reach
  disk as soon as they are canonical and the journal stays short. The start-up check
  (`n42_qmdb_reth::profile1`) refuses, on a profile-1 chain, `--engine.persistence-threshold` or
  `--engine.memory-block-buffer-target` above 0, `RETH_ENGINE_PERSISTENCE_THRESHOLD` above 0, a
  `--db.sync-mode` / `RETH_DB_SYNC_MODE` other than `durable`, and `N42_ROCKSDB_NOSYNC`. Refused rather
  than silently overridden: an operator who set them meant something, and AM35 item 5 says no profile-1
  mode may defer the write. The tree config applies 0 anyway, whatever reached it.

The make-durable walk stops at an ancestor at or below the persisted height. That one check reads a
height: the walk itself goes by parent hash, and the layer makes canonical only what consensus committed
(or a verified catch-up pulled), so the persisted block at that height is on the chain the walk follows
whenever the walked block can still be committed.

Also by hash (AM35 item 6): the make-durable walk ends at a persisted ancestor only when the layer's
canonical block at that number *is* that ancestor (`block_by_number(n).hash == ancestor`), and reads
a header it lacks from the layer. At restart every replayed journal block is reported imported and
durable to the engine, and the restored lock's and commit's blocks are reported imported when the layer
holds them by hash -- so no vote gate waits forever on a block the node already holds (gov5's "halt one
block higher"). The leader's parent is the highest QC's block by hash (`proposal_parent`), its header
read by hash; the one height comparison there (`stale_build_parent`) only refuses a parent below the
committed height.

Trigger line for the cross-client timed-kill gate (T2): on profile 1, after the block is durable and
the lock is written, right before the commit vote is signed, target `n42::am35` logs
`commit vote released after durable lock view=<v> block_hash=<hash>` (the same text n42-26 logs).

## Cost

One journal append (two fsyncs) on the commit-vote path per block; measured figures are in the gate
record below. Off profile 1 nothing changes: the engine never asks, the journal is not opened, and the
tree defaults are the QMDB ones (8 / 6).

## Gate

See the gate record appended below (whole-set SIGKILL, kills timed right after a commit and right after
a PrepareQC, at least five each, and one at old main with the same timing).

## Gate record (2026-11-27, all-Rust 4+4 set, genesis_8s, ports 33600/24600)

Whole-set SIGKILL with the two-part tool (`audit-notes/devnet/am35-trigger-watch.sh` and
`am35-killer-n42rs.sh`, wrapped by `am35-kill.sh`). Trigger-to-kill latency was 2-10 ms.

- Branch binaries, 15 kills on one chain, 15 RECOVERED (+3 blocks within 40 s, all four heads equal):
  5 right after a `COMMIT` line, 5 on the first PrepareQC line (`QC formed` / `received valid
  PrepareQC`), and 5 on the first `commit vote released after durable lock` line.
- Old main (d8a5e54d2): 1 commit-timed kill and 1 PrepareQC-timed kill. Both HALTED: the execution
  layers came back at height 6 with the chain at 13, and nothing moved in 120 s.
- Steady at 150 tx/s (gov5 `load_core.py`, ~1,200 tx/block, 33 loaded blocks): block interval
  8.000 s (p99 8.009). Journal append p50 2.1 ms, p99 10.4 ms. Commit-vote latency at the leader
  (PrepareQC formed to each commit vote received) p50 5.0 ms, p99 13.1 ms. Commit QC p50 5.2 ms,
  p99 13.2 ms. Followers' PrepareQC to Decide p50 2.2 ms. Old main idle, from earlier logs: commit
  QC p50 2.5 ms, p99 3.0 ms. Old main at 150 tx/s was not run.
