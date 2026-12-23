# Local faults that stop a validator

The faults below are this node's own and are not something a peer can cause. A
HotStuff-2 validator (`crates/n42/h2-node`, run as `h2_validator`) reacts to
each without operator input; the operator's part is the restart or the resync
below. Design item 6.5 of `docs/MATURITY_HARDENING_2026_10.md`.

## 1. The vote log cannot be written

Before every vote (R1 vote, R2 commit vote, the leader's self-votes) the
validator writes and fsyncs its vote log under the consensus datadir. A failed
write already aborts that one vote. The engine counts failures **in a row**
(a successful write resets the run); after `N42_VOTE_LOG_FATAL_AFTER`
consecutive failures (default 3) it is fatal:

- the engine stops voting at once and returns `ConsensusError::Fatal { reason: "vote_log" }`;
- the service logs it at `error` with the last I/O error and the operator
  action, sets `n42_h2_fatal{reason="vote_log"} = 1`, and ends its loop with
  `ServiceError::Fatal`;
- `h2_validator` prints `FATAL vote_log: ...` and exits with code **3**.

Why stop: a validator that cannot record what it signed would not know after a
restart, and could sign a conflicting vote in a view it already voted in
(equivocation). Not voting is always safe; voting unrecorded is not.

Operator: do not restart the validator. Copy its log (and the consensus
datadir's state as it is) and report it (R10); the restart is decided with
the report. A unit must not restart it on its own: list exit code 3 in
`RestartPreventExitStatus` (see "Exit codes" below). The vote log replays on
start, so a restart decided later knows every vote it recorded.

## 2. The execution layer refuses a committed block

When the forkchoice that commits a block (a quorum-certified one) is answered
`Invalid`, this node's execution layer will not follow the chain consensus
decided: they have diverged. With `N42_HALT_ON_COMMIT_INVALID` on (the
default) the node:

- logs at `error` the block hash, its number when known, and the execution
  layer's validation error (the first refusal is kept by the driver as
  `CommitRefusal`);
- stops voting, proposing and broadcasting timeouts for the rest of the
  process (`n42_h2_voting_halted{reason="commit_invalid"} = 1`);
- keeps running: it still imports, processes certificates and commits, and
  sends the forkchoices, so its logs and RPC show where it diverged.

On profile 1 the same halt follows when this node's execution layer called a
block the node itself proposed INVALID and a quorum committed that block,
whichever came first, whatever the forkchoice is answered. An INVALID on a block
nobody committed does not halt. If the layer executes the whole block again and
accepts it before the commit, the commit does not halt either: the node goes on,
may propose the block and build on it, and casts no vote on that block until a
restart. While the INVALID stands the node neither votes for nor proposes any
uncommitted descendant of the block either ("not signed: the block descends from
an own block ..."); other branches are not affected, and a lifted INVALID lets
those votes go again. Every change of the answer from INVALID to VALID is one `error` line
("the execution layer's answer for this node's own block changed ...") with the
block, its number, both answers and the reason of the first INVALID;
`lifted=false` in it means the VALID was no new execution, or came after the
halt, and changed nothing.

The commit counts however the node learns of it: a Decide, a pull or a
certificate in a sync answer, a certificate in a block header, or what it reads
at start. With `N42_HALT_ON_COMMIT_INVALID=0` there is no halt, but the node can
stay silent on descendants of the committed, refused block until it learns of
the next commit: its votes and proposals on them wait for an INVALID that no
longer matters.

A halt on an own block stays until a restart, also when a later execution says
VALID. Operator, for this case only:

1. Copy the logs and restart the node **once**. The start executes the block
   again.
2. VALID this time: the node votes and proposes as before. Report the two
   answers all the same; one of them was wrong.
3. INVALID again: it halts again on the same block, before or right after the
   block arrives. Do **not** keep restarting it: report the block, then resync
   as below.

A `Syncing` answer is not a fault: the block's body has not arrived yet and the
commit waits for its import. Transport errors are retried as before.

Operator, for every other commit refusal and for step 3 above: keep the logs
(they name the first refused block) and resync the node
with a fresh execution layer — on the fleet `scripts/fleet7.sh roll <i> --fresh`
(keeps the consensus state, re-initialises the execution layer from the genesis
and pulls the chain by range); on the devnet the `LATE_VALIDATOR=<i>` path of
`scripts/devnet-fleet.sh`, which starts that member with its own fresh execution
layer. If the fresh layer refuses the same block, the block (or this client) is
the problem, not the node's state: report it before restarting the fleet.

## 3. A crash before the execution layer's first persistence (not a fault)

The QMDB forest settles canonical blocks before reth's database commits them
(item 6.3), and reth persists in batches: reth 2.8.1's defaults hold up to 50
canonical blocks in memory (minus a 5-block buffer), which a QMDB chain now
lowers to 8 and 6 unless `--engine.persistence-threshold` /
`--engine.memory-block-buffer-target` are given. Either way a node killed in its
first blocks has an MDBX database still at genesis while `el/qmdb/` already
holds deltas past it. A restart in
that state is normal: the genesis seed writes the forest's checkpoint at
genesis (`forest.bin` in heap mode, `forest.ckpt` in entry-file mode), so the
delta log starts there, the replay stops at genesis, the restored root is
checked against the genesis header, and the blocks past it arrive again through
the engine. Before this, the first checkpoint was written at block 1 and such a
restart failed with `QMDB snapshot is at block 1 ... but the database head is
block 0`; a datadir left in that state by an older binary has to be
re-initialised (`roll <i> --fresh`). The validator's log says how far its
execution layer has persisted: `persisted block advanced` at most every 10 s,
and `persistence lagging: head=.. persisted=.. unpersisted=..` while more than
16 blocks have stood unpersisted for over 10 s.

The same lead applies to every later checkpoint: a fold (the background
compaction that rotates `forest.log` into `forest.log.sealed` and folds it into
a new checkpoint) writes the checkpoint at the forest's head, up to the
persistence lag past MDBX's. Each fold therefore first keeps the checkpoint it
replaces and the segment it folds as a pair under
`el/qmdb/recovery-archive/fold-<block, 20 digits>-<hash>-<pid>-<n>/` (hard
links, so no copy is made): `forest.bin` + `forest.log` in heap mode,
`forest.ckpt` + `forest.log` in entry-file mode. The live-forest rewrite
(`N42_QMDB_CHECKPOINT_SYNC=1`) keeps the same pair under the same name: the
checkpoint it replaces and the log the new checkpoint supersedes. A restart whose MDBX head lies
below the live checkpoint replays the archive up to that head; in entry-file
mode it also cuts `entries.log` back to that head's cursor, drops the live log
and rewrites `forest.ckpt` at the head, logging `restored the QMDB forest from a
fold archive`. An archive is removed at a later fold once MDBX's durable head
(its `Finish` stage checkpoint) is past the fold head's child, so a running
node normally holds the archives of the last few folds only. Without a
readable durable head nothing is removed. Heap-mode restarts below a fold head
also leave `rollback-<block>-<hash>-*` directories (the future log they
discarded); they retire by the same rule, once the durable head is past the
child of the block they rolled back to. A `SnapshotMismatch` at
startup with no fold archive covering the head is a datadir from before this
change or one whose archives were deleted by hand: re-initialise it.

## 4. The checkpoint's last committed QC does not verify (exit 4)

At start `h2_validator` checks the checkpoint's last committed QC
(`consensus-checkpoint.json`, any view) in full: the commit domain of the
chain's signing profile, the BLS aggregate against the genesis validator set,
the quorum and the signer bitmap -- the check every committed-head source
gets. One that fails is corrupt local consensus state: the validator logs one
`error` naming the file, prints `FATAL checkpoint: ...`, writes nothing (no
vote floor, journal, vote log or checkpoint write happens before the check)
and exits with code **4**. A healthy checkpoint always passes: a node sets
that QC only from a commit QC it formed or a Decide it verified under the same
rule. Only the local file can cause this; nothing a peer sends reaches it.

Operator: do not restart. Rebuild this member's consensus state under R5, copy
the log and report.

## 5. A safety halt cannot be persisted

At start, with no `safety-halt.json` in the datadir, `h2_validator` probes that
one could be written there (a file written, synced, renamed, removed, the
directory synced). If it cannot, the validator logs an `error`, prints
`FATAL safety halt: ...` and exits with code **5**. An evidence file already
there still blocks the node (only the operator moves it away, R10).

At runtime, when proof of a conflicting commit halts the node and its evidence
cannot be written (the write, the file sync, the rename or the directory sync
fails), the node does **not** exit: it is halted in memory at once (no vote,
proposal, timeout, import or forkchoice), retries the write every 5 s and
logs an `error` once a minute until the write lands. An exit would let a
supervisor restart it unhalted.

Operator: do not restart. Fix the datadir's disk, copy the log, report (R10).

## 6. The restored lock stays below the bundle anchor (exit 1)

A validator whose consensus datadir holds a bundle's `cp1-anchor-qc.bin` raises
its lock to that `CommitQC` at every start with a journal, once the QC verifies
again. If the QC verifies but the lock is still below it afterwards (the view
entry that carries it could not be journalled), `h2_validator` prints
`cp1 anchor   : REFUSING TO START: the restored lock is at view <L>, below this
datadir's verified anchor CommitQC of view <A>, and adopting it failed` and
exits with code **1**. Started anyway, it could vote for a proposal the anchor
forbids. An anchor file that does not decode or verify never causes this: the
start prints `cp1 anchor   : NOT VERIFIED (<reason>)` (`NOT READ (<error>)` for a
file that cannot be read) and goes on. The lock is then raised from the
`CommitQC` in the consensus store's entry record when that is higher, printed as
`entry lock   : raised at this restart to the journalled entry's CommitQC of view <n>`.
Either `NOT` line is a fault of the datadir: keep the file, report it.

The other lines of a restart with an anchor file:
`cp1 anchor   : lock raised at this restart to the anchor CommitQC of view <A>;`
(no higher lock was durable yet) and `cp1 anchor   : present, not used (the
consensus journal decides the start);` (the lock is at or above the anchor's).

Operator: do not let a supervisor loop on it, and do not delete or move the
anchor file to get past it. Read the warning before the line (`the CP1 anchor
CommitQC could not be adopted as the lock`), which has the write's error. Fix the
consensus datadir's storage (space, permissions, a read-only or failing disk) and
start again: nothing was signed and the next start repeats the step. If the disk
is lost, import the bundle into a new consensus directory; that key has signed
before, so give the vote floor the rebuild procedure (R5) asks for.

## 7. The bundle anchor's view entry cannot be journalled at a first start (exit 1)

At the first start from a bundle the anchor `CommitQC` verified, but writing the
entry of its view + 1 to the vote log failed. `h2_validator` prints
`cp1 anchor   : REFUSING TO START: the anchor CommitQC of view <A> verified, but
its view entry could not be journalled (<error>); the lock stays below it` and
exits with code **1**, for the same reason as section 6. Nothing was signed.

Operator: fix the datadir's storage as in section 6 and start again with the
same command line, `--consensus.vote-floor` included. No new import is needed:
the anchor file is still there and the next start takes it, as a first start or
as section 6's restart.

## 8. The vote floor is refused, or the vote record is lost (exit 1)

**Limit (ruling 52 (h) is not built).** An abstaining member still signs
Timeouts, and a collected floor ends the abstention at once. A lock lost with the
record is not made up for: do not restart a member between its collected floor
(`vote floor set`) and its first commit above that floor.

A start reads `vote-log.bin`, `vote-floor.bin`, `vote-abstain.bin`, the
checkpoint, `committed-head.bin`, the block journal and the execution layer's
head before it writes anything. A start that is refused leaves the consensus
directory as it was, so the next one is refused for the same reason. The table is
in `crates/n42/h2-node/src/start_rules.rs`.

| Line (after `FATAL vote floor: `) | Meaning | Operator |
|---|---|---|
| `vote floor <F> refused: this directory has lost its vote record …` | The vote log is missing, cut to 0 bytes or empty while another file shows an earlier life. No floor is taken here. | (1) Start without the flag: on profile 1 the member abstains until the view reports of 2f+1 other members give its floor. (2) If too few answer: a new data directory with a floor. Highest view in this member's own logs and the current view of every running member, plus 24, rounded up to a tenure start. One member at a time. |
| `vote floor <F> refused: <file or head> names view <V> at least …` | There is no whole record here, or the member abstained, and the disk or the execution layer's head shows a view from F on. V is a least view: the key may have signed later ones. | A floor above every view the key may have signed in, Timeouts included. |
| `vote floor <F> refused: this member's vote record is whole and …` | Nothing is lost; the flag gives a floor below what the record names, mostly one left in a script. | Take the flag out. |
| `… The vote log is an older one: <why>` (in the first line above, or as `vote record  : …` at a start without the flag) | The vote log lacks what is written to it before the checkpoint or the block journal: an older copy was put back. It counts as lost. | As in the first line. |
| `vote floor <F> refused: there is no whole vote record here, and …` | The head names no view, or a journalled block cannot be read. | Start without the flag, or repair what is named. |

`vote record  : LOST: abstaining …` is the start of way (1). Off profile 1 no view
reports are collected and no floor is taken in such a directory: only way (2) is
left there.

What a start cannot tell:

- An older `vote-log.bin` that was copied after the member entered its last view and
  before its vote in it, with another member leading that view. The copy has the
  view, and no other file names this member's vote. Never put back a copy of
  `vote-log.bin`, not even one of a moment ago: rebuild under R5.
- A crash in view 1 before the member's first vote, with the block of view 1 already
  journalled, reads as a loss: view 1 is entered without a write. The member
  abstains and collects a floor; nothing is lost.

`WARNING      : this consensus directory is older than the execution layer's head …`:
the start goes on. If an older copy of the consensus directory was put back, stop
the validator at once and rebuild under R5: its key may have signed in views that
this copy does not know. A pull cut off by a crash can print the same line.

`not journalled: a header's view is not below its child's, or is above the
certified one` (profile 1): a proposer sealed a block with a wrong view. The member
gives no commit vote for that block; nothing is to be done here.

Upgrade and downgrade:

- Take `--consensus.vote-floor` out of every script and unit file before the upgrade.
  Older binaries ignored a floor below the member's own record; now it stops the
  start of a healthy member.
- Collect a floor (way 1) only once EVERY member runs these rules. An older binary
  answers view reports while it abstains or is below its own floor, and one such
  answer beside a faulty one gives a floor that is too low. Until then: way (2).
- `vote-abstain.bin` stays after an abstention has ended and holds the floor a second
  time. Do not remove it.
- `vote-abstain.bin` and the state "lost" in `vote-floor.bin` are new. An older
  binary refuses a "lost" floor file as unreadable (`CorruptVoteFloor`) and does not
  know `vote-abstain.bin`: do not go back to it while a member abstains.
- Do not upgrade a new chain between its first start and its first signature. The
  older binary leaves a vote log of 0 bytes beside `vote-floor.bin`, which now reads
  as lost, and a whole fleet in that state would abstain.
- A new vote log has 20 bytes, not 0: `[ -s vote-log.bin ]` is true from the first
  start on.

## Exit codes

| Code | Meaning | Restart |
|---|---|---|
| 1 | Any other error (configuration, start-up I/O), the two anchor refusals of sections 6 and 7 included | after the cause is fixed |
| 2 | Usage error | after the command line is fixed |
| 3 | Fatal local fault (`ServiceError::Fatal`, e.g. the vote log) | no: copy the log, report (R10) |
| 4 | The checkpoint's last committed QC does not verify | no: rebuild under R5 |
| 5 | A safety halt cannot be persisted in the datadir at start | no: fix the disk, report (R10) |

A systemd unit for `h2_validator` sets `Restart=on-failure` together with
`RestartPreventExitStatus=3 4 5`, so none of these is restarted on its own. Code
1 is not in that list, so the refusals of sections 6 and 7 would be retried for
ever while the disk stays broken: bound the retries (`StartLimitIntervalSec=` and
`StartLimitBurst=`) and alert on the unit entering `failed`.

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `n42_h2_vote_log_failures_total` | counter | Vote-log write/fsync failures since start. |
| `n42_h2_fatal{reason}` | gauge | 1 once a fatal fault stopped the validator (`reason="vote_log"`). |
| `n42_h2_voting_halted{reason}` | gauge | 1 once the node stopped voting and keeps following (`reason="commit_invalid"`). |

They go through the `metrics` facade; a process without an installed recorder
(`h2_validator` today installs none) exports nothing, and the log lines and the
exit code are the signal there.

## Knobs

| Knob | Default | Effect |
|---|---|---|
| `N42_VOTE_LOG_FATAL_AFTER` | 3 | Consecutive vote-log failures that stop the validator; `0` never stops (each failure only aborts its vote). |
| `N42_HALT_ON_COMMIT_INVALID` | on | `0` keeps voting after a commit forkchoice is refused, or an own block called INVALID is committed (benches only); it can still stay silent on descendants of that own block until the next commit. |

Both are read once at service construction.
