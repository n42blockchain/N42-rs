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
execution layer has persisted: `persisted block advanced` at most every 10 s.
Section 9 has the lines written when a save fails or takes long.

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
What the halt itself means and what to do with the member: section 11.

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

## 8. A restored entry certificate is withheld (not a fault)

After a restart a validator may log the warning `withholding the restored entry
certificate: its block is not proven durable and verified here; it is not sent
on and this member sends no view reports until it is released`. It entered its
view by a certificate for a block that it cannot prove to hold (typically a
power cut before the body reached the disk). It votes and times out as usual on
its restored lock. It looks for the block in its execution layer and at its
peers, and logs `the restored entry certificate is no longer withheld; view
reports are sent again` when the block is proven, when its lock reaches the
certificate, or when it enters a later view by a new certificate.

Operator: nothing to do while the chain moves; the next view entry ends it. When
several validators log it and no view is entered, check that they are connected
to each other and bring the absent members back. Do not delete the vote log or
the block journal to get rid of it.

## 9. A save to disk fails or doesn't end

The execution layer (`n42`) saves canonical blocks on one thread, in batches: on
a profile-1 chain every block at once, after a pull up to about 256 blocks in one
save. What a fault of that thread does:

| The save | The execution layer | Lines in its log |
|---|---|---|
| returns an error | stops: the engine ends and the process exits with an error | `Persistence service failed` with the cause, `Channel disconnected` or `Polling persistence failed`, `Fatal error in consensus engine` |
| panics | the same | the panic's text in place of the first line |
| doesn't end | keeps running, without a limit | `a save to disk has not ended: ...` (below) |

While a save doesn't end, the node goes on importing, voting and leading: its votes
rest on the validator's own journal, not on this save. At 100 unsaved blocks on a
profile-1 chain with default flags (some 13 minutes at 8 s a block) the engine takes
no more messages (`newPayload`, `forkchoiceUpdated`) and the validator's calls give
up after 8 s each, so the member no longer votes or leads. The limit is
`--engine.persistence-backpressure-threshold`; without that flag it is twice
`--engine.persistence-threshold` as given or defaulted (50), at least 16, and the
in-memory buffer target (0 on profile 1, 6 on other QMDB chains) comes on top. The
process stays up and its RPC answers with an old head; `finalized` stops earlier, at
the last saved block.

What the logs say, in the order it appears:

- `n42`, `error`, from 30 s on and every 30 s: `a save to disk has not ended:
  blocks <first>..=<last>, running for <n> s, in: <step>`. The step is `blocks and
  state`, `QMDB state`, `written, before the commit`, `commit of the static files`,
  `commit of the RocksDB table <table>` (`commit of a RocksDB batch` where the table
  isn't known), `commit of MDBX` or `commit in unwind order`. If the save ends after all, one `info` line:
  `a long save to disk has ended: blocks <first>..=<last>, committed after <n> s`
  (`NOT committed` for one that failed).
- the validator, `info`: `persisted block advanced`, otherwise at most every 10 s
  while blocks are saved, no longer comes.
- the validator, `warn`, every 10 s: `persistence lagging: head=.. persisted=..
  unpersisted=..`, once at least 16 blocks are unsaved and the persisted block
  hasn't moved for 10 s. At 8 s a block that is some 2 minutes after the save began.
  A catch-up that makes progress doesn't cause it.

The `error` line covers a save from the start of its writes to the end of its
commit. It doesn't cover the wait for the database's write transaction before
them, the flush of the block access list store after it, nor an unwind or the pruner
on the same thread; for those the validator's two
lines are the sign.

Neither line stops the process. A large save on a slow disk can take over 30 s:
as long as the step changes or `persisted block advanced` comes again, wait.

Operator, for an error or a panic: read the cause, fix it (space, permissions, a
failing disk) and start the node again. Blocks that weren't saved arrive again
through the engine. If the same error comes back at the same block, don't keep
restarting: copy the logs and report.

Operator, for a save that doesn't end: note the step and the block range, check the
disk (space, errors in the kernel log), take a stack dump of `n42` if possible, and
copy the logs. Then stop the member and start it by the normal road. Watch that
`persisted block advanced` keeps coming. If a save stands in the same step again,
don't keep restarting: report it.

## 10. The vote floor is refused, or the vote record is lost (exit 1)

**A member whose vote record is lost** signs nothing: no vote, commit vote, proposal,
view report, Timeout or NewView. It follows the chain. A floor collected from the other
members does not end this: the member signs again after the line `a commit above the
collected vote floor is durable: the abstention ends`. Until then it is in its window,
running or restarted; a restart collects a floor anew. Stop a member at once when its
record is found lost, and do not restart one in its window. The window ends
when the member has a commit above the floor AND a lock above it, its block with every
block before it is durable here (persisted by the execution layer, or journalled), all
messages that had arrived by then are handled, and a checkpoint of all that is on the
disk.

With an execution layer that reports no persisted height, "every block before it"
means a block journal down to genesis: a member that came from a snapshot does not
leave the window there, and each restart opens it again. The checkpoint counts only
when its directory could be synced: on a file system that cannot sync a directory no
checkpoint is written, no commit is finalised, and the window does not end. The lowest
commit above the floor whose block is imported is looked at, and the one after it when
the first cannot be proven durable: a member whose imports always end after the next
commit leaves the window too. It keeps the lowest 64 commits above the floor until
their blocks are imported.

**Known price: more than f members in the window stop the chain, also while
they run; the way out is an operator's floor.** A member in the window does not vote, signs
no Timeout and answers no other member's collection. A commit needs n - f votes; a collection needs
2f+1 answers from OTHER members.

| Set | In the window | Also down | The chain | Their collection |
|---|---|---|---|---|
| n = 4 | 1 | 0 | goes on | completes when all three others answer |
| n = 4 | 2 | 0 | **stops until someone acts** | never completes |
| n = 4 | 1 | 1 | stops | completes once the member that is down is back and answers |
| n = 7 | 1 | 0 or 1 | goes on | completes with five of the others |
| n = 7 | 2 | 0 | goes on with all five others | completes when all five others answer |
| n = 7 | 3 | 0 | **stops until someone acts** | never completes |
| n = 7 | 2 | 1 | stops | completes once the member that is down is back and answers |
| n = 7 | 1 | 2 | stops | completes once one of the two that are down is back and answers |

At n = 4 two members in the window are enough to stop the chain, at n = 7 three.
A timeout certificate needs 2f+1 members too. No waiting ends the two rows in bold: those members
abstain until an operator acts, and a directory with a lost record takes no operator's
floor. So never restart a second member (n = 7: a third) before the first one's window
has ended. What the operator does:

- Do not start the old directory again, and put back no copy of its vote records.
- One member at a time, and only on the coordinator's written word: a
  new data directory WITH `--consensus.vote-floor` above everything its key has
  ever signed, Timeouts included. A new directory alone does not help: it has no record
  either, and abstains.
- The floor alone is not enough. The new directory also needs a bundle whose anchor
  `CommitQC` is at or above the last block this key may have commit-voted, and the
  member is not restarted before its first own commit vote in it.

A start reads `vote-log.bin`, `vote-floor.bin`, `vote-abstain.bin`, the
checkpoint, `committed-head.bin`, the block journal and the execution layer's
head before it writes anything. A start that is refused leaves the consensus
directory as it was, so the next one is refused for the same reason. The table is
in `crates/n42/h2-node/src/start_rules.rs`.

| Line (after `FATAL vote floor: `) | Meaning | Operator |
|---|---|---|
| `vote floor <F> refused: this directory has lost its vote record …` | The vote log is missing, cut to 0 bytes or empty while another file shows an earlier life. No floor is taken here. | (1) Start without the flag: on profile 1 the member abstains until the view reports of 2f+1 other members give its floor. (2) If too few answer: a new data directory with a floor AND a bundle, on the coordinator's written word, as under "Known price" above. The floor: highest view in this member's own logs and the current view of every running member, plus 24, rounded up to a tenure start. One member at a time. |
| `vote floor <F> refused: <file or head> names view <V> at least …` | There is no whole record here, or the member abstained, and the disk or the execution layer's head shows a view from F on. V is a least view: the key may have signed later ones. | A floor above every view the key may have signed in, Timeouts included. |
| `vote floor <F> refused: this member's vote record is whole and …` | Nothing is lost; the flag gives a floor below what the record names, mostly one left in a script. | Take the flag out. |
| `… The vote log is an older one: <why>` (in the first line above, or as `vote record  : …` at a start without the flag) | The vote log lacks what is written to it before the checkpoint or the block journal: an older copy was put back. It counts as lost. | As in the first line. |
| `vote floor <F> refused: there is no whole vote record here, and …` | The head names no view, or a journalled block cannot be read. | Start without the flag, or repair what is named. |

`vote record  : LOST: abstaining …` is the start of way (1). Off profile 1 no view
reports are collected and no floor is taken in such a directory: only way (2) is
left there.

`a message was lost unchecked: the vote floor is collected anew` (while the member
abstains): the abstention goes on until a commit above the new floor. Nothing is to
be done; report it with the line before it if it comes again and again.

A validator takes its consensus directory for itself: it locks the directory and
`consensus.lock` in it for as long as it runs, and a kill ends that too. A second one on the
same directory exits with 1 and the line `… is in use (last holder: process <pid>)…`, and
changes nothing. The number is the one that the lock file names: that process may have ended,
and in a container it is the container's own count. `lsof` or `fuser` on the directory shows
who holds it now. `n42-init-snapshot init --bundle` takes the same locks. The file is no part
of the journal; leave it where it is. Not refused are:

- a directory on a network file system or in a shared folder, whose locks may hold on one
  host only or not at all (one without locks refuses every start): use a local disk;
- a copy of the directory: it is another directory with the same key's records;
- a new directory at the old path after the first one was moved away while in use;
- an older version, which takes no lock, beside a new one, whichever starts first.

So check the running processes and the open files of the directory before every start.
Whoever may open the directory can lock it and so keep the validator from starting: on a host
with other users make it 0700.

What a start cannot tell:

- Every older `vote-log.bin`. Never put back a copy of it, not even one of a moment
  ago: rebuild under R5.
- A crash in view 1 before the member's first vote, with the block of view 1 already
  journalled, reads as a loss: view 1 is entered without a write. The member
  abstains and collects a floor; nothing is lost.
- A new member stopped during its first catch-up, before its first Timeout or the end
  of the pull. The pulled blocks are the execution layer's head, from its floor on,
  and the vote log is still empty, which reads as a loss although the key signed
  nothing. On profile 1 start it again without the flag: it collects a floor (at n = 4
  all three others must answer). Off profile 1 it abstains for good. If the key has
  never signed on this chain, and only then, it may start over as a new member with new
  data directories for both layers and the same floor, on the coordinator's word. Better:
  do not stop a new member before its first `Timeout` or vote.

`WARNING      : this consensus directory is older than the execution layer's head …`:
the start goes on. If an older copy of the consensus directory was put back, stop
the validator at once and rebuild under R5: its key may have signed in views that
this copy does not know. A pull cut off by a crash can print the same line.

`not journalled: a header's view is not below its child's, or is above the
certified one` (profile 1): a proposer sealed a block with a wrong view. The member
gives no commit vote for that block; nothing is to be done here.

`votes and proposals wait on the committed head …` (an error, once a minute): the
member does not know its last committed block, or cannot place its lock or a commit
against it. The line names what it waits on. It asks its peers and its execution layer
by itself, and any commit that agrees with its lock ends the wait. Operator: keep the
directory as it is; report it when the line stays while other members commit.

The genesis block is a member's committed head only when its vote record was never lost:
at a first start with `--consensus.vote-floor 0`, or at a restart with its own whole
record. A member that lost the record, abstained, or has a floor above 0, and whose files
and execution layer name no commit, waits for one: it asks its peers every ten seconds,
signs Timeouts, and votes above its floor once a peer's commit is there. Report it when
the line stays. Start a new chain with floor 0 on every member, and with no higher one.

Upgrade and downgrade:

- The upgrade text of a release says from which versions, and in which state, a
  consensus directory may be taken over. Do not start another version on a directory
  that this one has used, not even for a moment, unless that text allows it. A floor
  file in a state that a version does not know is refused (`CorruptVoteFloor`): do not
  delete it.
- Take `--consensus.vote-floor` out of every script and unit file before the upgrade:
  a floor below the member's own record stops the start.
- Way (1) is for a set in which every member runs the same release. Otherwise: way (2).
- `vote-abstain.bin` stays after an abstention has ended and holds the floor a second
  time. A member that never abstained gets it too, at its first start with a floor: the
  file is no sign of a loss. Do not remove it.
- Do not upgrade a new chain between its first start and its first signature.
- A new vote log has 20 bytes, not 0: `[ -s vote-log.bin ]` is true from the first
  start on.

## 11. The member is halted by a found fork

`SAFETY HALT: verified commit certificates contradict this node's committed chain …`
(an `error`, once a minute), with `safety-halt.json` and `fork-evidence.json` in the
consensus directory: the member holds two verified certificates for blocks on two chains.
It gives no vote, commit vote, Timeout, proposal or view report, imports and commits
nothing, and goes on serving what it committed. A restart changes nothing of this.

Operator:

1. Stop the member (first see below when a write failed), and every other member you run
   on this chain. Start none again.
2. Move, change and delete nothing: the consensus directory and the execution layer's
   directory stay as they are, and no copy is put back.
3. Copy the logs and `safety-halt.json` and `fork-evidence.json`.
4. Report (R10) the line with both blocks, both heights and both views.
5. Start this key nowhere else: on no other directory and on no other machine.

Nothing else is to be done until the answer to the report is there.

Both files hold the same two certificates; `fork-evidence.json` names the chain and the
validator as well. A start that finds one of them is halted before its first signature and
writes the other.

`what this node had moved for the commit it carried out …` names a commit, the marker,
the head and the height at the halt: send the line with the report.

`the last pull gave the execution layer the blocks of these heights before the halt …`
names the lowest and the highest of them: send it too.

`a verified commit was waiting for its headers at the halt`: send it too.

`SAFETY HALT: a safety-halt evidence file is present but cannot be read …`: the halt all
the same. The line names the file. The same five steps.

`whether this node is halted cannot be read …` (exit 5): the read of one of the files
failed (the disk, the permissions). The member does not start, signs nothing and writes
neither file. Move nothing; repair the disk or the permissions and start it again on the
same directory. Until it has started, treat it as halted.

`SAFETY HALT: the fork evidence in this directory is of another chain or validator …`: a
halt too. Leave the directory as it is and report how the file came there.

`could not write the fork evidence …`: the member is halted and tries the write again.
Do not restart it; copy the log and report (R10). Stop it only after the line
`the fork evidence is written`, or when the answer to the report says so.

`a verified commit is not shown on the chain this node votes for …` (an `error`): no halt.
The member has the certificate of a commit and asks its peers for headers; the line names
the commit. It goes on by itself when they are there. When the line is still repeated after
a minute, stop the member, leave its directories as they are and report.

`first-commit.bin` lies beside the marker while the member still compares the first
commit after a start with its lock: it checks that the execution layer's chain holds both
blocks, and the headers between them decide. The member votes meanwhile, goes on with the
comparison after a restart, and removes the file itself once the headers have decided.
Copy it with the directory and never delete it by hand. `the record of the first commit is
unreadable …` (an error at the start): report it and keep the file. Before the member
writes a new one it moves the unreadable one to `first-commit.bin.damaged`.

## Exit codes

| Code | Meaning | Restart |
|---|---|---|
| 1 | Any other error (configuration, start-up I/O), the two anchor refusals of sections 6 and 7 included | after the cause is fixed |
| 2 | Usage error | after the command line is fixed |
| 3 | Fatal local fault (`ServiceError::Fatal`, e.g. the vote log) | no: copy the log, report (R10) |
| 4 | The checkpoint's last committed QC does not verify | no: rebuild under R5 |
| 5 | A safety halt cannot be persisted in the datadir at start, or its files cannot be read | no: fix the disk, report (R10) |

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
