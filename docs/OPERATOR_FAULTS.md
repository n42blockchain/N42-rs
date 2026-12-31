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
- stops voting, proposing and broadcasting timeouts for good
  (`n42_h2_voting_halted{reason="commit_invalid"} = 1`), and gives no view report;
- writes the block, its height and what the execution layer said into
  `refused-commit.json` and `execution-halt.json` in the consensus directory, tried again
  every 5 s when the disk refuses it, and says `EXECUTION HALT: …` once a minute;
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

The halt stays, also when a later execution says VALID, and a restart does not clear it:
a start that finds either file, or a begun write of one, is halted before its first
signature, also with `N42_HALT_ON_COMMIT_INVALID=0`. It prints `ERROR        : <dir> holds
the record of a committed block that this member's execution layer refused …`, follows the
chain and serves its peers. No vote floor is written, and one in the command does nothing. A
start with a handover file or with `--consensus.first-start-head` is refused, and so is an
export from the directory unless the block is named (below).

While it is halted the node goes on looking at messages signed with its own key. One above
everything it had on record at the halt goes to `own-key.json`, and a further one raises the
view there. When the halt is over, the member waits for a commit above that view
(section 10). Two signatures of one view are the halt of that section, beside this one, and
moving `execution-halt.json` does not end it.

`execution-halt.json` is moved only on the coordinator's written word, after the cause is
found; `refused-commit.json` stays where it is. The next start then asks the execution layer
for that block. If its chain holds the block and `refused-commit.json` notes an execution of
it since the halt (`executed_at_ms`), the start prints `execution    : the halt is over …`, keeps the record as `refused-commit.json.settled-<n>` and goes on by the member's
own vote record. If not, it writes `execution-halt.json` again and is halted (`EXECUTION
HALT: execution-halt.json was moved and is written again`, with the reason). A layer that was
filled from a snapshot above the block never executes it and ends nothing in this directory.
Without an answer of the execution layer there is no start.

The halted validator makes that note itself, so leave it running: once a second it asks its
execution layer for its last own execution of the block, and says `this execution layer has
executed the block that it had refused` when there is one. The note counts over later
restarts. A refusal of the same block after it takes it back, and a refusal of another
committed block after it halts on that one. The layer knows its executions only while its
process runs: one that came while the validator was down, or in the second before the layer
stopped, is not noted.

The other way is a new directory (section 10): on the coordinator's written word the member is
exported with `h2_handover export … --execution-halt <block hash>`. The hash has to be the one
on record. The new directory goes on in the halt (`handover-halt.json`).

A `Syncing` answer is not a fault: the block's body has not arrived yet and the
commit waits for its import. Transport errors are retried as before.

Operator, validator of a profile 1 chain: keep the logs (they name the first
refused block) and both data directories as they are, and report the block. Do
not restart the validator for it, do not rebuild its execution layer and do not
resync it: what is done with it is said by the coordinator.

Operator, every other node: keep the logs and resync the node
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
directory synced). This is its first step in the directory, before the network key and
the start rules. If it cannot, the validator logs an `error`, prints
`FATAL safety halt: ...` and exits with code **5**, and the directory is as it was, but
for the process named in `consensus.lock`. A `safety-halt.json.probe` or
`.probe.tmp` that a kill left there means nothing; the next start removes it. A validator with an evidence
file already there, or the begun write of one, starts **halted**: it prints `ERROR        :
<dir> holds the record of a safety halt`, signs nothing, serves its peers and can be asked. No
vote floor is written, and one in the command does nothing (a warning): remove it. A start
with a handover file or with `--consensus.first-start-head` is refused instead, exit code 1,
and so is an export from the directory. Keep the directory and report it (R10).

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

**A vote floor is collected from the view reports of the others only at a start with
`--consensus.floor-from-reports`.** It is off by default, nothing on the disk keeps it, and
each start needs it anew. It is for test fleets: a launcher or a unit file of a live chain
never has it, and the check before a restart looks that it is not there. Where this section
says that a member collects a floor, it means a start with it. **Without it:**

- A member whose vote record is lost signs nothing, follows the chain and answers no
  request for a view report. It says once a minute `this member signs nothing and collects no vote floor: …`.
  This directory does not come back. The way out: a new import into a new directory with
  `--consensus.vote-floor`, on the coordinator's written word; the floor by "Working out the
  floor" below.
- A member that had collected a floor, and is started again without the flag before a commit
  ended its wait, waits for an operator's floor too. That one is not below the collected one,
  and above every view in which its key was heard; a commit above the collected one ends nothing.
- A message that names this member's own key, lost unchecked under a floor that was given:
  nothing lifts the wait in this directory. The way out is the same, with a floor above every view that the old directory
  names. Read the old directory, and never start or copy it. If it cannot be read: stop and
  report.

That a `vote-log.bin` exists says nothing: look at its size and content. One of 0 bytes is a
lost record; one of zero bytes or one that does not check is refused (`failed its checksum`),
with the same way out.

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

**Known price: more than f members in the window stop the chain, also while they run, and
no floor brings it back.** A member in the window does not vote, signs no Timeout and
answers no other member's collection. A commit needs n - f votes; a collection needs 2f+1
answers from OTHER members.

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
A timeout certificate needs 2f+1 members too. No waiting ends the two rows in bold. So
never restart a second member (n = 7: a third) before the first one's window has ended.

**Up to f such members**, while the others commit. Do not start the old directory again,
and put back no copy of its vote records. If the collection does not complete: a new data
directory from a bundle WITH `--consensus.vote-floor`; one member at a time, on the
coordinator's written word. The member signs again after a commit above that floor.

**Working out the floor** for a key whose record is lost, in this order:

1. Stop the old process for good, and see that no copy of it runs, on any host. Only then
   read the numbers. The same goes for a start without a floor, which collects one from the
   other members: the program sees neither a process on another host nor a copied directory.
2. Read at least 2f+1 OTHER members (n = 4: three, n = 7: five); of each the higher one of
   its present view and the view its highest certificate enters. N = the HIGHEST SINGLE value
   among ALL that were read (never the view that five have reached). Not the committed view,
   and not only of those that happen to answer: with fewer than 2f+1 others there is no
   floor: wait, or ask.
3. The floor is at or above ALL of these:
   - the view after a timeout of N;
   - N + 8 (one tenure);
   - one above every view found for this key in any record, log or message;
   - every floor ever given to this key;
   - a view that the member entered without a certificate, if there is one.

Higher is never wrong and costs only waiting, but no floor and no wait makes a second
process with this key safe. **Never take the present views of the others
alone.** Example with a tenure of 8: five others show 10, 10, 10, 10 and 20, so N = 20. The
view after a timeout of 20 is 24 and one tenure above 20 is 28: the floor is 28 or higher.
18, worked out from the 10 that four of them show, is WRONG. So is 11 where all show 10:
there it is 18 or higher.

**A set below four members, n = 1 too**, is refused by profile 1. Off profile 1 the program
cannot see that a NEW directory belongs to a key that has signed before: a floor above 0 is
taken there and the member signs at once, so nothing but this procedure keeps the key from
signing a view twice. A single member has no others to read N from: there is no floor for it,
ask. The rules of profile 1 refuse the start of such a member where its record is lost, where it is given a
floor above 0 beside no record, and where it has moved without a signature and without the mark of a start. A true first start needs `--consensus.vote-floor 0`; without a floor the member abstains
for good.

**More than f such members at once: STOP and ask.** A floor does not bring them back, and
neither does the head of a replay: a member under a floor waits for a commit above it, and
too few are left to make one. A member that is given a new directory all the same also
answers no reports any more. There are two ways out, both on the coordinator's written
word (on chain 94 the owner's as well):

1. Every member starts new, from NEW data directories, by the procedure for a first start of
   all members below: one replay output, whose head is not below the highest block that any
   member's old directory shows as committed; every F above every view that any of these
   keys may have signed in; and `--consensus.first-start-head`. If the output ends lower:
   stop and ask.
2. Where the chain's state may be given up (test chains): a new genesis with another genesis
   hash and new directories. Never the old genesis with empty directories, whatever F is.

The old directories are kept and never started again.

A start reads `vote-log.bin`, `vote-floor.bin`, `vote-abstain.bin`, the
checkpoint, `committed-head.bin`, the block journal and the execution layer's
head before it writes anything. A start that is refused leaves the consensus
directory as it was, so the next one is refused for the same reason. The table is
in `crates/n42/h2-node/src/start_rules.rs`.

| Line (after `FATAL vote floor: `) | Meaning | Operator |
|---|---|---|
| `vote floor <F> refused: this directory has lost its vote record …` | The vote log is missing, cut to 0 bytes or empty while another file shows an earlier life. No floor is taken here. | (1) In a test fleet: start without the floor and with `--consensus.floor-from-reports`; the member abstains until the view reports of 2f+1 other members give its floor. (2) Else, or if too few answer: a new data directory with a floor AND a bundle, on the coordinator's written word, as for up to f members above; with more than f, stop and ask. The floor: "Working out the floor" above. One member at a time. |
| `vote floor <F> refused: <file or head> names view <V> at least …` | There is no whole record here, or the member abstained, and the disk or the execution layer's head shows a view from F on. V is a least view: the key may have signed later ones. | Work the floor out again: "Working out the floor" above. |
| `vote floor <F> refused: this member's vote record is whole and …` | Nothing is lost; the flag gives a floor below what the record names, mostly one left in a script. | Take the flag out. |
| `… The vote log is an older one: <why>` (in the first line above, or as `vote record  : …` at a start without the flag) | The vote log lacks what is written to it before the checkpoint or the block journal: an older copy was put back. It counts as lost. | As in the first line. |
| `this member is the only validator of the chain, and <why> …` | Nobody else can make the commit that a wait would end with, and blocks this member committed may be with followers. | The way out is a new genesis with new directories. Keep the old directory. |
| `vote floor <F> refused: there is no whole vote record here, and …` | The head names no view, or a journalled block cannot be read. | Start without the flag, or repair what is named. |

`vote record  : LOST: abstaining …` is the start of way (1). Off profile 1 no view
reports are collected and no floor is taken in such a directory: only way (2) is
left there.

`a message was lost unchecked: the vote floor is collected anew` (while the member
abstains): the abstention goes on until a commit above the new floor. With a collected
floor nothing is to be done; report it with the line before it if it comes again and again.
A floor that was GIVEN, or came with a handover file, stands when a message of another
member is lost. It is barred, on the disk too, by a message that names this member's own key,
is above the floor and is lost before the key's signature in it was looked at:
- While a quorum of others commits, a member started with `--consensus.floor-from-reports`
  collects reports and comes back by itself.
- Where so many members moved together that the others make no quorum, nobody commits or
  answers. **A floor is no way out for them:** each would wait for a commit above it that
  nobody makes. Only a handover file is, whose lock ends the wait: start each member again
  with the same file, the same old directory and F. Work F out again before, as in "Working
  out the floor" above, and never below the old one: the member may have followed the chain
  past the old F, which is then refused as too low. Without a handover file, and with more than f such members:
  STOP and ask, as above.
- A floor flag that was LEFT in the command counts as given again at the next start. So take
  it out after the start that needed it.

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
- Only in a directory whose floor an earlier version wrote (this one marks its own): a new
  member with the floor 0 that is stopped before its first `Timeout` or vote, while blocks
  have come, reads as a loss although the key signed nothing. On profile 1 start it again
  without the floor and, in a test fleet, with `--consensus.floor-from-reports`: it collects a
  floor (at n = 4 all three others must answer). Off profile 1
  it abstains for good. If the key has never signed on this chain, and only then, it may start
  over as a new member with new data directories for both layers and the same floor, on the
  coordinator's word.
- A floor above 0 that an earlier version put in force, in a directory that shows no
  signature of this member's key: it counts as a lost record on profile 1.

**`this key has signed elsewhere; look for a second process or a copied directory`**: a
message of this member's own key came from a view that its record does not hold (for a new
member: a view above its floor; for one started with a handover file: a view above
`signed_up_to` of that file, also a vote or a proposal from between that view and F that is
heard later on; after the first such message F counts as for any new member). Look for the other signer first. The member signs nothing, over restarts too,
until a commit above that view, above its floor, and above what it had on record when it
signed already, is durable here: the line names the view. No new floor is
needed, and a floor or a handover file still in the command does nothing (a warning). Beside a
COLLECTED floor, or none, an operator's one is needed and taken, unless a message was lost
unchecked and no floor was collected after that (`floor_lost` in `own-key.json`);
then, and beside a BARRED one, nothing ends the wait in this directory without
`--consensus.floor-from-reports`: the line at the start says which. One more case
differs: a start with a handover file that is not finished goes on with the same file and an F
above that view (below, "A move with a handover file").
**The wait covers what was signed up to that view, and nothing later.** Its end does not show that
another process with this key has ended, and no program is sure to notice one: two processes that
sign the same bytes show each other nothing. One key, one running process: check that before
every start, and stop the member while another signer is looked for.
`own-key.json` in the consensus directory holds the messages: keep it. After that commit
the member signs again. It stays in this directory from then on: an export from it is refused,
because a new directory would not know of this case and would count the next one as the first;
it moves to another host only as a member whose record is lost.

A certificate that verifies and lists this member's key counts in the same way as a message of
the key, with the same lines and the same way back: the floor was too low, or there is another
signer.

`messages that name this member's key were dropped unchecked` (a warning, once a minute, with
the count for each peer): peers bring them faster than they are looked at. Report the peers. If
the floor is barred by it, the line about the lost message is there as well.
`a peer brings messages that name this member's key faster than they are looked at; its gossip is
paused` needs nothing: the peer is heard again once they are worked off.

`a message that names this member's key could not be looked at: nothing is signed by this
process. Start it again, …` (an error, once a minute): the check itself broke off, which says
nothing of the message. Report the line and start the member again with the same command.

A member that waits above a collected floor says `a message of this key from above the
collected vote floor` (a warning) instead: it can be from the time before its record was lost.
It waits in the same way, and this one is not counted: an export after the return is not
refused for it. A waiting member names further messages once a minute at most; each of them
raises the view in `own-key.json`, and none halts it.

**`OWN KEY HALT …`**: the member signs nothing. A start without a handover file and without
`--consensus.first-start-head` goes on halted and serves its peers; those two, and an export
from the directory, are refused. The line says which of two it is:
- `a second signer`: such a message came after the member had come back, and one was counted
  before. The other process or the copied directory has to be found. When the member is let go
  on after that, it waits for a commit above the highest view heard before it signs, and the
  first message after that commit halts it.
- `two signatures`: the key has signed two blocks of one view. No file that is moved changes
  this. What becomes of the key is the owner's decision.

In both, and in a `SAFETY HALT`: keep everything as it is and report it. Nobody moves, edits
or deletes a file of the directory without the coordinator's written word.

`an old message of this key, of a view that nothing is kept of here` and `a message of this
key from before the loss of its record` are warnings alone.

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

It is also logged while a later commit is here and the blocks between it and the last one
this member placed are not (`passed` and `missing` name them). The execution layer is
asked first, in the same step, so a member whose layer has those blocks on its chain does
not wait. Blocks the layer only executed do not count: it serves none by hash before its
head is on them. Those this member executed since its start it knows without asking; after a
restart the block journal brings them back, and what neither has is asked of the peers by
hash, one header after the other. A layer that answers slowly is given more time with each
question, up to 8 s, and goes on where it was cut off. The wait has no time limit when the
layer does not answer and no peer serves the headers: look at the execution layer first (is
it up, has it reached the other members' height?).

The headers are followed over a bounded number of blocks only. Over a longer gap they do
not end the wait, and `missing` in this line is empty. The votes wait until the execution
layer has the blocks on its chain, or until the member pulls them. The member's height is
then far below the others'. Let the execution layer reach them; keep the directory as it is.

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
- **No older version on a directory whose member waits, abstains or has halted.** The older one
  does not know the records of it and would sign, Timeouts at least.
- Take `--consensus.vote-floor` out of every script and unit file before the upgrade. A
  floor that the member's own record has passed is left out with a warning; one above it
  binds; one that a file here names a view above, without the member having left it, stops
  the start.
- Way (1) is for a set in which every member runs the same release. Otherwise: way (2).
- `vote-abstain.bin` stays after an abstention has ended and holds the floor a second
  time. A member that never abstained gets it too, at its first start with a floor: the
  file is no sign of a loss. Do not remove it.
- **There is no way back for this directory** once this version has started on it: the start
  marks it before anything else, and an earlier version refuses it from then on
  (`CorruptVoteFloor`). Do not delete or edit a file to make one start.
- Do not upgrade a member before its record shows a signature above its floor. One member at
  a time: the next one only after this one has voted through one full round of leaders
  (n = 7 with a tenure of 8: 56 views) without an alarm.
- If this version fails on the directory, the member stays stopped; the chain runs on without
  it. Keep the directory as it is and report it. Then, on the coordinator's written word
  only, a new directory: by the road of a lost record, or with a handover file.
- A new vote log has 20 bytes, not 0: `[ -s vote-log.bin ]` is true from the first
  start on.

### New directories: a given floor, a first start while the chain stands, a handover file

Profile 1. `--consensus.vote-floor <F>` says where signing may begin, not when. With it
alone a member in a new directory signs nothing until a commit above F is durable there
with its blocks (`vote floor   : <F> given, abstaining …`). It needs a quorum of others
that make this commit. The floor is recorded: a later start needs no flag and waits on.
Three cases:

| Case | Flags of the first start | The member signs |
|---|---|---|
| It joins a running set | `--consensus.vote-floor` | after a commit above F |
| It starts new from a bundle while fewer than a quorum run | the same, and `--consensus.first-start-head <number>:<hash>` | above F, from this start on |
| It moves to a new directory, its old one whole and sealed | the same, and `--consensus.handover <handover.json>` | above F, once its lock's block is durable here |

**While the chain stands.** `--consensus.first-start-head <number>:<hash>` is for members
that start new while fewer than a quorum run, so that nobody makes a commit above F: all
members, or some beside others that go on in their old directories. `<number>:<hash>` is the
block H = P + 1 after the bundle's pivot P, the one whose certificate the bundle brings. It need not be
the last block of the chain: a bundle can only be made once P + 1 is committed, and the
members go on until they are stopped, so those that go on normally hold commits above it, and
the sealed directories show votes above it. The new members take these blocks over from them.

Let C be the highest block that ANY old directory of the set shows as committed, or as
certified in round 2 (a `CommitQC`). The program sees one directory and cannot check the rest.
For some members beside others that go on, all of this is shown and written down BEFORE the
first such start:

1. The old directories of ALL keys were read, those of the members that go on too. C is H or
   stands on H. Each member that goes on holds C with its certificate, its lock being at C or
   above it. If any directory shows a round-1 certificate above C, a member that goes on holds
   it too. If one directory cannot be read, or one of these does not hold: no flag, stop and ask.
2. The members that go on are whole and up, each in its own latest directory, never in a copy,
   and none is replaced while this phase lasts.
3. So few get the flag that no quorum can form without EVERY member that goes on. With seven
   members, a quorum of five and two that go on, at most three get it. Nobody
   else signs: the others are off, or wait with F alone.
4. The old directory of every member that starts new is sealed for good and its process gone.
   One F for all of them, above everything that any key of the set may have signed.
5. The coordinator's written word names H by number and hash, as it goes into the command, and
   beside it P, C, F and the members.
6. The phase ends with the first commit above F that all running members hold. From then on
   nobody gets the flag. The others start after it, with F alone.
7. If a member that goes on is lost, or one that started new loses its directory, before that
   end: stop all and ask. The flag is not given a second time, nor to another member in place
   of the lost one.

Where ALL members start new, nobody goes on who could bring a block above P + 1: C may then not
be above the block given, no old directory may show a certificate, a vote, a commit vote or a
proposal for a block above it, and points 4 to 6 hold as well. Otherwise make a later bundle,
or stop and ask.

Once for each KEY: a key that has signed anything after such a start never gets the flag
again, in no directory. Its next new directory starts with F alone and waits for a commit
above F.

The bundle has to bring that block's body (`next-block.rlp`): import it with
`n42-init-snapshot init --all-members-new`, which refuses a bundle without it, also where
only some members start new. The start is
refused with nothing written (`--consensus.first-start-head refused …`) when the
directory is not as the import left it, or the head, the certificate or the body does not
fit. The flag counts once. The same command may be given again after a crash: once this
start has written its floor, `--consensus.first-start-head is ignored` (a warning) and the
member goes on by its own record, as without the flag. A floor above that record binds: no
vote and no proposal at or below it, Timeouts yes, and above it the member votes under its
own lock. A member that abstains goes on abstaining. The warning names the highest view
signed on the record and F: if the directory is an older copy, or the key has signed
elsewhere since, stop the member, because its record counts as LOST. Take the flag out all
the same. A record that is lost, or that moved without a signature, refuses the start; the
program does not start without the flag instead. A member that goes on in its old directory
never gets the flag.

The program can tell a directory that has started, not a key that has. Never put a copy of the
unused replay output back for a key that has started. After the members that start new have
started delete every copy of that output, or name it as unused output that is not to be started.

**A floor is for a member's own, latest record, or for the start state at which the chain
stands** (one stopped state that all new members start from). An older copy of a record is a lost
record: its lock is stale, and the program cannot see that. Declare it lost and go the way
for lost records above; never just give it a floor. A key that has moved is started with
its handover file, never with F alone on a directory that was there before. Where F binds
beside a member's own record the start says so (`--consensus.vote-floor <F> binds beside
this member's own record`) and names the highest view signed on it: compare that view with
the member's logs before you let it run.

**A look before a restart.** `h2_handover look --chain <genesis> --datadir <consensus
directory> --index <i>` says in four lines what a restart without extra flags would find; its
module text (`crates/n42/h2-node/src/look.rs`) names every word. It uses the start's own
rules, writes nothing and needs no secret key. Exit code 0: `restart=yes` or `waits`. 1:
`restart=no`, which asks for a person's word first, also where the start by itself would only
abstain. 2: it could not look, for example because the member runs; then nothing is on
stdout, and that is never "none". `floor` is the floor that the start takes, also while the
member only waits under it; `h2_handover --help` says what each number is. `signed` speaks of this one directory: over a key's
directories the highest counts. `halt=none` is said of the disk; a halt whose write failed
stands in the log alone, so search the log as well. A node without a key is named with
`--observer`.

**A move with a handover file.**

1. Stop the member for good. `h2_handover export` with all logs of the old directory from
   its first start on. The old directory is never started again. When every refusal is
   behind it the export prints `NO WAY BACK`, and then writes two marks before it gives the
   file out: `vote-floor.bin` in a state that versions before this one refuse, and
   `handed-over`, which every start of this version refuses. The vote log stays as it is. If
   a mark cannot be written there is no file: free the disk and export again. A stop at any
   of these steps is made good by the same export. A member that stopped voting (`voting halted`) because of its
   vote log may be exported, once its process has ended. One with `execution-halt.json` or
   `refused-commit.json` is exported only on the coordinator's written word, with
   `--execution-halt <block hash>` (section 2). The export and the second look hold the old
   directory as a member does, and are refused while another process has it. The mark
   holds the file. An export made again gives the same file, byte for byte, or none.
2. Prepare the new directory from a bundle. `h2_handover check --vote-floor <F>` says what
   the start will say, and the least F: the view after a timeout of the highest view
   signed in, and of the lock's.
3. Start with `--consensus.vote-floor <F> --consensus.handover <path>
   --consensus.handover-sealed <old directory>`. The file stays outside the new directory.
   The start looks at the old directory by itself (`h2_handover second-look` says the same
   beforehand): a refusal means that it is in use, or was used since, and there is no start
   with this file. Both see the processes of their own host only: where the old directory is
   on a network mount, look on the host that ran the member as well. The old directory has to be readable and writable from there; where it is
   not, there is no start with a handover file. With `--consensus.handover-qc <hex>` a
   certificate of the lock's view or a later one takes the place of the file's lock.
4. Take the flags out after this start. A start that was cut off before the line
   `lock         : view …, written` is made again with the same flags in the same new
   directory. Left in the command, they count again while the member waits for the lock's
   block, and are ignored with a warning once its own record has passed F and holds a lock
   not below the handed one.

**The file of a member that had halted on a refused block** names that block and its height
(`h2_handover check` prints `halted on    : …`). The new directory notes them in
`handover-halt.json` before anything else and signs nothing, whatever is committed, until one
of two things is so:

- its bundle's anchor, with a verified commit certificate, is at or above that block, the file
  holds the commit certificate that names the block itself, and the new execution layer has no
  other block at that height. The import has checked the bundle's state root against the
  anchor's header. The start says so: `handover     : the halt on block … is over`;
- its own execution layer has executed the block while the member waited. Until then the log
  names the block once a minute.

Where the file holds no such certificate (`h2_handover export` prints a note, and the start says
`the handover file held no commit certificate of that block itself`) only the second one is
left, and an execution layer from a bundle above the block never does it: use a bundle below
the block.

`handover-halt.json` then goes on as `handover-halt.json.settled`; nobody moves it by hand.

**One file, one new directory.** The file goes only into a new, empty directory, or into
what a bundle import left and nobody has started. Any other one is refused with nothing
written. The start writes, each step durable before the next: a random token, the file's
SHA-256, its `signed_up_to` and F into the new directory (`handover-start.bin`, which stays
there for good; a start beside one that cannot be read, or where it is missing, is refused), and that the member waits
under F; a note with the token into the old one (`handover-used`); into the new one that the note
is there; and only then blocks and lock. From the note on there is no further export, and no
other directory takes the file; neither does one made anew at the same path.

A start that was cut off before the note was seen says `began to take a handover file and was
stopped …`: nothing is signed there, whatever is committed, and only the same start, with the
same file and F or a higher one, goes on. Where a message of this member's key was heard there
since (the warning names its view), look for the other signer first; then the same start goes on
with a higher F, above that view: the warning and the refusal of a lower one name the least that
is taken. The handed lock ends nothing then, a commit above the new F does. If the key is heard
above the new F as well, the same again.
If the start says that the file is dead, another
directory took it. If it never can be made again, because the old directory is gone, report it.
Once the note is confirmed a start without the flags waits as well, and a commit above F ends
that wait too.

While the member waits F may be given higher, never lower. Once its part of the start is
finished neither the old directory nor its note is needed any more. A file that is named in the
command and cannot be read refuses the start: take the three handover flags out if the start with
it is over.

If the new
directory is lost after that, the file is dead: do not look for a way to use it again. The
key goes the way of a lost record above. Never copy either directory: no program can see
that a copy was made. Delete neither until every member of the move has started and signs.

`waiting for the block of the handed lock …` (once a minute): the file did not bring the
block, or not all blocks below it, and no connected member has served it yet. The member
is silent until it comes; start the members whose files hold it. If nobody has it, report
it: the member does not sign without it, and no flag changes that.

`the handed lock's chain is not shown to contain the commit it is compared with` (once a
minute): the blocks between the two are not all here, so the member stays silent. Report it
if it does not end once the member has caught up; no flag changes it.

`FATAL handover: …` refuses the start with nothing written: the file is for another member
or chain, its lock or a block does not verify, F is too low, or the directory has a vote
record of its own that does not cover the file, also one that waits above a view below F. Such
a record is an older one, and the key
may have signed elsewhere since: do not start that directory with F alone, or without
flags, instead. Where the line names two locks, the record has passed F and its lock is
below the handed one, or of the same view and another block. That member may have signed
under a stale lock: its record counts as LOST. Keep the directory, report it, and wait for
the coordinator's written word. Do not start it again, with these flags, others or none: a
start without the handover file is not refused there, and the member would sign.

`SAFETY HALT` with the source `handed-lock`: a committed block is not on the chain of the
lock. Both certificates are in the log and in the evidence file. Keep everything as it is.

**No other version on such a directory before its abstention has ended.** An older build
refuses a floor file it does not know, but not every build can see what it would have to
refuse. The abstention has ended when the log says so (`vote floor   : <F> (no vote at or
below it)` at a later start). Where the floor came from view reports
(`--consensus.floor-from-reports`) that is not enough: the earlier versions refuse the
directory also after the abstention has ended. That member stays on this version, or starts
in a new directory.

`h2_handover export` refuses while `first-commit.bin` is there (`the member's first commit is
still compared with a lock`, section 11): start the member again and let it run until it has removed the
file by itself, then stop it and export.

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

## 12. Void views (`--consensus.void-views`)

`--consensus.void-views <number>:<hash>:<L>:<F>` names a range of views, above
`<L>` up to and with `<F>`, that certify nothing on this chain.
`<number>:<hash>` is the last block before the range and `<L>` the view of the
commit certificate on it. Every node of the chain, members and followers alike,
gets the same value.

What is refused, on every road and before a signature is looked at: a quorum
certificate of such a view; a vote or a commit vote of it; a block or a proposal
of it and what builds on one; a message that carries such a certificate, as a
whole. A Timeout, a NewView and a timeout certificate of such a view are taken
when their highest quorum certificate is outside the range. A phone packet of a
refused block is not taken, served or passed on. A refusal is not charged to the
peer: one whose blocks are refused is left out of catch-up for five minutes.

Every start says

```text
void views <L+1> to <F> after head <number>:<hash>
```

and, where it applies, `void views: head <number> is below this store and was
not checked` or `void views: head <number> is not here yet`. While something is
refused, once a minute:

```text
void views: refused <n> certificates or blocks of views <L+1> to <F>, the last of view <v> from <peer>
```

The first start with the flag looks for the block and its certificate in the
execution layer's chain, the bundle and the consensus directory, then writes the
value to `<datadir>/void-views` before the network opens. Later starts hold it
without the flag. The vote floor in force is at least `<F>`.

Exit 1, nothing signed and nothing cleaned up:

| Text | What it says |
| --- | --- |
| `block <n> of ... is <hash>, not <hash>` | this store is on another chain than the setting names |
| `the commit certificate on block <n> is of view <v>, not <L>` | the setting's `<L>` is wrong |
| `no commit certificate on block <n> is here` | the block is here, what shows `<L>` is not |
| `... is of view <v>, inside the void views ...` | the directory or the execution layer holds a certificate or a block of the range; at the first start also a vote on record, where the record tells it from a Timeout |
| `this directory has taken <value>` | the flag names another value than the one kept |
| `the vote floor <n> is below the last void view` | give a floor of `<F>` or above |
| `the members start new at block ...` | `--consensus.first-start-head` is below the block, or another one at its height |
| `it does not read as a range of void views` | the file is damaged: keep the directory as it is and report it |

A block of another hash at the height of `<number>` does not stop the start when
nothing certifies it or what follows it: a proposal that was run and never
committed. The line then names it: `void views: head <number> is not here yet;
<hash>, which nothing certifies, stands at its height`. If that line comes again
at later starts, compare `<number>:<hash>` with the other nodes' start lines.

Exit 3 with `void_views_wrong`: the block or a commit certificate on it arrived
later and shows that `<L>` is not the view of its certificate. A node that began
without the block compares the first such certificate it sees, by whatever road.

## 13. The execution layer lacks the bytecode of an account

A block runs or reads an account whose code hash is in the state but whose bytecode is
not in this node's database. The execution ends with an error, never with empty code,
and the block gets no verdict.

- The member casts no vote that needs this block's execution. It can't execute the
  blocks above it either, so its head stays below the block while the others go on. It
  executes the block again after a pause, and goes on by itself once the bytecode is there.
- A build leaves out a transaction that needs such code, and its sender's later ones.
- `n42`, `error`, at most once a minute per code hash: `this node does not hold the
  bytecode of an account the block runs or reads`, with block, parent, account, code hash
  and transaction. The validator, `warn`, once per block: `the import ended without a
  verdict`. There is no metric and no exit code; a head that stands still is the other sign.
- `eth_getCode` of the account answers an error.

Operator: don't restart in a loop, it doesn't bring the code back. Stop the member, keep
its directories, and give it a new execution layer from a checked bundle.

## Exit codes

| Code | Meaning | Restart |
|---|---|---|
| 1 | Any other error (configuration, start-up I/O), the two anchor refusals of sections 6 and 7 included | after the cause is fixed |
| 2 | Usage error | after the command line is fixed |
| 3 | Fatal local fault (`ServiceError::Fatal`, e.g. the vote log) | no: copy the log, report (R10) |
| 4 | The checkpoint's last committed QC does not verify | no: rebuild under R5 |
| 5 | A safety halt cannot be persisted in the datadir at start, or its files cannot be read | no: fix the disk, report (R10) |
| 6 | Too little room on a disk (`--room`), of `n42` as well; the last line is `STOPPED: disk space: …` | no: only once there is room |

A systemd unit for `h2_validator` sets `Restart=on-failure` together with
`RestartPreventExitStatus=3 4 5 6`, so none of these is restarted on its own; the
unit of `n42` lists 6. Code 1 is not in that list, so the refusals of sections 6 and 7 would be retried for
ever while the disk stays broken: bound the retries (`StartLimitIntervalSec=` and
`StartLimitBurst=`) and alert on the unit entering `failed`.

### The validator's log (`--log.file <path>`)

Without the flag `h2_validator` writes to standard output and error, and whoever starts it keeps
the log. With it all output goes to the file, the reason of a refused start too. At 256 MiB
(`--log.file.max-size`) the file is renamed to `<path>.<number>` and a new one goes on. The number is
the Unix second of the renaming, so the highest is the latest and no name comes twice. One process at a
time has the file: a second start with the same path is refused with exit code 2, and so is a start on
a file system without file locks. After a stop, wait until the old process has ended.

No file is deleted on its own. A handover file is made from all logs of the directory from its first
start on, so move old ones to another disk, unpacked or packed, and keep them. With
`--log.file.max-files <n>` only the latest n renamed files are kept: the disk is bounded then, and the
member cannot move by a handover file once the first log is gone.

`n42 node` has `--log.file.directory`, `--log.file.max-size` and `--log.file.max-files` for its debug
log; its standard output is not bounded.

### Free room on the disks (`--room <MiB>`, exit 6)

`h2_validator` and `n42 node` look at the disks they write to before a start opens
anything, and every 10 s: datadir, static files, RocksDB, QMDB, and the
standard output and error where those are files. The directory of `n42`'s debug log
(`--log.file.directory`) only gets a warning, once a minute at most. Below 4 GiB an error line says so.
Below the limit (default 1024 MiB, `0` turns it off) the member writes the reason to
`stop_reason.txt` in its data directory, signs nothing more, writes its lock and ends. Its last
line, on stderr and in the log, is
`STOPPED: disk space: <path> has <n> free, limit <m>; make room and start again, nothing else`.
No start reads that file; without room for it the line stands alone. The validator also asks its layer (`n42Engine_diskRoom`) and ends for the
layer's disks too; the layer ends once nobody has called it for 15 s, after 60 s at the latest.
With an older layer that doesn't know the call the validator warns once and looks at its own
disks only. A disk that can't be looked at refuses a start; later it is an error line,
once a minute at most, and the member goes on.

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `n42_h2_vote_log_failures_total` | counter | Vote-log write/fsync failures since start. |
| `n42_h2_fatal{reason}` | gauge | 1 once a fatal fault stopped the validator (`reason="vote_log"`). |
| `n42_void_views_refused_total` | counter | Certificates and blocks refused by `--consensus.void-views`. |
| `n42_h2_voting_halted{reason}` | gauge | 1 once the node stopped voting and keeps following (`reason="commit_invalid"`), after a restart too. |

They go through the `metrics` facade; a process without an installed recorder
(`h2_validator` today installs none) exports nothing, and the log lines and the
exit code are the signal there.

## Knobs

| Knob | Default | Effect |
|---|---|---|
| `N42_VOTE_LOG_FATAL_AFTER` | 3 | Consecutive vote-log failures that stop the validator; `0` never stops (each failure only aborts its vote). |
| `N42_HALT_ON_COMMIT_INVALID` | on | `0` keeps voting after a commit forkchoice is refused, or an own block called INVALID is committed (benches only); it can still stay silent on descendants of that own block until the next commit. |

Both are read once at service construction.
