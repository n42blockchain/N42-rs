# State layout for the transfer read path (6M plan)

Status: design, 2026-11-19; stage 0 (shadow) built 2026-11-20 on `perf/flat-account-table`, see
"Stage 0 findings" below; stage 1 (`verify`, `on`) built 2026-11-20, see "The second shadow pair
(FT2) and stage 1". Plan: `docs/PLAN_6M_2026_11.md`.

## 1. What the measurements say

6M at 200k transactions a block is a 33.3 ms cycle. Today: par_exec 27-30 ms, sealed_at 36-38 ms,
roots 30-34 ms (25-27 ms with `N42_LEADER_ROOT_POOL=16`), cycle 38-41 ms.

- The ceiling legs (plan log 2026-11-17) skipped every execution read: par_exec 29 -> 12.5 ms. About
  16 ms of par_exec is the parent read. TPS did not move then because the root job bound; the root
  job has since been cut to 25-27 ms.
- On a control leg the parent read is 518 ms of thread time a block, 2.6 us a transfer
  (`evm2_batch_reads_us`). Issuing the same reads as a prefetched batch left 460-480 ms
  (`perf/exec-read-prefetch`, flat): the cost is a chain of dependent DRAM misses, about twenty a
  cold account (19.5 fills a transfer in the 2026-10-18 builder profile), not how they are issued.
- The misses are in the in-memory stack, not in QMDB. A cold recipient read walks, in order: the
  batch map; six kept layers, each a residual overlay probe and a shard-index probe with its own
  address hash; the engine overlay's filters; a changeset scan when the anchor is behind the
  database tip; the view's reader slot and shard lock; the view journals; one index bucket; the
  entry record (one or two lines, unaligned); a decode; two `AccountInfo` clones into a 264-byte
  `BundleAccount`. The QMDB view itself is 3% of the fills.
- The state the bench touches is small: 2.03M live accounts, 33.5 MB of index. The cost is the
  number of structures between the transfer and the account, not the size of the state.
- Earlier attempts each removed one structure and were flat: dense ids (design B), the read set
  (design A), the changeset skip, the bulk read. None removed the stack.

## 2. The proposal: one line per account, in front of the stack

A **flat account table**: an address-keyed array of 64-byte slots, one cache line an account, on
2 MB pages. A direct transfer's account read becomes one hash and one line. The existing stack
stays as the fallback and as the source of truth; the table is a cache whose every answer the
stack would also give.

### 2.1 Slot

```
tag        u32   address fingerprint; 0 = empty
seq        u32   seqlock word (odd while a writer holds the slot)
cur_h      u32   block height from which `cur` holds
prev_h     u32   block height from which `prev` holds; u32::MAX = none
cur_nonce  u64
cur_bal    u128
prev_nonce u64
prev_bal   u128
```

64 bytes. Two versions inline, because a builder reads at a parent one or two blocks behind the
newest block that has written the slot (depth 2). A reader anchored at height `h` on the table's
lineage takes `cur` if `cur_h <= h`, else `prev` if `prev_h <= h`, else it falls back to the stack.

Not representable in a slot, and therefore always a fallback: an account with code or storage, a
balance above 2^128, a fingerprint collision in the bucket (two-way set: the slot index and its
neighbour). An absent account is representable (a flag bit in `tag`'s spare bits with nonce and
balance zero): creating recipients must not fall through every time.

### 2.2 Lineage

Heights identify blocks only on one chain. The table carries a lineage: the hash at each height
it has absorbed, a short ring. A reader whose anchor is not on the lineage does not use the table
at all for that build. When a block on the lineage is abandoned (a view change discards an
uncommitted own block, or a reorg), the table rolls back with that block's reverts, which every
block already has, and the lineage is cut to the parent. Under HotStuff-2 this is a view-change
event, not a steady-state path; correctness there rests on the fallback, performance does not
matter.

### 2.3 Writes

One writer pass a block, where the block's output is frozen (`freeze_live`): that is the first
point at which an account's value for the block is final, since ~8k of ~190k accounts are credited
by more than one batch and summed there. The pass replaces nothing in the first stage; it adds
~190k line writes spread over the shard threads. `enter_part` does the same number of random
writes today (3.7% of fills), so the target is to fold the two in a later stage.

Every node writes, leader or not, from the same point for an imported block, so a member is warm
when its tenure starts. After a restart the table is empty and fills from the fallback.

A fill (a fallback answer installed into an empty or evicted slot) is a compare-and-swap on `seq`
taken before the fallback read: a writer pass that ran in between wins. A fill for anchor `h`
installs `cur_h = h`, which is conservative: older anchors fall back.

### 2.4 Size

Bench: 2.03M accounts at a load factor of 1/2 is 256 MB. In production the table is a bounded
cache (a knob, in slots); eviction is always safe. It is node-local memory: no root, no wire
format, no gov5 contract is touched. The QMDB value bytes, the keys and the tree are unchanged.

## 3. What it should buy, and what it cannot

- Target: parent read 518 -> about 100 ms of thread time a block (one or two misses instead of
  twenty for a table hit; senders are already hot in the batch map), par_exec 28 -> 17-19 ms. The
  floor from the ceiling legs is 12.5 ms.
- It does not touch the batch map (six probes a transfer, 264 bytes an account), `take_bundle`
  (13% of fills), the memmove (10%) or the root job. With par_exec under 20 ms the root job
  (25-27 ms with the pool) binds again: the expected cycle is 33-35 ms, so 5.7-6.0M, and 6M needs
  the second stage as well.

## 4. Stages

Each stage is behind a knob, default off, and is kept only if a fleet pair shows it.

- **Stage 0, shadow table (days).** Build the table and the writer pass; reads still go to the
  stack, and a sampled share of them is also answered from the table and compared. Output: hit
  rate, fallback reasons (older than `prev`, off lineage, not representable, collision), the
  writer pass's cost on the freeze path, and zero mismatches over full legs and over devnet rounds
  with view changes. Stop if the hit rate on recipients is under 90% or the writer pass costs more
  than 1.5 ms on the path the child build waits on.
- **Stage 1, read through the table (days after stage 0).** The direct-transfer path reads the
  table first. `verify` mode (table and stack, compare, fail loudly) for the devnet and for one
  fleet leg; then a pair with the root pool on both sides. Keep if par_exec falls by 5 ms or more;
  otherwise stop and record.
- **Stage 2, the root side reads the table's neighbours (a week).** Two side arrays indexed by the
  slot: the account's 32-byte QMDB key (saves a blake3 an account in the op encoding, ~9 ms of
  thread-summed encode) and its tree slot (saves the held-slot index lookup, root_index 4.2 ms).
  Only worth starting if stage 1 makes the root job bind.
- **Stage 3, a lean batch output for transfers (weeks, design to be written then).** A batch of
  direct transfers emits a compact delta vector (address, old and new nonce and balance, 80 bytes)
  instead of a `BundleAccount` map; the shards, the root ops and the reverts read it. This is the
  batch map, `take_bundle` and the memmove: 40% of the fills. It changes every consumer of a
  batch's output, so it waits for stages 1-2 to show the floor it would move.

## 5. Risks

- **A wrong answer is a wrong block.** The table is on the builder's path; a stale slot gives a
  bad nonce or balance and the block fails on every follower. Mitigations: shadow and verify modes
  before any unverified read; the lineage check; rollback by the block's own reverts; a fleet
  gate that already catches a divergent block (`invalid_blocks`, `fields_mismatches`).
- **The freeze path.** The writer pass sits between a block's seal and its child's first read.
  If it cannot be made cheap it moves the wait instead of removing it; stage 0 measures this
  before anything reads the table.
- **Memory bandwidth.** par_exec has been called memory-bound before; the ceiling legs say the
  bound is latency on dependent misses, which this removes. If stage 1 shows the reads gone and
  par_exec unchanged, that diagnosis is wrong and the line of work stops.
- **Assumptions to confirm in stage 0, from reading rather than from running:** that leader and
  follower outputs freeze at one common point; that an abandoned block is always signalled to the
  code that would roll the table back; that no read on the direct path needs fields a slot lacks.

## Stage 0 findings (2026-11-20, from reading main 63740ba2b)

The three assumptions of section 5, checked against the code before anything was built. None breaks
the design; each changes how stage 0 is wired. Line numbers are main's at 63740ba2b.

**(1) One common point where outputs are final? No: two, and neither is `freeze_live`.**

- `freeze_live` (`engine-types/src/output_shards.rs:1396`) makes the batches' accounts final (the
  conflict sums are made there), but it is not the block's post-state: the beneficiary is left out of
  the shards with its credit summed, and the executor's own changes (fee credit, withdrawals, the
  system calls) are a residual bundle laid *over* the shards
  (`built_executions.rs:144` `ShardedParent { residual, shards }`; the child reads the residual
  overlay above `ShardLayer`, `output_shards.rs:2599`, through `leader_layers::open_on`,
  `direct_build.rs:1014`). A writer pass at the freeze alone would leave the beneficiary and the
  withdrawal recipients stale.
- **Leader:** the first point where the whole post-state exists is its filing,
  `built_executions::shards_ready` (`built_executions.rs:441`, called at `payload.rs:2934` for the
  early output and again for the frozen set); a build filed whole goes through `state_ready` /
  `complete` (`advance`, `built_executions.rs:557`) or `remember` (`:422`). The child's open waits for
  exactly this filing (`wait_for_state`), so the writer pass placed there is on the child's path, which
  is what stage 0 has to time.
- **Follower:** the import's one merged bundle, published for the child at `publish_parent_output`
  (`bin/n42/src/follower_import.rs:389`, called at `:2632`, before the QMDB root and the engine
  insert). Blocks the engine imports by its own path (non-deferred, or a refused direct import) pass
  neither point.
- Leader and follower name a block differently in one case: the build is filed under the builder's
  hash, and consensus may seal it under another (a view that timed out; always without
  `N42_BUILD_CHAIN`). `chain_alias` (`chain_alias.rs:40`, `:65`) records the rename.

Built: one writer pass at each of the two points (`flat_table::absorb_sharded`, parallel over the
shards on the build pool, then the residual, which wins; `flat_table::absorb_output` for the
follower's bundle and for whole filings, elided outputs walked through `n42_sharded_output`). The
lineage accepts a parent named by its sealed hash when `chain_alias` says the tip was renamed to it.

**(2) Is an abandoned own block or a reorg signalled where a table hook could sit? No reliable
signal exists.** `built_executions::fail` (`:600`) covers only a finish that failed behind the seal;
a view change that discards an uncommitted own block is not reported to the execution layer at all
(its transactions are recovered by the queue when the height settles, or by
`release_replaced_own_blocks`, `payload.rs:413`, only under the two-ahead gate); a reorg reaches the
engine as a forkchoice. The block's reverts exist, but under `N42_MERGE_ELIDE` and
`N42_ANSWER_BEFORE_REVERTS` the shards' revert set is assembled late on another thread, so "roll back
by the block's reverts" would need both a signal and a revert set that may not exist yet.

The design does not need the signal. Built instead (the brief's second option): **the lineage is
checked by hash, not told.** A reader opens only on an anchor (number and hash) the lineage holds; a
block absorbed above the tip on a parent that is not the tip (the child of a sibling or of an
abandoned block's replacement, a block after one the engine imported by its own path, a restart)
**cuts** the lineage: an epoch word stops every reader opened before, the floor rises past the
highest height ever written (every version below it is invalid), and the lineage restarts at that
block. A block at or below the tip is not written at all (a second filing, a late `complete` under the
builder's hash, a sibling): readers anchored on it fall back, and its child, if one comes, cuts. An
abandoned block costs nothing until then: readers anchored at its parent read the parent's versions
(two per way). The price is misses until the new chain passes the old
tip, a view-change event; correctness never depends on a hook being called.

**(3) Which fields does a direct-path read need? Nonce, balance, "code hash is the empty hash",
existence, and emptiness.** `DirectTransfers::try_apply` (`direct_transfer.rs:424-453`) reads sender,
recipient and beneficiary through `BatchState::read` (`batch_state.rs:115`) and tests nonce, balance
and `is_empty_code_hash` (an EIP-7702 delegation is a non-empty code hash, so a delegated account is
simply not representable and falls back; no delegation target is read). It also needs **existence**
separately from emptiness: `loaded_status` (`batch_state.rs:60`) gives `LoadedNotExisting` for an
absent account and `LoadedEmptyEIP161` for an existing empty one, which ends up in the bundle's status
and reverts, so a slot must say "absent" (a flag) and not just zero. `AccountInfo::is_empty` also
reads the account extension under evm2's `account-ext` feature (off in this tree); a value whose
emptiness the three fields do not give is stored as not representable. Storage is never read on the
direct path, so an account with storage but no code is representable (section 2.1 said otherwise).

Representable share in the bench: the flood's senders and recipients are code-less accounts, so all
of them, provided the balance fits. **It does not fit in 2^96**: the 1e24 fee cap legs fund each
sender with about 1e31 wei (`tx_flood` funds gas x price x (pertx + 10)), so the full u128 of section
2.1 is needed; the genesis faucets (~2^252) and the system contracts are the unrepresentable ones, a
handful of accounts. The exact share is the `flat_fb_not_representable` counter of a shadow leg.

**A fourth finding: a 32-bit fingerprint cannot detect a collision.** Section 2.1 lists "a
fingerprint collision in the bucket" as a fallback, but with only a tag in the slot two addresses
with the same tag are indistinguishable, and a wrong answer is a wrong block (about 2 x 2^-32 a
read of an absent account; an address can also be ground for one). The way built here carries a
64-bit tag from a keyed hash (random keys per process), still 64 bytes: the previous nonce is kept
as a 30-bit delta from the current one, the two flag pairs ride in the nonce words, and the bucket's
sequence word shares way 0's aux word. Layout, the seqlock and the fill rule are in the module
documentation of `crates/n42/engine-types/src/flat_table.rs`. Buckets are two ways, 128-byte
aligned (the slot and its neighbour of section 2.1, as an aligned pair so one sequence word covers
both).

**What stage 0 measures** (`N42_FLAT_TABLE=shadow`, `N42_FLAT_TABLE_SAMPLE`, `N42_FLAT_TABLE_SLOTS`;
`docs/KNOBS.md`): per absorbed block a `flat table write` line (`flat_write_us`, `flat_written`,
`flat_cut`, `flat_floor`, `source` = shards / built / import); per build or import a `flat table
shadow` line (`flat_reads`, `flat_hits`, `flat_fb_older_than_prev`, `flat_fb_off_lineage`,
`flat_fb_stale`, `flat_fb_not_representable`, `flat_fb_bucket_full`, `flat_fb_empty`, `flat_fb_busy`,
`flat_fb_unwritten`, `flat_off_lineage_batches`, `flat_mismatches`, `flat_mismatches_total`,
`flat_fills`); the first eight mismatches as `flat table mismatch` WARN lines with the address, the
anchor, both answers and the bucket's two ways. Fills are made on sampled reads only, so with the
default sample the hit rate measures what the writer passes cover; `N42_FLAT_TABLE_SAMPLE=1` gives
stage 1's fill pattern. The write line also carries `flat_bin_us` / `flat_put_us` (the pass's two
steps), `flat_queue_us` (filing to the pass's start on its pool) and `flat_begin_wait_us` (the wait
for the previous pass).

### The first shadow leg (FTSa) and what it changed

FTSa (`bench-loop351D2S12P30T64X11T16FTSaMEMF`, leader EL) failed both stop rules: 98% of the
build's sampled reads were off the lineage (hits 1.21%), 379 write lines cut the lineage, and the
leader's pass took 18.4 ms median for 190.6k accounts (budget 1.5 ms). Mismatches were 0.

**Off the lineage, and the cuts: one cause, the build's two hashes.** From block 882 on, every
build's reads were off the lineage, block after block, and every second or third write cut it
(882, 884, 887, 889, 891, ...). The leader's pass files a block under the hash its builder gave it
(`built_executions::shards_ready(built_hash, ..)`), and the child's build -- started on the sealed
own block (`BuildOnOwnRequest`, `ParentExecution::Sealed { built_hash }`) -- reads at
`parent.hash()`, the hash consensus sealed it with after stamping the view into the header. The two
differ on every own block. The lineage accepted the sealed hash only through `chain_alias`, which
learns the pair at the build's rename, made at the own block's hand-off to the engine -- and on
this leg the hand-offs trail the builds by one to three blocks (the hand-off of 882 is logged after
882's own pass, 884's and 885's together after 885's reads). So the rename lands after the child's
batches have opened their readers (all off the lineage) and races the child's own pass, whose
parent is the sealed hash: when the parent's hand-off had not happened yet, the pass found a tip it
did not recognise and cut. That is the alternation in the log,
and the floor rising every few blocks also turned most of the remaining misses into `collision` /
`off_lineage` (a way written before a cut was reported as off the lineage). Not the cause: readers
opening before the parent's pass -- the child's state open waits for the shard filing, and the pass
ran before the filing -- and not a grandparent anchor (depth 1 here). The fix: the child's build
names the pair the moment it starts (`flat_table::name_build(parent_built, parent_hash)` in
`build_on_own`; the lineage keeps the last 16 names) and the lineage treats a named pair as one
block in its anchor check and its contiguity check. Test:
`a_child_reading_its_parent_by_the_sealed_hash_needs_the_build_named` (unnamed: off the lineage,
then a cut; named: answered, no cut).

**The pass was on the child's critical path, so the ordering changed.** Because the pass ran before
the filing it gated, the child's state open waited for it: over FTSa's 1,976 full builds the child's
`state_wait_us` (on `output`) has a median of 19.1 ms against its parent's pass's 18.4 ms, the
difference 0.6 ms median -- the shadow cost the leg the whole pass on every block. A child legitimately starts reading the moment the parent is filed, so
the pass no longer runs first. The ordering now is per-part progress publishing: the filing site
only begins the pass (the block goes onto the lineage at once, under the lineage lock, with a
`pending` height and a 64-bit `done` mask), hands it to the table's own pool and files; the pass
writes the table in 64 parts by bucket range and sets a part's bit (Release) when its puts are
done. A reader anchored on the block being written reads a bucket only if its part's bit is set
(both words read with Acquire before the bucket's seqlock snapshot), and otherwise falls back with
`unwritten`; a reader anchored one block behind reads the previous versions throughout, as before.
No fill is made while a pass runs, and a pass dropped unfinished still cuts. Chosen over per-batch
writes at batch end: the per-part scheme needs no height tagging below the anchor, no second
filing pass for conflicts and the residual, and no change to the batch path; the residual is simply
the last part, written after the shards in each table part, so it wins as it did. Test:
`a_reader_on_a_block_being_written_reads_each_part_once_it_is_finished`.

**The writer's cost.** The pass ran `par_for_each_final` on the build pool. By the time the parent
is filed its child is already building there (built ahead at the seal), so the pass's tasks queued
behind the child's batches and ran close to serially: ~97 ns an account, a DRAM miss per account
with no overlap. The pass now runs on its own pool (`n42-flat-{i}`, `N42_FLAT_TABLE_THREADS`,
default 16) in two steps: each source part (the index mode's batch maps and conflict maps walked
directly, one lookup an account instead of the index's two; the v4 shards; the early output's
parts; the residual last) located and binned by table part, then one task a table part with each
bucket prefetched 16 puts ahead. Two tasks never share a bucket, so the only lock traffic is the
bucket seqlock (a fill's CAS); the count is summed at the join instead of one shared atomic per
account. `crates/n42/engine-types/examples/flat_write_bench.rs` measures both passes alone (2^22 ways on
2 MB pages warmed full, 190,000 random accounts a block, half of them the previous block's, 16
tasks, 40 blocks each, native release build, `ci/flat/bench1.log`): the first-shipped pass (`put`
per account from 2048-account chunks, one shared counter, no prefetch) takes 11.47 ms median (p90
11.55, 60 ns an account) even with the pool to itself; the new pass takes 1.06 ms median (p90
1.14, 5.6 ns an account: binning 0.47 ms, puts 0.45 ms). So most of FTSa's 18.4 ms was the pass
itself -- sixteen tasks contending on one counter's line and on each other's buckets with one miss
in flight each -- and the rest the queueing behind the child's batches.

**`collision` was a capacity miss, and partly a cut artefact.** It counted "the account is not in
the bucket and both ways hold a tag" -- never a tag collision (a keyed 64-bit tag does not collide
in practice). After a cut every way is below the floor, free to take, yet still counted as full,
so FTSa's 88.8k (0.36% of reads, but 19% of the reads that were on the lineage) mostly measured
the cuts. It is now `bucket_full`, counted only when both ways hold versions at or above the floor;
a way below the floor is `stale` when it is the account's own, `empty` room otherwise. Whether two
ways are enough (or 4 ways in two lines) is a question for a leg without cuts: at 190k accounts a
block a 2^22-way table holds about 22 blocks, and only `bucket_full` on such a leg says how many
live accounts the oldest-version eviction loses.


### The second shadow pair (FT2) and stage 1

FT2 (`bench-loop351D2S12P30T64X11T16FT2{a,b,0}MEMF`, on c58f85dea): TPS neutral (5.09M / 4.86M
against 4.84M), the child's `state_wait` 1.5 / 3.1 ms against 5.1, mismatches 0, 9 cuts a leg, and
78.8% of 28.7M sampled build reads answered. What was left, and what changed:

**Capacity (`bucket_full` 8.4%).** The live set is ~2.03M accounts; at 2^22 ways (2^21 buckets of
two) the bucket load is 0.97 and the Poisson overflow -- keys beyond the second in a bucket --
is ~9.9%. The microbench's capacity mode (`flat_write_bench capacity`: a 2.03M-account pool,
190k-account blocks drawn from it, 40 warm-up blocks, then each block looked up at the tip before
it is written; `ci/flat/bench-capacity.log`) measures exactly that:

| ways | bucket load | found | bucket_full | other (never written) |
|---|---|---|---|---|
| 2^22 | 0.97 | 89.29% | 9.87% | 0.84% |
| 2^23 | 0.48 | 95.90% | 3.08% | 1.02% |
| 2^24 | 0.24 | 98.03% | 0.87% | 1.10% |

The default is now 2^24 ways (1 GiB a node), the cheapest change that gets under 1% and keeps a hit
at one bucket, two adjacent lines. A second-choice bucket would get further at 2^22 (two-choice
hashing at a 0.48 slot load overflows far less) but puts a key's versions in two buckets of two
table parts, which breaks the writer's one-task-a-part rule and the fill's single-bucket check,
so a fill could leave a stale duplicate behind; four ways in 256 bytes at 2^23 would read four
lines a hit. The unit test `two_ways_at_a_quarter_bucket_load_lose_under_one_percent` holds the
default's load factor to under 1.2% overflow.

**`unwritten` (11.2%).** A reader anchored on the block whose pass is still running. The way's
existing version is the account at that anchor exactly when the block did not write the account:
then the pass gives the way no version at the anchor's height (it may evict the way for another
account, never give it a version of this one), and the newest version at or below the anchor is
the parent's. The pass now carries the block's probe of its own output (`begin_with(.., touched)`:
the shard set's `holds_hint` or the residual's map on the leader, the elided output's thin bundle
and shards or the whole bundle on the follower), the reader takes it at open, and a lookup in a
part not yet finished answers an account the block did not write (counted in `flat_hits`, and
again in `flat_hits_parent_probe`) and falls back with `unwritten` only for one it wrote. No
cheaper exact rule was found: the child's stack read probes the same output anyway, and the
probe costs one index lookup only in the ~1-2 ms window the pass runs. Test:
`verify_and_on_answer_as_the_stack_through_named_builds_and_running_passes`.

**The 9 cuts and 37.6k `off_lineage`.** Two are the start-up (blocks 1 and 4). The others fall
on every multiple of 1024 (1024, 2048, ...): at the QMDB checkpoint compaction ("compacted the QMDB
log into a new checkpoint block", logged during block 1022) the leader builds the last two
heights again on an ordinary payload job (two `flat table shadow` lines for 1022 and 1023). The
table keeps the first builds (a block at or below the tip is not written), so the replacement's
child cuts; the off-lineage reads are those replacements' batches, a few builds a cut. Not fixed:
replacing the tip would need the writes undone, for one cut in 1024 blocks.

**The pass's cost in the leg (median 5.5 ms against the microbench's 1.06).** Of the 5.5 ms,
binning is 3.4 (bench 0.47) and the puts 1.55 (bench 0.45); the queue wait is 27 us. Binning
walks the batches' `BundleAccount` maps cold (the bench walks a dense vector), and both steps run
on a node pinned to 16 physical cores where the child's 32 build threads are executing. It is off
the child's path now.

**Stage 1 (`N42_FLAT_TABLE=verify` and `=on`).** The direct path's parent read
(`TimedDb::get_account`) goes through the batch's table reader in every mode:
- `verify` reads every parent read from the table and from the stack, compares them, returns the
  stack's answer, and logs a difference as an ERROR line (`flat table verify mismatch`, the first
  64 in full) and counts it (`flat_mismatches`, `flat_mismatches_total`); fills as shadow does.
- `on` returns the table's answer on a hit and reads the stack only on a fallback (installing the
  answer as a fill when the probe allows).
- `shadow` is unchanged (`N42_FLAT_TABLE_SAMPLE` applies to it only).

What a hit costs on the `on` path: the address hash is arithmetic; the reader's checks read the
table's control words (`pending`, `done`, `epoch`, `tip`, `writing`, shared and normally cached);
then one dependent level of memory, the bucket's 128 bytes -- two adjacent 64-byte lines loaded
together under the bucket's sequence word, read twice (before and after). A hit in a part the
running pass has not reached adds the parent-output probe (an index lookup). The answer is built
as an `AccountInfo` with the empty code hash and no bytecode (`info_of`): no allocation. What is
still paid after it is the batch's own: the account goes into the batch's cache and is written
into its output map as a `BundleAccount` at the batch's end, as before (stage 3's subject).

Tests: `verify_and_on_answer_as_the_stack_through_named_builds_and_running_passes` (both modes
against the state on a chain filed under builder hashes and read by sealed ones, read before any
part is finished, after some puts, after every part and after the pass, and one block behind: the
stack's answer every time, no cut, parent-probe hits and true `unwritten` fallbacks both seen), and
`the_flat_table_shadow_answers_as_the_parent_state` (batch runs in verify and on mode give the
reference results, off the lineage too).

Log fields (`flat table shadow`, every mode): `role`, `mode` (`shadow` / `verify` / `on`), `number`,
`flat_reads`, `flat_hits`, `flat_hits_parent_probe`, `flat_fb_older_than_prev`, `flat_fb_off_lineage`,
`flat_fb_stale`, `flat_fb_not_representable`, `flat_fb_bucket_full`, `flat_fb_empty`, `flat_fb_busy`,
`flat_fb_unwritten`, `flat_off_lineage_batches`, `flat_mismatches`, `flat_mismatches_total`,
`flat_fills`. In `verify` and `on`, `flat_reads` counts every parent read.


### The late plan body (after the stage 1 legs)

Code notes for the knobs that answer FT4's late bodies (the result is recorded in `PLAN_6M`).

- **Bounded wait, `N42_PLAN_BODY_WAIT_US`** (default 0, the old take). `QueueBest::take_prepared_body_within`
  polls the body's slot every 50 us up to the bound. The hook marks the slot done, so a hook that made
  no body ends the wait early. A body that arrives in time is used whole: keys, partition, transactions,
  senders, hashes and the root ahead. A Late build pays all of these inline, not only the 25 ms keys pass:
  FT4a's late builds show `evm2_pre_exec_us` 37 ms against 1.6 ms, plus `tx_root_ms` and `commit_body_ms`
  6-8 ms each. The wait is logged as `plan_body_wait_us`.
- **Parallel keys, `N42_LATE_KEYS_PARALLEL=1`** (default off). The fallback when the wait runs out: a
  build's own keys on the build pool (`candidate_keys`, from 4,096 candidates). The keys are identical in
  value and order to the serial pass and to the body's (test
  `late_keys_on_the_build_pool_are_the_prepared_and_the_serial_keys`). The partition and the seal's body
  are still made inline on that path.
- **Where the body's 21 ms goes.** The body now logs its phases on the build line: `plan_body_cands_us`,
  `plan_body_keys_us`, `plan_body_txs_us`, `plan_body_bytes_us`, `plan_body_groups_us`,
  `plan_body_root_us`. On a quiet box with its 8 threads (`plan_body_prep_bound`, 200k candidates,
  `ci/flat/late-body-timing.log`) the body takes 11.2 ms:

  | phase | time |
  |---|---|
  | transactions cloned, with senders and hashes | 5.3-7.5 ms |
  | keys | 2.7-3.3 ms |
  | candidates out of the frames | 1.7-2.2 ms |
  | partition | 0.7-1.5 ms |
  | bytes | 0.3 ms |

  The leg's 21 ms is the same work on a loaded node. The body reads no state, so the flat table does
  not touch it, and its keys pass is already parallel. The cheap levers are its pool and its placement:
  - `N42_PLAN_AHEAD_BODY_THREADS`, 8 by default;
  - its threads are not placed by the core layout either.

  Dropping the transactions' clone (the largest phase) would mean the block body holding the pooled
  transactions by reference through the seal and the encode, which is a change to the payload's types,
  not a knob.

### The engine thread (after FT8)

The coordinator's FT8 notes name reth's engine thread as the serial server
behind the builder's anchor wait: ~30 ms of its CPU per full own block. What
it does per block on the X22 profile, one shared execution layer
(`F7_EL_MAP=0,0,0,0,0,0,0`, import-once), read from the code and the FT80 leg:

| step on the `engine` thread | cost per full block |
|---|---|
| `InsertExecutedBlock`: outdated/held checks, `N42TreeValidator` hook (deferred trie sort spawned, not run), `insert_executed`, pending block, `CanonicalBlockAdded` event | ~5-10 us ("Block added ... elapsed=5us") |
| the own block's `newPayload` (sent behind the answer under `N42_STATE_READY_WITHOUT_MERGE`, carrying the 200,000 transactions as the safety net for a dropped insert): invalid-ancestor check, then `insert_block_or_payload`'s already-held branch, which converts the payload only to drop the block | 29.0 ms user CPU p50 (`new_payload_thread_user_cpu_seconds`), `total_duration` p50 29.1 ms |
| -- inside it: `find_or_take_sealed` finds the kept block *shared* with the tree's executed insert (`N42_HANDOFF_MOVE_BODY` / `N42_HANDOFF_NO_CLONE` keep the insert's `Arc`), so `N42_ENGINE_TAKE_SEALED`'s move cannot move it and copies the body; reth frees the copy on the same thread | the copy ~14 ms and its free ~3 ms at 163k (`bench_vote_road_copies`), more under the leg's memory traffic |
| each validator key's forkchoice (about six a block on the shared layer), `make_canonical`, the canonical notification | ~20-70 us each ("Canonical chain committed elapsed=") |
| persistence completion: persisted blocks out of the tree and the in-memory state (the frees of whatever the tree held last) | the remaining ~1 ms of the 30 |

The followers on the shared layer import nothing (the import-once registry
answers their keys), so their engine work is their forkchoices. So the 30 ms
is candidate (i), and almost all of it is one wasted copy: `MOVE_BODY` took a
10 ms clone off the hand-off and the take-sealed move it relied on became a
copy on the engine thread.

`N42_SKIP_OWN_NEW_PAYLOAD=1` (bench-gated: refused without
`N42_BENCH_UNSAFE=1`) does not send that `newPayload` once the tree's insert
hook has said it kept the block (`engine_steps::wait_accepted`, at most
250 ms, else it is sent as before and executes a dropped insert). With the
insert kept, reth's answer is `AlreadySeen(Valid)` and nothing in the tree
changes, so the block and state the engine holds are the insert's either way;
the skipped work is the copy and the invalid-ancestor lookup of a parent this
node built on. Every own block now prints "own block's engine-thread steps":
`insert_queue_us`, `insert_hook_us`/`_cpu_us`, `np_queue_us`,
`np_convert_us`/`_cpu_us`, `np_convert_road` (`taken`, `copied_shared`,
`copied_owned`, `decoded`), `np_convert_lock_us`, `np_convert_copy_us`,
`np_after_convert_us` (the free and the reply's wake-up), `np_us`,
`np_skipped`, `accept_wait_us`. A leg without the switch says how much of
the engine thread's 30 ms is the copy (`np_convert_copy_us`), how much the
free (`np_after_convert_us`) and how much the queue in front of each message.

## 6. Not proposed

- Changing the QMDB entry, key or index layout: the view is 3% of the fills.
- Storing balances in the QMDB index bucket: same reason, and the index is rebuilt from the
  entry file, which the table need not be.
- Dense account ids: measured flat (design B); the table needs no id.
