# State layout for the transfer read path (6M plan)

Status: design, 2026-11-19; stage 0 (shadow) built 2026-11-20 on `perf/flat-account-table`, see
"Stage 0 findings" below. Plan: `docs/PLAN_6M_2026_11.md`.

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
`flat_fb_not_representable`, `flat_fb_collision`, `flat_fb_empty`, `flat_fb_busy`,
`flat_off_lineage_batches`, `flat_mismatches`, `flat_mismatches_total`, `flat_fills`); the first eight
mismatches as `flat table mismatch` WARN lines with the address, the anchor, both answers and the
bucket's two ways. Fills are made on sampled reads only, so with the default sample the hit rate
measures what the writer passes cover; `N42_FLAT_TABLE_SAMPLE=1` gives stage 1's fill pattern.

## 6. Not proposed

- Changing the QMDB entry, key or index layout: the view is 3% of the fills.
- Storing balances in the QMDB index bucket: same reason, and the index is rebuilt from the
  entry file, which the table need not be.
- Dense account ids: measured flat (design B); the table needs no id.
