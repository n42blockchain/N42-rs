# CP1: a Profile-1 checkpoint start (DRAFT)

Status: **DRAFT**: rulings of n42-58 applied, 2026-11-30 (two rounds; n42-26's and gov5's reviews of
98dd2b970 included); open for cross-client review. Proposed by n42-rs
(first draft 95b7edb91). Code reading only; nothing here has been run. Line numbers refer to n42-rs
`origin/main` f4fbefa8a.

CP1 starts a Profile-1 (P1) execution layer and validator at a committed height H of a running chain from
files alone, with no history below H, no trust switch and no environment override. It builds on gate 4a's
snapshot bundle (`docs/PROFILE1_SNAPSHOT_JOIN.md`, passed in both directions on 2026-11-25 per
`docs/MIXED_PRODUCTION_STATUS.md:282`). Most of the verification exists today. The new work is listed in
section 8. Every item is marked **[exists]**, **[in progress]** or **[new]**.

## 1. Notation

- H is the pivot, a committed block. P1 runs deferred execution at depth 1, so header N carries the execution
  of N-1. The state after H is therefore certified by **header H+1**, not by header H
  (`PROFILE1_SNAPSHOT_JOIN.md` "What the standard fixes"; `init_snapshot.rs:270`). "The root" below always
  means `header(H+1).stateRoot`. A pairing of the snapshot with `header(H).stateRoot` is refused.
  **Ruling 1 (n42-58):** the anchor CommitQC certifies block H+1, or a later block plus the header chain down to
  H+1. The state at H is accepted only if the root recomputed from the FMT_03_TOMBSTONE (`N42QMDB\x03`) tree equals that committed
  `header(H+1).stateRoot`.
- **Format names (n42-58):** a portable snapshot is named by its magic byte, never "v1"/"v2":
  - FMT_01_V1 (`N42QMDB\x01`): every slot with its key and value. Refused on P1.
  - FMT_02_LEAF_FORM (`N42QMDB\x02`): gov5's leaf-form. gov5-internal, not CP1. n42-26's code names this magic
    `PORTABLE_SNAPSHOT_MAGIC_V2`, and n42-rs's `PortableFormat::V2` means `\x03`. Hence the byte names.
  - FMT_03_TOMBSTONE (`N42QMDB\x03`): the canonical tombstone layout (`QMDB_COMPACTION_DESIGN.md` §6). The
    only CP1 form.
- n and f are the size of the genesis validator set and f = (n-1)/3. G is the genesis hash, computed from the
  genesis file. Under AM39 that hash covers `extraData = configDigest`.

## 2. Inputs (files only)

| Input | Content | Today |
| --- | --- | --- |
| genesis | the P1 genesis file, which already passed P4 and AM39 | [exists] |
| `qmdb.bin` | the portable QMDB tree at H, labelled (chainId, G, H, hash(H)) | [exists] FMT_03_TOMBSTONE (`N42QMDB\x03`) only |
| `state.jsonl` | reth `init-state` JSONL: a `{"root": ...}` line, then accounts in ascending address order | [exists] |
| `state.jsonl.header.rlp`, `next-header.rlp` | headers H and H+1 | [exists] |
| `commit-qc.bin` | the SYNC §5.2 `commit_qc/1` payload: one CommitQC, plus headers from the QC's block down to max(H-255, 1) | [exists] |
| `bundle.json` | manifest **`n42-cp1-bundle/1`** (ruling 6): chain, G, pivot, post-state root, depth 1, anchor, and the sha256 of every file | [new] name; checks [exist] under gov5's old name `n42-profile1-snapshot-bundle/1` (`snapshot_bundle.rs:81-111`) |
| floor evidence | the shipped QC's view q plus fleet views read at start (v1.3, section 6), later V14-1 reports | [new] |

Ruling 6: a P1 reader accepts only `n42-cp1-bundle/1`. gov5's old name `n42-profile1-snapshot-bundle/1` is
accepted only by non-P1 tooling. No input is a `--skip-*`/`--trust-*` flag or an `N42_*` variable. The one
operator-supplied number, the v1.3 transitional vote floor, is bounded from below by verified sources (section 6).

## 3. Anchor: a CommitQC under the genesis set

1. The CommitQC must name H+1, or a descendant H+k together with the header chain H+k..H+1 (ruling 1). It is either embedded in a header of the payload, which B1
   guarantees once a few blocks have passed, or given separately. It must verify as a commit-domain QC with a
   zero changes hash and a quorum of the **genesis** validator set, over the signing domain `chainId ‖ G`
   (E2, E10, E11, E13). **[exists]** `check_anchor_chain`, `init_snapshot.rs:559`, using
   `verify_profile1_qc` against `chain_header_rules(chain)`. A commit-domain QC with a **non-zero changes hash is
   refused**, not merely unexpected: on P1 the set never changes (AM5), and `verify_profile1_qc`
   (`h2-consensus/src/header_rules.rs:542-565`) verifies the aggregate signature over the commit message built
   with `changes_hash = B256::ZERO` (`protocol/quorum.rs:678`). A QC signed over any other changes hash fails
   verification. The same holds for every QC embedded in H+1..H+k.
2. Headers H+1..H+k link parent to child, H+1's parent is hash(H), and every header passes the chain's header
   rules: its fields, the proposer's seal, and any embedded QC. **[exists]** `init_snapshot.rs:559-600`,
   `bundle_anchor` `:403`.
3. **Why one QC is enough to reach G.** The QC's signatures are made over `chainId ‖ G`, and G covers the AM39
   digest. A quorum of the genesis set therefore certified H+k *on this chain and this configuration*. A header
   chain back to block 0 adds nothing to that binding. The headers below H, max(H-255, 1)..H-1, are carried only
   so that `BLOCKHASH` works. They must link down from H (`check_ancestors`, `:449`), and they must reach G only
   when they reach block 1. `parentBeaconRoot` (the committee-pool evidence) is checked as a header field
   under rule 2. It is not needed for the binding.
4. **Epochs.** On P1 the set is fixed at genesis (AM5; STANDARD :1181, "the fixed genesis set ... the view's set
   once E2 lands"). `epochLength` (A18) changes no verifier set, so a CP1 at any height verifies against the
   genesis set. A later profile with set changes (E2 / AM40) must also ship the chain of set transitions from
   genesis to the QC's epoch, each one certified by the outgoing set, or a header whose state commits to the
   set. CP1 as written is **P1-only** and must refuse a genesis whose profile allows set changes.

## 4. State: the root is recomputed, nothing is trusted

1. **QMDB tree.** `verify_portable_stream` (`twig-core/src/qmdb_compat.rs:316`) streams the file. It hashes
   every live slot's leaf from (key, value). It takes each kind-2 tombstone's leaf hash and each kind-3 dead
   twig's leaf root as inputs. It recomputes every twig's leaf root, its active-bit hash and its twig root
   (`:372-416`), folds the upper tree (`fold_portable_twig_roots`), checks the Blake3 trailer, the tombstone
   count and the contiguous slot order, and compares the result with the claimed root. `init` then requires
   that root, the label (H, hash H), chainId and G to equal the anchor's (`authenticated_tree`, `:603-634`). It
   rebuilds the tree twice more (`verify_and_build` at `:627`, `initialize_from_portable` at `:338` /
   `node_state.rs:3145`). **[exists]** No root, twig root, active bit or upper node is taken from the file. The
   only hash-only inputs are the dead slots, which the recomputed root commits to. A wrong dead leaf changes the
   root and is refused, and no reader at H ever needs a dead payload.
2. Kind 3 is accepted only aligned at a twig boundary, with `count == 2048`, inside the log
   (`check_dead_twig_run`, `portable_v2.rs:118`). Its bits are all zero by construction (`qmdb_compat.rs:388-394`).
   This covers gov5's "hollow" twigs, which have no leaf blob and no live slot, as long as the twig is full.
3. **State dump.** QMDB keys are hashed and its leaves hold only code hashes. The dump is still needed for
   address and slot preimages and for bytecode, but **it never contributes to the root**. Every row is
   authenticated against the rebuilt tree (`DumpCheck`, `:641`). Each account leaf must equal
   `encode_gov5_account_value(nonce, balance, keccak(code))`, which binds the code. Every non-zero slot must be
   the tree's leaf, and a zero slot must be absent. Addresses must be strictly ascending. At the end, every live
   leaf must be covered, the EIP-161 empty accounts that QMDB keeps (leaf `[0]`) included: an empty-account leaf
   without a dump row is refused (`finish`, 2026-12-14), because the plain state execution reads would not carry
   it and a later 0-value touch would delete it on gov5 only. The dump's own root line must also equal the
   anchor root (`:309`). **[exists]**

   Since `810826244` rs's `export` writes a row for every `[0]` leaf it can name (an empty account in its
   state, the Prague system caller) and fails rather than write a dump `init` would refuse; `anchor` writes
   gov5's empty-account counters with `empty_counts_complete: true` only when every `[0]` leaf has its row,
   and refuses otherwise. A snapshot rs exported before `810826244` -- a devnet `LATE_SNAPSHOT` directory
   included -- has no rows for those leaves and is refused by `init`: export it again.

   An empty row that carries `"code": "0x"` is stored with bytecode hash `KECCAK_EMPTY` rather than none
   (`write_state_v2` hashes whatever code a row names). Both read as an account without code, so execution
   is the same; it is left as is.
4. **Append position.** The slot the next write takes is not in the root, so `init` checks it apart. A kind-2
   record with an all-zero leaf hash is refused at any slot of the file. A bundle's `qmdb_next_slot` is required
   and must equal the position the file's records come to: `init` reads `qmdb.bin` through for it before it opens
   the datadir, and compares again on the tree it built before it writes a row of the state. A refusal names both
   numbers. A last twig that is full and wholly dead is a state like another (the position is then a multiple of
   2048). Without a bundle there is nothing to compare with; `init` prints the position and says so.
5. **Manifest fields.** `deferred_depth`, `post_state_root`, `anchor_block_number`, `anchor_block_hash`,
   `anchor_qc_view` and `anchor_lowest_header` are compared with the headers and the CommitQC before the datadir is
   opened; `accounts`, `storage_slots` and `qmdb_live_leaves` with what `init` read, before the forest is restored.
   A refusal names the field, its value and the files' value. In `state.jsonl` a slot key is `0x` and 64 hex
   digits, and no slot stands twice in one account. The genesis allocation that opening the datadir wrote is
   cleared before the dump's rows go in, and the state tables' own row counts must then be the dump's.
6. **`n42-cp1-bundle/2`.** The format's name alone decides how a bundle is read. Under `/2` every field of the
   manifest is required, in its type and once, and `files_sha256` lists exactly eight files: `next-block.rlp` and
   `codes.bin` are new, `block.rlp` no longer optional. Both blocks must have the header's bytes and the
   transactions and rewards its roots name. `codes.bin` holds the code of every live account with code, once each
   (`u32 LE length ‖ code`, ascending by keccak), and no other; `init` compares it with the code hashes in the
   live leaves of `qmdb.bin`. State rows are read to the letter: five known names, each at most once, every value
   in its written form, no empty line, a newline at the end. All of it but the rows is checked before the datadir
   is opened. `next_state_root` is checked for its form only, `root_label` and `anchor_domain` to be texts, and the
   output says so. Under `/1` these parts are ignored and named in the output, but for `next-block.rlp`: one that is
   listed must be block P+1, and one that is in the directory and not listed refuses the bundle. `anchor` writes `/1`.
7. **On disk.** `init` marks the datadir (`qmdb/IMPORT-STATE`) before its first write and clears the mark as its
   last step; the node refuses a datadir whose import did not finish or was refused (`qmdb/INIT-REFUSED`), at
   genesis too: import again into a new empty directory. Before the last step `init` loads the tree again from
   disk and compares its root and append position with what it imported. The first start after an import must find
   the recorded root (`qmdb/forest.roots`) and is refused without it.
8. Both files come from one frozen copy of the node at H. An exporter writes the bundle only after its own
   forest root equals the header's: gov5 `n42-qmdb-export`, `n42-init-snapshot export` `:821`.

## 5. Accepted export forms (finding 2; ruling 2: FMT_03_TOMBSTONE only)

- **FMT_03_TOMBSTONE (`N42QMDB\x03`, the canonical tombstone layout, `QMDB_COMPACTION_DESIGN.md` §6): accepted.** It is the only
  form P1 accepts (`profile1_format`, `:353`). gov5 writes it with `n42-qmdb-export --format v2` (gov5's flag name for FMT_03_TOMBSTONE)
  (`WritePortableSnapshotTombstone`, gov5 `lib/qmdb/portable_tombstone.go`, on gov5 main). That writer needs
  no `--qmdb-history`. It writes a dead slot from the twig's leaf blob, or else from the dead row. It writes a
  full twig with no live slot as kind 3 from the frozen leaf root, so a full hollow twig is fine. It fails,
  correctly, on a dead slot that has neither a blob nor a row: "dead slot %d has neither a row nor a leaf hash".
- **FMT_01_V1 (`N42QMDB\x01`): refused on P1** (P5). gov5 cannot write it from a tree that drops dead rows anyway ("entry
  log is not contiguous at slot 0").
- **FMT_02_LEAF_FORM (`N42QMDB\x02`, gov5 `--leaf-form`, gov5 `lib/qmdb/portable_v2.go`): not accepted by n42-rs.**
  `PortableFormat::of_magic` knows only `\x01` and `\x03` (`portable_v2.rs:65-75`), so the stream is refused with
  `UnsupportedVersion` (`qmdb_compat.rs:322`). The layout differs from FMT_03_TOMBSTONE. After the header (with numTwigs and
  liveCount), it has, per twig, the frozen leaf root, the 256-byte active bits and a tag: 0 hollow, or 1 followed
  by one leaf hash per appended slot. Then come the live entries only, (slot, key, len, value). Leaf-form is
  also **not canonical**: whether a twig is hollow depends on that node's leaf store. A reader could still
  recompute every root. It would recompute a tagged-1 twig's leaf root from its leaves and require it to equal
  the stated frozen root. It would require `hash_leaf(key, value)` of each live entry to equal `leaves[slot]`,
  require the live set to equal the set bits, and require a hollow twig to carry zero bits. It would recompute
  the bits hash, twig roots and upper root. **Ruling 2 (n42-58):** FMT_03_TOMBSTONE is the only CP1 form. Leaf-form stays a
  gov5-internal intermediate, and no client implements a `\x02` reader for CP1. If gov5 cannot write FMT_03_TOMBSTONE from a store (a partial hollow twig with no rows), the fix is a
  FMT_02_LEAF_FORM→FMT_03_TOMBSTONE converter, or a re-replay with `--qmdb-history` (about 6 h, same roots). It is not a second
  importer.

**Reader vectors [exists, this branch].** `crates/n42/twig-core/testdata/cp1/` holds four small
FMT_03_TOMBSTONE files written by n42-rs's canonical encoder, plus `cp1_fmt03_vectors.json` with each file's
sha256, root, nextSlot, live count and record counts (chain 1143, genesis `0x11..11`, block 42, hash
`0x22..22`). The cases are a full hollow twig as one kind-3 record (`cp1_fmt03_hollow_twig`), tombstones across
the twig 0/1 boundary (`cp1_fmt03_tombstones_across_boundary`), an open partial twig with tombstones
(`cp1_fmt03_open_twig`), and an open twig with no live slot, which is tombstones and never kind 3
(`cp1_fmt03_open_twig_all_dead`). The test `cp1_vectors.rs` checks them byte for byte against the encoder, the
streaming verifier and a full decode and rebuild. A reader passes when it accepts each file and recomputes the
listed root. Regenerate with `N42_REGEN_CP1_VECTORS=1 cargo test -p n42-twig-core regenerate_cp1_vectors --
--ignored`.

## 6. Vote floor: VAT(q + 1) from a verified source

**Tenure (v1.4 amendment, n42-58 2026-12-01; supersedes every "+ 2" below where they differ).** On Profile 1 a TC of
view t moves the fleet to VAT(t) = ViewAfterTimeout(t, leaderTenure, epochLength), the next tenure-window start
(clamped to the epoch boundary), not t + 1. So the CP1 lower bound is **VAT(q + 1)**, the hand floor is
**max(VAT(q + 1), VAT(L) + 1, VAT(F) + 1)** (L = the key's last signed view when known from its stopped process, F =
highest current view read from >= 2f+1 members), and V14-1's floor is VAT(N0) (`docs/V14_SPEC_DRAFT.md`). At
`leaderTenure` 1 VAT(t) = t + 1 and these are the q + 2 / fleet view + 2 forms written below. The replay genesis
has `leaderTenure` 8, `epochLength` 200: there q = 41,000 gives VAT(41,001) = 41,008, not 41,002.


A CP1 validator starts with no consensus journal. AM43 applies: no Round-1 vote, CommitVote or proposal at or
below `W0 + 2`, Timeouts allowed, and the floor persisted with the first journal write (h2-node
`persistence.rs:40-52`). Today the node either takes `--consensus.vote-floor` or abstains
(`h2_validator.rs:632-639`).

- **q** is the highest view of any verified certificate in the bundle: the anchor CommitQC and every QC/TC
  embedded in headers H+1..H+k, all verified as in section 3. q proves only that the fleet reached view q when
  the bundle was made. It is not by itself a floor, because the key may have voted later, up to C_max(now) + 1.
  **Ruling 3:** VAT(q + 1) (q + 2 at tenure 1) is a **hard lower bound**: the node refuses any floor below it. This is consistent with
  floor = W0 + 2, since q <= W0.
- **v1.4 source: V14-1** (`/rpc/view_report/1`, `docs/V14_SPEC_DRAFT.md` on `docs/v14-spec-draft`). It needs
  2f+1 fresh nonce-signed reports, and W0 is their highest verified certificate. **[new: v1.4]** It replaces the
  transitional rule below.
- **For which keys.** The transitional rule below is for a first start from a bundle with a key whose own last view
  is known. It is not for a key whose record is lost: how that floor is worked out is in `docs/OPERATOR_FAULTS.md`,
  section 10, "Working out the floor".
- **v1.3 transitional rule (ruling 4), until V14-1 ships. The split is agreed (n42-58, n42-26, gov5):**
  - *Runbook:* the operator reads the fleet view from the RPCs of at least 2f+1 members at start, takes the
    highest, and passes `--consensus.vote-floor` >= max(VAT(q + 1), VAT(L) + 1, VAT(F) + 1) together with an evidence string
    (the members read and their views). This is how a key that signed before starts in the replay round instead
    of abstaining forever.
  - *Node:* it enforces only floor >= VAT(q + 1), with q computed by the node from the bundle as above. It refuses the
    start otherwise. It logs the floor, q and the operator's evidence string in its start log, as in runbook S6
    (`TESTNET_V13_UPGRADE.md` on `docs/testnet-v13-upgrade`). **[new]**
  - A key that has never signed (runbook S3) still gets at least q + 2 on a CP1 start. The RPC-read fleet view
    is not signed, which is why V14-1 replaces this rule.
- **Until rs enforces it (n42-58, 2026-12-01).** n42-rs has no node-side CP1 floor check yet (`--consensus.vote-floor`
  takes a raw number, `h2_validator.rs:217-219`). Until it exists, every rs start from a CP1 bundle, the replay round
  included, passes `--consensus.vote-floor` explicitly with max(VAT(q + 1), VAT(L) + 1, VAT(F) + 1), the value
  computed independently by two clients' VAT functions (rs `LeaderSelector::view_after_timeout`, gov5
  `ViewAfterTimeout`, n42-26 `view_after_tc`) and recorded with the evidence string. Work item: rs enforces
  VAT(q + 1) from the bundle at start, with a test that a lower floor refuses the start and VAT(q + 1) is accepted,
  at tenure 1 and at tenure 8.
- Without a floor the node keeps AM43's v1.3 behaviour: Timeouts only, `journal missing, no floor source,
  abstaining`.

## 7. No history below H

`init` stores dummy headers (zero hash, not indexed by hash) for 1..max(H-255,1)-1, real headers for the last
255, and empty bodies and receipts below H (`setup_with_ancestors`, `:468`). The joiner serves bodies only from
H+1 (SYNC §5.3.8). **[new]** Proposed common behaviour for all three clients (ruling 5):

- **Lowest available block.** A new method `n42_lowestAvailableBlock` (no parameters) returns
  `{"number": "0x<H+1>", "hash": "0x...", "stateFrom": "0x<H>", "headersFrom": "0x<max(H-255,1)>"}`:
  `number` is the first block with a body and receipts, `stateFrom` is the first block whose state is readable,
  and `headersFrom` is the first real header. `hash` is always the hash of block `number`. A genesis-synced node
  returns 0 for the three numbers and the **genesis hash** (not a zero hash): block 0 is stored for real, and a
  zero hash would be a sentinel a caller could mistake for a real value (n42-26 proposed zeros; **final**, n42-58
  ruling 2026-11-30).
- **Error.** Any JSON-RPC request that needs a block, header, body, receipt, log, trace or state below what
  the node holds fails with code **`-32010`** (decision, see below), message **`"block below the snapshot"`**, and
  `data = {"requested": "0x<n>", "lowestAvailableBlock": "0x<number>", "stateFrom": "0x<H>",
  "headersFrom": "0x<...>"}`. This covers `eth_getBlockBy*`, `eth_getHeaderBy*`, `debug_getRawHeader`,
  `eth_getBalance` and friends at an old tag, and an `eth_getLogs` range starting below `number`. A header
  request between `headersFrom` and H returns the real header, since those are stored with their hashes.
- **By hash.** A request by hash for a block below `headersFrom` returns `null` (unknown), not -32010: a node
  cannot tell from a hash alone that it names a block below the snapshot, and dummy headers are not indexed by
  hash (n42-26 `feat/cp1-fmt03` `106c6a9`; **final**, n42-58 ruling 2026-11-30).
- **Error code decision: -32010.** It is in the JSON-RPC server-error range (-32000..-32099). It collides
  neither with EIP-1474's codes (-32000..-32005, -32700, -32600..-32603) nor with n42-26, which uses -32001
  ("invalid admin token", "JMT not enabled"). gov5 uses no -32001 today and accepts either. `data.lowestAvailableBlock`
  is the discriminator a caller should test, not the code alone.
- **`earliest` (decision).** The tag `earliest` maps to the lowest block the node can serve for that kind of
  request: `headersFrom` for `eth_getHeaderByNumber` / `debug_getRawHeader`, `number` (H+1) for
  `eth_getBlockByNumber` (a block needs its body), `stateFrom` (H) for state reads, and `number` for
  `eth_getLogs` `fromBlock: "earliest"`. An explicit number below that bound (including `fromBlock: 0`) returns
  the -32010 error. Reason: wallets and explorers send `earliest` and `fromBlock: 0` routinely. Mapping the tag
  keeps them working, while an explicit old number still fails loudly instead of silently returning a
  truncated range. Block 0 itself is the one exception: genesis is stored for real, so `0x0` returns the genesis
  header and block. **Never** a dummy header, for any tag or number.
- **Logs by block hash.** `eth_getLogs` with the `blockHash` of a block below H+1 returns `[]` (the block has no
  receipts), never an error from its missing body; rs points an `eth_newFilter` with such a hash at H, whose
  receipts are stored empty, so its polls return `[]` too (and refuses it with -32010 if H's own hash is not
  held, since a filter needs a block).
- **Transactions by hash.** A transaction or receipt below H+1 is not held, so `eth_getTransactionByHash` and
  `eth_getTransactionReceipt` return `null` and `debug_traceTransaction` returns the unknown-transaction error
  (rs: reth's -32000 "transaction not found"), as for any unknown hash.
- **Snapshot height.** `init` refuses a snapshot head below block 2: rs tells a snapshot start from a genesis sync
  by its stored bodies (genesis and H only), which at H = 1 look like a synced node's first block.
- **P2p.** `bodies_by_range` and `block_by_hash` below H+1 answer as for an unknown block (an empty response),
  as today (SYNC §5.3.8).
- **Never** serve reth's zero-hash dummy header (blocks 1..headersFrom-1, `setup_with_ancestors`). Today a
  lookup by number can return one. The fix gates the lookup on `headersFrom` before the provider is read.

## 8. What each client implements

| Item | n42-rs | gov5 | n42-26 |
| --- | --- | --- | --- |
| Bundle export, FMT_03_TOMBSTONE snapshot + dump at a frozen H | [exists] `export --bundle`, `anchor` | [exists] `n42-qmdb-export --format v2`, `n42-reth-state-dump --bundle`; `--bundle` from a running member already checks header(P+1).Root (`snapshotjoin.PostStateHeader`) | [new] |
| Anchor check (§3) | [exists] | [exists] (gate 4a) | [new] |
| Stream root recompute + dump coverage (§4) | [exists] | [exists] `verifyExportValue/Coverage` | [new] |
| Refuse FMT_02_LEAF_FORM / FMT_01_V1 on P1 (§5) | [exists] | [new] `fix/cp1-conformance`: P1 import must require `\x03` (accepts `\x01` today, root still checked) | [new] |
| `refuse_process_overrides` in the init binary | **[in progress]** (b) (n42-init-snapshot never calls it today, so a forbidden variable set during init is not refused, although init reads none) | [new] `fix/cp1-conformance`: init-snapshot does not run the env refusal | [new] |
| Streaming FMT_03_TOMBSTONE import at 140M slots | **[in progress]** (a) (`init` reads the whole file today, `:315`, and builds the full tree 3 times) | check | [new], moderate: streams straight into its split leaf tree (~68k twigs, ~20 MB, plus the live index) |
| Devnet test: init-snapshot then the P1 header-0 check | **[in progress]** (c) | [new] | [new] |
| Manifest `n42-cp1-bundle/1`, old name only off P1 (§2) | [new] | [new] `fix/cp1-conformance` (rename) | [new] |
| FMT_03_TOMBSTONE reader vectors pass (§5) | [exists] | [new] | [new] |
| Floor: VAT(q+1) hard bound, v1.3 transitional rule, start log (§6) | [new] | [new] | [new] |
| Floor from V14-1 (§6) | [new: v1.4] | [new: v1.4] | [new: v1.4] |
| `n42_lowestAvailableBlock`, error -32010, `earliest` mapping, no dummy header (§7) | [new] | [new] | [new] |
| devnet-fleet `LATE_SNAPSHOT` with anchor | [new] (`devnet-fleet.sh:126-129` passes no `--anchor`, so it fails on any deferred chain; use `profile1-round.sh snapshot-join`) | - | - |

n42-26's order: the `\x03` streaming reader, then the anchor and bundle checks, then the floor bound and start
log, then section 7. The dry run ships gov5's old manifest name `n42-profile1-snapshot-bundle/1` as a one-off
exception to ruling 6.

## 9. Test plan

1. **Devnet round trip** (`scripts/profile1-round.sh snapshot-join`, AM39 genesis). Export from a member at H, then
   `init --bundle` into a wiped member. Check that the start passes the AM39 header-0 check. This is untested:
   gate 4a predates AM39, but init writes header 0 through `N42ChainSpec` + `N42Node` (`:237`), the same path as
   `profile1_init` (`main.rs:65-75`); rs work item (c). Check that the member pulls H+1.. and has equal hashes.
   Check that it abstains without a floor, refuses a floor below VAT(q + 1) (at tenure 1 and on a tenure-8 genesis), and votes with a floor that satisfies the
   v1.3 transitional rule. Run once with a never-signed key (S3) and once with a key that signed before.
   Check `n42_lowestAvailableBlock`, the `earliest` mapping and the -32010 error below H, including on a block number in the dummy
   range. Run both directions with
   gov5. Negative cases: a flipped byte in each file (sha256 and root refusals), a dump with one extra or one
   missing row, a QC from another genesis, a QC naming only H (refused: the state after H needs H+1), a
   FMT_02_LEAF_FORM or FMT_01_V1 file, any `FORBIDDEN_ENV` variable set, a bundle whose chainId or genesis hash
   differs from the genesis file given to the node (refused by the manifest and by the snapshot label), and a
   valid bundle at H into a datadir that already holds blocks (init must refuse a non-empty datadir: today
   `init_snapshot.rs:280-290` refuses a datadir at any block other than H, but accepts one already at H; CP1
   tightens this to any block above 0).
2. **Large round**: chain 94 at about 14.57M blocks (about 8-9M live keys, about 140M slots; FMT_03_TOMBSTONE export about
   4-5 GB in 15-30 min, dump about 2-4 GB in 10-20 min, both from one frozen copy). Measure init time and peak
   RSS. Record the hollow-twig count from gov5's export log. Pass when the recomputed root equals
   `header(H+1).stateRoot` and the node follows the head.
3. **Operator note: memory per account (rs `feat/cp1-streaming-import`).** The QMDB snapshot streams one twig at a
   time; on a synthetic 40.96M-slot / 1.9 GB stream it took 17-26 s at about 694 MiB anonymous memory (key index,
   per-slot offsets, the 256 MiB entry write buffer; about 1.5 GB is the estimate at 140M slots, not measured). The
   dump check, however, reads one JSONL line per account and builds that account's storage map whole, so a single
   contract with millions of slots needs memory in proportion to it (roughly 100-150 bytes per slot). Before a large
   init, take the largest account's slot count from the exporter (gov5 reports it from its scan) and keep that much
   headroom. The entry log needs about the snapshot's size of disk inside the datadir.

## 10. Rulings (n42-58, 2026-11-30) and what is open

1. The anchor CommitQC certifies H+1, or a later block plus the header chain down to H+1. The FMT_03_TOMBSTONE root must equal
   that committed `header(H+1).stateRoot` (sections 1, 3).
2. FMT_03_TOMBSTONE is the only CP1 form; formats are named by magic byte. Leaf-form stays gov5-internal (section 5).
3. VAT(q + 1) is a hard lower bound on the floor (q + 2 at tenure 1; section 6, as amended 2026-12-01).
4. v1.3 transitional floor: >= max(VAT(q + 1), VAT(L) + 1, VAT(F) + 1), F from >= 2f+1 members' RPCs at start. The RPC read
   is a runbook step. The node enforces >= VAT(q + 1) from the bundle's highest verified view and logs floor, q and
   the evidence. V14-1 replaces it (section 6).
5. One common below-snapshot error, **-32010**, with `data.lowestAvailableBlock`, the method
   `n42_lowestAvailableBlock`, and the `earliest` mapping of section 7.
6. Manifest `n42-cp1-bundle/1`. The old name is accepted only by non-P1 tooling (section 2). A P1 reader
   MUST require `n42-cp1-bundle/1` and MUST refuse `n42-profile1-snapshot-bundle/1` with an error that says it is
   a pre-CP1 bundle name and the bundle must be re-exported. Writers write only the new name.
7. **Bundle-shape MUSTs** (n42-58, 2026-11-30, from n42-26 `feat/cp1-fmt03` ceccf1c), for all three clients:
   1. The bundle's header chain (`commit-qc.bin`) runs from the CommitQC's block P+k down to **exactly**
      max(P-255, 1), the 256 headers `BLOCKHASH` needs. A chain that stops short of it or goes below it MUST be
      refused, and so must one that holds headers above the QC's block.
   2. The CommitQC MUST name a block in P+1..=P+256, and the header chain MUST link that block to P+1. A QC
      beyond P+256 (or on P or below) MUST be refused.
   3. Headers (`state.jsonl.header.rlp`, `next-header.rlp` and every header inside `commit-qc.bin`) are raw
      canonical RLP only. Hex, trailing bytes and any encoding the header does not re-encode to MUST be refused.
   4. `init` MUST refuse a non-empty datadir: any stored block above 0, including a datadir already at P.

   n42-rs: `check_bundle_window`, `read_raw_header`, `snapshot_bundle::check_canonical` and the empty-datadir
   check in `init` (`feat/cp1-streaming-import` 289edf28a), with one test per rule and mutation checks of 1 and 4;
   the manifest rule in `snapshot_bundle::check_format` (016e79ad4).

Open for cross-client review: the field names inside `n42_lowestAvailableBlock` and the error `data`, and the
exact text of the start-log line.
