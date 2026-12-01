# CP1: a Profile-1 checkpoint start (DRAFT)

Status: **DRAFT**: rulings of n42-58 applied, 2026-11-30; open for cross-client review. Proposed by n42-rs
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
  H+1. The state at H is accepted only if the root recomputed from the v2 tree equals that committed
  `header(H+1).stateRoot`.
- n and f are the size of the genesis validator set and f = (n-1)/3. G is the genesis hash, computed from the
  genesis file. Under AM39 that hash covers `extraData = configDigest`.

## 2. Inputs (files only)

| Input | Content | Today |
| --- | --- | --- |
| genesis | the P1 genesis file, which already passed P4 and AM39 | [exists] |
| `qmdb.bin` | the portable QMDB tree at H, labelled (chainId, G, H, hash(H)) | [exists] `N42QMDB\x03` only |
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
   `verify_profile1_qc` against `chain_header_rules(chain)`.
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
   leaf must be covered except the EIP-161 empty accounts that QMDB keeps (`finish`). The dump's own root line
   must also equal the anchor root (`:309`). **[exists]**
4. Both files come from one frozen copy of the node at H. An exporter writes the bundle only after its own
   forest root equals the header's: gov5 `n42-qmdb-export`, `n42-init-snapshot export` `:821`.

## 5. Accepted export forms (finding 2; ruling 2: v2 only)

- **`N42QMDB\x03` (v2, the canonical tombstone layout, `QMDB_COMPACTION_DESIGN.md` §6): accepted.** It is the only
  form P1 accepts (`profile1_format`, `:353`). gov5 writes it with `n42-qmdb-export --format v2`
  (`WritePortableSnapshotTombstone`, gov5 `lib/qmdb/portable_tombstone.go`, on gov5 main). That writer needs
  no `--qmdb-history`. It writes a dead slot from the twig's leaf blob, or else from the dead row. It writes a
  full twig with no live slot as kind 3 from the frozen leaf root, so a full hollow twig is fine. It fails,
  correctly, on a dead slot that has neither a blob nor a row: "dead slot %d has neither a row nor a leaf hash".
- **`N42QMDB\x01` (v1): refused on P1** (P5). gov5 cannot write it from a tree that drops dead rows anyway ("entry
  log is not contiguous at slot 0").
- **`N42QMDB\x02` (gov5 leaf-form, `--leaf-form`, gov5 `lib/qmdb/portable_v2.go`): not accepted by n42-rs.**
  `PortableFormat::of_magic` knows only `\x01` and `\x03` (`portable_v2.rs:65-75`), so the stream is refused with
  `UnsupportedVersion` (`qmdb_compat.rs:322`). The layout differs from v2. After the header (with numTwigs and
  liveCount), it has, per twig, the frozen leaf root, the 256-byte active bits and a tag: 0 hollow, or 1 followed
  by one leaf hash per appended slot. Then come the live entries only, (slot, key, len, value). Leaf-form is
  also **not canonical**: whether a twig is hollow depends on that node's leaf store. A reader could still
  recompute every root. It would recompute a tagged-1 twig's leaf root from its leaves and require it to equal
  the stated frozen root. It would require `hash_leaf(key, value)` of each live entry to equal `leaves[slot]`,
  require the live set to equal the set bits, and require a hollow twig to carry zero bits. It would recompute
  the bits hash, twig roots and upper root. **Ruling 2 (n42-58):** v2 is the only CP1 form. Leaf-form stays a
  gov5-internal intermediate, and no client implements a `\x02` reader for CP1. If gov5 cannot write v2 from a store (a partial hollow twig with no rows), the fix is a
  leaf-form→v2 converter, or a re-replay with `--qmdb-history` (about 6 h, same roots). It is not a second
  importer.

## 6. Vote floor: W + 2 from a verified source

A CP1 validator starts with no consensus journal. AM43 applies: no Round-1 vote, CommitVote or proposal at or
below `W0 + 2`, Timeouts allowed, and the floor persisted with the first journal write (h2-node
`persistence.rs:40-52`). Today the node either takes `--consensus.vote-floor` or abstains
(`h2_validator.rs:632-639`).

- The CommitQC shipped with the bundle proves only that the fleet reached its view q when the bundle was made.
  It is not by itself a floor, because the key may have voted later, up to C_max(now) + 1. **Ruling 3:** q + 2
  is a **hard lower bound**: the node refuses any floor below q + 2. This is consistent with floor = W0 + 2,
  since q <= W0.
- **v1.4 source: V14-1** (`/rpc/view_report/1`, `docs/V14_SPEC_DRAFT.md` on `docs/v14-spec-draft`). It needs
  2f+1 fresh nonce-signed reports, and W0 is their highest verified certificate. **[new: v1.4]** It replaces the
  transitional rule below.
- **v1.3 transitional rule (ruling 4), until V14-1 ships.** An operator floor (`--consensus.vote-floor`) is
  allowed only if it is >= max(q + 2, fleet view + 2), where the fleet view is read at start from the RPCs of
  at least 2f+1 members (the highest view among them). The node records the floor, q, the members it read and
  their views in its start log, as in runbook S6 (`TESTNET_V13_UPGRADE.md` on `docs/testnet-v13-upgrade`). A
  key that signed before therefore starts through this rule and does not abstain forever, which matters in the
  replay round. A key that has never signed may still use floor 0 (runbook S3), but q + 2 still applies on a
  CP1 start. **[new]** The node-side check refuses a floor below q + 2. The 2f+1 RPC read is a runbook step
  whose result the operator passes. The RPC-read fleet view is not signed, which is why V14-1 replaces it.
- Without a floor the node keeps AM43's v1.3 behaviour: Timeouts only, `journal missing, no floor source,
  abstaining`.

## 7. No history below H

`init` stores dummy headers (zero hash, not indexed by hash) for 1..max(H-255,1)-1, real headers for the last
255, and empty bodies and receipts below H (`setup_with_ancestors`, `:468`). The joiner serves bodies only from
H+1 (SYNC §5.3.8). **[new]** Proposed common behaviour for all three clients (ruling 5):

- **Lowest available block.** A new method `n42_lowestAvailableBlock` (no parameters) returns
  `{"number": "0x<H+1>", "hash": "0x...", "stateFrom": "0x<H>", "headersFrom": "0x<max(H-255,1)>"}`:
  `number` is the first block with a body and receipts, `stateFrom` is the first block whose state is readable,
  and `headersFrom` is the first real header. A genesis-synced node returns 0 for all of them.
- **Error.** Any JSON-RPC request that needs a block, header, body, receipt, log, trace or state below what
  the node holds fails with code **`-32001`**, message **`"block below the snapshot"`**, and
  `data = {"requested": "0x<n>", "lowestAvailableBlock": "0x<number>", "stateFrom": "0x<H>",
  "headersFrom": "0x<...>"}`. This covers `eth_getBlockBy*`, `eth_getHeaderBy*`, `debug_getRawHeader`,
  `eth_getBalance` and friends at an old tag, and an `eth_getLogs` range starting below `number`. A header
  request between `headersFrom` and H returns the real header, since those are stored with their hashes.
- **P2p.** `bodies_by_range` and `block_by_hash` below H+1 answer as for an unknown block (an empty response),
  as today (SYNC §5.3.8).
- **Never** serve reth's zero-hash dummy header (blocks 1..headersFrom-1, `setup_with_ancestors`). Today a
  lookup by number can return one. The fix gates the lookup on `headersFrom` before the provider is read.

## 8. What each client implements

| Item | n42-rs | gov5 | n42-26 |
| --- | --- | --- | --- |
| Bundle export, v2 snapshot + dump at a frozen H | [exists] `export --bundle`, `anchor` | [exists] `n42-qmdb-export --format v2`, `n42-reth-state-dump --bundle` | [new] |
| Anchor check (§3) | [exists] | [exists] (gate 4a) | [new] |
| Stream root recompute + dump coverage (§4) | [exists] | [exists] `verifyExportValue/Coverage` | [new] |
| Refuse leaf-form / v1 on P1 (§5) | [exists] | confirm | [new] |
| `refuse_process_overrides` in the init binary | **[in progress]** (b) (n42-init-snapshot never calls it today, so a forbidden variable set during init is not refused, although init reads none) | confirm | [new] |
| Streaming v2 import at 140M slots | **[in progress]** (a) (`init` reads the whole file today, `:315`, and builds the full tree 3 times) | check | [new] |
| Devnet test: init-snapshot then the P1 header-0 check | **[in progress]** (c) | [new] | [new] |
| Manifest `n42-cp1-bundle/1`, old name only off P1 (§2) | [new] | [new] | [new] |
| Floor: q+2 hard bound, v1.3 transitional rule, start log (§6) | [new] | [new] | [new] |
| Floor from V14-1 (§6) | [new: v1.4] | [new: v1.4] | [new: v1.4] |
| `n42_lowestAvailableBlock`, error -32001, no dummy header (§7) | [new] | [new] | [new] |
| devnet-fleet `LATE_SNAPSHOT` with anchor | [new] (`devnet-fleet.sh:126-129` passes no `--anchor`, so it fails on any deferred chain; use `profile1-round.sh snapshot-join`) | - | - |

## 9. Test plan

1. **Devnet round trip** (`scripts/profile1-round.sh snapshot-join`, AM39 genesis). Export from a member at H, then
   `init --bundle` into a wiped member. Check that the start passes the AM39 header-0 check. This is untested:
   gate 4a predates AM39, but init writes header 0 through `N42ChainSpec` + `N42Node` (`:237`), the same path as
   `profile1_init` (`main.rs:65-75`); rs work item (c). Check that the member pulls H+1.. and has equal hashes.
   Check that it abstains without a floor, refuses a floor below q + 2, and votes with a floor that satisfies the
   v1.3 transitional rule. Run once with a never-signed key (S3) and once with a key that signed before.
   Check `n42_lowestAvailableBlock` and the -32001 error below H, including on a block number in the dummy
   range. Run both directions with
   gov5. Negative cases: a flipped byte in each file (sha256 and root refusals), a dump with one extra or one
   missing row, a QC from another genesis, a QC naming only H (refused: the state after H needs H+1), a
   leaf-form or v1 file, and any `FORBIDDEN_ENV` variable set.
2. **Large round**: chain 94 at about 14.57M blocks (about 8-9M live keys, about 140M slots; v2 export about
   4-5 GB in 15-30 min, dump about 2-4 GB in 10-20 min, both from one frozen copy). Measure init time and peak
   RSS. Record the hollow-twig count from gov5's export log. Pass when the recomputed root equals
   `header(H+1).stateRoot` and the node follows the head.

## 10. Rulings (n42-58, 2026-11-30) and what is open

1. The anchor CommitQC certifies H+1, or a later block plus the header chain down to H+1. The v2 root must equal
   that committed `header(H+1).stateRoot` (sections 1, 3).
2. v2 is the only CP1 form. Leaf-form stays gov5-internal (section 5).
3. q + 2 is a hard lower bound on the floor (section 6).
4. v1.3 transitional floor: >= max(q + 2, fleet view + 2 from >= 2f+1 members' RPCs at start), recorded in the
   start log. V14-1 replaces it (section 6).
5. One common below-snapshot error and a lowest-available-block method. The values proposed in section 7
   (`n42_lowestAvailableBlock`, code -32001) are **open for cross-client review**.
6. Manifest `n42-cp1-bundle/1`. The old name is accepted only by non-P1 tooling (section 2).

Open for cross-client review: the exact method name, error code and field names of section 7. Also open:
whether the 2f+1 RPC read in ruling 4 is done by the node or by the runbook.
