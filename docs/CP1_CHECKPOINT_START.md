# CP1: a Profile-1 checkpoint start (DRAFT)

Status: **DRAFT**, proposed by n42-rs on 2026-11-30 for n42-58 to adopt. Code reading only; nothing here
has been run. Line numbers refer to n42-rs `origin/main` f4fbefa8a.

CP1 starts a Profile-1 (P1) execution layer and validator at a committed height H of a running chain from
files alone, with no history below H, no trust switch and no environment override. It builds on gate 4a's
snapshot bundle (`docs/PROFILE1_SNAPSHOT_JOIN.md`, passed in both directions on 2026-11-25 per
`docs/MIXED_PRODUCTION_STATUS.md:282`). Most of the verification exists today. The new work is listed in
section 8. Every item is marked **[exists]** or **[new]**.

## 1. Notation

- H is the pivot, a committed block. P1 runs deferred execution at depth 1, so header N carries the execution
  of N-1. The state after H is therefore certified by **header H+1**, not by header H
  (`PROFILE1_SNAPSHOT_JOIN.md` "What the standard fixes"; `init_snapshot.rs:270`). "The root" below always
  means `header(H+1).stateRoot`. A pairing of the snapshot with `header(H).stateRoot` is refused.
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
| `bundle.json` | manifest `n42-profile1-snapshot-bundle/1`: chain, G, pivot, post-state root, depth 1, anchor, and the sha256 of every file | [exists] `snapshot_bundle.rs:81-111` |
| floor evidence | a verified view source for the vote floor (section 6) | [new] |

No input is an operator-typed number, a `--skip-*`/`--trust-*` flag, or an `N42_*` variable.

## 3. Anchor: a CommitQC under the genesis set

1. The CommitQC must name H+1 or a descendant H+k. It is either embedded in a header of the payload, which B1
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

## 5. Accepted export forms (finding 2)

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
  the bits hash, twig roots and upper root. **Proposal:** CP1 accepts v2 only. Leaf-form stays a gov5-internal
  intermediate. If gov5 cannot write v2 from a store (a partial hollow twig with no rows), the fix is a
  leaf-form→v2 converter, or a re-replay with `--qmdb-history` (about 6 h, same roots). It is not a second
  importer.

## 6. Vote floor: W + 2 from a verified source

A CP1 validator starts with no consensus journal. AM43 applies: no Round-1 vote, CommitVote or proposal at or
below `W0 + 2`, Timeouts allowed, and the floor persisted with the first journal write (h2-node
`persistence.rs:40-52`). Today the node either takes `--consensus.vote-floor` or abstains
(`h2_validator.rs:632-639`).

- The CommitQC shipped with the bundle proves only that the fleet reached its view q when the bundle was made.
  It is **not** a floor: the key may have voted later, up to C_max(now) + 1. CP1 uses q only as a sanity
  bound: a floor below q + 2 is refused.
- The floor source is V14-1 (`/rpc/view_report/1`, `docs/V14_SPEC_DRAFT.md` on `docs/v14-spec-draft`). It needs
  2f+1 fresh nonce-signed reports, and W0 is their highest verified certificate. **[new: v1.4]**
- The only operator floor allowed is the runbook S3 case (`TESTNET_V13_UPGRADE.md` S3), floor 0 for a key that
  has never signed. Any other typed number is not CP1.
- Until V14-1 ships, a CP1 validator for a key that has signed before **abstains** (Timeouts only). Its execution
  layer follows the chain normally. Operators should expect the AM43 log line `journal missing, no floor source,
  abstaining`.

## 7. No history below H

`init` stores dummy headers (zero hash, not indexed by hash) for 1..max(H-255,1)-1, real headers for the last
255, and empty bodies and receipts below H (`setup_with_ancestors`, `:468`). The joiner serves bodies only from
H+1 (SYNC §5.3.8). **[new]** The node must also answer "not found" to any RPC or p2p request for a block, receipt,
log or state below its lowest real header, and must report that lowest block (`earliest` / `eth_syncing`-style
field TBD). Today a header lookup by number below H-255 can return reth's dummy row. That row must never be
served as a block.

## 8. What each client implements

| Item | n42-rs | gov5 | n42-26 |
| --- | --- | --- | --- |
| Bundle export, v2 snapshot + dump at a frozen H | [exists] `export --bundle`, `anchor` | [exists] `n42-qmdb-export --format v2`, `n42-reth-state-dump --bundle` | [new] |
| Anchor check (§3) | [exists] | [exists] (gate 4a) | [new] |
| Stream root recompute + dump coverage (§4) | [exists] | [exists] `verifyExportValue/Coverage` | [new] |
| Refuse leaf-form / v1 on P1 (§5) | [exists] | confirm | [new] |
| `refuse_process_overrides` in the init binary | [new] (n42-init-snapshot never calls it, so a forbidden variable set during init is not refused, although init reads none) | confirm | [new] |
| Streaming import at 140M slots | [new] (`init` reads the whole file, `:315`, and builds the full tree 3 times) | check | [new] |
| Floor from V14-1, q+2 sanity bound (§6) | [new] | [new] | [new] |
| "Not found" below H (§7) | [new] | check | [new] |
| devnet-fleet `LATE_SNAPSHOT` with anchor | [new] (`devnet-fleet.sh:126-129` passes no `--anchor`, so it fails on any deferred chain; use `profile1-round.sh snapshot-join`) | - | - |

## 9. Test plan

1. **Devnet round trip** (`scripts/profile1-round.sh snapshot-join`, AM39 genesis). Export from a member at H, then
   `init --bundle` into a wiped member. Check that the start passes the AM39 header-0 check. This is untested:
   gate 4a predates AM39, but init writes header 0 through `N42ChainSpec` + `N42Node` (`:237`), the same path as
   `profile1_init` (`main.rs:65-75`). Check that the member pulls H+1.., has equal hashes, and abstains until it
   has a floor. Run once with floor 0 for a never-signed key (S3) and confirm it votes. Run both directions with
   gov5. Negative cases: a flipped byte in each file (sha256 and root refusals), a dump with one extra or one
   missing row, a QC from another genesis, a QC naming only H (refused: the state after H needs H+1), a
   leaf-form or v1 file, and any `FORBIDDEN_ENV` variable set.
2. **Large round**: chain 94 at about 14.57M blocks (about 8-9M live keys, about 140M slots; v2 export about
   4-5 GB in 15-30 min, dump about 2-4 GB in 10-20 min, both from one frozen copy). Measure init time and peak
   RSS. Record the hollow-twig count from gov5's export log. Pass when the recomputed root equals
   `header(H+1).stateRoot` and the node follows the head.

## 10. Open questions for n42-58

1. Is "the state after H is in header H+1" the CP1 statement? The request said "header H's stateRoot", which is
   pre-deferral and refused today.
2. Is v2 the only CP1 form (leaf-form stays gov5-internal), or must every client implement a `\x02` reader?
3. Should the shipped QC's view q be a hard lower bound on the floor (refuse floor < q+2), as proposed?
4. Is "abstain until V14-1" acceptable for a CP1 start of a previously-signing key in v1.3, or is a CP1 start of
   such a key out of scope until v1.4?
5. Below-H behaviour: an exact error and the field for "lowest available block", shared by all three clients.
6. Bundle file names and manifest: keep gov5's `n42-profile1-snapshot-bundle/1`, or version it as CP1?
