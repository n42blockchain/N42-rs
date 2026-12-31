// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The QMDB tree a node holds while blocks are still contested.
//!
//! [`super::QmdbState`] is one tree with a linear history — right for a chain
//! whose blocks arrive already decided. An execution client's engine tree is
//! not that: it validates blocks *before* consensus settles them, and two
//! proposals for the same height can both be valid at once. Each has to be
//! committed against the tree as it stood after their common parent.
//!
//! One tree, moved with undo records. A QMDB root is a function of the
//! append history, not just the state, so a second proposal cannot be
//! computed on top of the first: the first has to be rolled back. This is
//! gov5's design (`RevertBlock` + re-execute): every applied block keeps its
//! operations and the undo record that reverts it, and moving the tree to any
//! held block is a walk — revert up to the common ancestor, re-apply down.
//! Re-applying is deterministic, so a re-applied block lands on the same slots
//! and the same root it had the first time; the forest checks that it did.
//!
//! The window of held blocks is bounded, so it stays a window.

use std::collections::HashMap;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use n42_twig_core::qmdb_compat::{
    gov5_account_key, gov5_storage_key, BlockUndo, LeafHashes, QmdbCompatTree, QmdbEntrySnapshot,
    QmdbOps, QmdbProof, QmdbSnapshot, TwigNodes,
};
use serde::{Deserialize, Serialize};

use crate::{BlockChanges, StateError};

/// How many blocks behind the canonical head a block is kept.
///
/// A committed HotStuff-2 block never reverts, so this only has to cover the
/// unfinalised tip plus sibling proposals at the same heights, and the
/// persisted head's lag (persistence walks the records from it to the tip):
/// a block or two. A full block's record is ~30 MB (its sorted operations and
/// undo), so 64 held ~2 GB a node; loop122 ran 16 on the fleet (each execution
/// layer 3.7 GB smaller, window-2 major faults halved, the cycle 65-80 ms
/// shorter) and the bench has used it since.
pub const DEFAULT_RETAIN_DEPTH: u64 = 16;

/// The most twigs one [`QmdbForest::compact_twigs`] looks at under the lock
/// (a popcount of 32 words each); the cursor carries the scan to the next.
const COMPACT_SCAN_TWIGS: usize = 16_384;

/// The most blocks below the head a reader's keep ([`QmdbForest::set_keep_from`])
/// holds records for by default: the retention depth the fleet ran with before
/// it was lowered to 16, so a database that far behind costs no more than it
/// did then. Raised through [`QmdbForest::set_reader_keep_cap`] when a pruned
/// record is worse than the memory it frees -- see that method.
pub const READER_KEEP_CAP: u64 = 64;

/// A block's root and operations, computed but not yet filed under its hash.
///
/// A block producer does not know its block's hash until the header — state
/// root included — is sealed, so computing the root and recording the block
/// have to be two steps. Validation knows the hash up front and does both at
/// once with [`QmdbForest::apply`].
#[derive(Debug, Clone)]
pub struct PreparedBlock {
    /// The root the block's header must carry.
    pub root: B256,
    parent: B256,
    ops: QmdbOps,
    /// The block's delta from its parent (see `BlockRecord::delta`); its head
    /// fields are filled in when the block is filed under its hash.
    delta: Option<ForestDelta>,
    /// The entry-file offsets of the slots the block appended, in slot order,
    /// captured by a root computed on a leased tree ([`TreeLease`]); see
    /// `BlockRecord::offsets`.
    offsets: Option<Arc<[u64]>>,
}

impl PreparedBlock {
    /// The root the block's header must carry.
    pub const fn root(&self) -> B256 {
        self.root
    }

    /// The block this was computed on top of.
    pub const fn parent(&self) -> B256 {
        self.parent
    }
}

/// Everything a restart needs when the entries live in the file: where the
/// head stands, how many slots the file holds for it, and which are live.
/// The tree itself is rebuilt from the file (`QmdbForest::from_entry_file`).
///
/// Version 2 adds `relocated_len`; a version 1 checkpoint reads as
/// `relocated_len = 0` and writes back as the version 1 bytes it was
/// (the serde impls below: the layout is the derived one, field by field,
/// with `relocated_len` after `active` from version 2 on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForestCheckpoint {
    /// Layout version.
    pub version: u32,
    /// The block the state stands at.
    pub head_number: u64,
    /// Its hash.
    pub head_hash: B256,
    /// The append cursor.
    pub next_slot: u64,
    /// One bit per slot, 64 to a word.
    pub active: Vec<u64>,
    /// Bytes of `entries.relocated` in complete groups when the checkpoint
    /// was taken (`docs/QMDB_COMPACTION_DESIGN.md` 3.6; 0 before version 2).
    /// Recorded, not enforced, in stage 2: nothing is punched, so a shorter
    /// relocated file loses nothing (every slot's record is still in
    /// `entries.log`). Complete groups past it are applied on open only when
    /// their dead records agree with `active` (a group is not idempotent: it
    /// records kills; the open skips one whose kills this checkpoint does not
    /// hold). Stage 3's punched ranges will need it.
    pub relocated_len: u64,
}

impl ForestCheckpoint {
    /// The layout this crate writes.
    pub const VERSION: u32 = 2;

    /// The version a checkpoint is written at: 1 while nothing has been
    /// relocated, so a binary without compaction can still restore it (a
    /// rollback stays possible until the first compaction), 2 once
    /// `relocated_len` has something to say.
    pub const fn version_for(relocated_len: u64) -> u32 {
        if relocated_len == 0 { 1 } else { Self::VERSION }
    }

    /// Whether this crate reads a checkpoint of `version`.
    pub const fn reads(version: u32) -> bool {
        version == 1 || version == 2
    }

    /// Moves this checkpoint forward by one delta: the cursor to the delta's
    /// (truncating first on a rewind), the appended entries' active flags, the changed
    /// slots to their flags. The entries themselves are in the file.
    pub fn apply_delta(&mut self, delta: &ForestDelta) -> Result<(), StateError> {
        if delta.version != ForestDelta::VERSION {
            return Err(StateError::SnapshotVersion { found: delta.version, expected: ForestDelta::VERSION });
        }
        if delta.base_next_slot > self.next_slot {
            return Err(StateError::DeltaBase { expected: self.next_slot, found: delta.base_next_slot });
        }
        // File-backed deltas omit appended payloads: their entries are
        // already durable in the entry file. Heap deltas carry the span.
        if !delta.appended.is_empty() {
            delta.validate_span()?;
        }
        if delta.next_slot < delta.base_next_slot
            || usize::try_from(delta.next_slot).ok().and_then(|n| n.checked_add(63)).is_none()
        {
            return Err(StateError::DeltaBase { expected: delta.base_next_slot, found: delta.next_slot });
        }
        let words = |slots: u64| (slots as usize).div_ceil(64);
        for (slot, active) in &delta.changed {
            if *slot >= delta.next_slot
                || (*slot < delta.base_next_slot && (*slot / 64) as usize >= self.active.len())
                || (*slot >= delta.base_next_slot && (!delta.appended.is_empty() || *active))
            {
                return Err(StateError::DeltaSlot(*slot));
            }
        }
        // Truncate to the base.
        self.active.truncate(words(delta.base_next_slot));
        for slot in delta.base_next_slot..(self.active.len() as u64 * 64) {
            self.active[(slot / 64) as usize] &= !(1 << (slot % 64));
        }
        // A delta may span several blocks: an entry appended early in it
        // can already have been retired by a later block.
        self.active.resize(words(delta.next_slot), 0);
        if delta.appended.is_empty() {
            for slot in delta.base_next_slot..delta.next_slot {
                self.active[(slot / 64) as usize] |= 1 << (slot % 64);
            }
        }
        for (offset, entry) in delta.appended.iter().enumerate() {
            let slot = delta.base_next_slot + offset as u64;
            if entry.active {
                self.active[(slot / 64) as usize] |= 1 << (slot % 64);
            }
        }
        for (slot, active) in &delta.changed {
            let word = (*slot / 64) as usize;
            if *active {
                self.active[word] |= 1 << (*slot % 64);
            } else {
                self.active[word] &= !(1 << (*slot % 64));
            }
        }
        self.next_slot = delta.next_slot;
        self.head_number = delta.head_number;
        self.head_hash = delta.head_hash;
        Ok(())
    }
}

impl Serialize for ForestCheckpoint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeStruct};
        let v1 = self.version < 2;
        if v1 && self.relocated_len != 0 {
            return Err(S::Error::custom("a version 1 QMDB checkpoint has no relocated length"));
        }
        let mut state = serializer.serialize_struct("ForestCheckpoint", if v1 { 5 } else { 6 })?;
        state.serialize_field("version", &self.version)?;
        state.serialize_field("head_number", &self.head_number)?;
        state.serialize_field("head_hash", &self.head_hash)?;
        state.serialize_field("next_slot", &self.next_slot)?;
        state.serialize_field("active", &self.active)?;
        if !v1 {
            state.serialize_field("relocated_len", &self.relocated_len)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for ForestCheckpoint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &["version", "head_number", "head_hash", "next_slot", "active", "relocated_len"];
        /// The self-describing formats' shape.
        #[derive(Deserialize)]
        struct Fields {
            version: u32,
            head_number: u64,
            head_hash: B256,
            next_slot: u64,
            active: Vec<u64>,
            #[serde(default)]
            relocated_len: u64,
        }
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ForestCheckpoint;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a QMDB forest checkpoint")
            }

            // The fixed-width formats: the fields in order, `relocated_len`
            // only from version 2 on.
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let field = |at: usize| A::Error::invalid_length(at, &self);
                let version: u32 = seq.next_element()?.ok_or_else(|| field(0))?;
                let head_number = seq.next_element()?.ok_or_else(|| field(1))?;
                let head_hash = seq.next_element()?.ok_or_else(|| field(2))?;
                let next_slot = seq.next_element()?.ok_or_else(|| field(3))?;
                let active = seq.next_element()?.ok_or_else(|| field(4))?;
                let relocated_len = if version >= 2 { seq.next_element()?.ok_or_else(|| field(5))? } else { 0 };
                Ok(ForestCheckpoint { version, head_number, head_hash, next_slot, active, relocated_len })
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let f = Fields::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(ForestCheckpoint {
                    version: f.version,
                    head_number: f.head_number,
                    head_hash: f.head_hash,
                    next_slot: f.next_slot,
                    active: f.active,
                    relocated_len: f.relocated_len,
                })
            }
        }
        deserializer.deserialize_struct("ForestCheckpoint", FIELDS, Visitor)
    }
}

/// Everything needed to rebuild the canonical head's tree after a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForestSnapshot {
    /// Layout version, so a future change to the tree encoding is detected
    /// rather than misread.
    pub version: u32,
    /// The block the tree stands at.
    pub head_number: u64,
    /// Its hash.
    pub head_hash: B256,
    /// The tree.
    pub tree: QmdbSnapshot,
}

impl ForestSnapshot {
    /// The layout this crate writes.
    pub const VERSION: u32 = 1;

    /// Moves this snapshot forward by one delta, in place.
    ///
    /// The inverse of [`QmdbForest::delta_since`], and the reason a node can
    /// restore its head without ever having written the whole tree at that
    /// head: a checkpoint plus the deltas taken since it is the same state.
    pub fn apply_delta(&mut self, delta: &ForestDelta) -> Result<(), StateError> {
        if delta.version != ForestDelta::VERSION {
            return Err(StateError::SnapshotVersion {
                found: delta.version,
                expected: ForestDelta::VERSION,
            });
        }
        // A delta is only meaningful on the state it was taken against. Applying
        // one to a different base would produce a tree that is neither the base
        // nor the head, and whose root would be wrong in a way nothing downstream
        // could attribute. A base *below* the cursor is a rewind (a branch
        // switch that reverted persisted appends): the slots above it are
        // dropped and re-appended from the delta.
        if delta.base_next_slot > self.tree.next_slot {
            return Err(StateError::DeltaBase {
                expected: self.tree.next_slot,
                found: delta.base_next_slot,
            });
        }
        // Everything is checked before anything is written. A delta that fails
        // halfway leaves a snapshot that is neither state, and a caller holding
        // one has no way to tell.
        delta.validate_span()?;
        for (slot, _) in &delta.changed {
            let index = usize::try_from(*slot).map_err(|_| StateError::DeltaSlot(*slot))?;
            if *slot >= delta.base_next_slot || index >= self.tree.entries.len() {
                return Err(StateError::DeltaSlot(*slot));
            }
        }
        if delta.base_next_slot < self.tree.next_slot {
            self.tree.entries.truncate(delta.base_next_slot as usize);
        }
        for (slot, active) in &delta.changed {
            self.tree.entries[*slot as usize].active = *active;
        }
        self.tree.entries.extend(delta.appended.iter().cloned());
        self.tree.next_slot = delta.next_slot;
        self.head_number = delta.head_number;
        self.head_hash = delta.head_hash;
        Ok(())
    }
}

/// What changed between one persisted head and the next.
///
/// QMDB only ever appends at a cursor and deactivates slots below it, so the
/// whole of a move is a contiguous run of new slots plus the handful of older
/// ones the block touched. That is what makes incremental persistence possible
/// at all: writing this costs the size of the block, while writing a
/// [`ForestSnapshot`] costs the size of the world state, every block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForestDelta {
    /// Layout version, checked on the way in.
    pub version: u32,
    /// The block this delta lands on.
    pub head_number: u64,
    /// Its hash.
    pub head_hash: B256,
    /// The append cursor this delta was taken against.
    pub base_next_slot: u64,
    /// The append cursor afterwards.
    pub next_slot: u64,
    /// Slots `base_next_slot..next_slot`, in order.
    pub appended: Vec<QmdbEntrySnapshot>,
    /// Slots below `base_next_slot` whose active flag differs afterwards --
    /// the ones the moved blocks deactivated or revived -- with the flag. A
    /// slot's content never changes after its append, so this is all a
    /// delta has to say about it (version 2; version 1 carried the entry,
    /// which cost 133,000 random reads of the retired slots a block).
    /// File-backed deltas also carry false flags for appended slots retired
    /// within this delta, since their entry payloads are omitted.
    pub changed: Vec<(u64, bool)>,
}

impl ForestDelta {
    /// The layout this crate writes.
    pub const VERSION: u32 = 2;

    fn validate_span(&self) -> Result<(), StateError> {
        let end = self.base_next_slot.checked_add(self.appended.len() as u64);
        if end != Some(self.next_slot) {
            return Err(StateError::DeltaBase {
                expected: self.next_slot,
                found: end.unwrap_or(u64::MAX),
            });
        }
        Ok(())
    }

    /// Roughly what this costs to store, for a caller deciding when a run of
    /// deltas has grown longer than the checkpoint it is replacing.
    pub fn weight(&self) -> usize {
        let entry = |e: &QmdbEntrySnapshot| e.value.len() + 33;
        self.appended.iter().map(entry).sum::<usize>() + self.changed.len() * 9
    }
}

/// What the forest remembers about a held block.
#[derive(Debug, Clone)]
struct BlockRecord {
    parent: B256,
    number: u64,
    /// The sorted leaf operations, kept so the block can be re-applied after
    /// a revert. Empty for the block the forest was restored at, which is
    /// never re-applied because nothing lies beneath it. One arena, so a
    /// record leaving the window is a couple of `free`s, not one a value
    /// (`docs/BREAKTHROUGH_DESIGN.md` 10.39). Shared, so a persistence batch
    /// can list the block's changes from it without copying the keys under
    /// the forest's lock ([`QmdbForest::block_changes_parts`]).
    ops: Arc<QmdbOps>,
    root: B256,
    /// Present exactly while the block is applied on the tree's current path.
    undo: Option<BlockUndo>,
    /// What the block changed against its parent, captured the moment it was
    /// computed, so persisting it never has to stand the tree at it. Taken by
    /// the first persistence that uses it; `None` for a restored head and for
    /// a block persisted already.
    delta: Option<ForestDelta>,
    /// The entry-file offsets of the slots the block appended (in slot order,
    /// which is the order of its non-deleting operations), captured when its
    /// root was computed on a leased tree. Present only while the block stays
    /// applied as it was computed: a revert clears it, since a re-applied
    /// block's records are written again.
    offsets: Option<Arc<[u64]>>,
}

/// Two executions of one block gave two roots: one of them is wrong, and
/// nothing here tells which. Said as an error, never passed over.
fn other_root(block: B256, number: u64, held: B256, offered: B256) -> StateError {
    tracing::error!(
        target: "n42.qmdb",
        %block, number, %held, %offered,
        "the same block was executed to two state roots; the one filed first is kept and this execution is refused",
    );
    StateError::OtherRoot { block, held, offered }
}

/// What [`QmdbForest::set_canonical_releasing`] took out of the forest: the
/// records of the blocks that fell out of the window and the leaf trees of
/// the twigs it evicted. Dropping it frees them; the point is to drop it
/// outside whatever lock guards the forest.
#[derive(Default)]
pub struct Released {
    records: Vec<BlockRecord>,
    twig_nodes: Vec<TwigNodes>,
}

impl Released {
    /// Whether nothing was released.
    pub const fn is_empty(&self) -> bool {
        self.records.is_empty() && self.twig_nodes.is_empty()
    }

    /// How many block records were released.
    pub const fn records(&self) -> usize {
        self.records.len()
    }

    /// How many twig leaf trees were released.
    pub const fn twigs(&self) -> usize {
        self.twig_nodes.len()
    }

    /// How many leaf operations the released records held.
    pub fn operations(&self) -> usize {
        self.records.iter().map(|record| record.ops.len()).sum()
    }
}

/// The evicted leaf trees go to the shared twig pool on the way out, to be
/// cleaned on the prefault thread and reused by the next twigs any tree
/// opens (`n42_twig_core::prefault`); what the pool has no room for is freed
/// here, wherever the release is dropped -- off the forest's lock.
impl Drop for Released {
    fn drop(&mut self) {
        n42_twig_core::prefault::recycle_twig_nodes(&mut self.twig_nodes);
        // The undo records' lists, likewise, for the next blocks' records.
        for record in &mut self.records {
            if let Some(undo) = record.undo.as_mut() {
                n42_twig_core::prefault::recycle_undo_lists(
                    std::mem::take(&mut undo.slots),
                    std::mem::take(&mut undo.appended_keys),
                );
            }
        }
    }
}

impl std::fmt::Debug for Released {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Released")
            .field("records", &self.records.len())
            .field("twigs", &self.twig_nodes.len())
            .finish()
    }
}

/// Trees for recent blocks, keyed by block hash, over one shared tree.
#[derive(Debug)]
pub struct QmdbForest {
    /// Whether every block is checked before its delta is persisted
    /// ([`Self::check_every_persist`]; profile 1), not only small ones.
    check_every_persist: bool,
    /// TEST ONLY: the mislabel injector, when armed
    /// ([`Self::arm_test_mislabel`], `crate::test_mislabel`).
    #[cfg(feature = "test-hooks")]
    test_mislabel: Option<crate::test_mislabel::TestMislabel>,
    tree: QmdbCompatTree,
    /// The block the tree currently reflects.
    tip: B256,
    /// A block computed but not yet filed, still applied on the tree. Any
    /// move of the tree reverts it first.
    pending: Option<(B256, BlockUndo)>,
    /// The root the pending block's application gave: [`Self::insert`]
    /// adopts the pending work only for the block that computed it. Two
    /// builds on one parent can both be computed before either is filed
    /// (leg `GA1b`, 2026-11-06); the parent alone does not tell them apart.
    pending_root: B256,
    records: HashMap<B256, BlockRecord>,
    /// The records only a run of blocks still being checked has filed, and
    /// which run: what [`Self::discard_run`] may take back. A record leaves
    /// the map as soon as any other caller files the block, or is answered
    /// its root. Empty but for a range import.
    claims: HashMap<B256, u64>,
    head: (u64, B256),
    retain_depth: u64,
    /// The lowest block a reader still needs the record of; see
    /// [`Self::set_keep_from`].
    keep_from: Option<u64>,
    /// Where the next [`Self::compact_twigs`] scan starts.
    compact_cursor: usize,
    /// How far below the head that keep reaches; see
    /// [`Self::set_reader_keep_cap`].
    reader_keep_cap: u64,
    /// Slots the tree has deactivated or revived since the last delta was
    /// taken. Every move of the tree goes through a [`BlockUndo`], and an undo
    /// record names exactly the slots it flips, so recording them here — on the
    /// way in and on the way out — describes that half of the move without
    /// comparing two trees.
    ///
    /// Appended to on every move (~147,000 slots a full block) and sorted
    /// only when a delta is measured from it; `forget_changes` after a
    /// block's own delta clears it without sorting. Deduplicated in place
    /// when it doubles, so a forest that is never persisted stays bounded.
    dirty_slots: Vec<u64>,
    /// `dirty_slots.len()` after its last deduplication.
    dirty_slots_deduped: usize,
    /// Trim long-dead twigs to their root on every head move.
    trim_twigs: bool,
    /// The lowest the append cursor has been since the last delta was taken.
    ///
    /// The other half of a move, and the one that is easy to miss: reverting a
    /// block rewinds the cursor, and the block applied in its place appends
    /// over the very slots the reverted one held. Those slots were never
    /// deactivated — they were abandoned and reused — so nothing names them but
    /// the cursor's low-water mark.
    min_cursor: u64,
    /// Where the last [`Self::compute_operations`] spent its time: the move
    /// to the parent (microseconds) and the apply's phases.
    last_compute: (u64, n42_twig_core::qmdb_compat::ApplyPhases),
    /// What the last [`Self::compute_operations`] spent after the apply, in
    /// microseconds: the move's bookkeeping ([`Self::note_move`]) and the
    /// block's delta ([`Self::delta_of_applied`]); and the apply's whole
    /// call (its phases and what lies between them).
    last_tail: (u64, u64, u64),
    /// The append cursor the tree stood at when it was leased out
    /// ([`Self::lease_tree`]); `None` while the tree is here. While it is out
    /// `self.tree` is an empty placeholder and every method that reads the
    /// tree refuses ([`StateError::TreeLeased`]) or answers without it.
    leased_at: Option<u64>,
    /// Every slot below this is written to the entry file (the last flush's
    /// cursor, lowered by any move that rewound below it): what
    /// [`Self::block_changes_parts`] checks instead of flushing.
    flushed_slots: u64,
    /// How many moves [`Self::note_move`] has recorded, ever: a caller that
    /// lets go of the forest between taking deltas and forgetting the moves
    /// they carried compares it to tell whether others came in between.
    moves: u64,
    /// How many times [`Self::move_to`] synced the entry file after a cut.
    cut_syncs: u64,
    /// The append cursor of the state the log holds (or is being appended to
    /// hold): the last delta handed out ([`Self::take_block_deltas`],
    /// [`Self::delta_since`]) or checkpoint taken. A move that cuts only above
    /// it reverts blocks no restart replays, and syncs nothing (audit 2026-10
    /// round 2, R2-Q4). Set when the deltas leave, before they are appended:
    /// a failed append leaves it high, which costs a sync, never a missed one.
    logged_slots: u64,
    /// A head move recorded while the tree was leased out
    /// ([`Self::set_canonical_in_place`]) still owes the twig trim it would
    /// have done; [`Self::return_tree`] (or the next
    /// [`Self::set_canonical_releasing`]) does it.
    trim_due: bool,
    /// The twig leaf trees a deferred trim evicted on [`Self::return_tree`],
    /// for the caller to free off its lock ([`Self::take_deferred_release`]).
    deferred_twigs: Vec<TwigNodes>,
    /// Why the forest is unusable, once it is ([`Self::poison`]): a failed
    /// mutation left the tree somewhere other than `tip`, so every call that
    /// computes a root, files a block, moves the tree or persists it refuses
    /// with [`StateError::Poisoned`] from then on.
    poisoned: Option<String>,
}

/// The shared tree, taken out of the forest so a block's root is computed
/// without the forest's lock ([`QmdbForest::lease_tree`],
/// `N42_QMDB_COMPUTE_OFFLOCK`). The forest's bookkeeping -- records, roots,
/// renames, the reader's keep, the persisted blocks' changes -- stays usable
/// while it is out; whatever needs the tree waits for
/// [`QmdbForest::return_tree`].
#[derive(Debug)]
pub struct TreeLease {
    tree: QmdbCompatTree,
    parent: B256,
    move_us: u64,
    /// The parent's filed root, for the base check of a small block's
    /// computation ([`TreeLease::compute_with_leaves`]).
    parent_root: Option<B256>,
}

/// A root computed on a [`TreeLease`], to be handed back with the tree.
#[derive(Debug)]
pub struct LeasedRoot {
    root: B256,
    ops: QmdbOps,
    undo: BlockUndo,
    delta: ForestDelta,
    offsets: Option<Arc<[u64]>>,
    phases: n42_twig_core::qmdb_compat::ApplyPhases,
    apply_us: u64,
    delta_us: u64,
}

impl LeasedRoot {
    /// The computed root.
    pub const fn root(&self) -> B256 {
        self.root
    }
}

impl TreeLease {
    /// The block the tree was stood at.
    pub const fn parent(&self) -> B256 {
        self.parent
    }

    /// The parent's filed root and the leased tree's root, when they differ:
    /// a computation on this lease would stand on a state that is not the
    /// parent's. Checked (and logged at ERROR) before a small block's
    /// computation ([`forest_trace`]), so a mislabelled base is named at the
    /// compute that uses it rather than at a later replay -- the case the
    /// revert-time check cannot see, a lease whose move reverted nothing.
    pub fn check_base(&self) -> Option<(B256, B256)> {
        let expected = self.parent_root?;
        let got = B256::from(self.tree.root());
        if got == expected {
            return None;
        }
        tracing::error!(
            target: "n42.qmdb",
            parent = %self.parent, expected = %expected, tree_root = %got,
            "QMDB leased tree is not its parent's state before a computation (mislabelled tree)",
        );
        Some((expected, got))
    }

    /// [`QmdbForest::compute_operations`]'s apply, on the leased tree: the
    /// root, the undo, the delta and the appended slots' entry-file offsets.
    /// Nothing outside the tree is touched; [`QmdbForest::return_tree`] files
    /// the result as pending work.
    pub fn compute(&mut self, ops: impl Into<QmdbOps>) -> Result<LeasedRoot, StateError> {
        self.compute_with_leaves(ops, None)
    }

    /// [`Self::compute`] with the operations' leaf hashes computed before the
    /// lease was taken ([`LeafHashes::of`] on the sorted operations), so the
    /// tree is out only for what needs it. Hashes that do not belong to the
    /// operations are ignored; the root is the same either way.
    pub fn compute_with_leaves(&mut self, ops: impl Into<QmdbOps>, leaves: Option<&LeafHashes>) -> Result<LeasedRoot, StateError> {
        let mut ops = ops.into();
        if !ops.is_sorted() {
            ops.sort();
        }
        if forest_trace(ops.len())
            && let Some((expected, got)) = self.check_base()
        {
            // Nothing applied: the forest poisons itself when the lease comes
            // back with this error (`QmdbForest::return_tree`).
            return Err(StateError::MislabelledTree {
                block: self.parent,
                expected,
                got,
                what: "a leased computation's base check".to_owned(),
            });
        }
        let applied_at = std::time::Instant::now();
        let (root, undo, phases) = self.tree.apply_ops_recorded_phased_with(&ops, leaves)?;
        let apply_us = applied_at.elapsed().as_micros() as u64;
        let delta_at = std::time::Instant::now();
        let tree = &self.tree;
        let offsets = || {
            tree.entry_file().is_some().then(|| appended_offsets(tree, undo.prev_next_slot)).flatten()
        };
        let (delta, offsets) = if n42_twig_core::qmdb_compat::parallel_apply() {
            rayon::join(|| delta_of_applied(tree, &undo), offsets)
        } else {
            (delta_of_applied(tree, &undo), offsets())
        };
        let delta_us = delta_at.elapsed().as_micros() as u64;
        Ok(LeasedRoot { root: B256::from(root), ops, undo, delta, offsets, phases, apply_us, delta_us })
    }
}

/// A filed block's changes as shared parts ([`QmdbForest::block_changes_parts`]):
/// its operations and the offsets of the records it appended, listed outside
/// the forest's lock with [`Self::changes`].
#[derive(Debug, Clone)]
pub struct BlockChangesParts {
    ops: Arc<QmdbOps>,
    offsets: Arc<[u64]>,
}

impl BlockChangesParts {
    /// The highest record offset the block appended, if it appended any.
    pub fn max_offset(&self) -> Option<u64> {
        self.offsets.last().copied()
    }

    /// The same list as [`QmdbForest::block_changes`]: each operation's key in
    /// key order with its record's offset, `None` for a deletion.
    pub fn changes(&self) -> Vec<([u8; 32], Option<u64>)> {
        let mut appended = self.offsets.iter();
        self.ops
            .iter()
            .map(|(key, value)| (*key, if value.is_some() { appended.next().copied() } else { None }))
            .collect()
    }
}

/// Blocks of at most this many leaf operations are traced
/// ([`forest_trace`]) without `N42_QMDB_FOREST_TRACE`: an empty block's
/// system-contract writes and reward (~5-10 operations). Both same-parent
/// root mismatches (`GA1b` at 8191, `loop351` at 7167) were at empty-block
/// tenure handovers, and a loaded block never is this small.
pub const FOREST_TRACE_SMALL_OPS: usize = 64;

/// `N42_QMDB_FOREST_TRACE=1`: every forest insert, rename and tree move is
/// logged on `n42.qmdb`, whatever the block's size. Read once.
pub fn forest_trace_env() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_QMDB_FOREST_TRACE").is_ok_and(|value| value == "1"))
}

/// Whether a forest event touching a block of `ops` leaf operations is
/// logged: always under `N42_QMDB_FOREST_TRACE=1`, otherwise only for an
/// empty-shaped block ([`FOREST_TRACE_SMALL_OPS`]), so a loaded leg pays one
/// length compare per event.
fn forest_trace(ops: usize) -> bool {
    ops <= FOREST_TRACE_SMALL_OPS || forest_trace_env()
}

/// A digest of a block's leaf operations (keys and values, in order) for
/// the trace lines: an insert and a later replay of one record carry the
/// same operations exactly when their digests match. Only computed for
/// blocks [`forest_trace`] logs.
fn ops_digest(ops: &QmdbOps) -> B256 {
    let mut bytes = Vec::with_capacity(ops.len() * 40 + ops.value_bytes());
    for (key, value) in ops.iter() {
        bytes.extend_from_slice(key);
        match value {
            Some(value) => {
                bytes.push(1);
                bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
                bytes.extend_from_slice(value);
            }
            None => bytes.push(0),
        }
    }
    alloy_primitives::keccak256(bytes)
}

/// What a replay that missed its filed root says about itself
/// ([`QmdbForest::diagnose_replay`]), logged with the mismatch. The three
/// explanations the log of loop351's block 7167 could not tell apart
/// (`docs/RETH_2_10_0_UPGRADE.md`, second occurrence) are each one field:
/// the base the replay stood on, the other apply path on the same base and
/// operations, and the record's own parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayDiagnosis {
    /// The block whose replay missed.
    pub block: B256,
    /// The record's parent: the block the tree stood at for the replay.
    pub parent: B256,
    /// The parent's filed root.
    pub parent_root: Option<B256>,
    /// The tree's root before the replay (after its undo).
    pub base_root: B256,
    /// The root the record was filed with.
    pub expected: B256,
    /// The root the replay (the serial apply path) gave.
    pub got: B256,
    /// The root the same operations give on the same base through the
    /// leaf-hash path a leased root computation takes; `None` if that apply
    /// failed.
    pub leaf_path_root: Option<B256>,
    /// How many leaf operations the record holds, and their digest.
    pub ops: usize,
    /// [`ops_digest`] of the record's operations.
    pub ops_digest: B256,
}

impl ReplayDiagnosis {
    /// Which explanation the fields support.
    pub fn verdict(&self) -> &'static str {
        if self.parent_root != Some(self.base_root) {
            "the tree under the replay's parent is not that parent's state (mislabelled tree before the replay)"
        } else if self.leaf_path_root != Some(self.got) {
            "the leaf-hash apply and the serial apply disagree on the same operations and base (the apply is not a pure function)"
        } else {
            "the filed root was not computed on this parent's state (a wrong base when it was computed, or a wrong parent in its record)"
        }
    }
}

/// What [`QmdbForest::rename`] did, for its trace line.
#[derive(Debug, Clone, Copy)]
enum RenameOutcome {
    Moved,
    AlreadyRenamed,
    SameRootHeld,
}

/// Says once per process which of the apply's switches this forest runs
/// with (`N42_QMDB_PARALLEL_APPLY`).
fn log_switches_once() {
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| {
        tracing::info!(
            target: "n42.qmdb",
            parallel_apply = n42_twig_core::qmdb_compat::parallel_apply_env(),
            rayon_threads = rayon::current_num_threads(),
            "QMDB block apply (N42_QMDB_PARALLEL_APPLY)",
        );
    });
}

/// The entry-file offsets of the slots appended since `from`, in slot order
/// (`None` when one is missing): on the worker pool with
/// `N42_QMDB_PARALLEL_APPLY`, the same list either way.
fn appended_offsets(tree: &QmdbCompatTree, from: u64) -> Option<Arc<[u64]>> {
    use rayon::prelude::*;
    let count = usize::try_from(tree.next_slot().saturating_sub(from)).ok()?;
    let offsets = if n42_twig_core::qmdb_compat::parallel_apply() {
        (0..count).into_par_iter().with_min_len(8192).map(|k| tree.entry_offset(from + k as u64)).collect::<Option<Vec<u64>>>()
    } else {
        (0..count).map(|k| tree.entry_offset(from + k as u64)).collect::<Option<Vec<u64>>>()
    };
    offsets.map(Arc::from)
}

/// The delta from the parent to the block just applied on `tree`; see
/// [`QmdbForest::delta_of_applied`].
fn delta_of_applied(tree: &QmdbCompatTree, undo: &BlockUndo) -> ForestDelta {
    use rayon::prelude::*;
    let base_next_slot = undo.prev_next_slot;
    let next_slot = tree.next_slot();
    // With the entries in the file, the file is the record of the
    // appended range (synced before the delta is written); the delta
    // names it by its bounds and carries nothing.
    // A small block's delta is built on this thread
    // (`n42_twig_core::qmdb_compat::small_apply_ops`): a hand-off to the
    // pool costs more than the handful of slots it names.
    let pooled = n42_twig_core::qmdb_compat::pooled((next_slot.saturating_sub(base_next_slot) as usize).max(undo.retired_len()));
    let appended: Vec<QmdbEntrySnapshot> = if tree.entry_file().is_some() {
        Vec::new()
    } else if pooled {
        (base_next_slot..next_slot)
            .into_par_iter()
            .map(|slot| tree.entry_at(slot).expect("an appended slot is on the tree"))
            .collect()
    } else {
        (base_next_slot..next_slot).map(|slot| tree.entry_at(slot).expect("an appended slot is on the tree")).collect()
    };
    // The block only ever deactivates the slots its undo names (a
    // revival is a move, not a block), so no read: the flag is false.
    // Sized up front: grown by doubling it copied into fresh pages on
    // every block, under the forest's lock.
    // The apply's own sorted list when it made one for these slots (the
    // parallel retirement): the same slots, ascending and distinct, all
    // below the block's base, as the sort below gives them.
    let presorted = tree
        .retired_sorted(base_next_slot)
        .filter(|sorted| sorted.len() == undo.retired_len() && sorted.last().is_none_or(|last| *last < base_next_slot));
    let changed: Vec<(u64, bool)> = match presorted {
        Some(sorted) => sorted.par_iter().with_min_len(4096).map(|slot| (*slot, false)).collect(),
        None if !pooled => {
            let mut slots: Vec<u64> = undo.retired_slots().filter(|slot| *slot < base_next_slot).collect();
            slots.sort_unstable();
            slots.dedup();
            slots.into_iter().map(|slot| (slot, false)).collect()
        }
        None => {
            let mut slots: Vec<u64> = Vec::with_capacity(undo.retired_len());
            slots.extend(undo.retired_slots().filter(|slot| *slot < base_next_slot));
            // Sorted on the worker pool: one thread sorting a full block's
            // ~190,000 retired slots was 2.4 ms of the leader's root, under the
            // forest's lock (`docs/SHARED_EXECUTION_SCOPE.md` 13). The same
            // order either way.
            slots.par_sort_unstable();
            slots.dedup();
            slots.into_par_iter().map(|slot| (slot, false)).collect()
        }
    };
    ForestDelta {
        version: ForestDelta::VERSION,
        head_number: 0,
        head_hash: B256::ZERO,
        base_next_slot,
        next_slot,
        appended,
        changed,
    }
}

impl QmdbForest {
    /// A forest whose only block is the genesis state.
    ///
    /// The root of that tree is what a QMDB chain's genesis header carries as
    /// its state root: gov5 seeds the forest from the alloc at init and writes
    /// the resulting root into the header, and a node that computed the
    /// Merkle-Patricia root of the same alloc would disagree with it about the
    /// genesis hash before the first block.
    pub fn genesis(genesis_hash: B256, alloc: &BlockChanges) -> Result<Self, StateError> {
        let mut tree = QmdbCompatTree::new();
        tree.apply_sorted_ops(alloc.operations())?;
        Ok(Self::at(0, genesis_hash, tree))
    }

    /// A forest restored from a snapshot of its canonical head.
    pub fn from_snapshot(snapshot: &ForestSnapshot) -> Result<Self, StateError> {
        if snapshot.version != ForestSnapshot::VERSION {
            return Err(StateError::SnapshotVersion {
                found: snapshot.version,
                expected: ForestSnapshot::VERSION,
            });
        }
        let tree = QmdbCompatTree::from_snapshot(&snapshot.tree)
            .map_err(|error| StateError::Snapshot(error.to_string()))?;
        Ok(Self::at(snapshot.head_number, snapshot.head_hash, tree))
    }

    /// A forest whose head is `(number, hash)` and whose state is `tree` —
    /// how a node that did not execute the chain, but received its state,
    /// begins. The tree's root must be the head's state root; the caller
    /// checks that against the header it trusts.
    pub fn from_tree(number: u64, hash: B256, tree: QmdbCompatTree) -> Self {
        Self::at(number, hash, tree)
    }

    /// Moves the tree's entries into the append-only file at `path` and
    /// appends there from now on (`docs/QMDB_ENTRY_LOG.md`): the heap then
    /// holds an offset and a bit per slot instead of the entry, and the file
    /// is the record of every appended slot (`sync_entries` before the delta
    /// that names them is written).
    pub fn with_entry_file(mut self, path: &std::path::Path) -> Result<Self, StateError> {
        self.tree.set_entry_file(path).map_err(|e| StateError::EntryFile(format!("{}: {e}", path.display())))?;
        Ok(self)
    }

    /// A forest whose entries are in the file at `path`, standing at
    /// `checkpoint`: the tree is rebuilt from the file's records. An error if
    /// the file holds fewer slots than the checkpoint names.
    pub fn from_entry_file(checkpoint: &ForestCheckpoint, path: &std::path::Path) -> Result<Self, StateError> {
        if !ForestCheckpoint::reads(checkpoint.version) {
            return Err(StateError::SnapshotVersion { found: checkpoint.version, expected: ForestCheckpoint::VERSION });
        }
        let (tree, kept) = QmdbCompatTree::from_entry_file(path, checkpoint.next_slot, &checkpoint.active)
            .map_err(|e| StateError::EntryFile(e.to_string()))?;
        if kept != checkpoint.next_slot {
            return Err(StateError::EntryFile(format!(
                "{} holds {kept} slots but the checkpoint at block {} needs {}",
                path.display(),
                checkpoint.head_number,
                checkpoint.next_slot
            )));
        }
        Ok(Self::at(checkpoint.head_number, checkpoint.head_hash, tree))
    }

    /// Files the parent of the oldest block held, so the tree can be moved
    /// back across that block as it can in a process that applied the block
    /// itself: a restored forest starts with its head alone.
    ///
    /// `block` is the checkpoint at the oldest block held, `parent` the one at
    /// its parent, `parent_root` the parent's root. What the block did is the
    /// difference of the two: the slots above the parent's cursor are its
    /// writes, the slots it retired without a new entry for their key its
    /// deletions. Only memory changes; on an error nothing does.
    ///
    /// Call it on a forest nothing has been computed on yet.
    pub fn restore_parent(
        &mut self,
        block: &ForestCheckpoint,
        parent: &ForestCheckpoint,
        parent_root: B256,
    ) -> Result<(), StateError> {
        self.refuse_leased()?;
        let refuse = |why: &str| Err(StateError::RestoreParent { block: block.head_hash, why: why.to_owned() });
        let Some(record) = self.records.get(&block.head_hash) else { return refuse("the block is not held") };
        if self.pending.is_some() || self.tip != self.head.1 {
            return refuse("the tree has moved since the start");
        }
        if record.undo.is_some() || self.records.contains_key(&parent.head_hash) {
            return refuse("its parent is held already");
        }
        if parent.head_number.checked_add(1) != Some(block.head_number) {
            return refuse("the two checkpoints are not one block apart");
        }
        let (prev, next) = (parent.next_slot, block.next_slot);
        if prev > next || next > self.tree.next_slot() {
            return refuse("the block's cursor is not above its parent's");
        }
        let bit = |bits: &[u64], slot: u64| bits.get((slot / 64) as usize).is_some_and(|word| word >> (slot % 64) & 1 == 1);
        let mut retired = Vec::new();
        for at in 0..(prev as usize).div_ceil(64) {
            let below = if (at as u64 + 1) * 64 <= prev { u64::MAX } else { (1u64 << (prev % 64)) - 1 };
            let before = parent.active.get(at).copied().unwrap_or(0) & below;
            let after = block.active.get(at).copied().unwrap_or(0) & below;
            if after & !before != 0 {
                return refuse("a slot retired before the block is live after it");
            }
            let mut gone = before & !after;
            while gone != 0 {
                retired.push(at as u64 * 64 + u64::from(gone.trailing_zeros()));
                gone &= gone - 1;
            }
        }
        let mut appended_keys = Vec::with_capacity((next - prev) as usize);
        let mut ops = QmdbOps::with_capacity((next - prev) as usize + retired.len(), 0);
        for slot in prev..next {
            let Some(entry) = self.tree.entry_at(slot).filter(|entry| entry.leaf_hash.is_none()) else {
                return refuse("an entry of the block is not readable");
            };
            if !bit(&block.active, slot) {
                return refuse("the block retired its own entry");
            }
            ops.push(entry.key, Some(&entry.value));
            appended_keys.push(entry.key);
        }
        let mut written = appended_keys.clone();
        written.sort_unstable();
        for slot in &retired {
            let Some(entry) = self.tree.entry_at(*slot).filter(|entry| entry.leaf_hash.is_none()) else {
                return refuse("an entry the block retired is not readable");
            };
            if written.binary_search(&entry.key).is_err() {
                ops.push(entry.key, None);
            }
        }
        ops.sort();
        let undo = BlockUndo { prev_next_slot: prev, slots_only: true, slots: retired, appended_keys, ..Default::default() };
        if let Some(record) = self.records.get_mut(&block.head_hash) {
            record.parent = parent.head_hash;
            record.ops = Arc::new(ops);
            record.undo = Some(undo);
        }
        self.records.insert(
            parent.head_hash,
            BlockRecord {
                parent: B256::ZERO,
                number: parent.head_number,
                ops: Arc::new(QmdbOps::new()),
                root: parent_root,
                undo: None,
                delta: None,
                offsets: None,
            },
        );
        Ok(())
    }

    /// Whether the entries live in a file.
    pub fn has_entry_file(&self) -> bool {
        self.tree.entry_file().is_some()
    }

    /// Makes the entry file's appends durable.
    pub fn sync_entries(&mut self) -> Result<(), StateError> {
        self.refuse_leased()?;
        self.tree.sync_entries().map_err(|e| StateError::EntryFile(e.to_string()))?;
        self.flushed_slots = self.tree.next_slot();
        Ok(())
    }

    /// Writes the entry file's pending appends and returns a handle to
    /// fsync outside the forest's lock; `None` without an entry file.
    pub fn flush_entries_for_sync(&mut self) -> Result<Option<std::fs::File>, StateError> {
        self.refuse_leased()?;
        let handle = self.tree.flush_entries_for_sync().map_err(|e| StateError::EntryFile(e.to_string()))?;
        self.flushed_slots = self.tree.next_slot();
        Ok(handle)
    }

    /// Refuses a call that needs the tree while it is leased out, or at all
    /// once the forest is poisoned ([`Self::poison`]).
    fn refuse_leased(&self) -> Result<(), StateError> {
        self.refuse_poisoned()?;
        if self.leased_at.is_some() { Err(StateError::TreeLeased) } else { Ok(()) }
    }

    /// Refuses every call once the forest is poisoned ([`Self::poison`]).
    fn refuse_poisoned(&self) -> Result<(), StateError> {
        match &self.poisoned {
            Some(reason) => Err(StateError::Poisoned(reason.clone())),
            None => Ok(()),
        }
    }

    /// Marks the forest unusable: the tree may no longer stand at `tip`, so
    /// no root is computed on it again (fail-stop; a restart rebuilds the
    /// tree from the checkpoint and the log). The first reason is kept and
    /// logged at error level with the block the tree was believed to stand
    /// at; later ones are ignored.
    pub fn poison(&mut self, reason: impl Into<String>) {
        if self.poisoned.is_some() {
            return;
        }
        let reason = reason.into();
        tracing::error!(
            target: "n42.qmdb",
            %reason,
            tip = %self.tip,
            head_number = self.head.0,
            head = %self.head.1,
            pending_parent = ?self.pending.as_ref().map(|(parent, _)| *parent),
            "QMDB forest poisoned: no further state roots will be computed and every block's root is refused; \
             operator action: restart the node (a restart rebuilds the tree from the checkpoint and the log)"
        );
        self.poisoned = Some(reason);
    }

    /// Why the forest is poisoned, if it is ([`Self::poison`]).
    pub fn poisoned(&self) -> Option<&str> {
        self.poisoned.as_deref()
    }

    /// Poisons the forest when `err` may have left the tree half mutated
    /// ([`StateError::may_have_mutated`]), naming `what` failed; returns
    /// the error for the caller to propagate.
    fn poison_if_mutated(&mut self, what: &str, err: StateError) -> StateError {
        if err.may_have_mutated() && !matches!(err, StateError::Poisoned(_)) {
            self.poison(format!("{what}: {err}"));
        }
        err
    }

    /// An undo that failed: a refusal (the record does not match the tree,
    /// or a twig could not be hydrated before the undo began) leaves the
    /// tree unchanged, but a failure once it began truncating (`Store`)
    /// leaves it half reverted, which poisons the forest.
    fn undo_failed(&mut self, what: &str, err: n42_twig_core::qmdb_compat::QmdbUndoError) -> StateError {
        if matches!(err, n42_twig_core::qmdb_compat::QmdbUndoError::Store(_)) {
            self.poison(format!("{what}: undo failed part way: {err}"));
        }
        StateError::Undo(err.to_string())
    }

    /// Whether the tree is leased out ([`Self::lease_tree`]).
    pub const fn is_leased(&self) -> bool {
        self.leased_at.is_some()
    }

    /// Stands the tree at `parent` and takes it out of the forest, so the
    /// block's root is computed ([`TreeLease::compute`]) without the lock the
    /// forest lives under. Until [`Self::return_tree`] the forest answers what
    /// needs no tree (roots, renames, the reader's keep, a persisted block's
    /// changes through [`Self::block_changes_parts`]) and refuses the rest.
    /// Nothing can cut or move the tree while it is out: every move goes
    /// through the tree.
    pub fn lease_tree(&mut self, parent: B256) -> Result<TreeLease, StateError> {
        self.lease_tree_for(parent, None)
    }

    /// [`Self::lease_tree`] for the run `run`, whose own records may be the
    /// parent.
    pub fn lease_tree_for(&mut self, parent: B256, run: Option<u64>) -> Result<TreeLease, StateError> {
        self.refuse_unchecked_parent(&parent, run)?;
        self.refuse_leased()?;
        let moved_at = std::time::Instant::now();
        self.move_to(parent)?;
        let move_us = moved_at.elapsed().as_micros() as u64;
        let tree = std::mem::take(&mut self.tree);
        self.leased_at = Some(tree.next_slot());
        let parent_root = self.records.get(&parent).map(|record| record.root);
        Ok(TreeLease { tree, parent, move_us, parent_root })
    }

    /// Puts a leased tree back and files what was computed on it as pending
    /// work, as [`Self::compute_operations`] would have. The parent is where
    /// the tree stands now: a rename while the tree was out moved the tip
    /// with the record (`true` in the result), so the block is filed on the
    /// parent's new hash. A failed computation puts the tree back and returns
    /// the error.
    pub fn return_tree(
        &mut self,
        lease: TreeLease,
        computed: Result<LeasedRoot, StateError>,
    ) -> Result<(PreparedBlock, bool), StateError> {
        self.tree = lease.tree;
        self.leased_at = None;
        let computed = match computed {
            Ok(computed) => computed,
            Err(err) => {
                // The apply ran on the leased tree and gave no undo: an error
                // after it began writing leaves the tree part way into the
                // block while `tip` still names the parent.
                let err = self.poison_if_mutated(&format!("leased apply on parent {}", lease.parent), err);
                if matches!(err, StateError::MislabelledTree { .. }) {
                    self.poison(err.to_string());
                }
                self.apply_deferred_trim();
                return Err(err);
            }
        };
        self.refuse_poisoned()?;
        self.last_compute = (lease.move_us, computed.phases);
        let noted_at = std::time::Instant::now();
        self.note_move(&computed.undo);
        self.last_tail = (noted_at.elapsed().as_micros() as u64, computed.delta_us, computed.apply_us);
        let renamed = self.tip != lease.parent;
        let parent = self.tip;
        self.pending = Some((parent, computed.undo));
        self.pending_root = computed.root;
        // A head move recorded while the tree was out trims now, with the
        // block just computed counted among the undos it must not cut into
        // -- the bound the trim would have had had the move come after this
        // return.
        self.apply_deferred_trim();
        Ok((
            PreparedBlock {
                root: computed.root,
                parent,
                ops: computed.ops,
                delta: Some(computed.delta),
                offsets: computed.offsets,
            },
            renamed,
        ))
    }

    /// [`Self::block_changes`] without the tree: the block's shared
    /// operations and the offsets captured when its root was computed on a
    /// leased tree, for a block still applied as it was computed and whose
    /// records are all written to the file. `None` otherwise (the caller
    /// falls back to [`Self::block_changes`], which needs the tree).
    pub fn block_changes_parts(&self, block_hash: &B256) -> Option<BlockChangesParts> {
        let record = self.records.get(block_hash)?;
        let undo = record.undo.as_ref()?;
        let offsets = record.offsets.clone()?;
        let end = undo.prev_next_slot + offsets.len() as u64;
        (end <= self.flushed_slots).then(|| BlockChangesParts { ops: Arc::clone(&record.ops), offsets })
    }

    /// The canonical head as a file-mode checkpoint: the cursor and the
    /// active bits, with the tree stood at the head.
    pub fn checkpoint(&mut self) -> Result<ForestCheckpoint, StateError> {
        let head = self.head.1;
        self.move_to(head)?;
        self.logged_slots = self.tree.next_slot();
        let relocated_len = self.tree.relocated_len();
        Ok(ForestCheckpoint {
            version: ForestCheckpoint::version_for(relocated_len),
            head_number: self.head.0,
            head_hash: head,
            next_slot: self.tree.next_slot(),
            active: self.tree.active_bits(),
            relocated_len,
        })
    }

    fn at(number: u64, hash: B256, tree: QmdbCompatTree) -> Self {
        log_switches_once();
        let root = B256::from(tree.root());
        let next_slot = tree.next_slot();
        let mut records = HashMap::new();
        records.insert(
            hash,
            BlockRecord {
                parent: B256::ZERO,
                number,
                ops: Arc::new(QmdbOps::new()),
                root,
                undo: None,
                delta: None,
                offsets: None,
            },
        );
        Self {
            tree,
            tip: hash,
            pending: None,
            pending_root: B256::ZERO,
            records,
            claims: HashMap::new(),
            head: (number, hash),
            retain_depth: DEFAULT_RETAIN_DEPTH,
            keep_from: None,
            compact_cursor: 0,
            reader_keep_cap: READER_KEEP_CAP,
            trim_twigs: true,
            dirty_slots: Vec::new(),
            dirty_slots_deduped: 0,
            min_cursor: next_slot,
            last_compute: Default::default(),
            last_tail: (0, 0, 0),
            leased_at: None,
            flushed_slots: 0,
            moves: 0,
            cut_syncs: 0,
            logged_slots: next_slot,
            trim_due: false,
            deferred_twigs: Vec::new(),
            poisoned: None,
            #[cfg(feature = "test-hooks")]
            test_mislabel: None,
            check_every_persist: false,
        }
    }

    /// Checks the tree's root against the filed one before EVERY block's
    /// delta is persisted, whatever its size (profile 1, AM41); off, only
    /// blocks of at most [`FOREST_TRACE_SMALL_OPS`] operations are (a
    /// fleet7/bench chain, until it is measured there). One root read is
    /// about 1.7 ns per twig (`examples/root_check_bench.rs`).
    pub const fn check_every_persist(&mut self, on: bool) {
        self.check_every_persist = on;
    }

    /// TEST ONLY: arms the mislabel injector ([`crate::test_mislabel`]) on
    /// this forest. Only `bin/n42` calls it, after
    /// [`crate::test_mislabel::configure`] accepted both switches and the
    /// chain.
    #[cfg(feature = "test-hooks")]
    pub fn arm_test_mislabel(&mut self, injector: crate::test_mislabel::TestMislabel) {
        self.test_mislabel = Some(injector);
    }

    /// Where the last [`Self::compute_operations`] spent its time: the move
    /// of the tree to the block's parent, in microseconds, and the apply's
    /// phases (the hashing is `rehash_us` and `root_us`).
    pub const fn last_compute(&self) -> (u64, n42_twig_core::qmdb_compat::ApplyPhases) {
        self.last_compute
    }

    /// What the last [`Self::compute_operations`] spent after the apply, in
    /// microseconds: the move's bookkeeping and the block's delta, both
    /// under the caller's lock and before the root is handed back; and the
    /// apply's whole call.
    pub const fn last_compute_tail(&self) -> (u64, u64, u64) {
        self.last_tail
    }

    /// Records what a move touched: the slots the undo names, and how far back
    /// it left the append cursor.
    fn note_move(&mut self, undo: &BlockUndo) {
        self.dirty_slots.extend(undo.retired_slots());
        if self.dirty_slots.len() > 2 * self.dirty_slots_deduped.max(1 << 20) {
            self.dirty_slots.sort_unstable();
            self.dirty_slots.dedup();
            self.dirty_slots_deduped = self.dirty_slots.len();
        }
        self.min_cursor = self.min_cursor.min(self.tree.next_slot());
        self.flushed_slots = self.flushed_slots.min(self.tree.next_slot());
        self.moves += 1;
    }

    /// How many moves have been recorded since this forest was built
    /// ([`Self::forget_changes`] does not reset it).
    pub const fn moves(&self) -> u64 {
        self.moves
    }

    /// How many times a move synced the entry file after cutting it below
    /// what the log holds (audit 2026-10 D-4); each one is an fsync under the
    /// caller's lock.
    pub const fn cut_syncs(&self) -> u64 {
        self.cut_syncs
    }

    /// How many slots the move bookkeeping names (with repeats) for the next
    /// [`Self::delta_since`].
    pub const fn dirty_slot_count(&self) -> usize {
        self.dirty_slots.len()
    }

    /// Sets how many blocks behind the head are kept.
    pub const fn with_retain_depth(mut self, depth: u64) -> Self {
        self.retain_depth = depth;
        self
    }

    /// Keeps the records of blocks from `number` up past the retention depth
    /// (up to [`Self::set_reader_keep_cap`] below the head), for a reader that
    /// still has to list their changes when the database persists them; `None`
    /// releases them to the retention depth at the next head move. Under load
    /// the database persists 17-18 blocks behind the head, past a depth of 16,
    /// and the read view lost the next block's changes on every node
    /// (loop156 V1).
    pub const fn set_keep_from(&mut self, number: Option<u64>) {
        self.keep_from = number;
    }

    /// How far below the head [`Self::set_keep_from`] reaches
    /// ([`READER_KEEP_CAP`] by default).
    ///
    /// The cap is a memory bound, and cutting the keep at it is not free: the
    /// record the reader is waiting for is gone for good, so the reader is
    /// invalidated -- with the hashed tables off that costs the node every
    /// read it can no longer answer. A block's record (its sorted operations
    /// and undo) is ~30 MB at the fleet7 bench tier, so the caller trades tens
    /// of MB a block against a node that survives a persistence stall; see
    /// `QmdbNodeState`, which sets it.
    pub const fn set_reader_keep_cap(&mut self, cap: u64) {
        self.reader_keep_cap = cap;
    }

    /// What a filed block changed, as the entry file holds it: for each of its
    /// operations in key order, the byte offset of the record it appended, or
    /// `None` for a deletion. `None` when the block is not applied on the
    /// tree's current path (its appended slots may hold another block's
    /// records), when its operations were not kept (a restored head), or when
    /// the entries are not in a file. The caller flushes the entries before
    /// reading the records (`flush_entries_for_sync`).
    pub fn block_changes(&self, block_hash: &B256) -> Option<Vec<([u8; 32], Option<u64>)>> {
        // A poisoned tree's slots may not be the block's: list nothing.
        if self.poisoned.is_some() {
            return None;
        }
        self.tree.entry_file()?;
        let record = self.records.get(block_hash)?;
        let undo = record.undo.as_ref()?;
        let mut slot = undo.prev_next_slot;
        let mut changes = Vec::with_capacity(record.ops.len());
        for (key, value) in record.ops.iter() {
            if value.is_some() {
                changes.push((*key, Some(self.tree.entry_offset(slot)?)));
                slot += 1;
            } else {
                changes.push((*key, None));
            }
        }
        (slot == self.tree.next_slot() || self.records.values().any(|other| {
            other.undo.as_ref().is_some_and(|later| later.prev_next_slot == slot)
        }) || self.pending.as_ref().is_some_and(|(_, pending)| pending.prev_next_slot == slot))
        .then_some(changes)
    }

    /// Stands the tree back on `block_hash`'s path when a held block among
    /// `blocks` is not applied on it, so [`Self::block_changes`] can list them.
    ///
    /// A block computed on an older parent -- a sibling of a canonical block
    /// the database has not persisted yet, built for a stale request -- moves
    /// the tree off the canonical path and takes the undos of every canonical
    /// block above that parent. Until the next canonical computation moves the
    /// tree back, the canonical blocks' changes cannot be listed, and the read
    /// view, persisting one of them in that window, was invalidated for good
    /// (loop351 X9j: a stale build on block 1020 while 1021 was persisted).
    /// `block_hash` is the newest of `blocks`; the tree is moved only when it
    /// is held and one of `blocks` lacks its undo. Returns whether it moved.
    pub fn restore_path_to(&mut self, blocks: &[B256], block_hash: B256) -> Result<bool, StateError> {
        let off_path = |hash: &B256| self.records.get(hash).is_some_and(|record| record.undo.is_none());
        if !self.records.contains_key(&block_hash) || !blocks.iter().any(off_path) {
            return Ok(false);
        }
        self.move_to(block_hash)?;
        Ok(true)
    }

    /// Refuses a build on `parent` when it is a strict ancestor of the
    /// canonical head ([`StateError::StaleBuildParent`]). A builder builds on
    /// the head or on a block above it; on a committed chain an ancestor of
    /// the head is a request that went stale (loop351 X9j: a build ahead on
    /// block 1020 asked for while 1021 was canonical moved the tree off the
    /// canonical path and held the forest 555 ms). Validation is not checked
    /// here: an imported side block takes the ordinary move.
    pub fn check_build_parent(&self, parent: &B256) -> Result<(), StateError> {
        self.check_build_parent_above(parent, None)
    }

    /// [`Self::check_build_parent`] with the committed block's number, when
    /// the caller knows it: a parent at or above it is not stale, though the
    /// canonical head is past it. Under HotStuff-2 the head can run ahead of
    /// consensus onto a block that is never certified (a build ahead on the
    /// block a node just voted for makes it canonical), and after the view's
    /// timeout the next leader builds on its high-QC block, an ancestor of
    /// that head: refusing it cost an 8-view tenure (F5g5, devnet f5g4-x22).
    /// A request below the committed block is still refused (loop351 X9j).
    pub fn check_build_parent_above(&self, parent: &B256, committed: Option<u64>) -> Result<(), StateError> {
        let (head_number, head_hash) = self.head;
        let Some(record) = self.records.get(parent) else { return Ok(()) };
        if *parent == head_hash || record.number >= head_number {
            return Ok(());
        }
        if committed.is_some_and(|committed| record.number >= committed) {
            return Ok(());
        }
        if !self.ancestry(head_hash).contains(parent) {
            return Ok(());
        }
        Err(StateError::StaleBuildParent {
            parent: *parent,
            parent_number: record.number,
            head_number,
            persisted: self.keep_from.map(|from| from.saturating_sub(1)),
        })
    }

    /// Every live entry's key and record offset at the tree's current block;
    /// `None` without an entry file.
    pub fn live_entry_offsets(&self) -> Option<Vec<([u8; 32], u64)>> {
        self.tree.live_entry_offsets()
    }

    /// Installs (or removes) the guard told before the entry file is cut.
    pub fn set_truncation_guard(&mut self, guard: Option<std::sync::Arc<dyn n42_twig_core::qmdb_compat::TruncationGuard>>) {
        self.tree.set_truncation_guard(guard);
    }

    /// The canonical head, as `(number, hash)`.
    pub const fn head(&self) -> (u64, B256) {
        self.head
    }

    /// Whether `block_hash` is held.
    pub fn contains(&self, block_hash: &B256) -> bool {
        self.records.contains_key(block_hash)
    }

    /// The state root after `block_hash`, if it is held.
    pub fn root_of(&self, block_hash: &B256) -> Option<B256> {
        self.records.get(block_hash).map(|record| record.root)
    }

    /// The checkpoint number, parent hash and parent root needed at depth two.
    pub fn checkpoint_parent(&self, block_hash: &B256) -> Option<(u64, B256, B256)> {
        let record = self.records.get(block_hash)?;
        let parent = self.records.get(&record.parent)?;
        if parent.number.checked_add(1) != Some(record.number) {
            return None;
        }
        Some((record.number, record.parent, parent.root))
    }

    /// What is filed under `block_hash`: its root, its parent and its
    /// operations (shared, so the caller compares them without the forest's
    /// lock). `None` for a block not held.
    pub fn filed(&self, block_hash: &B256) -> Option<(B256, B256, Arc<QmdbOps>)> {
        self.records.get(block_hash).map(|record| (record.root, record.parent, Arc::clone(&record.ops)))
    }

    /// Whether only a run still being checked has filed `block_hash`, and
    /// `run` (the caller, when it is a run) is not that run.
    pub fn is_unchecked_for(&self, block_hash: &B256, run: Option<u64>) -> bool {
        self.claims.get(block_hash).is_some_and(|owner| Some(*owner) != run)
    }

    /// [`Self::root_of`] for the caller `run` (`None`: not a run). A record
    /// only another run has filed is not an answer: that run may be refused,
    /// so the caller computes the block itself and [`Self::insert_for`]
    /// compares.
    pub fn root_for(&self, block_hash: &B256, run: Option<u64>) -> Option<B256> {
        if self.is_unchecked_for(block_hash, run) { None } else { self.root_of(block_hash) }
    }

    /// The root under `block_hash` for a caller that found its own operations
    /// equal to `ops` ([`Self::filed`]) on the same parent. Another run's
    /// record becomes an ordinary one, unless its parent is unchecked too or
    /// another record has taken its place: then `None`.
    pub fn take_over(&mut self, block_hash: &B256, ops: &Arc<QmdbOps>, run: Option<u64>) -> Option<B256> {
        let record = self.records.get(block_hash)?;
        if self.is_unchecked_for(block_hash, run) {
            if !Arc::ptr_eq(&record.ops, ops) || self.is_unchecked_for(&record.parent, run) {
                return None;
            }
            self.claims.remove(block_hash);
        }
        self.root_of(block_hash)
    }

    /// Refuses to stand a caller's block on what only another run has filed.
    fn refuse_unchecked_parent(&self, parent: &B256, run: Option<u64>) -> Result<(), StateError> {
        if self.is_unchecked_for(parent, run) { Err(StateError::UncheckedParent(*parent)) } else { Ok(()) }
    }

    /// [`Self::insert`] for the run `run`: a record this call creates is the
    /// run's until another caller files the block too, with the same root.
    pub fn insert_for(
        &mut self,
        block_hash: B256,
        number: u64,
        prepared: PreparedBlock,
        run: Option<u64>,
    ) -> Result<(), StateError> {
        let first = !self.contains(&block_hash);
        self.insert_record(block_hash, number, prepared)?;
        match run {
            Some(run) if first => {
                self.claims.insert(block_hash, run);
            }
            _ if self.is_unchecked_for(&block_hash, run) => {
                self.claims.remove(&block_hash);
            }
            _ => {}
        }
        Ok(())
    }

    /// Removes the records that are still `run`'s alone ([`Self::insert_for`])
    /// and takes the tree off them: the run was refused, and its roots are not
    /// to be taken over by a later execution of the same blocks. A record
    /// another caller's block stands on is kept, as is the canonical head and
    /// what is below it: these are ordinary records afterwards, so the chain
    /// goes on from them. Returns how many records went; on an error none did,
    /// and they stay the run's.
    pub fn discard_run(&mut self, run: u64) -> Result<usize, StateError> {
        self.refuse_poisoned()?;
        self.refuse_leased()?;
        let mut gone: std::collections::HashSet<B256> = self
            .claims
            .iter()
            .filter(|(hash, owner)| **owner == run && **hash != self.head.1 && self.records.contains_key(*hash))
            .map(|(hash, _)| *hash)
            .collect();
        if gone.is_empty() {
            self.end_run(run);
            return Ok(0);
        }
        // Whatever stands on a kept record's parent chain is kept.
        for (hash, record) in &self.records {
            if gone.contains(hash) {
                continue;
            }
            let mut below = record.parent;
            while gone.remove(&below) {
                let Some(record) = self.records.get(&below) else { break };
                below = record.parent;
            }
        }
        let mut stand = self.tip;
        while gone.contains(&stand) {
            stand = self.records.get(&stand).ok_or(StateError::UnknownBlock(stand))?.parent;
        }
        // Also reverts a pending application, whose parent may be among them.
        if stand != self.tip || self.pending.as_ref().is_some_and(|(parent, _)| gone.contains(parent)) {
            self.move_to(stand)?;
        }
        for hash in &gone {
            self.records.remove(hash);
        }
        self.end_run(run);
        Ok(gone.len())
    }

    /// The run `run` is over: what is left of it is held as any other record.
    pub fn end_run(&mut self, run: u64) {
        self.claims.retain(|_, owner| *owner != run);
    }

    /// Files a computed block under a different hash.
    ///
    /// A builder computes a block's root before consensus seals its header,
    /// and the seal changes the hash; when the sealed block is imported with
    /// the builder's execution rather than re-executed, the record filed
    /// under the builder's hash is the sealed block's record. Moved, not
    /// copied: a record's undo describes what is applied on the tree, and two
    /// records claiming the same application would apply it twice. A rename
    /// onto a hash already filed, or of the head, is refused; renaming a hash
    /// that is not filed is an error naming it.
    pub fn rename(&mut self, from: B256, to: B256) -> Result<(), StateError> {
        if from == to {
            return Ok(());
        }
        let ops = self.records.get(&from).or_else(|| self.records.get(&to)).map_or(0, |record| record.ops.len());
        let tip_before = self.tip;
        let renamed = self.rename_inner(from, to);
        if forest_trace(ops) {
            let outcome = match &renamed {
                Ok(RenameOutcome::Moved) => "moved",
                Ok(RenameOutcome::AlreadyRenamed) => "from gone, to held: already renamed",
                Ok(RenameOutcome::SameRootHeld) => "to already held with the same root: no-op, from kept",
                Err(_) => "refused",
            };
            tracing::info!(
                target: "n42.qmdb",
                %from, %to, from_root = ?self.root_of(&from), to_root = ?self.root_of(&to),
                tip_before = %tip_before, tip = %self.tip, error = ?renamed.as_ref().err(),
                "forest rename: {outcome}",
            );
        }
        renamed.map(drop)
    }

    fn rename_inner(&mut self, from: B256, to: B256) -> Result<RenameOutcome, StateError> {
        let Some(from_root) = self.root_of(&from) else {
            // Already renamed by an earlier caller -- the build-on-seal path
            // files a build under its sealed hash before the import's hand-off
            // gets to it, and both must succeed. A `from` that is gone while
            // `to` is held is that case; a `from` that is gone with no `to`
            // is a block this forest never had.
            return if self.root_for(&to, None).is_some() { Ok(RenameOutcome::AlreadyRenamed) } else { Err(StateError::UnknownBlock(from)) };
        };
        if let Some(existing) = self.root_of(&to) {
            // Already filed under the sealed hash -- by an earlier rename, or by
            // a validation that computed it -- with the same root: nothing to do.
            // A different root under that hash is a block this is not.
            if existing != from_root {
                return Err(StateError::UnknownBlock(to));
            }
            // Computed by the renaming caller as well: no longer a run's alone.
            if !self.claims.contains_key(&from) {
                self.claims.remove(&to);
            }
            return Ok(RenameOutcome::SameRootHeld);
        }
        let mut record = self.records.remove(&from).ok_or(StateError::UnknownBlock(from))?;
        if let Some(delta) = record.delta.as_mut() {
            delta.head_hash = to;
        }
        self.records.insert(to, record);
        if let Some(owner) = self.claims.remove(&from) {
            self.claims.insert(to, owner);
        }
        // Every reference to the old hash follows it: the tip the tree stands
        // at, the canonical head, the parent of pending work, and the parent
        // of any block already computed on it.
        if self.tip == from {
            self.tip = to;
        }
        if self.head.1 == from {
            self.head.1 = to;
        }
        if let Some((parent, _)) = self.pending.as_mut()
            && *parent == from {
                *parent = to;
            }
        for child in self.records.values_mut() {
            if child.parent == from {
                child.parent = to;
            }
        }
        Ok(RenameOutcome::Moved)
    }

    /// The state root at the canonical head.
    pub fn root(&self) -> B256 {
        self.root_of(&self.head.1).unwrap_or_default()
    }

    /// How many blocks are held.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no blocks are held — never true for a constructed forest.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The block the tree currently stands at. For tests and diagnostics; a
    /// caller never needs to know, since every operation moves the tree where
    /// it has to be.
    pub const fn tip(&self) -> B256 {
        self.tip
    }

    /// Computes the root a block would have on top of `parent`.
    ///
    /// Nothing is filed: the caller seals its header with the root, learns the
    /// block hash, and files the block with [`Self::insert`]. Until then the
    /// block stays applied on the tree as pending work, and any other move of
    /// the tree reverts it first.
    pub fn compute(&mut self, parent: B256, changes: &BlockChanges) -> Result<PreparedBlock, StateError> {
        self.refuse_unchecked_parent(&parent, None)?;
        self.move_to(parent)?;
        let mut ops = changes.ops();
        ops.sort();
        if forest_trace(ops.len()) {
            self.check_tree_at(parent, "standing at the parent of a block about to be computed")?;
        }
        // Applied from the arena the record keeps: no clone of the block.
        let (root, undo) = match self.tree.apply_ops_recorded(&ops) {
            Ok(applied) => applied,
            Err(err) => return Err(self.poison_if_mutated(&format!("apply on parent {parent}"), err.into())),
        };
        self.note_move(&undo);
        let delta = self.delta_of_applied(&undo);
        self.pending = Some((parent, undo));
        self.pending_root = B256::from(root);
        Ok(PreparedBlock {
            root: B256::from(root),
            parent,
            ops,
            delta: Some(delta),
            offsets: None,
        })
    }

    /// [`Self::compute`] for a caller that already holds the block's leaf
    /// operations (`BlockChanges::operations`, or
    /// `n42_qmdb_reth::sorted_operations_from_execution`, built in parallel
    /// straight from the execution's bundle -- the change set and its
    /// operations were 75 ms of a 190 ms root phase on a 147,000-account
    /// block). The operations need not be sorted; the tree sorts them.
    /// Owned operations (`Vec<QmdbOperation>`) are copied into one arena
    /// first; the node's builders hand a [`QmdbOps`] built as one.
    pub fn compute_operations(&mut self, parent: B256, ops: impl Into<QmdbOps>) -> Result<PreparedBlock, StateError> {
        self.compute_operations_for(parent, ops, None)
    }

    /// [`Self::compute_operations`] for the run `run`, whose own records may
    /// be the parent.
    pub fn compute_operations_for(
        &mut self,
        parent: B256,
        ops: impl Into<QmdbOps>,
        run: Option<u64>,
    ) -> Result<PreparedBlock, StateError> {
        self.refuse_unchecked_parent(&parent, run)?;
        let mut ops = ops.into();
        let moved_at = std::time::Instant::now();
        self.move_to(parent)?;
        let move_us = moved_at.elapsed().as_micros() as u64;
        if !ops.is_sorted() {
            ops.sort();
        }
        if forest_trace(ops.len()) {
            self.check_tree_at(parent, "standing at the parent of a block about to be computed")?;
        }
        // Applied from the arena the record keeps: no clone of the block.
        let applied_at = std::time::Instant::now();
        let (root, undo, phases) = match self.tree.apply_ops_recorded_phased(&ops) {
            Ok(applied) => applied,
            Err(err) => return Err(self.poison_if_mutated(&format!("apply on parent {parent}"), err.into())),
        };
        let apply_us = applied_at.elapsed().as_micros() as u64;
        self.last_compute = (move_us, phases);
        let noted_at = std::time::Instant::now();
        self.note_move(&undo);
        let note_us = noted_at.elapsed().as_micros() as u64;
        let delta_at = std::time::Instant::now();
        let delta = self.delta_of_applied(&undo);
        self.last_tail = (note_us, delta_at.elapsed().as_micros() as u64, apply_us);
        self.pending = Some((parent, undo));
        self.pending_root = B256::from(root);
        Ok(PreparedBlock {
            root: B256::from(root),
            parent,
            ops,
            delta: Some(delta),
            offsets: None,
        })
    }

    /// The delta from the parent to the block just applied on the tree, read
    /// while the tree stands at it: the slots the block appended, and the
    /// slots below its parent's cursor it deactivated or revived (the ones
    /// its undo names). The head fields are filled in when the block is filed.
    ///
    /// Captured here, and not when the block is persisted, so that persisting
    /// a block never has to stand the tree at it: the tree can be several
    /// blocks past it by then (the next block's build, or the next block),
    /// and moving it back and forth was 50-200 ms of every block on both the
    /// build's and the hand-off's side of the forest's one lock (loop114).
    fn delta_of_applied(&self, undo: &BlockUndo) -> ForestDelta {
        delta_of_applied(&self.tree, undo)
    }

    /// The deltas that take the persisted state at `persisted_head` (whose
    /// cursor is `persisted_next_slot`) to `block`, oldest first, taken out of
    /// the records; `None` when the chain between the two is not held whole
    /// with a delta at every step -- a branch switch, a restored forest, a
    /// block persisted by the other path -- and the caller measures the
    /// difference by standing the tree at the head instead. Nothing is taken
    /// unless the whole chain qualifies.
    pub fn take_block_deltas(&mut self, persisted_head: B256, persisted_next_slot: u64, block: B256) -> Option<Vec<ForestDelta>> {
        // A poisoned forest persists nothing; the fallback stands the tree
        // at the head, which refuses.
        if self.poisoned.is_some() {
            return None;
        }
        let mut chain = Vec::new();
        let mut current = block;
        while current != persisted_head {
            let record = self.records.get(&current)?;
            record.delta.as_ref()?;
            chain.push(current);
            current = record.parent;
        }
        chain.reverse();
        // A wrong filed root must not be recorded as the persisted head's:
        // a poisoned forest's fallback refuses the persistence instead.
        if self.check_before_persisting(block).is_err() {
            return None;
        }
        let mut deltas = Vec::with_capacity(chain.len());
        let mut cursor = persisted_next_slot;
        for hash in &chain {
            let delta = self.records.get(hash)?.delta.as_ref()?;
            if delta.base_next_slot != cursor {
                return None;
            }
            cursor = delta.next_slot;
        }
        for hash in &chain {
            deltas.push(self.records.get_mut(hash)?.delta.take()?);
        }
        self.logged_slots = cursor;
        Some(deltas)
    }

    /// Files a computed block under the hash it turned out to have.
    ///
    /// Idempotent: a block already held is left as it is. The same block reaches
    /// a producer twice — once when it builds it, once when its own execution
    /// layer validates it — and both arrive at the same root. A record only a
    /// run had filed ([`Self::insert_for`]) is an ordinary one afterwards.
    pub fn insert(&mut self, block_hash: B256, number: u64, prepared: PreparedBlock) -> Result<(), StateError> {
        self.insert_for(block_hash, number, prepared, None)
    }

    /// [`Self::insert_for`] without its marks.
    fn insert_record(&mut self, block_hash: B256, number: u64, prepared: PreparedBlock) -> Result<(), StateError> {
        self.refuse_poisoned()?;
        let traced = forest_trace(prepared.ops.len());
        if let Some(held) = self.records.get(&block_hash) {
            if traced {
                tracing::info!(
                    target: "n42.qmdb",
                    %block_hash, number, parent = %prepared.parent, offered_root = %prepared.root,
                    held_parent = %held.parent, held_root = %held.root, same_root = held.root == prepared.root,
                    offered_ops_digest = %ops_digest(&prepared.ops), held_ops_digest = %ops_digest(&held.ops),
                    pending = ?self.pending.as_ref().map(|(parent, _)| (*parent, self.pending_root)),
                    tip = %self.tip, "forest insert: already held, kept (early return)",
                );
            }
            return if held.root == prepared.root {
                Ok(())
            } else {
                Err(other_root(block_hash, number, held.root, prepared.root))
            };
        }
        let pending_before = self.pending.as_ref().map(|(parent, _)| (*parent, self.pending_root));
        // The pending work is this very block, on the same parent: adopt it as
        // applied rather than reverting and replaying it. Another block
        // computed on the same parent since (a second build of the same
        // height, computed between this one's compute and its insert) is
        // not this block: it is reverted and this one filed unapplied.
        let undo = match self.pending.take() {
            Some((parent, undo)) if parent == prepared.parent && self.pending_root == prepared.root => Some(undo),
            Some((parent, undo)) => {
                if let Err(err) = self.tree.apply_undo(&undo) {
                    let err = self.undo_failed(&format!("reverting the pending block on {parent}"), err);
                    // A refused undo left the tree as it was: still pending.
                    self.pending = Some((parent, undo));
                    return Err(err);
                }
                self.note_move(&undo);
                None
            }
            None => None,
        };
        let applied = undo.is_some();
        if traced {
            let outcome = match (applied, pending_before) {
                (true, _) => "adopted the pending application",
                (false, Some(_)) => "filed unapplied, pending block reverted",
                (false, None) => "filed unapplied, nothing pending",
            };
            tracing::info!(
                target: "n42.qmdb",
                %block_hash, number, parent = %prepared.parent, root = %prepared.root, ops = prepared.ops.len(),
                ops_digest = %ops_digest(&prepared.ops), pending = ?pending_before, tip_before = %self.tip,
                "forest insert: {outcome}",
            );
        }
        let delta = prepared.delta.map(|mut delta| {
            delta.head_number = number;
            delta.head_hash = block_hash;
            delta
        });
        #[cfg(feature = "test-hooks")]
        let root = match &self.test_mislabel {
            Some(injector) => injector.filed_root(number, block_hash, prepared.root),
            None => prepared.root,
        };
        #[cfg(not(feature = "test-hooks"))]
        let root = prepared.root;
        self.records.insert(
            block_hash,
            BlockRecord {
                parent: prepared.parent,
                number,
                ops: Arc::new(prepared.ops),
                root,
                undo,
                delta,
                offsets: if applied { prepared.offsets } else { None },
            },
        );
        if applied {
            self.tip = block_hash;
        }
        Ok(())
    }

    /// Computes and files a block in one step, for a block whose hash is
    /// already known. Returns the root.
    ///
    /// Idempotent by hash, like [`Self::insert`].
    pub fn apply(
        &mut self,
        parent: B256,
        block_hash: B256,
        number: u64,
        changes: &BlockChanges,
    ) -> Result<B256, StateError> {
        if let Some(root) = self.root_for(&block_hash, None) {
            return Ok(root);
        }
        let prepared = self.compute(parent, changes)?;
        let root = prepared.root;
        self.insert(block_hash, number, prepared)?;
        Ok(root)
    }

    /// Advances the canonical head and drops blocks that have fallen out of
    /// the retention window.
    ///
    /// The head must already be held: a block becomes canonical only after it
    /// was validated, and validation is what files it.
    pub fn set_canonical(&mut self, block_hash: B256) -> Result<(), StateError> {
        self.set_canonical_releasing(block_hash).map(drop)
    }

    /// [`Self::set_canonical`], handing what falls out of the window -- the
    /// dropped blocks' records and the evicted twigs' leaf trees -- to the
    /// caller instead of freeing it here, so a caller holding the forest
    /// behind a lock frees it after the lock is released.
    ///
    /// The reader's keep ([`Self::set_keep_from`]) moves once per persistence
    /// batch, so the first head move after a batch drops the whole batch at
    /// once: ~44 blocks of 163,000 operations each (a value allocation apiece)
    /// with their undos, and thousands of 128 KiB twig trees. Freed under the
    /// node's forest lock that was the 300-975 ms "slow QMDB root" every ~44
    /// blocks (loop291 P100: the leader's root job waited for the lock, its own
    /// block reached its engine a second late, and the chained child's seal
    /// waited 600-670 ms for the parent's fields; `BREAKTHROUGH_DESIGN` 10.38).
    pub fn set_canonical_releasing(&mut self, block_hash: B256) -> Result<Released, StateError> {
        self.refuse_leased()?;
        let number = self
            .records
            .get(&block_hash)
            .ok_or(StateError::UnknownBlock(block_hash))?
            .number;
        // Stand the tree at the head before pruning -- once records below the
        // window are gone, nothing can be walked through them -- unless it
        // already stands on a path through the head: at the head itself, or
        // at a descendant (the next block, or the next block's build, which
        // is where it is on a producer). Moving it back would revert that
        // work only for the next computation to replay it (loop114: 50-200 ms
        // on both sides of the lock, every block), and nothing here reads the
        // tree; the head's own delta was captured when it was computed.
        if !self.ancestry(self.tip).contains(&block_hash) {
            self.move_to(block_hash)?;
        }
        self.head = (number, block_hash);
        let mut released = Released { records: self.cut_records(number, block_hash), twig_nodes: Vec::new() };
        // A trim a deferred head move left owing is this one.
        self.trim_due = false;
        self.trim_into(&mut released.twig_nodes);
        Ok(released)
    }

    /// [`Self::set_canonical_releasing`] for a head on the path through the
    /// tree's tip, which needs no move (`N42_QMDB_CANONICAL_DEFER`), whether
    /// or not the tree is leased out: the head moves and the records below
    /// the window are cut now -- neither needs the tree. The twig trim,
    /// which does, is done now with the tree here, and owed to
    /// [`Self::return_tree`] with it out. `None` (nothing done) when the
    /// head is off that path (a branch switch: the tree must be moved, so
    /// the caller waits for it and calls [`Self::set_canonical_releasing`]).
    ///
    /// The records cut are exactly the immediate path's (same cutoff, same
    /// reader keep); a deferred trim computes its bound from the records and
    /// pending undo that exist when it runs, so it never cuts into an undo
    /// still held. Nothing moves the tree, so the entry file is never
    /// truncated and the read view's cut count is untouched.
    pub fn set_canonical_in_place(&mut self, block_hash: B256) -> Result<Option<Released>, StateError> {
        self.refuse_poisoned()?;
        let number = self
            .records
            .get(&block_hash)
            .ok_or(StateError::UnknownBlock(block_hash))?
            .number;
        if !self.ancestry(self.tip).contains(&block_hash) {
            return Ok(None);
        }
        if self.leased_at.is_none() {
            return self.set_canonical_releasing(block_hash).map(Some);
        }
        self.head = (number, block_hash);
        let records = self.cut_records(number, block_hash);
        self.trim_due = true;
        Ok(Some(Released { records, twig_nodes: Vec::new() }))
    }

    /// Whether a deferred head move still owes its twig trim.
    pub const fn trim_due(&self) -> bool {
        self.trim_due
    }

    /// What a deferred trim evicted on [`Self::return_tree`], for the caller
    /// to free off its lock.
    pub fn take_deferred_release(&mut self) -> Released {
        Released { records: Vec::new(), twig_nodes: std::mem::take(&mut self.deferred_twigs) }
    }

    /// Does the trim a deferred head move owes, if any; the evicted leaf
    /// trees wait in `deferred_twigs`.
    fn apply_deferred_trim(&mut self) {
        if !std::mem::take(&mut self.trim_due) {
            return;
        }
        let mut evicted = std::mem::take(&mut self.deferred_twigs);
        self.trim_into(&mut evicted);
        self.deferred_twigs = evicted;
    }

    /// Cuts the records that fell out of the retention window below a head
    /// at `number` (never the head's own, nor any the reader's keep holds).
    fn cut_records(&mut self, number: u64, head: B256) -> Vec<BlockRecord> {
        let mut cutoff = number.saturating_sub(self.retain_depth);
        if let Some(keep) = self.keep_from {
            cutoff = cutoff.min(keep.max(number.saturating_sub(self.reader_keep_cap)));
        }
        self.records
            .extract_if(|hash, record| record.number < cutoff && *hash != head)
            .map(|(_, record)| record)
            .collect()
    }

    /// Evicts the leaf trees of full twigs no retained undo (nor the pending
    /// block's) can cut into: they keep only their root and bits. The oldest
    /// cursor any of them could rewind to is the bound. Needs the tree.
    fn trim_into(&mut self, evicted: &mut Vec<TwigNodes>) {
        if !self.trim_twigs {
            return;
        }
        let oldest = self
            .records
            .values()
            .filter_map(|record| record.undo.as_ref().map(|undo| undo.prev_next_slot))
            .chain(self.pending.as_ref().map(|(_, undo)| undo.prev_next_slot))
            .min()
            .unwrap_or_else(|| self.tree.next_slot());
        self.tree.evict_twig_nodes_into(oldest, evicted);
    }

    /// Whether full twigs below the retention window drop their leaf nodes on
    /// every head move (on by default).
    pub const fn with_twig_trimming(mut self, on: bool) -> Self {
        self.trim_twigs = on;
        self
    }

    /// How many of the tree's twigs hold only their root, and how many twigs
    /// there are.
    pub fn trimmed_twigs(&self) -> (usize, usize) {
        (self.tree.trimmed_twigs(), self.tree.twig_count())
    }

    /// [`QmdbCompatTree::compact_twigs`] on the forest's tree
    /// (`docs/QMDB_COMPACTION_DESIGN.md` stage 2): mostly dead twigs below
    /// `below_slot` rewritten into `entries.relocated`, root and proofs
    /// unchanged. `below_slot` is clamped to the oldest cursor an undo
    /// record the forest holds (a held block's or the pending one's) can
    /// rewind to, so no move between the blocks
    /// it holds cuts into or revives a slot of a compacted twig. Refused
    /// while the tree is leased. Nothing to do without an entry file. No
    /// production caller in this stage: stage 3 schedules it.
    pub fn compact_twigs(
        &mut self,
        below_slot: u64,
        min_dead_fraction: f64,
        max_twigs: usize,
    ) -> Result<n42_twig_core::qmdb_compat::CompactReport, StateError> {
        self.refuse_leased()?;
        // The pending block's undo too, as `trim_into` counts it: just after
        // a restore it can be the only one held (audit 2026-10 E-7).
        let held = self
            .records
            .values()
            .filter_map(|record| record.undo.as_ref())
            .chain(self.pending.as_ref().map(|(_, undo)| undo))
            .map(|undo| undo.prev_next_slot)
            .min();
        let below_slot = below_slot.min(held.unwrap_or(u64::MAX));
        let report = self
            .tree
            .compact_twigs_from(below_slot, min_dead_fraction, max_twigs, self.compact_cursor, COMPACT_SCAN_TWIGS)
            .map_err(|e| StateError::EntryFile(e.to_string()))?;
        self.compact_cursor = report.next_twig;
        Ok(report)
    }

    /// [`QmdbCompatTree::relocated_sync_handle`] on the forest's tree.
    pub fn relocated_sync_handle(&mut self) -> Result<Option<std::fs::File>, StateError> {
        self.tree.relocated_sync_handle().map_err(|e| StateError::EntryFile(e.to_string()))
    }

    /// [`QmdbCompatTree::punch`] on the forest's tree: frees ranges a
    /// compaction left once nothing can read them. Refused while the tree is
    /// leased.
    pub fn punch_entries(&mut self, ranges: &[(usize, n42_twig_core::entry_store::FileRange)]) -> Result<u64, StateError> {
        self.refuse_leased()?;
        self.tree.punch(ranges).map_err(|e| StateError::EntryFile(e.to_string()))
    }

    /// [`QmdbCompatTree::punch_superseded`] on the forest's tree.
    pub fn punch_superseded_entries(&mut self) -> Result<u64, StateError> {
        self.refuse_leased()?;
        self.tree.punch_superseded().map_err(|e| StateError::EntryFile(e.to_string()))
    }

    /// The entry store's size (`docs/QMDB_COMPACTION_DESIGN.md` 3.7): a few
    /// counters and the key index's length, no entry reads and no scan.
    pub fn entry_stats(&self) -> n42_twig_core::entry_store::EntryStoreStats {
        self.tree.entry_stats()
    }

    /// A snapshot of the canonical head, enough to restore this forest.
    ///
    /// Only the head: every other block is either an ancestor a restarted node
    /// no longer needs, or a sibling that lost.
    pub fn snapshot(&mut self) -> Result<ForestSnapshot, StateError> {
        let head = self.head.1;
        self.move_to(head)?;
        Ok(ForestSnapshot {
            version: ForestSnapshot::VERSION,
            head_number: self.head.0,
            head_hash: head,
            tree: self.tree.snapshot(),
        })
    }

    /// What changed between the state at `base_next_slot` and the canonical
    /// head, and clears the record so the next call describes the next move.
    ///
    /// The caller owns the pairing: `base_next_slot` must be the cursor of the
    /// state this delta will be applied to, which is the `next_slot` the last
    /// delta (or checkpoint) left behind. A mismatch is refused by
    /// [`ForestSnapshot::apply_delta`] rather than silently producing a wrong
    /// tree.
    pub fn delta_since(&mut self, base_next_slot: u64) -> Result<ForestDelta, StateError> {
        let head = self.head.1;
        self.move_to(head)?;
        self.check_before_persisting(head)?;
        let next_slot = self.tree.next_slot();
        // A tree shorter than the persisted state is a branch switch that
        // reverted persisted appends and re-appended fewer (a sibling with
        // fewer entries than the block it replaced: loop147-150, the
        // leader's re-proposal after a TC) -- legitimate when a move
        // rewound the cursor below it, which the low-water mark records.
        // Otherwise nothing explains it, and the delta is refused.
        if base_next_slot > next_slot && self.min_cursor > next_slot {
            return Err(StateError::DeltaBase {
                expected: next_slot,
                found: base_next_slot,
            });
        }
        // Every slot the cursor was rewound past and then re-appended over
        // has new content: the delta's base drops to the low-water mark and
        // those slots travel as appends (the replay truncates to the base
        // first). Below that, the slots a move flipped travel as flags.
        let base = self.min_cursor.min(base_next_slot);
        let file_backed = self.tree.entry_file().is_some();
        let appended = if file_backed {
            Vec::new()
        } else {
            (base..next_slot)
                .map(|slot| self.tree.entry_at(slot).ok_or(StateError::DeltaSlot(slot)))
                .collect::<Result<Vec<_>, _>>()?
        };
        self.dirty_slots.retain(|slot| *slot < if file_backed { next_slot } else { base });
        self.dirty_slots.sort_unstable();
        self.dirty_slots.dedup();
        let mut changed = self
            .dirty_slots
            .iter()
            .map(|slot| self.tree.slot_active(*slot).map(|active| (*slot, active)).ok_or(StateError::DeltaSlot(*slot)))
            .collect::<Result<Vec<_>, _>>()?;
        if file_backed {
            changed.retain(|(slot, active)| *slot < base || !*active);
        }
        self.dirty_slots.clear();
        self.dirty_slots_deduped = 0;
        self.min_cursor = next_slot;
        self.logged_slots = next_slot;
        Ok(ForestDelta {
            version: ForestDelta::VERSION,
            head_number: self.head.0,
            head_hash: head,
            base_next_slot: base,
            next_slot,
            appended,
            changed,
        })
    }

    /// The append cursor the tree currently stands at — what a caller pairs
    /// with a checkpoint so the next [`Self::delta_since`] lands on it.
    pub fn next_slot(&self) -> u64 {
        self.tree.next_slot()
    }

    /// Whether `hash` is the canonical chain's block at `number`; `None` when
    /// the records no longer reach back that far.
    pub fn canonical_at(&self, number: u64, hash: B256) -> Option<bool> {
        let mut current = self.head.1;
        loop {
            let record = self.records.get(&current)?;
            if record.number <= number {
                return Some(record.number == number && current == hash);
            }
            current = record.parent;
        }
    }

    /// Puts back what `deltas` carried, for deltas that were taken out of the
    /// records ([`Self::take_block_deltas`]) or measured ([`Self::delta_since`])
    /// but never reached the log: their flipped slots rejoin the move
    /// bookkeeping and the low-water mark drops to their base, so the next
    /// [`Self::delta_since`] measures them again. Without it a failed append
    /// lost them -- the bookkeeping they would otherwise come from was cleared
    /// by the measurement, or by the persistence before it (audit 2026-10
    /// round 2, R2-Q1).
    pub fn remeasure(&mut self, deltas: &[ForestDelta]) {
        for delta in deltas {
            self.dirty_slots.extend(delta.changed.iter().map(|(slot, _)| *slot));
            self.min_cursor = self.min_cursor.min(delta.base_next_slot);
        }
    }

    /// Returns deltas taken by [`Self::take_block_deltas`] that never
    /// reached the log to the records they came from, so a retry -- at the
    /// same block or a later one -- takes the per-block path again. Measured
    /// from the bookkeeping instead, a later target lost the flips of every
    /// block above the failed one: the failed persistence had cleared them
    /// (audit 2026-10 round 3, R3-G1). A record that is gone, or holds a
    /// delta again, is left as it is.
    pub fn restore_deltas(&mut self, deltas: Vec<ForestDelta>) {
        for delta in deltas {
            if let Some(record) = self.records.get_mut(&delta.head_hash)
                && record.delta.is_none()
            {
                record.delta = Some(delta);
            }
        }
    }

    /// Forgets what has changed, without describing it.
    ///
    /// For a caller that has just written the whole tree: the changes are in
    /// that snapshot, and the next delta must be measured from it rather than
    /// carrying them a second time. Taking a delta and dropping it would do the
    /// same, at the cost of copying every changed entry to discard it.
    pub fn forget_changes(&mut self) {
        self.dirty_slots.clear();
        self.dirty_slots_deduped = 0;
        self.min_cursor = self.tree.next_slot();
    }

    /// [`Self::forget_changes`] for a caller that has just persisted the chain
    /// up to `persisted` from its blocks' own deltas
    /// ([`Self::take_block_deltas`]), which never moves the tree: the tree
    /// may stand several blocks above `persisted`, and those blocks are
    /// applied already -- nothing notes them again. What they retired stays
    /// in the bookkeeping, so a later [`Self::delta_since`] (their chain of
    /// deltas no longer held whole) still carries it. Forgetting everything
    /// lost those flags: the log then left two active slots for one key and
    /// a restart refused it. A slot kept here that a taken delta already
    /// described costs one flag read at the next measurement, no more.
    pub fn forget_persisted_changes(&mut self, persisted: B256) {
        self.forget_changes();
        let floor = self.records.get(&persisted).map_or(0, |record| record.number);
        if let Some((_, undo)) = &self.pending {
            self.dirty_slots.extend(undo.retired_slots());
        }
        let mut current = self.tip;
        while current != persisted {
            let Some(record) = self.records.get(&current) else { break };
            let Some(undo) = record.undo.as_ref().filter(|_| record.number > floor) else { break };
            self.dirty_slots.extend(undo.retired_slots());
            current = record.parent;
        }
    }

    /// A historical prover's one read of the live tree, under one hold of
    /// the forest's lock: each key's live slot, the entry log's offsets and,
    /// with `retired_since = (ancestor, below, limit)`, the slots below
    /// `below` that the blocks applied since `ancestor` (the pending one
    /// included) deactivated. Never moves the tree; `None` while it is
    /// leased out or poisoned.
    pub fn history_probe(&self, keys: &[[u8; 32]], retired_since: Option<(B256, u64, usize)>) -> Option<LiveProbe> {
        if self.is_leased() || self.poisoned.is_some() {
            return None;
        }
        let offsets = self.tree.entry_offsets_reader()?;
        let slots = keys.iter().map(|key| self.tree.slot_of(key)).collect();
        let retired_since = retired_since.and_then(|(ancestor, below, limit)| self.retired_since(ancestor, below, limit));
        Some(LiveProbe { slots, offsets, retired_since })
    }

    /// The slots below `below` the blocks applied on the tree since
    /// `ancestor` deactivated, walking the applied records (their undo
    /// records name what they retired) from the tree's position back to
    /// `ancestor`; `None` when that walk leaves the window or meets a block
    /// not applied, or past `limit` slots.
    fn retired_since(&self, ancestor: B256, below: u64, limit: usize) -> Option<Vec<u64>> {
        let mut out = Vec::new();
        let mut take = |undo: &BlockUndo| -> bool {
            for slot in undo.retired_slots() {
                if slot < below {
                    out.push(slot);
                    if out.len() > limit {
                        return false;
                    }
                }
            }
            true
        };
        if let Some((parent, undo)) = &self.pending
            && (*parent != self.tip || !take(undo))
        {
            return None;
        }
        let mut current = self.tip;
        while current != ancestor {
            let record = self.records.get(&current)?;
            if !take(record.undo.as_ref()?) {
                return None;
            }
            current = record.parent;
        }
        Some(out)
    }

    /// The slot holding raw QMDB key `key`'s live entry on the tree as it
    /// stands now (which may be above or beside the canonical head), without
    /// moving it; `None` when the key has no live entry or the tree is leased
    /// out. A historical prover's candidate, which it validates against the
    /// active bits it reconstructs for its height.
    pub fn live_slot_of(&self, key: &[u8; 32]) -> Option<u64> {
        if self.is_leased() || self.poisoned.is_some() {
            return None;
        }
        self.tree.slot_of(key)
    }

    /// A lock-free reader of the entry file's record offsets by slot
    /// (`n42_twig_core::offsets`); `None` in the heap or while the tree is
    /// leased out. It follows the tree from now on, not a copy of it.
    pub fn entry_offsets_reader(&self) -> Option<n42_twig_core::offsets::OffsetsReader> {
        if self.is_leased() {
            return None;
        }
        self.tree.entry_offsets_reader()
    }

    /// The value of raw QMDB key `key` at the canonical head, if it is live.
    pub fn value_at_head(&mut self, key: &[u8; 32]) -> Option<Vec<u8>> {
        self.move_to(self.head.1).ok()?;
        self.tree.get(key).map(<[u8]>::to_vec)
    }

    /// Proves an account at the canonical head.
    pub fn prove_account(&mut self, address: Address) -> Option<QmdbProof> {
        self.move_to(self.head.1).ok()?;
        self.tree.prove(&gov5_account_key(&address.0 .0))
    }

    /// Proves a storage slot at the canonical head.
    pub fn prove_storage(&mut self, address: Address, slot: B256) -> Option<QmdbProof> {
        self.move_to(self.head.1).ok()?;
        self.tree.prove(&gov5_storage_key(&address.0 .0, &slot.0))
    }

    /// Stands the tree at `target`: reverts pending work, reverts up to the
    /// common ancestor, re-applies down.
    fn move_to(&mut self, target: B256) -> Result<(), StateError> {
        self.refuse_leased()?;
        // Below both what is synced and what the log holds: a cut above the
        // logged cursor reverts only blocks no restart replays.
        let synced = self.flushed_slots.min(self.logged_slots);
        let from = self.tip;
        let pending_reverted = if let Some((parent, undo)) = self.pending.take() {
            if let Err(err) = self.tree.apply_undo(&undo) {
                // A refused undo left the pending block applied: it stays
                // pending (a failure part way poisons the forest).
                let err = self.undo_failed(&format!("reverting the pending block on {parent}"), err);
                self.pending = Some((parent, undo));
                return Err(err);
            }
            self.note_move(&undo);
            Some((parent, self.pending_root))
        } else {
            None
        };
        if self.tip == target {
            if pending_reverted.is_some() {
                self.check_tree_at(target, "reverting the pending block")?;
                if self.records.get(&target).is_some_and(|record| forest_trace(record.ops.len())) {
                    tracing::info!(
                        target: "n42.qmdb",
                        %from, %target, pending = ?pending_reverted, reverted = 0, replayed = 0,
                        "forest move: pending block reverted, tree at the target",
                    );
                }
            }
            return Ok(());
        }
        if !self.records.contains_key(&target) {
            return Err(StateError::UnknownParent(target));
        }

        // Ancestors of each end, nearest first, up to wherever the records run
        // out.
        let up_from_tip = self.ancestry(self.tip);
        let up_from_target = self.ancestry(target);
        let common = up_from_tip
            .iter()
            .find(|hash| up_from_target.contains(hash))
            .copied()
            .ok_or(StateError::Unreachable {
                from: self.tip,
                to: target,
            })?;

        // Revert, newest first, until the tree stands at the common ancestor.
        // `tip` follows every step, so a failure leaves it naming the block
        // the tree stands at.
        let canonical = self.ancestry(self.head.1);
        for hash in up_from_tip.iter().take_while(|hash| **hash != common) {
            if canonical.contains(hash) {
                self.keep_entries(hash)?;
            }
            let record = self
                .records
                .get_mut(hash)
                .ok_or(StateError::UnknownBlock(*hash))?;
            let undo = record
                .undo
                .take()
                .ok_or(StateError::NotApplied(*hash))?;
            let offsets = record.offsets.take();
            let parent = record.parent;
            if let Err(err) = self.tree.apply_undo(&undo) {
                // A refused undo left the block applied: it keeps its undo
                // (and its offsets), and the tree stands at it. A failure
                // part way poisons the forest.
                let err = self.undo_failed(&format!("reverting block {hash}"), err);
                if let Some(record) = self.records.get_mut(hash) {
                    record.undo = Some(undo);
                    record.offsets = offsets;
                }
                self.tip = *hash;
                return Err(err);
            }
            self.note_move(&undo);
            self.tip = parent;
        }
        self.tip = common;
        let reverted = up_from_tip.iter().take_while(|hash| **hash != common).count();
        if reverted > 0 || pending_reverted.is_some() {
            self.check_tree_at(common, "reverting to the common ancestor")?;
        }

        // Re-apply, oldest first, down to the target. Each block must land on
        // the root it had before — the whole premise of reverting is that it
        // does — so a disagreement is refused rather than filed.
        let descend: Vec<B256> = up_from_target
            .iter()
            .take_while(|hash| **hash != common)
            .copied()
            .collect();
        let small = descend
            .iter()
            .chain(up_from_tip.iter().take(reverted))
            .filter_map(|hash| self.records.get(hash))
            .map(|record| record.ops.len())
            .max()
            .unwrap_or(0);
        if forest_trace(small) {
            tracing::info!(
                target: "n42.qmdb",
                %from, %target, %common, pending = ?pending_reverted, reverted, replayed = descend.len(),
                "forest move",
            );
        }
        for hash in descend.iter().rev() {
            let record = self
                .records
                .get(hash)
                .ok_or(StateError::UnknownBlock(*hash))?;
            let expected = record.root;
            let ops = Arc::clone(&record.ops);
            let (root, undo) = match self.tree.apply_ops_recorded(&ops) {
                Ok(applied) => applied,
                Err(err) => return Err(self.poison_if_mutated(&format!("re-applying block {hash}"), err.into())),
            };
            self.note_move(&undo);
            let root = B256::from(root);
            if root != expected {
                // The mismatched block is taken off again, so the tree stands
                // at `tip` as the forest says; if that fails, nothing the
                // tree computes can be trusted.
                match self.tree.apply_undo(&undo) {
                    Ok(()) => {
                        self.note_move(&undo);
                        // Rare and fatal on the fleet: worth the second apply
                        // that names the cause.
                        if let Some(diagnosis) = self.diagnose_replay(*hash, root) {
                            tracing::error!(
                                target: "n42.qmdb",
                                block = %diagnosis.block, parent = %diagnosis.parent,
                                parent_root = ?diagnosis.parent_root, base_root = %diagnosis.base_root,
                                expected = %diagnosis.expected, got = %diagnosis.got,
                                leaf_path_root = ?diagnosis.leaf_path_root, ops = diagnosis.ops,
                                ops_digest = %diagnosis.ops_digest, verdict = diagnosis.verdict(),
                                "QMDB replay missed its filed root",
                            );
                        }
                    }
                    Err(err) => self.poison(format!(
                        "re-applying block {hash} gave root {root}, expected {expected}, and its undo failed: {err}"
                    )),
                }
                return Err(StateError::Replay {
                    block: *hash,
                    expected,
                    got: root,
                });
            }
            self.records
                .get_mut(hash)
                .ok_or(StateError::UnknownBlock(*hash))?
                .undo = Some(undo);
            self.tip = *hash;
        }
        // The move cut the entry file below what was synced and logged --
        // below the persisted head -- and rewrote those slots for this branch before
        // any delta says so (audit 2026-10 D-4). A start at the old head
        // writes the cut entries back (`keep_entries`); syncing now settles
        // which entries it finds. Rare: a branch below the persisted head.
        if self.flushed_slots < synced && self.has_entry_file() {
            self.tree.sync_entries().map_err(|e| StateError::EntryFile(e.to_string()))?;
            self.flushed_slots = self.tree.next_slot();
            self.cut_syncs += 1;
        }
        Ok(())
    }

    /// Before the block `hash`, which the tree stands at, is taken off it: its
    /// records in the entry file are kept beside it ([`crate::kept`]), for the
    /// database may have the block as its head.
    fn keep_entries(&mut self, hash: &B256) -> Result<(), StateError> {
        let Some(record) = self.records.get(hash) else { return Ok(()) };
        let Some(undo) = &record.undo else { return Ok(()) };
        let (at, parent, root, first) = ((record.number, *hash), record.parent, record.root, undo.prev_next_slot);
        let Some(path) = self.tree.entry_file().map(std::path::Path::to_path_buf) else { return Ok(()) };
        // Bit 39 of an offset names the relocated file.
        let in_file = |slot| self.tree.entry_offset(slot).filter(|at| at >> 39 == 0);
        let (start, last) = (in_file(first), first.checked_sub(1).and_then(in_file));
        let empty = first == self.tree.next_slot();
        let kept = self.tree.flush_entries_for_sync().and_then(|_| {
            // A block that wrote nothing is kept too: it leads to its parent.
            let start = match start {
                Some(start) => start,
                None if empty => std::fs::metadata(&path)?.len(),
                None => return Err(std::io::Error::other("its first record is not in the main file")),
            };
            crate::kept::keep(&path, at, parent, start, last, root)
        });
        kept.map_err(|error| StateError::EntryFile(format!("{}: keeping block {hash}: {error}", path.display())))
    }

    /// After a revert, whether the tree's root is the root the forest holds
    /// for the block it now says the tree stands at. A difference is a
    /// mislabelled tree -- the state under `at` is not `at`'s -- caught at
    /// the move that exposes it rather than at a later replay; logged at
    /// ERROR with both roots (`docs/RETH_2_10_0_UPGRADE.md`, second
    /// occurrence). One root read per move that reverted something.
    ///
    /// A mismatch poisons the forest and is returned as
    /// [`StateError::MislabelledTree`]: one of the two roots is wrong and
    /// nothing here says which (mxa3, 2026-11-29: a filed root wrong from
    /// its insert, the tree right), so neither a root computed on this tree
    /// nor the filed root a child's deferred fields would carry may leave
    /// the node -- no build, no import a vote could wait on, no persisted
    /// head recording the suspect root. A restart rebuilds the tree.
    fn check_tree_at(&mut self, at: B256, what: &str) -> Result<(), StateError> {
        let Some((expected, got)) = self.tree_mismatch(at) else { return Ok(()) };
        tracing::error!(
            target: "n42.qmdb",
            block = %at, expected = %expected, tree_root = %got,
            "QMDB tree root after {what} is not the root filed for the block it stands at (mislabelled tree)",
        );
        let err = StateError::MislabelledTree { block: at, expected, got, what: what.to_owned() };
        self.poison(err.to_string());
        Err(err)
    }

    /// Before `block`'s delta is persisted and its filed root recorded as
    /// the persisted head's (`forest.roots`, which a restart checks its
    /// rebuilt tree against): when the tree stands at `block` with nothing
    /// pending and the block is small ([`forest_trace`], the gate of the
    /// pre-compute check), its root against the filed one. A follower adopts
    /// its blocks without a revert, so without this a wrong filed root was
    /// persisted before any revert check could see it, and the restart then
    /// refused the datadir.
    fn check_before_persisting(&mut self, block: B256) -> Result<(), StateError> {
        if self.tip != block || self.pending.is_some() || self.leased_at.is_some() {
            return Ok(());
        }
        if !self.check_every_persist && !self.records.get(&block).is_some_and(|record| forest_trace(record.ops.len())) {
            return Ok(());
        }
        self.check_tree_at(block, "standing at a block about to be persisted")
    }

    /// The filed root of `at` and the tree's root, when they differ.
    fn tree_mismatch(&self, at: B256) -> Option<(B256, B256)> {
        let expected = self.records.get(&at)?.root;
        let got = B256::from(self.tree.root());
        (got != expected).then_some((expected, got))
    }

    /// Why the replay of `block` gave `got` instead of its filed root, with
    /// the tree standing at the record's parent again (after the replay's
    /// undo): the base's root against the parent's filed root, and the
    /// same operations applied once more through the leaf-hash path (the
    /// path a leased root computation takes, `LeafHashes` computed ahead)
    /// and undone. `None` when the tree is not at the record's parent or
    /// the record is gone. A diagnostic for a fatal error: it costs a second
    /// apply of one block, only then.
    pub fn diagnose_replay(&mut self, block: B256, got: B256) -> Option<ReplayDiagnosis> {
        let record = self.records.get(&block)?;
        if record.parent != self.tip || self.pending.is_some() || self.leased_at.is_some() {
            return None;
        }
        let (parent, expected, ops) = (record.parent, record.root, Arc::clone(&record.ops));
        let parent_root = self.records.get(&parent).map(|record| record.root);
        let base_root = B256::from(self.tree.root());
        let leaves = LeafHashes::of(&ops);
        let leaf_path_root = match self.tree.apply_ops_recorded_phased_with(&ops, Some(&leaves)) {
            Ok((root, undo, _)) => {
                self.note_move(&undo);
                if let Err(err) = self.tree.apply_undo(&undo) {
                    self.poison(format!("undoing the diagnostic apply of block {block} failed: {err}"));
                } else {
                    self.note_move(&undo);
                }
                Some(B256::from(root))
            }
            Err(_) => None,
        };
        Some(ReplayDiagnosis {
            block,
            parent,
            parent_root,
            base_root,
            expected,
            got,
            leaf_path_root,
            ops: ops.len(),
            ops_digest: ops_digest(&ops),
        })
    }

    /// `hash` and its held ancestors, nearest first.
    fn ancestry(&self, hash: B256) -> Vec<B256> {
        let mut chain = vec![hash];
        let mut current = hash;
        while let Some(record) = self.records.get(&current) {
            if !self.records.contains_key(&record.parent) {
                break;
            }
            current = record.parent;
            chain.push(current);
        }
        chain
    }
}

/// Something that can prove state against a root it also reports.
///
/// The root and the proof have to come from the same tree, or a verifier
/// checks one against the other and learns nothing. Implemented for both the
/// linear [`super::QmdbState`] and the [`QmdbForest`] a live node keeps.
pub trait StateProofProvider: Send + Sync {
    /// The state root proofs are anchored to.
    fn state_root(&self) -> B256;
    /// Proves an account's leaf, if it has one.
    fn prove_account(&self, address: Address) -> Option<QmdbProof>;
    /// Proves a storage slot's leaf, if it has one.
    fn prove_storage(&self, address: Address, slot: B256) -> Option<QmdbProof>;

    /// Proves an account (`slot` `None`) or one of its storage slots together
    /// with the root the proof verifies against, read as one consistent pair.
    ///
    /// [`Self::state_root`] and the `prove_*` calls each read the head on
    /// their own, so a block applied between them pairs a proof with a root
    /// it does not verify against. The default reads both and returns the
    /// pair only when the proof verifies against that root; a provider that
    /// can read both under one hold overrides it. `Ok(None)`: the key has no
    /// leaf. [`ProofRootMismatch`]: a proof was cut but does not verify
    /// against the root read beside it (the head moved); the caller retries.
    fn prove_with_root(&self, address: Address, slot: Option<B256>) -> Result<Option<(QmdbProof, B256)>, ProofRootMismatch> {
        let Some(proof) = (match slot {
            Some(slot) => self.prove_storage(address, slot),
            None => self.prove_account(address),
        }) else {
            return Ok(None);
        };
        let root = self.state_root();
        if proof.verify_for_key(&root.0, &proof.key) { Ok(Some((proof, root))) } else { Err(ProofRootMismatch) }
    }
}

/// A head proof that does not verify against the root read with it: the
/// state moved under the reader. Not "absent": the caller retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the QMDB head moved while the proof was cut; retry")]
pub struct ProofRootMismatch;

/// What a historical prover reads from the live tree in one hold of its lock
/// ([`QmdbForest::history_probe`]).
#[derive(Debug, Clone)]
pub struct LiveProbe {
    /// Each key's live slot on the tree as it stands (`None`: no live entry).
    pub slots: Vec<Option<u64>>,
    /// The entry log's offsets, lock-free from here on.
    pub offsets: n42_twig_core::offsets::OffsetsReader,
    /// When asked: the slots below the given bound that the blocks applied
    /// on the tree since the given ancestor deactivated; `None` when the
    /// tree does not descend from it within the forest's window, or when
    /// there are more than the limit.
    pub retired_since: Option<Vec<u64>>,
}

impl QmdbForest {
    /// [`StateProofProvider::prove_with_root`] on a forest already held:
    /// the proof and the root of the head the tree stands at, checked
    /// against each other.
    pub fn prove_with_root(&mut self, address: Address, slot: Option<B256>) -> Result<Option<(QmdbProof, B256)>, ProofRootMismatch> {
        let Some(proof) = (match slot {
            Some(slot) => self.prove_storage(address, slot),
            None => self.prove_account(address),
        }) else {
            return Ok(None);
        };
        let root = B256::from(self.tree.root());
        if root == self.root() && proof.verify_for_key(&root.0, &proof.key) { Ok(Some((proof, root))) } else { Err(ProofRootMismatch) }
    }
}

impl StateProofProvider for std::sync::Mutex<QmdbForest> {
    fn state_root(&self) -> B256 {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .root()
    }

    fn prove_account(&self, address: Address) -> Option<QmdbProof> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prove_account(address)
    }

    fn prove_storage(&self, address: Address, slot: B256) -> Option<QmdbProof> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prove_storage(address, slot)
    }

    fn prove_with_root(&self, address: Address, slot: Option<B256>) -> Result<Option<(QmdbProof, B256)>, ProofRootMismatch> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prove_with_root(address, slot)
    }
}

impl StateProofProvider for std::sync::Mutex<super::QmdbState> {
    fn state_root(&self) -> B256 {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .root()
    }

    fn prove_account(&self, address: Address) -> Option<QmdbProof> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prove_account(address)
    }

    fn prove_storage(&self, address: Address, slot: B256) -> Option<QmdbProof> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prove_storage(address, slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AccountState;
    use alloy_primitives::U256;

    fn changes(byte: u8) -> BlockChanges {
        let mut changes = BlockChanges::new();
        changes.set_account(
            Address::with_last_byte(byte),
            AccountState {
                nonce: byte as u64,
                balance: U256::from(byte),
                code_hash: B256::ZERO,
            },
        );
        changes
    }

    const GENESIS: B256 = B256::repeat_byte(0xA0);

    fn h(byte: u8) -> B256 {
        B256::repeat_byte(byte)
    }

    fn checkpoint_from(snapshot: &ForestSnapshot) -> ForestCheckpoint {
        let mut active = vec![0u64; (snapshot.tree.next_slot as usize).div_ceil(64)];
        for (slot, entry) in snapshot.tree.entries.iter().enumerate() {
            if entry.active {
                active[slot / 64] |= 1 << (slot % 64);
            }
        }
        ForestCheckpoint {
            version: ForestCheckpoint::VERSION,
            head_number: snapshot.head_number,
            head_hash: snapshot.head_hash,
            next_slot: snapshot.tree.next_slot,
            active,
            relocated_len: 0,
        }
    }

    #[test]
    fn a_multi_block_checkpoint_delta_keeps_retired_appends_inactive() {
        for file_backed in [false, true] {
            let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
            let path = std::env::temp_dir().join(format!("n42-audit-delta-{}.entries", std::process::id()));
            if file_backed {
                let _ = std::fs::remove_file(&path);
                forest = forest.with_entry_file(&path).unwrap();
            }
            let base = forest.snapshot().unwrap();
            let mut checkpoint = checkpoint_from(&base);
            forest.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
            forest.apply(h(1), h(2), 2, &changes(1)).unwrap();
            forest.set_canonical(h(2)).unwrap();
            let delta = forest.delta_since(base.tree.next_slot).unwrap();
            if file_backed {
                assert!(delta.appended.is_empty());
                assert!(delta.changed.iter().any(|(slot, active)| *slot >= delta.base_next_slot && !*active));
            } else {
                assert!(delta.appended.iter().any(|entry| !entry.active));
            }
            checkpoint.apply_delta(&delta).unwrap();
            assert_eq!(checkpoint, checkpoint_from(&forest.snapshot().unwrap()));
            drop(forest);
            if file_backed {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    #[test]
    fn rejected_rewind_deltas_leave_snapshot_and_checkpoint_unchanged() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
        let base = forest.snapshot().unwrap();
        let checkpoint = checkpoint_from(&base);
        for (next_slot, changed) in [(1, vec![]), (0, vec![(0, false)]), (u64::MAX, vec![])] {
            let delta = ForestDelta {
                version: ForestDelta::VERSION,
                head_number: 1,
                head_hash: h(1),
                base_next_slot: 0,
                next_slot,
                appended: if next_slot == 1 {
                    vec![base.tree.entries[0].clone(); 2]
                } else {
                    Vec::new()
                },
                changed,
            };
            let mut snapshot = base.clone();
            assert!(snapshot.apply_delta(&delta).is_err());
            assert_eq!(snapshot.tree, base.tree);
            assert_eq!((snapshot.head_number, snapshot.head_hash), (base.head_number, base.head_hash));
            let mut replayed = checkpoint.clone();
            assert!(replayed.apply_delta(&delta).is_err());
            assert_eq!(replayed, checkpoint);
        }
    }

    #[test]
    fn a_renamed_block_keeps_its_root_and_serves_as_a_parent() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        // Filed under the builder's hash, as a build does.
        let root_built = forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        // Consensus sealed it under another hash.
        forest.rename(h(0x0A), h(0xAA)).unwrap();
        assert_eq!(forest.root_of(&h(0x0A)), None);
        assert_eq!(forest.root_of(&h(0xAA)), Some(root_built));
        // The next block builds on the sealed hash.
        let root_next = forest.apply(h(0xAA), h(0xAB), 2, &changes(2)).unwrap();
        let mut linear = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        linear.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        assert_eq!(linear.apply(h(0x0A), h(0xA2), 2, &changes(2)).unwrap(), root_next);
        // Renaming again onto a hash that already holds the same root is nothing.
        assert!(forest.rename(h(0xAB), h(0xAB)).is_ok());
        // The same rename a second time -- the build-on-seal path files the
        // build under its sealed hash before the import's hand-off does, and
        // the hand-off's rename must find nothing wrong.
        assert!(forest.rename(h(0x0A), h(0xAA)).is_ok());
        assert_eq!(forest.root_of(&h(0xAA)), Some(root_built));
        // Renaming a hash that is not filed names it.
        assert!(matches!(forest.rename(h(0x77), h(0x78)), Err(StateError::UnknownBlock(_))));
    }

    #[test]
    fn two_siblings_are_both_computed_against_their_parent() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let root_a = forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        let root_b = forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();

        // Neither sibling saw the other. Applying B on top of A would have
        // forked from every node that only ever saw B.
        let mut only_b = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        assert_eq!(only_b.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap(), root_b);
        assert_ne!(root_a, root_b);
        assert_eq!(forest.tip(), h(0x0B), "the tree stands at the last block applied");
    }

    /// The tree is moved, not copied: after switching between siblings the
    /// first one's root is still reproduced exactly.
    #[test]
    fn moving_back_to_a_sibling_reproduces_its_root() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let root_a = forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();
        // A child of A: the forest has to revert B and re-apply A first.
        let root_a2 = forest.apply(h(0x0A), h(0xA2), 2, &changes(3)).unwrap();

        let mut linear = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        assert_eq!(linear.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap(), root_a);
        assert_eq!(linear.apply(h(0x0A), h(0xA2), 2, &changes(3)).unwrap(), root_a2);
    }

    /// The property the delta log rests on: a checkpoint plus the deltas taken
    /// since it is the same tree as a snapshot taken at the end, slot for slot
    /// and root for root. Anything less and a restarted node would compute a
    /// root nobody else does.
    #[test]
    fn checkpoint_plus_deltas_is_the_same_tree_as_a_snapshot() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let mut cursor = forest.next_slot();

        // Forty blocks, each rewriting an account the last few blocks also
        // wrote, so slots are deactivated below the cursor as well as appended
        // above it.
        let mut parent = GENESIS;
        for number in 1..=40u8 {
            let hash = h(number);
            forest.apply(parent, hash, number as u64, &changes(number % 7)).unwrap();
            forest.set_canonical(hash).unwrap();
            let delta = forest.delta_since(cursor).unwrap();
            cursor = delta.next_slot;
            replayed.apply_delta(&delta).unwrap();
            parent = hash;
        }

        let direct = forest.snapshot().unwrap();
        assert_eq!(replayed.head_hash, direct.head_hash);
        assert_eq!(replayed.head_number, direct.head_number);
        assert_eq!(replayed.tree, direct.tree, "the replayed leaf set is the written one");
        assert_eq!(
            QmdbForest::from_snapshot(&replayed).unwrap().root(),
            forest.root(),
            "and it hashes to the same QMDB root",
        );
    }

    /// The same, across a branch switch. A delta taken after the forest moved
    /// off a sibling has to carry the slots that move revived, not only the
    /// ones the new block appended.
    #[test]
    fn a_delta_taken_after_a_branch_switch_carries_the_revert() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let mut cursor = forest.next_slot();

        forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        forest.set_canonical(h(0x0A)).unwrap();
        let delta = forest.delta_since(cursor).unwrap();
        cursor = delta.next_slot;
        replayed.apply_delta(&delta).unwrap();

        // A sibling of A wins, and then a child of it.
        forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();
        forest.apply(h(0x0B), h(0xB2), 2, &changes(3)).unwrap();
        forest.set_canonical(h(0xB2)).unwrap();
        let delta = forest.delta_since(cursor).unwrap();
        replayed.apply_delta(&delta).unwrap();

        let direct = forest.snapshot().unwrap();
        assert_eq!(replayed.tree, direct.tree);
        assert_eq!(QmdbForest::from_snapshot(&replayed).unwrap().root(), forest.root());
    }

    /// Persisting a block by its own delta: the deltas captured at each
    /// block's computation, applied in order to a checkpoint, are the same
    /// tree as the one the forest stands at -- and taking them never moved
    /// the tree, which stood at the next block's pending work throughout.
    #[test]
    fn per_block_deltas_replay_to_the_same_tree_without_moving_it() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let mut persisted = (GENESIS, forest.next_slot());

        let mut parent = GENESIS;
        for number in 1..=40u8 {
            let hash = h(number);
            // The block, then the next block's build left pending on top of it
            // (a producer's shape), then the block goes canonical.
            forest.apply(parent, hash, number as u64, &changes(number % 7)).unwrap();
            let _next = forest.compute(hash, &changes(0xE0 + number % 5)).unwrap();
            forest.set_canonical(hash).unwrap();
            assert_eq!(forest.tip(), hash, "the pending build on top of the head is left where it is");
            assert!(forest.pending.is_some(), "and not reverted by the head's persistence");
            let deltas = forest.take_block_deltas(persisted.0, persisted.1, hash).expect("a chain of one");
            assert_eq!(deltas.len(), 1);
            assert_eq!((deltas[0].head_number, deltas[0].head_hash), (number as u64, hash));
            replayed.apply_delta(&deltas[0]).unwrap();
            persisted = (hash, deltas[0].next_slot);
            parent = hash;
        }

        let direct = forest.snapshot().unwrap();
        assert_eq!(replayed.tree, direct.tree, "the per-block deltas describe the written tree");
        assert_eq!(QmdbForest::from_snapshot(&replayed).unwrap().root(), forest.root());
    }

    /// Several blocks at once (persistence runs behind the chain), and a
    /// block filed under a builder's hash then renamed: the chain of deltas
    /// is taken oldest first, each carries the hash it was filed under, and
    /// a second take finds nothing -- the deltas are consumed.
    #[test]
    fn a_chain_of_block_deltas_is_taken_once_oldest_first() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let start = forest.next_slot();
        let built = forest.compute(GENESIS, &changes(1)).unwrap();
        forest.insert(h(0x1B), 1, built).unwrap();
        forest.rename(h(0x1B), h(0x1A)).unwrap();
        forest.apply(h(0x1A), h(0x2A), 2, &changes(2)).unwrap();
        forest.apply(h(0x2A), h(0x3A), 3, &changes(1)).unwrap();
        forest.set_canonical(h(0x3A)).unwrap();
        let deltas = forest.take_block_deltas(GENESIS, start, h(0x3A)).expect("three held steps");
        assert_eq!(deltas.iter().map(|d| d.head_hash).collect::<Vec<_>>(), vec![h(0x1A), h(0x2A), h(0x3A)]);
        for delta in &deltas {
            replayed.apply_delta(delta).unwrap();
        }
        assert_eq!(replayed.tree, forest.snapshot().unwrap().tree);
        assert!(forest.take_block_deltas(GENESIS, start, h(0x3A)).is_none(), "taken deltas are gone");
        assert!(matches!(forest.take_block_deltas(h(0x3A), replayed.tree.next_slot, h(0x3A)), Some(v) if v.is_empty()), "nothing to do at the persisted head");
    }

    /// A branch switch has no chain of deltas from the persisted head (the
    /// new head's parent is not what was persisted): the caller falls back to
    /// measuring the difference, which still carries the revert.
    #[test]
    fn a_branch_switch_has_no_chain_of_deltas_and_the_measured_delta_still_works() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let start = forest.next_slot();
        forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        forest.set_canonical(h(0x0A)).unwrap();
        let first = forest.take_block_deltas(GENESIS, start, h(0x0A)).unwrap();
        replayed.apply_delta(&first[0]).unwrap();
        forest.forget_changes();
        forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();
        forest.apply(h(0x0B), h(0xB2), 2, &changes(3)).unwrap();
        forest.set_canonical(h(0xB2)).unwrap();
        assert!(forest.take_block_deltas(h(0x0A), first[0].next_slot, h(0xB2)).is_none(), "B2's chain does not pass through A");
        let measured = forest.delta_since(first[0].next_slot).unwrap();
        replayed.apply_delta(&measured).unwrap();
        assert_eq!(replayed.tree, forest.snapshot().unwrap().tree);
    }

    /// A block persisted by its own delta while the tree already stands
    /// further up the chain: the blocks above it are applied, and nothing
    /// applies them again. When they are later persisted by the measured
    /// path (the chain of deltas no longer held whole), the measured delta
    /// has to carry the slots they retired. Forgetting the whole bookkeeping
    /// at the first persistence lost them: the replayed state kept two
    /// active slots for one key, and a restart refused the entry file
    /// ("duplicate active key").
    #[test]
    fn a_measured_delta_after_a_per_block_one_carries_the_blocks_already_applied() {
        let touch = |nonce: u64| {
            let mut changes = BlockChanges::new();
            changes.set_account(
                Address::with_last_byte(7),
                AccountState { nonce, balance: U256::from(nonce), code_hash: B256::ZERO },
            );
            changes
        };
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let start = forest.next_slot();
        // Three blocks rewrite one account, all applied before the first is persisted.
        forest.apply(GENESIS, h(1), 1, &touch(1)).unwrap();
        forest.apply(h(1), h(2), 2, &touch(2)).unwrap();
        forest.apply(h(2), h(3), 3, &touch(3)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        let first = forest.take_block_deltas(GENESIS, start, h(1)).expect("a chain of one");
        replayed.apply_delta(&first[0]).unwrap();
        forest.forget_persisted_changes(h(1));
        assert_eq!(forest.tip(), h(3), "the persistence did not move the tree");
        // The head moves on and is persisted by measuring.
        forest.set_canonical(h(3)).unwrap();
        let measured = forest.delta_since(first[0].next_slot).unwrap();
        replayed.apply_delta(&measured).unwrap();
        assert_eq!(replayed.tree, forest.snapshot().unwrap().tree);
    }

    /// A sibling with fewer entries than the persisted block it replaces
    /// leaves the tree shorter than the persisted state (the leader's
    /// re-proposal after a TC, loop147-150): the measured delta rewinds the
    /// persisted cursor to the low-water mark of the move and re-appends
    /// from there, instead of refusing the base.
    #[test]
    fn a_switch_to_a_shorter_sibling_rewinds_the_persisted_cursor() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let mut replayed = forest.snapshot().unwrap();
        let cursor = forest.next_slot();
        let mut big = BlockChanges::new();
        for byte in 0x10u8..0x18 {
            big.set_account(
                Address::with_last_byte(byte),
                AccountState { nonce: 1, balance: U256::from(byte), code_hash: B256::ZERO },
            );
        }
        forest.apply(GENESIS, h(0x0A), 1, &big).unwrap();
        forest.set_canonical(h(0x0A)).unwrap();
        let first = forest.delta_since(cursor).unwrap();
        replayed.apply_delta(&first).unwrap();

        forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();
        forest.set_canonical(h(0x0B)).unwrap();
        assert!(forest.next_slot() < first.next_slot, "the sibling appended fewer entries than the block it replaced");
        let measured = forest.delta_since(first.next_slot).unwrap();
        assert!(measured.base_next_slot < first.next_slot, "the delta rewinds the persisted cursor");
        replayed.apply_delta(&measured).unwrap();
        assert_eq!(replayed.tree, forest.snapshot().unwrap().tree);
        assert_eq!(QmdbForest::from_snapshot(&replayed).unwrap().root(), forest.root());
    }

    /// A delta is refused by the state it does not describe. Applying one to
    /// the wrong base would give a tree that never existed, and a root that
    /// nothing downstream could attribute to a block.
    #[test]
    fn a_delta_is_refused_on_the_wrong_base() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(0xF0)).unwrap();
        let base = forest.snapshot().unwrap();
        let cursor = forest.next_slot();
        forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        forest.set_canonical(h(0x0A)).unwrap();
        let first = forest.delta_since(cursor).unwrap();
        forest.apply(h(0x0A), h(0x0B), 2, &changes(2)).unwrap();
        forest.set_canonical(h(0x0B)).unwrap();
        let second = forest.delta_since(first.next_slot).unwrap();

        let mut skipped = base;
        assert!(
            matches!(skipped.apply_delta(&second), Err(StateError::DeltaBase { .. })),
            "a delta that skips its predecessor is refused, not applied",
        );
    }

    #[test]
    fn a_block_filed_twice_keeps_its_first_root() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let first = forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        let again = forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        assert_eq!(first, again);
        assert_eq!(forest.len(), 2);
    }

    #[test]
    fn compute_then_insert_matches_apply_and_adopts_the_pending_work() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let prepared = forest.compute(GENESIS, &changes(1)).unwrap();
        let before_insert = forest.tree.next_slot();
        forest.insert(h(0x0A), 1, prepared.clone()).unwrap();
        assert_eq!(forest.tree.next_slot(), before_insert, "no revert-and-replay was needed");
        assert_eq!(forest.tip(), h(0x0A));

        let mut direct = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        assert_eq!(direct.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap(), prepared.root);
        assert_eq!(forest.root_of(&h(0x0A)), Some(prepared.root));
    }

    /// A build that was computed and abandoned must not leak into the next.
    #[test]
    fn abandoned_pending_work_is_reverted_before_the_next_computation() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let abandoned = forest.compute(GENESIS, &changes(7)).unwrap();
        let kept = forest.compute(GENESIS, &changes(1)).unwrap();
        assert_ne!(abandoned.root, kept.root);

        let mut clean = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        assert_eq!(clean.compute(GENESIS, &changes(1)).unwrap().root, kept.root);
    }

    /// The same block filed again with another root is an error, and the
    /// first record stays; with the same root it is a no-op.
    #[test]
    fn a_block_filed_again_with_another_root_is_refused() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let first = forest.compute(GENESIS, &changes(1)).unwrap();
        forest.insert(h(1), 1, first.clone()).unwrap();
        forest.insert(h(1), 1, first.clone()).unwrap();
        let second = forest.compute(GENESIS, &changes(2)).unwrap();
        let offered = second.root;
        assert!(matches!(
            forest.insert(h(1), 1, second),
            Err(StateError::OtherRoot { held, offered: got, .. }) if held == first.root && got == offered
        ));
        assert_eq!(forest.root_of(&h(1)), Some(first.root));
        // The refused work is reverted by the next move, as any abandoned one.
        let child = forest.compute(h(1), &changes(3)).unwrap();
        let mut clean = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        clean.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        assert_eq!(clean.compute(h(1), &changes(3)).unwrap().root, child.root);
    }

    /// The records of a refused run leave neither a record nor their leaves on
    /// the tree, with or without work pending on them; the same hashes can be
    /// filed again with their right roots.
    #[test]
    fn a_refused_run_leaves_nothing_behind() {
        let mut clean = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        clean.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        let right = clean.apply(h(1), h(2), 2, &changes(5)).unwrap();

        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        file_for(&mut forest, 2, 2, Some(7));
        file_for(&mut forest, 3, 3, Some(7));
        forest.compute_operations_for(h(3), changes(4).ops(), Some(7)).unwrap();
        assert_eq!(forest.discard_run(8).unwrap(), 0, "another run's");
        // A discard that fails leaves the records the run's: nobody's answer.
        let lease = forest.lease_tree(h(1)).unwrap();
        assert!(matches!(forest.discard_run(7), Err(StateError::TreeLeased)));
        let _ = forest.return_tree(lease, Err(StateError::TreeLeased));
        assert_eq!(forest.root_for(&h(2), None), None);
        assert_eq!(forest.discard_run(7).unwrap(), 2);
        assert!(!forest.contains(&h(2)) && !forest.contains(&h(3)));
        assert_eq!(forest.tip(), h(1));
        assert_eq!(forest.apply(h(1), h(2), 2, &changes(5)).unwrap(), right);
        assert!(forest.claims.is_empty());
    }

    /// Computes and files block `n` on block `n - 1` with `changes(seed)`.
    fn file_for(forest: &mut QmdbForest, n: u8, seed: u8, run: Option<u64>) {
        let parent = if n == 1 { GENESIS } else { h(n - 1) };
        let prepared = forest.compute_operations_for(parent, changes(seed).ops(), run).unwrap();
        forest.insert_for(h(n), u64::from(n), prepared, run).unwrap();
    }

    /// The operations filed under block `n`.
    fn ops_of(forest: &QmdbForest, n: u8) -> Arc<QmdbOps> {
        forest.filed(&h(n)).unwrap().2
    }

    /// A refused run takes back only what it alone filed: not a record held
    /// before it, nor one another caller filed too or compared with its own.
    /// Asking is not comparing, and nobody else can build on the run's blocks.
    #[test]
    fn a_refused_run_keeps_what_another_caller_holds() {
        type Other = fn(&mut QmdbForest);
        let others: [(&str, Other, &[u8]); 7] = [
            ("nobody", |_| {}, &[1]),
            ("filed again", |forest| file_for(forest, 2, 2, None), &[1, 2]),
            ("asked", |forest| {
                assert_eq!(forest.root_for(&h(3), None), None);
                assert_eq!(forest.root_for(&h(3), Some(8)), None);
            }, &[1]),
            ("compared", |forest| {
                let (two, three) = (ops_of(forest, 2), ops_of(forest, 3));
                assert_eq!(forest.take_over(&h(3), &three, None), None, "its parent is unchecked");
                assert_eq!(forest.take_over(&h(2), &three, None), None, "other operations");
                assert!(forest.take_over(&h(2), &two, None).is_some());
                assert!(forest.take_over(&h(3), &three, None).is_some());
            }, &[1, 2, 3]),
            ("built on", |forest| {
                let refused = |got: Option<StateError>| matches!(got, Some(StateError::UncheckedParent(parent)) if parent == h(2));
                assert!(refused(forest.compute(h(2), &changes(9)).err()));
                assert!(refused(forest.compute_operations(h(2), changes(9).ops()).err()));
                assert!(refused(forest.lease_tree(h(2)).err()));
            }, &[1]),
            ("renamed onto", |forest| {
                let prepared = forest.compute(h(1), &changes(2)).unwrap();
                forest.insert(h(0x22), 2, prepared).unwrap();
                assert!(forest.rename(h(0x33), h(3)).is_err(), "nobody filed it but the run");
                forest.rename(h(0x22), h(2)).unwrap();
            }, &[1, 2]),
            ("asked by the run", |forest| assert!(forest.root_for(&h(3), Some(7)).is_some()), &[1]),
        ];
        for (what, other, kept) in others {
            let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
            file_for(&mut forest, 1, 1, None);
            for n in 1..=4 {
                file_for(&mut forest, n, n, Some(7));
            }
            other(&mut forest);
            forest.discard_run(7).unwrap();
            assert!(forest.claims.is_empty(), "{what}");
            for n in [1, 2, 3, 4, 0x33] {
                assert_eq!(forest.contains(&h(n)), kept.contains(&n), "{what}: block {n}");
            }
            // What is left still computes.
            let top = h(*kept.last().unwrap());
            forest.compute(top, &changes(6)).unwrap();
        }
    }

    /// Once the run is found good its records answer and carry anybody.
    #[test]
    fn a_good_runs_records_are_ordinary_ones() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        file_for(&mut forest, 1, 1, Some(7));
        assert!(forest.compute(h(1), &changes(2)).is_err());
        forest.end_run(7);
        assert!(forest.root_for(&h(1), None).is_some());
        forest.compute(h(1), &changes(2)).unwrap();
        assert_eq!(forest.discard_run(7).unwrap(), 0);
    }

    #[test]
    fn an_unknown_parent_is_refused() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        match forest.compute(h(0xEE), &changes(1)) {
            Err(StateError::UnknownParent(_)) => {}
            other => panic!("expected an unknown parent, got {other:?}"),
        }
    }

    #[test]
    fn old_blocks_fall_out_of_the_window_but_the_head_never_does() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new())
            .unwrap()
            .with_retain_depth(2);
        let mut parent = GENESIS;
        for n in 1..=5u8 {
            forest.apply(parent, h(n), n as u64, &changes(n)).unwrap();
            forest.set_canonical(h(n)).unwrap();
            parent = h(n);
        }
        assert_eq!(forest.head(), (5, h(5)));
        assert!(forest.contains(&h(5)));
        assert!(forest.contains(&h(3)));
        assert!(!forest.contains(&h(1)), "block 1 is past the window");
        assert!(!forest.contains(&GENESIS));
        // And the tree still moves within what is left.
        forest.apply(h(4), h(0x45), 5, &changes(9)).unwrap();
        forest.apply(h(5), h(6), 6, &changes(6)).unwrap();
    }

    #[test]
    fn a_snapshot_restores_the_head_tree_exactly() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(9)).unwrap();
        let root = forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        // A losing sibling applied last: the snapshot must still be of the head.
        forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();
        forest.set_canonical(h(0x0A)).unwrap();

        let snapshot = forest.snapshot().unwrap();
        let mut restored = QmdbForest::from_snapshot(&snapshot).unwrap();
        assert_eq!(restored.head(), (1, h(0x0A)));
        assert_eq!(restored.root(), root);

        // The restored tree continues the append history, not just the state.
        assert_eq!(
            restored.apply(h(0x0A), h(0x0C), 2, &changes(2)).unwrap(),
            forest.apply(h(0x0A), h(0x0C), 2, &changes(2)).unwrap(),
        );
    }

    #[test]
    fn a_snapshot_from_another_layout_is_refused() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        let mut snapshot = forest.snapshot().unwrap();
        snapshot.version += 1;
        assert!(matches!(
            QmdbForest::from_snapshot(&snapshot),
            Err(StateError::SnapshotVersion { .. })
        ));
    }

    #[test]
    fn proofs_come_from_the_head_even_after_a_sibling_was_applied() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        forest.apply(GENESIS, h(0x0A), 1, &changes(1)).unwrap();
        forest.set_canonical(h(0x0A)).unwrap();
        forest.apply(GENESIS, h(0x0B), 1, &changes(2)).unwrap();

        let proof = forest
            .prove_account(Address::with_last_byte(1))
            .expect("the head holds account 1");
        assert!(proof.verify_for_key(&forest.root().0, &gov5_account_key(&Address::with_last_byte(1).0 .0)));
        assert!(forest.prove_account(Address::with_last_byte(2)).is_none(), "account 2 is only in the sibling");
    }
    /// The forest evicts only full twigs no retained undo can cut into, live
    /// or dead, and a revert inside the window still works on a forest with
    /// evicted twigs.
    #[test]
    fn twig_nodes_are_evicted_only_past_the_retention_window() {
        use n42_twig_core::TWIG_SIZE;
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_retain_depth(2);
        // Block 1 appends three twigs of accounts; block 2 rewrites them all
        // (killing block 1's twigs); blocks 3-5 rewrite one account each.
        let many = |tag: u8| {
            let mut c = BlockChanges::new();
            for i in 0..(3 * TWIG_SIZE as u64) {
                c.set_account(
                    alloy_primitives::Address::from_word(B256::from(U256::from(i + 1))),
                    AccountState { nonce: tag as u64, balance: U256::from(i), code_hash: B256::ZERO },
                );
            }
            c
        };
        forest.apply(GENESIS, h(1), 1, &many(1)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        forest.apply(h(1), h(2), 2, &many(2)).unwrap();
        forest.set_canonical(h(2)).unwrap();
        assert_eq!(forest.trimmed_twigs().0, 0, "block 1's undo can still cut into block 1's twigs");
        let root2 = forest.root();
        forest.apply(h(2), h(3), 3, &changes(3)).unwrap();
        forest.set_canonical(h(3)).unwrap();
        forest.apply(h(3), h(4), 4, &changes(4)).unwrap();
        forest.set_canonical(h(4)).unwrap();
        // Records for blocks 2-4 are retained (depth 2 below 4); block 2's undo
        // rewinds to block 1's cursor, so block 1's three full twigs go (a
        // revival rehashes only bits) and block 2's stay.
        assert_eq!(forest.trimmed_twigs().0, 3);
        forest.apply(h(4), h(5), 5, &changes(5)).unwrap();
        forest.set_canonical(h(5)).unwrap();
        // Now blocks 3-5 are retained; their oldest cursor is after block 2's
        // appends, so block 2's three twigs go too.
        assert_eq!(forest.trimmed_twigs().0, 6);
        // A sibling of block 5 on block 4 (a revert inside the window) still
        // computes, and the roots agree with an untrimmed forest.
        let mut untrimmed = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_twig_trimming(false);
        untrimmed.apply(GENESIS, h(1), 1, &many(1)).unwrap();
        untrimmed.apply(h(1), h(2), 2, &many(2)).unwrap();
        assert_eq!(untrimmed.root_of(&h(2)), Some(root2));
        for n in 3..=5u8 {
            untrimmed.apply(h(n - 1), h(n), n as u64, &changes(n)).unwrap();
        }
        let sibling = forest.apply(h(4), h(9), 5, &changes(9)).unwrap();
        assert_eq!(sibling, untrimmed.apply(h(4), h(9), 5, &changes(9)).unwrap());
    }

    /// A filed block's changes name the records it appended in the entry
    /// file, and nothing is named for a block that is not on the tree's path.
    #[test]
    fn block_changes_name_the_records_a_block_appended() {
        let dir = std::env::temp_dir().join(format!("n42-forest-changes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.log");
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_entry_file(&path).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        let mut two = changes(2);
        two.delete_account(Address::with_last_byte(1));
        forest.apply(h(1), h(2), 2, &two).unwrap();
        // A sibling of block 2 computed and filed moves the tree off block 2.
        forest.apply(h(1), h(9), 2, &changes(9)).unwrap();
        forest.flush_entries_for_sync().unwrap();
        let view = n42_twig_core::entry_view::EntryFileView::open(&path).unwrap();
        let listed = forest.block_changes(&h(9)).expect("block 9 is on the tree's path");
        let ops = { let mut ops = changes(9).operations(); ops.sort_unstable_by_key(|op| op.key); ops };
        assert_eq!(listed.len(), ops.len());
        for ((key, offset), op) in listed.iter().zip(&ops) {
            assert_eq!(*key, op.key);
            match (offset, &op.value) {
                (Some(offset), Some(value)) => {
                    // SAFETY: a flushed record of this forest's file, not cut.
                    let (k, v) = unsafe { view.record(*offset) };
                    assert_eq!((k, v), (op.key, value.as_slice()));
                }
                (None, None) => {}
                other => panic!("mismatched change {other:?}"),
            }
        }
        assert!(forest.block_changes(&h(2)).is_none(), "block 2 was reverted by the move to its sibling");
        assert!(forest.block_changes(&h(1)).is_some());
        let live = forest.live_entry_offsets().unwrap();
        assert!(!live.is_empty());
        for (key, offset) in live {
            // SAFETY: a flushed record of this forest's file, not cut.
            assert_eq!(unsafe { view.key(offset) }, key);
        }
    }

    /// A canonical block whose undo a sibling's computation took is listed
    /// again once the tree is stood back on its path, with the offsets of the
    /// records it re-appended.
    #[test]
    fn a_block_moved_off_the_path_by_a_sibling_is_listed_after_restoring_it() {
        let dir = std::env::temp_dir().join(format!("n42-forest-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.log");
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_entry_file(&path).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        forest.apply(h(1), h(2), 2, &changes(2)).unwrap();
        forest.apply(h(2), h(3), 3, &changes(3)).unwrap();
        forest.set_canonical(h(3)).unwrap();
        // A stale build on block 1: computed, not filed (the payload builder's
        // root), it leaves the tree on the sibling with blocks 2 and 3 reverted.
        let _sibling = forest.compute(h(1), &changes(9)).unwrap();
        assert!(forest.block_changes(&h(2)).is_none(), "block 2 is off the tree's path");
        assert!(!forest.restore_path_to(&[h(1)], h(1)).unwrap(), "block 1 is on the path");
        assert!(forest.restore_path_to(&[h(2), h(3)], h(3)).unwrap());
        assert!(!forest.restore_path_to(&[h(2), h(3)], h(3)).unwrap(), "already on the path");
        forest.flush_entries_for_sync().unwrap();
        let view = n42_twig_core::entry_view::EntryFileView::open(&path).unwrap();
        for n in 2..=3u8 {
            let listed = forest.block_changes(&h(n)).expect("back on the tree's path");
            let ops = { let mut ops = changes(n).operations(); ops.sort_unstable_by_key(|op| op.key); ops };
            assert_eq!(listed.len(), ops.len());
            for ((key, offset), op) in listed.iter().zip(&ops) {
                assert_eq!(*key, op.key);
                match (offset, &op.value) {
                    // SAFETY: a flushed record of this forest's file, not cut.
                    (Some(offset), Some(value)) => {
                        assert_eq!(unsafe { view.record(*offset) }, (op.key, value.as_slice()))
                    }
                    other => panic!("mismatched change {other:?}"),
                }
            }
        }
        // An unknown block is not moved to.
        assert!(!forest.restore_path_to(&[h(7)], h(7)).unwrap());
    }

    /// A build on an ancestor of the canonical head is refused before the
    /// tree moves; the head, a block above it and a side branch are not.
    #[test]
    fn a_build_on_an_ancestor_of_the_head_is_refused() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        forest.apply(h(1), h(2), 2, &changes(2)).unwrap();
        forest.set_canonical(h(2)).unwrap();
        forest.apply(h(2), h(3), 3, &changes(3)).unwrap();
        forest.set_keep_from(Some(2));
        let err = forest.check_build_parent(&h(1)).unwrap_err();
        assert!(matches!(
            err,
            StateError::StaleBuildParent { parent_number: 1, head_number: 2, persisted: Some(1), .. }
        ), "{err}");
        assert!(err.to_string().contains("block 1") && err.to_string().contains("head 2"), "{err}");
        assert!(forest.check_build_parent(&h(2)).is_ok(), "the head");
        assert!(forest.check_build_parent(&h(3)).is_ok(), "above the head");
        assert!(forest.check_build_parent(&h(7)).is_ok(), "unknown: compute reports it");
    }

    /// With the committed block known, an ancestor of the canonical head at
    /// or above it builds (the high-QC block after a timed-out view whose
    /// block the head already moved onto); one below it is still refused.
    #[test]
    fn a_build_at_the_committed_block_below_the_head_is_not_refused() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(1)).unwrap();
        forest.apply(h(1), h(2), 2, &changes(2)).unwrap();
        forest.apply(h(2), h(3), 3, &changes(3)).unwrap();
        forest.set_canonical(h(3)).unwrap();
        assert!(forest.check_build_parent(&h(2)).is_err(), "no committed block known: as before");
        assert!(forest.check_build_parent_above(&h(2), Some(2)).is_ok(), "the committed block");
        assert!(forest.check_build_parent_above(&h(2), Some(1)).is_ok(), "above the committed block");
        assert!(matches!(
            forest.check_build_parent_above(&h(1), Some(2)),
            Err(StateError::StaleBuildParent { parent_number: 1, head_number: 3, .. })
        ), "below the committed block");
        assert!(forest.check_build_parent_above(&h(1), None).is_err());
    }

    /// A reader's keep holds the records from its block up past the retention
    /// depth, and releasing it prunes them at the next head move.
    #[test]
    fn a_readers_keep_holds_records_past_the_retention_depth() {
        let dir = std::env::temp_dir().join(format!("n42-forest-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new())
            .unwrap()
            .with_retain_depth(2)
            .with_entry_file(&dir.join("entries.log"))
            .unwrap();
        forest.set_keep_from(Some(2));
        let mut parent = GENESIS;
        for n in 1..=6u8 {
            forest.apply(parent, h(n), n as u64, &changes(n)).unwrap();
            forest.set_canonical(h(n)).unwrap();
            parent = h(n);
        }
        assert!(!forest.contains(&h(1)), "below both the depth and the keep");
        assert!(forest.block_changes(&h(2)).is_some(), "kept for the reader past a depth of 2");
        forest.set_keep_from(None);
        forest.apply(h(6), h(7), 7, &changes(7)).unwrap();
        forest.set_canonical(h(7)).unwrap();
        assert!(!forest.contains(&h(2)), "released with the keep");
        assert!(forest.contains(&h(5)));
    }

    /// A reader's keep that moves by a whole persistence batch releases the
    /// batch's records in one head move, and they come back to the caller
    /// (to be freed off the lock) rather than being freed inside the move;
    /// the tree computes on as before.
    #[test]
    fn a_batch_of_records_released_by_the_keep_comes_back_to_the_caller() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_retain_depth(2);
        let mut reference = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_retain_depth(2);
        forest.set_keep_from(Some(0));
        let mut parent = GENESIS;
        for n in 1..=10u8 {
            forest.apply(parent, h(n), n as u64, &changes(n)).unwrap();
            reference.apply(parent, h(n), n as u64, &changes(n)).unwrap();
            let released = forest.set_canonical_releasing(h(n)).unwrap();
            assert!(released.is_empty(), "the keep holds every block");
            reference.set_canonical(h(n)).unwrap();
            parent = h(n);
        }
        // The batch persisted: the reader's keep moves past blocks 1-7.
        forest.set_keep_from(Some(8));
        forest.apply(h(10), h(11), 11, &changes(11)).unwrap();
        let released = forest.set_canonical_releasing(h(11)).unwrap();
        assert_eq!(released.records(), 8, "genesis and blocks 1-7 fall out at once");
        assert_eq!(released.operations(), 7, "one operation a block, none for the restored genesis");
        assert!(!forest.contains(&h(7)));
        assert!(forest.contains(&h(8)));
        drop(released);
        reference.apply(h(10), h(11), 11, &changes(11)).unwrap();
        reference.set_canonical(h(11)).unwrap();
        assert_eq!(forest.root_of(&h(11)), reference.root_of(&h(11)));
        forest.apply(h(11), h(12), 12, &changes(12)).unwrap();
        reference.apply(h(11), h(12), 12, &changes(12)).unwrap();
        assert_eq!(forest.root_of(&h(12)), reference.root_of(&h(12)));
    }

    /// The cost the release moves off the lock, at fleet size:
    /// `cargo test --release -p n42-qmdb-state --lib released_batch_cost -- --ignored --nocapture`
    /// (`N42_RELEASE_BENCH=<blocks>x<operations>`, default 44x163000).
    #[test]
    #[ignore = "a measurement, several GB of memory"]
    fn released_batch_cost() {
        let (blocks, per_block) = std::env::var("N42_RELEASE_BENCH")
            .ok()
            .and_then(|spec| {
                let (b, o) = spec.split_once('x')?;
                Some((b.parse::<u64>().ok()?, o.parse::<u64>().ok()?))
            })
            .unwrap_or((44, 163_000));
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        forest.set_keep_from(Some(1));
        let mut parent = GENESIS;
        let mut key_seed = 0u64;
        for n in 1..=blocks + 1 {
            let mut ops = QmdbOps::with_capacity(per_block as usize, per_block as usize * 72);
            for _ in 0..per_block {
                key_seed += 1;
                ops.push(*alloy_primitives::keccak256(key_seed.to_be_bytes()), Some(&[n as u8; 72]));
            }
            let prepared = forest.compute_operations(parent, ops).unwrap();
            let hash = B256::from(alloy_primitives::keccak256(n.to_be_bytes()));
            forest.insert(hash, n, prepared).unwrap();
            if n == blocks + 1 {
                forest.set_keep_from(Some(blocks));
            }
            let at = std::time::Instant::now();
            let released = forest.set_canonical_releasing(hash).unwrap();
            let move_ms = at.elapsed().as_secs_f64() * 1e3;
            let (records, twigs, operations) = (released.records(), released.twigs(), released.operations());
            let at = std::time::Instant::now();
            drop(released);
            let free_ms = at.elapsed().as_secs_f64() * 1e3;
            if n == blocks + 1 || n % 10 == 0 {
                println!(
                    "block {n}: head move (under the lock) {move_ms:.1} ms; released {records} records, {twigs} twigs, {operations} operations; free {free_ms:.1} ms"
                );
            }
            parent = hash;
        }
    }

    /// A block of `n` fresh accounts tagged `tag`.
    fn accounts(tag: u8, n: u64) -> BlockChanges {
        let mut c = BlockChanges::new();
        for i in 0..n {
            c.set_account(
                Address::from_word(B256::from(U256::from(i + 1 + 1000 * tag as u64))),
                AccountState { nonce: tag as u64, balance: U256::from(i), code_hash: B256::ZERO },
            );
        }
        c
    }

    /// A forest at block 1 over an entry file in a fresh directory.
    fn entry_file_forest(name: &str) -> (std::path::PathBuf, std::path::PathBuf, QmdbForest) {
        let dir = std::env::temp_dir().join(format!("n42-forest-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.log");
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_entry_file(&path).unwrap();
        forest.apply(GENESIS, h(1), 1, &accounts(1, 8)).unwrap();
        (dir, path, forest)
    }

    /// The parallel apply on an entry file sorts its retired slots once and
    /// the delta takes that list (no second sort): every block's root, delta
    /// and appended offsets equal the serial apply's, over random blocks that
    /// update, delete, re-create and touch keys again across many twig
    /// groups, an empty block, and a revert and re-apply; and the deltas
    /// replay a checkpoint to the same tree.
    #[test]
    fn the_presorted_delta_equals_the_sorted_one() {
        use n42_twig_core::qmdb_compat::{set_parallel_apply_on_this_thread, QmdbOperation};
        let (dir_s, _, mut serial) = entry_file_forest("presorted-serial");
        let (dir_p, _, mut parallel) = entry_file_forest("presorted-parallel");
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let key_of = |n: u64| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
            key[24..].copy_from_slice(&n.to_be_bytes());
            key
        };
        let mut block_ops = |count: usize, first: bool| {
            let mut seen = std::collections::HashSet::new();
            let mut operations = Vec::new();
            while operations.len() < count {
                let r = next();
                let key = key_of(r % 120_000);
                if !seen.insert(key) {
                    continue;
                }
                let value = (r % 11 != 0 || first).then(|| (0..(3 + (r % 60) as usize)).map(|i| (r as u8) ^ (i as u8)).collect());
                operations.push(QmdbOperation { key, value });
            }
            QmdbOps::from(operations)
        };
        let mut parent = h(1);
        for block in 2..14u8 {
            let count = match block {
                2 => 90_000,
                7 => 0,
                _ => 25_000,
            };
            // Block 9 first has a sibling computed and filed on the same
            // parent, so its own computation stands the tree back first.
            let sibling = (block == 9).then(|| block_ops(30_000, false));
            let ops = block_ops(count, block == 2);
            let mut computed = Vec::new();
            for (forest, on) in [(&mut serial, false), (&mut parallel, true)] {
                set_parallel_apply_on_this_thread(Some(on));
                if let Some(sibling) = &sibling {
                    let mut lease = forest.lease_tree(parent).unwrap();
                    let result = lease.compute(sibling.clone());
                    let (prepared, _) = forest.return_tree(lease, result).unwrap();
                    forest.insert(h(100 + block), u64::from(block), prepared).unwrap();
                }
                let mut lease = forest.lease_tree(parent).unwrap();
                let result = lease.compute(ops.clone());
                let (prepared, _) = forest.return_tree(lease, result).unwrap();
                set_parallel_apply_on_this_thread(None);
                let delta = prepared.delta.as_ref().map(|delta| {
                    (delta.version, delta.base_next_slot, delta.next_slot, delta.appended.clone(), delta.changed.clone())
                });
                computed.push((prepared.root, delta, prepared.offsets.clone()));
                forest.insert(h(block), u64::from(block), prepared).unwrap();
                forest.set_canonical(h(block)).unwrap();
            }
            assert_eq!(computed[0].0, computed[1].0, "root at block {block}");
            assert!(computed[1].1.as_ref().is_some_and(|delta| delta.4.len() > 1_000 || block == 2 || count == 0), "block {block} retired slots");
            assert_eq!(computed[0].1, computed[1].1, "delta at block {block}");
            assert_eq!(computed[0].2, computed[1].2, "offsets at block {block}");
            parent = h(block);
        }
        assert_eq!(serial.root(), parallel.root());
        let _ = std::fs::remove_dir_all(&dir_s);
        let _ = std::fs::remove_dir_all(&dir_p);
    }

    /// An entry-file write that fails part way through a block's apply
    /// leaves the tree part way into the block; the forest is poisoned, and
    /// the next root on the same parent is refused rather than computed on
    /// the half-applied tree.
    #[test]
    fn a_failed_write_part_way_through_an_apply_poisons_the_forest() {
        let (dir, path, mut forest) = entry_file_forest("poison-apply");
        n42_twig_core::entry_store::failpoints::fail_next_append(&path, 3);
        let err = forest.compute_operations(h(1), accounts(2, 8).ops()).unwrap_err();
        assert!(err.may_have_mutated(), "{err}");
        assert!(forest.poisoned().is_some());
        let again = forest.compute_operations(h(1), accounts(2, 8).ops());
        assert!(matches!(again, Err(StateError::Poisoned(_))), "{again:?}");
        assert!(matches!(forest.compute(h(1), &changes(5)), Err(StateError::Poisoned(_))));
        assert!(matches!(forest.set_canonical(h(1)), Err(StateError::Poisoned(_))));
        assert!(matches!(forest.checkpoint(), Err(StateError::Poisoned(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same on a leased tree: the failed computation is handed back with
    /// the tree, and the forest refuses the next lease.
    #[test]
    fn a_failed_write_on_a_leased_tree_poisons_the_forest() {
        let (dir, path, mut forest) = entry_file_forest("poison-lease");
        let mut lease = forest.lease_tree(h(1)).unwrap();
        n42_twig_core::entry_store::failpoints::fail_next_append(&path, 2);
        let computed = lease.compute(accounts(2, 8).ops());
        assert!(computed.is_err());
        assert!(forest.return_tree(lease, computed).is_err());
        assert!(forest.poisoned().is_some());
        assert!(matches!(forest.lease_tree(h(1)), Err(StateError::Poisoned(_))));
        assert!(matches!(forest.compute_operations(h(1), accounts(2, 8).ops()), Err(StateError::Poisoned(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An undo that fails part way through the revert loop (the entry file
    /// refuses the truncation, after the undo began taking the block off)
    /// poisons the forest: the next compute is refused rather than run on a
    /// tree that stands between two blocks.
    #[test]
    fn a_failed_undo_in_the_revert_loop_poisons_the_forest() {
        let (dir, path, mut forest) = entry_file_forest("poison-revert");
        forest.apply(h(1), h(2), 2, &accounts(2, 8)).unwrap();
        n42_twig_core::entry_store::failpoints::fail_next_truncate(&path);
        // Computing on block 1 reverts block 2 first.
        let err = forest.compute_operations(h(1), accounts(3, 8).ops()).unwrap_err();
        assert!(matches!(err, StateError::Undo(_)), "{err}");
        assert!(forest.poisoned().is_some_and(|why| why.contains("reverting block")));
        assert!(matches!(forest.compute_operations(h(1), accounts(3, 8).ops()), Err(StateError::Poisoned(_))));
        assert!(matches!(forest.compute_operations(h(2), accounts(3, 8).ops()), Err(StateError::Poisoned(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refusal that mutates nothing (a computation that never ran) does
    /// not poison: the forest computes the same root as before.
    #[test]
    fn a_refused_computation_does_not_poison_the_forest() {
        let (dir, _path, mut forest) = entry_file_forest("poison-refused");
        let lease = forest.lease_tree(h(1)).unwrap();
        assert!(forest.return_tree(lease, Err(StateError::TreeLeased)).is_err());
        assert!(forest.poisoned().is_none());
        let root = forest.compute_operations(h(1), accounts(2, 8).ops()).unwrap().root;
        let mut fresh = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        fresh.apply(GENESIS, h(1), 1, &accounts(1, 8)).unwrap();
        assert_eq!(fresh.compute_operations(h(1), accounts(2, 8).ops()).unwrap().root, root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A replay that lands on another root than the block had is taken off
    /// again: the tree stands at the forest's tip, and the next root on it is
    /// the one a fresh tree computes.
    #[test]
    fn a_replay_mismatch_leaves_the_tree_at_the_tip() {
        let mut forest = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        forest.apply(GENESIS, h(1), 1, &accounts(1, 8)).unwrap();
        forest.apply(h(1), h(2), 2, &accounts(2, 8)).unwrap();
        // A sibling of block 2 moves the tree off it.
        forest.apply(h(1), h(9), 2, &accounts(9, 8)).unwrap();
        forest.records.get_mut(&h(2)).unwrap().root = B256::repeat_byte(0xEE);
        let moved = forest.compute_operations(h(2), accounts(3, 4).ops());
        assert!(matches!(moved, Err(StateError::Replay { .. })), "{moved:?}");
        assert_eq!(forest.tip(), h(1));
        assert!(forest.poisoned().is_none());
        let root = forest.compute_operations(h(1), accounts(4, 4).ops()).unwrap().root;
        let mut fresh = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
        fresh.apply(GENESIS, h(1), 1, &accounts(1, 8)).unwrap();
        assert_eq!(fresh.compute_operations(h(1), accounts(4, 4).ops()).unwrap().root, root);
    }

    /// A compacted forest keeps its root and proofs, records the relocated
    /// length in a version 2 checkpoint, and restarts from it; a version 1
    /// checkpoint reads as `relocated_len = 0` in a self-describing format.
    #[test]
    fn a_compacted_forest_keeps_its_root_and_restarts_from_a_version_2_checkpoint() {
        let dir = std::env::temp_dir().join(format!("n42-forest-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.log");
        let mut forest =
            QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_retain_depth(2).with_entry_file(&path).unwrap();
        let mut heap = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap().with_retain_depth(2);
        // Every block rewrites the same 6,000 accounts: each block's slots
        // die in the next one.
        let all = |tag: u8| {
            let mut c = BlockChanges::new();
            for i in 1..=6000u64 {
                c.set_account(
                    Address::from_word(B256::from(U256::from(i))),
                    AccountState { nonce: tag as u64, balance: U256::from(i), code_hash: B256::ZERO },
                );
            }
            c
        };
        let probe = Address::from_word(B256::from(U256::from(77u64)));
        let mut parent = GENESIS;
        for n in 1..=6u8 {
            for f in [&mut forest, &mut heap] {
                f.apply(parent, h(n), n as u64, &all(n)).unwrap();
                f.set_canonical(h(n)).unwrap();
            }
            parent = h(n);
        }
        let root = forest.root();
        let proof = forest.prove_account(probe).unwrap();
        // Audit 2026-10 E-2: nothing relocated yet, so the checkpoint is one
        // a binary without compaction reads (version 1), and rolling back to
        // it stays possible until a compaction runs.
        let before = forest.checkpoint().unwrap();
        assert_eq!((before.version, before.relocated_len), (1, 0));
        let report = forest.compact_twigs(u64::MAX, 0.5, usize::MAX).unwrap();
        assert!(report.twigs >= 2, "{report:?}");
        assert_eq!(forest.root(), root);
        assert_eq!(forest.prove_account(probe), Some(proof.clone()));
        assert_eq!(forest.entry_stats().relocated_bytes, report.bytes_written);
        // Nothing died since: a second pass finds nothing.
        assert_eq!(forest.compact_twigs(u64::MAX, 0.5, usize::MAX).unwrap().twigs, 0);
        // The undo records the forest holds bound the horizon, whatever the
        // caller passed: a sibling of the head still reverts the head's
        // block (reviving slots of block 5) and lands where the heap does.
        for f in [&mut forest, &mut heap] {
            f.apply(h(5), h(9), 6, &all(9)).unwrap();
        }
        assert_eq!(forest.root_of(&h(9)), heap.root_of(&h(9)));
        assert_eq!(forest.root(), root, "the head is still block 6");
        // The checkpoint moves the tree back to the head, then the appends
        // that move made are synced.
        let ckpt = forest.checkpoint().unwrap();
        forest.sync_entries().unwrap();
        assert_eq!((ckpt.version, ckpt.relocated_len), (2, report.bytes_written));
        let json = serde_json::to_string(&ckpt).unwrap();
        assert_eq!(serde_json::from_str::<ForestCheckpoint>(&json).unwrap(), ckpt);
        let mut restored = QmdbForest::from_entry_file(&ckpt, &path).unwrap();
        assert_eq!(restored.root(), root);
        assert_eq!(restored.prove_account(probe), Some(proof));
        assert_eq!(restored.entry_stats().relocated_bytes, report.bytes_written);
        // Version 1: no relocated length, in either direction.
        let v1 = ForestCheckpoint { version: 1, relocated_len: 0, ..ckpt };
        let json = serde_json::to_string(&v1).unwrap();
        assert!(!json.contains("relocated_len"), "{json}");
        assert_eq!(serde_json::from_str::<ForestCheckpoint>(&json).unwrap(), v1);
        assert!(serde_json::to_string(&ForestCheckpoint { relocated_len: 1, ..v1 }).is_err());

        // Audit 2026-10 E-7: just restored, the forest holds no undo record,
        // only a pending block's. Its kills (block 6's slots) are not
        // compacted, so the next build on the same parent still reverts it.
        drop(forest);
        let pending = restored.compute_operations(h(6), all(7).ops()).unwrap();
        drop(pending);
        restored.compact_twigs(u64::MAX, 0.5, usize::MAX).unwrap();
        let again = restored.compute_operations(h(6), all(8).ops()).expect("the pending block reverts");
        assert_eq!(again.root, heap.compute_operations(h(6), all(8).ops()).unwrap().root);
        drop(restored);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two builds on one parent, computed before either is filed (the
    /// payload builder computes a root and files it in two separate holds
    /// of the node's lock, so a second build's compute can land between
    /// the first's compute and its insert; `GA1b`, 2026-11-06). The insert of
    /// the first must not adopt the second's pending application as its
    /// own: the tree would then stand at the second block under the first's
    /// name, every root computed on the first would be computed on the
    /// second's state, and a later move through the parent's parent replays
    /// those blocks onto other roots than they were filed with.
    #[test]
    fn a_sibling_computed_between_a_build_and_its_insert_is_not_adopted() {
        fn sibling(tag: u8) -> BlockChanges {
            let mut c = BlockChanges::new();
            // The two builds differ in a key both write (the withdrawal
            // recipient's balance) and in one each writes alone (the
            // beacon-root slot keyed by its timestamp).
            c.set_account(Address::with_last_byte(0xBB), AccountState { nonce: 1, balance: U256::from(tag as u64 * 7), code_hash: B256::ZERO });
            c.set_account(Address::from_word(B256::from(U256::from(900_000u64 + tag as u64))), AccountState { nonce: 1, balance: U256::from(1u64), code_hash: B256::ZERO });
            c
        }
        let start = || {
            let mut f = QmdbForest::genesis(GENESIS, &BlockChanges::new()).unwrap();
            f.apply(GENESIS, h(1), 1, &accounts(1, 50)).unwrap();
            f.set_canonical(h(1)).unwrap();
            f
        };
        let mut reference = start();
        reference.apply(h(1), h(2), 2, &sibling(1)).unwrap();
        let child_root = reference.apply(h(2), h(3), 3, &accounts(5, 4)).unwrap();

        let mut forest = start();
        // Build P and build P' on block 1; P is filed after P' was computed.
        let built = forest.compute_operations(h(1), sibling(1).ops()).unwrap();
        let other = forest.compute_operations(h(1), sibling(2).ops()).unwrap();
        forest.insert(h(2), 2, built).unwrap();
        forest.insert(h(0x22), 2, other).unwrap();
        // The child of P: its root must be the one computed on P's state.
        let child = forest.compute_operations(h(2), accounts(5, 4).ops()).unwrap();
        let computed = child.root;
        forest.insert(h(3), 3, child).unwrap();
        // A move to the sibling and back replays P and its child from block 1.
        forest.compute_operations(h(0x22), accounts(6, 2).ops()).unwrap();
        let moved = forest.set_canonical(h(3));
        assert_eq!(computed, child_root, "the child of P was computed on P' state (replay: {moved:?})");
        moved.expect("P and its child replay onto the roots they were filed with");
        assert_eq!(forest.root(), child_root);
    }

    /// A record filed with a root its operations do not give on its parent
    /// (the shape of loop351's block 7167): the replay misses, and the
    /// diagnosis finds the base and both apply paths in agreement -- the
    /// filed root itself is what is wrong. The diagnostic apply leaves the
    /// tree at the parent.
    #[test]
    fn a_replay_that_misses_its_filed_root_is_diagnosed() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(2)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        let mut prepared = forest.compute(h(1), &changes(3)).unwrap();
        let true_root = prepared.root;
        let filed = B256::repeat_byte(0x77);
        prepared.root = filed;
        // Not adopted (the pending root differs): filed unapplied.
        forest.insert(h(2), 2, prepared).unwrap();
        assert_eq!(forest.tip(), h(1));
        match forest.set_canonical(h(2)) {
            Err(StateError::Replay { block, expected, got }) => {
                assert_eq!((block, expected, got), (h(2), filed, true_root));
            }
            other => panic!("expected a replay mismatch, got {other:?}"),
        }
        let diagnosis = forest.diagnose_replay(h(2), true_root).expect("the tree stands at the parent");
        assert_eq!(diagnosis.parent, h(1));
        assert_eq!(diagnosis.parent_root, Some(diagnosis.base_root));
        assert_eq!(diagnosis.leaf_path_root, Some(true_root));
        assert_eq!(diagnosis.ops, changes(3).ops().len());
        assert!(diagnosis.verdict().starts_with("the filed root was not computed"), "{}", diagnosis.verdict());
        assert_eq!(forest.tip(), h(1));
        assert_eq!(forest.tree_mismatch(h(1)), None, "the diagnostic apply was undone");
        assert!(forest.poisoned().is_none());
    }

    /// A tree whose state is not the state of the block it is labelled with
    /// -- changes applied with no record -- is named by the base check of a
    /// small block's leased computation, and a replay on it is diagnosed as
    /// standing on a mislabelled tree, not as a wrong filed root.
    #[test]
    fn a_mislabelled_base_is_named_at_the_compute_and_at_the_replay() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(2)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        // Two builds on block 1, neither adopted: both filed unapplied.
        let built = forest.compute(h(1), &changes(3)).unwrap();
        let sibling = forest.compute(h(1), &changes(4)).unwrap();
        forest.insert(h(2), 2, built).unwrap();
        forest.insert(h(0x22), 2, sibling).unwrap();
        assert_eq!(forest.tip(), h(1));
        let lease = forest.lease_tree(h(1)).unwrap();
        assert_eq!(lease.check_base(), None, "a correct base passes");
        assert!(forest.return_tree(lease, Err(StateError::TreeLeased)).is_err());
        assert!(forest.poisoned().is_none());
        // Behind the forest's back.
        let mut stray = changes(9).ops();
        stray.sort();
        forest.tree.apply_ops_recorded(&stray).unwrap();
        assert!(forest.tree_mismatch(h(1)).is_some());
        let lease = forest.lease_tree(h(1)).unwrap();
        let (expected, got) = lease.check_base().expect("the leased base is not block 1");
        assert_eq!(Some(expected), forest.root_of(&h(1)));
        assert_ne!(got, expected);
        assert!(forest.return_tree(lease, Err(StateError::TreeLeased)).is_err());
        assert!(forest.poisoned().is_none());
        let Err(StateError::Replay { got, .. }) = forest.set_canonical(h(2)) else { panic!("the replay on a stray base must miss") };
        let diagnosis = forest.diagnose_replay(h(2), got).expect("the tree stands at the parent");
        assert_ne!(diagnosis.parent_root, Some(diagnosis.base_root));
        assert!(diagnosis.verdict().starts_with("the tree under the replay's parent"), "{}", diagnosis.verdict());
    }

    /// One bit flipped in a root, as a faulty core would leave it.
    fn flip_low_bit(root: B256) -> B256 {
        let mut bytes = root.0;
        bytes[31] ^= 1;
        B256::from(bytes)
    }

    /// Block 2 filed with a root one bit off the root its operations give
    /// (mxa3 block 75: the insert adopted a wrong root, the tree was right).
    /// Returns the forest with block 2 at its tip and the true root.
    fn forest_with_a_wrong_filed_root() -> (QmdbForest, B256) {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(2)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        let mut prepared = forest.compute_operations(h(1), accounts(3, 6).ops()).unwrap();
        let true_root = prepared.root;
        // The computation reported the wrong root: the pending work carries
        // it too, so the insert adopts it as applied.
        prepared.root = flip_low_bit(true_root);
        forest.pending_root = prepared.root;
        forest.insert(h(2), 2, prepared).unwrap();
        assert_eq!(forest.tip(), h(2));
        assert_eq!(forest.root_of(&h(2)), Some(flip_low_bit(true_root)));
        (forest, true_root)
    }

    /// More operations than [`FOREST_TRACE_SMALL_OPS`]: a block whose
    /// compute skips the pre-compute base check, as a fleet block does, so
    /// only the always-on revert check can see a wrong filed root.
    const LARGE: u64 = FOREST_TRACE_SMALL_OPS as u64 + 16;

    /// The pending block reverted off a block whose filed root is one bit
    /// off the tree's: the move is refused as a mislabelled tree and the
    /// forest poisons itself; no build on it and no validation of a child
    /// (the import an execution-gated vote waits on) is computed after.
    #[test]
    fn a_wrong_filed_root_found_on_a_pending_revert_stops_the_forest() {
        let (mut forest, true_root) = forest_with_a_wrong_filed_root();
        // The leader's build of block 3 on block 2: no revert, no check.
        let built = forest.compute_operations(h(2), accounts(4, LARGE).ops()).unwrap();
        // Its own import (or any other move) reverts the pending build.
        let moved = forest.compute_operations(h(2), accounts(5, LARGE).ops());
        match moved {
            Err(StateError::MislabelledTree { block, expected, got, .. }) => {
                assert_eq!((block, expected, got), (h(2), flip_low_bit(true_root), true_root));
            }
            other => panic!("expected a mislabelled tree, got {other:?}"),
        }
        assert!(forest.poisoned().is_some_and(|why| why.contains("mislabelled tree")));
        // (b) No proposal: the next build is refused, and so is filing the
        // one built before the detection.
        assert!(matches!(forest.compute_operations(h(2), accounts(6, LARGE).ops()), Err(StateError::Poisoned(_))));
        assert!(matches!(forest.insert(h(3), 3, built), Err(StateError::Poisoned(_))));
        // (c) No execution-validated import: a child's validation is refused.
        assert!(matches!(forest.apply(h(2), h(0x33), 3, &accounts(7, LARGE)), Err(StateError::Poisoned(_))));
        assert!(forest.lease_tree(h(2)).is_err());
    }

    /// The incident's shape: the tree moves off the block with the wrong
    /// filed root and back to its common ancestor, which exposes it.
    #[test]
    fn a_wrong_filed_root_found_at_the_common_ancestor_stops_the_forest() {
        let (mut forest, true_root) = forest_with_a_wrong_filed_root();
        let child = forest.compute_operations(h(2), accounts(4, LARGE).ops()).unwrap();
        forest.insert(h(3), 3, child).unwrap();
        // A sibling of block 3 reverts block 3: the tree then stands at
        // block 2, whose filed root is not the tree's.
        let moved = forest.compute_operations(h(2), accounts(5, LARGE).ops());
        assert!(
            matches!(moved, Err(StateError::MislabelledTree { got, .. }) if got == true_root),
            "{moved:?}"
        );
        assert!(forest.poisoned().is_some());
        assert!(matches!(forest.compute_operations(h(3), accounts(6, LARGE).ops()), Err(StateError::Poisoned(_))));
    }

    /// A small block's build checks its base first: on a parent whose filed
    /// root is off, the build itself is refused before anything is applied.
    #[test]
    fn a_wrong_filed_root_found_before_a_small_build_stops_the_forest() {
        let (mut forest, true_root) = forest_with_a_wrong_filed_root();
        let built = forest.compute_operations(h(2), accounts(4, 4).ops());
        assert!(
            matches!(built, Err(StateError::MislabelledTree { got, .. }) if got == true_root),
            "{built:?}"
        );
        assert!(forest.poisoned().is_some());
    }

    /// A leased computation whose base check finds the parent's filed root
    /// one bit off the leased tree's is refused, and the returned lease
    /// poisons the forest.
    #[test]
    fn a_wrong_filed_root_found_by_a_leased_base_check_stops_the_forest() {
        let (mut forest, _) = forest_with_a_wrong_filed_root();
        let mut lease = forest.lease_tree(h(2)).unwrap();
        let computed = lease.compute(accounts(4, 4).ops());
        assert!(matches!(computed, Err(StateError::MislabelledTree { .. })), "{computed:?}");
        assert!(matches!(forest.return_tree(lease, computed), Err(StateError::MislabelledTree { .. })));
        assert!(forest.poisoned().is_some());
        assert!(matches!(forest.compute_operations(h(2), accounts(5, 4).ops()), Err(StateError::Poisoned(_))));
    }

    /// A follower's adopted block whose filed root is one bit off the tree's:
    /// no revert ever runs, and the check before its delta is taken is what
    /// finds it -- the persistence is refused and nothing is recorded.
    #[test]
    fn a_wrong_filed_root_is_found_before_the_block_is_persisted() {
        let (mut forest, true_root) = forest_with_a_wrong_filed_root();
        forest.set_canonical(h(2)).unwrap();
        match forest.delta_since(0) {
            Err(StateError::MislabelledTree { block, got, .. }) => assert_eq!((block, got), (h(2), true_root)),
            other => panic!("expected a mislabelled tree, got {other:?}"),
        }
        assert!(forest.poisoned().is_some());
        assert!(forest.take_block_deltas(h(1), 0, h(2)).is_none());
    }

    /// A large block (more than [`FOREST_TRACE_SMALL_OPS`] operations) with
    /// a wrong filed root: a profile-1 forest checks it before persisting
    /// it; one with the default size gate does not.
    #[test]
    fn a_large_block_is_checked_before_persisting_only_on_a_profile_1_forest() {
        for every in [true, false] {
            let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
            forest.check_every_persist(every);
            forest.apply(GENESIS, h(1), 1, &changes(2)).unwrap();
            forest.set_canonical(h(1)).unwrap();
            let prepared = forest.compute_operations(h(1), accounts(3, LARGE).ops()).unwrap();
            assert!(prepared.ops.len() > FOREST_TRACE_SMALL_OPS);
            let true_root = prepared.root;
            forest.insert(h(2), 2, prepared).unwrap();
            forest.records.get_mut(&h(2)).unwrap().root = flip_low_bit(true_root);
            forest.set_canonical(h(2)).unwrap();
            let persisted = forest.delta_since(0);
            if every {
                assert!(matches!(persisted, Err(StateError::MislabelledTree { got, .. }) if got == true_root), "{persisted:?}");
                assert!(forest.poisoned().is_some());
            } else {
                assert!(persisted.is_ok(), "the size gate skips a large block off profile 1");
                assert!(forest.poisoned().is_none());
            }
        }
    }

    /// The same moves on a healthy forest: no mismatch, no poison, and the
    /// roots are a fresh tree's.
    #[test]
    fn the_same_moves_on_a_healthy_forest_are_unaffected() {
        let mut forest = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
        forest.apply(GENESIS, h(1), 1, &changes(2)).unwrap();
        forest.set_canonical(h(1)).unwrap();
        let prepared = forest.compute_operations(h(1), accounts(3, 6).ops()).unwrap();
        forest.insert(h(2), 2, prepared).unwrap();
        let child = forest.compute_operations(h(2), accounts(4, 4).ops()).unwrap();
        forest.insert(h(3), 3, child).unwrap();
        forest.compute_operations(h(2), accounts(5, 4).ops()).unwrap();
        let again = forest.compute_operations(h(2), accounts(6, 4).ops()).unwrap().root;
        let mut lease = forest.lease_tree(h(2)).unwrap();
        let computed = lease.compute(accounts(6, 4).ops());
        let (leased, _) = forest.return_tree(lease, computed).unwrap();
        assert_eq!(leased.root, again);
        forest.set_canonical(h(3)).unwrap();
        assert!(forest.poisoned().is_none());
        let mut fresh = QmdbForest::genesis(GENESIS, &changes(1)).unwrap();
        fresh.apply(GENESIS, h(1), 1, &changes(2)).unwrap();
        fresh.apply(h(1), h(2), 2, &accounts(3, 6)).unwrap();
        assert_eq!(fresh.compute_operations(h(2), accounts(6, 4).ops()).unwrap().root, again);
    }
}

#[cfg(test)]
#[path = "forest_interleavings.rs"]
mod interleavings;
