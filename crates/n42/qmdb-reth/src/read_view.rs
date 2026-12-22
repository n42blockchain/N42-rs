// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! QMDB answering account and storage reads for the database's persisted block
//! (`docs/QMDB_UPGRADE_PLAN.md`, stage 6).
//!
//! reth reads state through an in-memory overlay of the blocks it has not persisted, over a base
//! provider at the block its read transaction sees as persisted (the `Finish` checkpoint, F). A
//! base answering at exactly F is correct for every reader, on whichever fork it executes. This
//! view answers at F without the forest's lock:
//!
//! - a key -> record-offset index at the view's head H, the records read through its own mapping
//!   of the entry file (records never change once appended);
//! - for each of the last [`JOURNAL_DEPTH`] blocks up to H, the offset each of its keys held
//!   before it and the file length the view read before it, so a reader whose F is behind H
//!   undoes those blocks for its key, and the view itself can step back through them;
//! - a block being applied publishes its journal before the index changes, so no reader at or
//!   below H sees a half-applied block.
//!
//! Readers do not share a lock: what a read needs from the versions (validity, head, journals,
//! the pending block) is published as one immutable [`Frozen`] to [`READER_SLOTS`] cache-line
//! padded slots, and a reader takes only its own thread's slot's read lock, held through the
//! record read. A writer replaces every slot under its write lock, so it waits for each slot's
//! in-flight reads exactly as it waited for the one shared lock (a block's index is not touched
//! until every slot holds its journal; a truncation's step back holds every slot until it is done).
//!
//! It moves as the database persists (`QmdbNodeState::on_persisted`) and declines what it cannot
//! answer exactly (a reader ahead of it, or further behind than its journals). When the database
//! unwinds below H, or the tree is about to cut records the view reads (a revert below H, told
//! through [`TruncationGuard`] before the cut), the view steps back through its journals to the
//! newest block whose records survive -- the index is rewritten while every record it compares
//! is still in the file. It is invalidated for good only when the journals do not reach that
//! far, or when a persisted block is not the one it holds.

use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, PoisonError, RwLock, RwLockWriteGuard,
    },
};

use alloy_primitives::{Address, B256, U256};
use n42_twig_core::{
    entry_view::{EntryFileView, EntryViewFiles, RELOCATED_LOCATION},
    qmdb_compat::{gov5_account_key, gov5_storage_key, TruncationGuard},
    Hash, SharedOffsetIndex,
};
use rayon::prelude::*;
use reth_primitives_traits::Account;
use tracing::{info, warn};

/// How many blocks behind its head the view answers for.
///
/// This is a distance between a *reader* and the view's head, not between the
/// view's head and the canonical head: the head is the database's persisted
/// block, and a reader reads at the block its own transaction sees as
/// persisted, so the depth it needs is only how far persistence moved between
/// that transaction opening and its read -- one advance, or a persistence
/// batch. It is therefore independent of the forest's reader keep cap
/// (`QmdbForest::set_reader_keep_cap`), which bounds how far the *view* may
/// fall behind the chain, and does not follow it: a view 1024 blocks behind
/// the canonical head still answers its readers at depth 0.
pub const JOURNAL_DEPTH: usize = 64;

/// For one block, sorted by key: the offset of each key's live record before the block.
type Journal = Arc<JournalData>;

/// A block's journal: its entries, and with `N42_VIEW_JOURNAL_FILTER=1` an
/// address filter over their keys, so a read whose key the block did not
/// change skips the journal's binary search (~17 dependent probes of a
/// ~9 MB vector at a full block: 200-300 ns a journal on the E=1 bench,
/// `docs/SHARED_EXECUTION_SCOPE.md` 13). A filter has no false negatives:
/// every answer is the one the search gives.
#[derive(Debug)]
struct JournalData {
    entries: Vec<(Hash, Option<u64>)>,
    filter: Option<reth_provider::providers::overlay_filter::SplitBloom>,
}

impl JournalData {
    fn new(entries: Vec<(Hash, Option<u64>)>, with_filter: bool) -> Self {
        let filter = with_filter.then(|| {
            let mut filter = reth_provider::providers::overlay_filter::SplitBloom::with_capacity(entries.len());
            for (key, _) in &entries {
                filter.insert(journal_key(key));
            }
            filter
        });
        Self { entries, filter }
    }

    /// The offset `key` held before the block, if the block changed it.
    #[inline]
    fn before(&self, key: &Hash) -> Option<Option<u64>> {
        self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|i| self.entries[i].1)
    }
}

impl std::ops::Deref for JournalData {
    type Target = [(Hash, Option<u64>)];

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

/// A journal key's filter key.
#[inline(always)]
fn journal_key(key: &Hash) -> reth_provider::providers::overlay_filter::FilterKey {
    reth_provider::providers::overlay_filter::FilterKey::code_hash(&B256::from(*key))
}

/// Whether the view files a filter with each block's journal
/// (`N42_VIEW_JOURNAL_FILTER=1`, off by default).
pub fn journal_filter() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_VIEW_JOURNAL_FILTER").is_ok_and(|v| v.trim() == "1"))
}

/// Reads that walked journals: per-thread accumulators folded into the
/// totals every 4,096 such reads (see [`take_journal_counters`]).
static JOURNAL_READS: AtomicU64 = AtomicU64::new(0);
static JOURNAL_SEARCHES: AtomicU64 = AtomicU64::new(0);
static JOURNAL_SKIPS: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    static JOURNAL_LOCAL: std::cell::Cell<(u64, u64, u64)> = const { std::cell::Cell::new((0, 0, 0)) };
}

std::thread_local! {
    /// This thread's reads whose reader slot was write-locked (a publish in
    /// flight: an advance, a step back) and the nanoseconds they waited.
    static SLOT_WAITS: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// The calling thread's waits on the read view's locks, cumulative since the
/// thread started (difference two readings to attribute them to a span of
/// work). Only a lock that could not be taken at once is timed, so a read that
/// waits for nothing costs what it did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ViewLockWaits {
    /// Reads whose reader slot was held by a writer publishing a new version.
    pub slot_waits: u64,
    /// Nanoseconds those reads waited for the slot.
    pub slot_wait_ns: u64,
    /// Reads whose offset-index shard was held by a writer (the index's
    /// `apply_sorted` at an advance, a step back's inserts).
    pub index_waits: u64,
    /// Nanoseconds those reads waited for the shard.
    pub index_wait_ns: u64,
}

impl ViewLockWaits {
    /// The calling thread's counts now.
    pub fn now() -> Self {
        let (slot_waits, slot_wait_ns) = SLOT_WAITS.try_with(std::cell::Cell::get).unwrap_or((0, 0));
        let (index_waits, index_wait_ns) = n42_twig_core::thread_read_waits();
        Self { slot_waits, slot_wait_ns, index_waits, index_wait_ns }
    }

    /// The waits between `earlier` and `self`.
    pub const fn since(self, earlier: Self) -> Self {
        Self {
            slot_waits: self.slot_waits.saturating_sub(earlier.slot_waits),
            slot_wait_ns: self.slot_wait_ns.saturating_sub(earlier.slot_wait_ns),
            index_waits: self.index_waits.saturating_sub(earlier.index_waits),
            index_wait_ns: self.index_wait_ns.saturating_sub(earlier.index_wait_ns),
        }
    }
}

/// The reader slot's read lock, a failed `try_read` timed into [`SLOT_WAITS`].
fn read_slot(slot: &Slot) -> std::sync::RwLockReadGuard<'_, Arc<Frozen>> {
    match slot.0.try_read() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            let at = std::time::Instant::now();
            let guard = slot.0.read().unwrap_or_else(PoisonError::into_inner);
            let waited = at.elapsed().as_nanos() as u64;
            let _ = SLOT_WAITS.try_with(|waits| {
                let (count, ns) = waits.get();
                waits.set((count + 1, ns + waited));
            });
            guard
        }
    }
}

#[inline]
fn record_journal_walk(searches: u64, skips: u64) {
    let _ = JOURNAL_LOCAL.try_with(|local| {
        let (reads, s, k) = local.get();
        let (reads, s, k) = (reads + 1, s + searches, k + skips);
        if reads >= 4096 {
            JOURNAL_READS.fetch_add(reads, Ordering::Relaxed);
            JOURNAL_SEARCHES.fetch_add(s, Ordering::Relaxed);
            JOURNAL_SKIPS.fetch_add(k, Ordering::Relaxed);
            local.set((0, 0, 0));
        } else {
            local.set((reads, s, k));
        }
    });
}

/// `(reads that had journals to walk, journals they searched, journals their
/// filters skipped)` since the last call, reset to zero. Each thread folds its
/// counts in every 4,096 such reads.
pub fn take_journal_counters() -> (u64, u64, u64) {
    (
        JOURNAL_READS.swap(0, Ordering::Relaxed),
        JOURNAL_SEARCHES.swap(0, Ordering::Relaxed),
        JOURNAL_SKIPS.swap(0, Ordering::Relaxed),
    )
}

/// One block the view advanced by.
#[derive(Debug)]
struct Step {
    number: u64,
    hash: B256,
    journal: Journal,
    /// The entry-file bytes the view read before this block.
    floor_before: u64,
}

#[derive(Debug)]
struct Versions {
    valid: bool,
    /// The head's hash is `B256::ZERO` when the view stepped back past its oldest journal's
    /// block and no longer knows it.
    head: (u64, B256),
    /// The head the view stood at when a compaction last moved keys it holds
    /// ([`QmdbReadView::retarget`]): journals of blocks at or below it may
    /// still name the moved keys' old locations.
    last_retarget: Option<u64>,
    /// The entry-file bytes the view reads at its head.
    head_floor: u64,
    /// Blocks `head - len + 1 ..= head`, oldest first.
    journals: VecDeque<Step>,
    /// The block whose index writes may be in flight (the head's child).
    pending: Option<Journal>,
    /// The version the database's readers stand at while a persistence batch
    /// is being applied ([`QmdbReadView::hold_journals_from`]): the steps
    /// above it are kept past [`JOURNAL_DEPTH`] until the next batch.
    held_from: Option<u64>,
}

impl Versions {
    /// What a read needs, as of now.
    fn frozen(&self) -> Arc<Frozen> {
        Arc::new(Frozen {
            valid: self.valid,
            head: self.head.0,
            journals: self.journals.iter().map(|step| step.journal.clone()).collect(),
            pending: self.pending.clone(),
        })
    }
}

/// The part of [`Versions`] a read uses, published to every reader slot. It
/// owns its journals (`Arc`s), and a reader holds its slot's read lock for the
/// whole read, so a writer can neither drop them nor move the index under it.
#[derive(Debug)]
struct Frozen {
    valid: bool,
    head: u64,
    /// The journals of blocks `head - len + 1 ..= head`, oldest first.
    journals: Vec<Journal>,
    pending: Option<Journal>,
}

/// Reader slots: threads are spread over them round robin, so a read writes
/// only its own slot's line (the one shared `versions` lock cost 1.8-2.1 us a
/// read at sixteen threads against 0.38 alone, `bench_concurrent_reads`).
const READER_SLOTS: usize = 128;

/// One reader slot, on its own cache lines.
#[derive(Debug)]
#[repr(align(128))]
struct Slot(RwLock<Arc<Frozen>>);

/// The calling thread's reader slot.
fn reader_slot() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SLOT: usize = NEXT.fetch_add(1, Ordering::Relaxed) % READER_SLOTS;
    }
    SLOT.try_with(|slot| *slot).unwrap_or(0)
}

type SlotsWrite<'a> = Vec<RwLockWriteGuard<'a, Arc<Frozen>>>;

/// Where a persisted block stands against the view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// At or below the head, and (where the view can tell) the block it holds.
    Held,
    /// The head's child: the view can advance to it.
    Next,
    /// A different block at a height the view holds.
    Mismatch,
    /// Beyond the head's child.
    Gap,
    /// The view is invalidated.
    Invalid,
}

/// What [`QmdbReadView::raise_floor`] hands to [`QmdbReadView::advance`]: the file length the
/// block's records end at, and the tree's cuts counted when the floor went up -- a cut in
/// between may have taken the block's records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raised {
    floor: u64,
    cuts: u64,
    /// A record the block names lies past the view's 512 GiB mapping: the
    /// advance invalidates the view instead of reading it.
    past_view: bool,
}

/// One block of [`QmdbReadView::advance_batch`]: its number, hash, sorted
/// changes and what [`QmdbReadView::raise_floor`] gave for them.
pub type BatchStep = (u64, B256, Vec<(Hash, Option<u64>)>, Raised);

/// The read view: see the module documentation.
pub struct QmdbReadView {
    files: EntryViewFiles,
    index: SharedOffsetIndex,
    versions: RwLock<Versions>,
    /// [`Frozen`] copies of `versions`, one per reader slot (see the module documentation).
    /// Taken after `versions` by a writer; a reader takes one slot and nothing else.
    readers: Box<[Slot]>,
    /// Bytes of the entry file the view may read: past its newest block's last record,
    /// including a block whose floor was raised and that has not advanced yet.
    floor: AtomicU64,
    /// Cuts below `floor` the tree announced.
    cuts: AtomicU64,
    /// Advances and steps back one at a time.
    advancing: Mutex<()>,
    /// Whether each new journal gets a filter ([`journal_filter`]).
    filter_journals: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for QmdbReadView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let versions = self.versions.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("QmdbReadView")
            .field("valid", &versions.valid)
            .field("head", &versions.head)
            .field("journals", &versions.journals.len())
            .finish_non_exhaustive()
    }
}

/// Where the record at `offset` of the main file ends; `None` past the
/// view's 512 GiB mapping, where a main-file offset would also read as a
/// relocated location.
fn record_end(file: &EntryFileView, offset: u64) -> Option<u64> {
    file.record_end(offset)
}

/// What [`QmdbReadView::retarget`] hands back, for
/// [`QmdbReadView::moved_unreachable`]: the head the view stood at when the
/// keys moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retargeted {
    head: u64,
}

/// gov5's `StateAccount.MarshalV2` leaf as reth's account: the presence bitmap
/// (nonce 1, balance 2, code 8), the LEB128 nonce, the length-prefixed
/// big-endian balance and the code hash.
fn decode_account(value: &[u8]) -> Option<Account> {
    let bitmap = *value.first()?;
    let mut at = 1;
    let mut nonce = 0u64;
    if bitmap & 1 != 0 {
        let mut shift = 0;
        loop {
            let byte = *value.get(at)?;
            at += 1;
            if shift == 63 && byte > 1 {
                return None;
            }
            nonce |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
    }
    let mut balance = U256::ZERO;
    if bitmap & 2 != 0 {
        let len = *value.get(at)? as usize;
        at += 1;
        balance = U256::try_from_be_slice(value.get(at..at + len)?)?;
        at += len;
    }
    let bytecode_hash = if bitmap & 8 != 0 { Some(B256::from_slice(value.get(at..at + 32)?)) } else { None };
    Some(Account { nonce, balance, bytecode_hash })
}

impl QmdbReadView {
    /// A view at `head` over the entry file at `entry_file` (and
    /// `entries.relocated` beside it), holding `live` (every live key and its
    /// location at `head`, `QmdbCompatTree::live_entry_offsets`, records
    /// flushed).
    pub fn build(entry_file: &Path, head: (u64, B256), mut live: Vec<(Hash, u64)>) -> std::io::Result<Arc<Self>> {
        let files = EntryViewFiles::open(entry_file)?;
        live.par_sort_unstable_by_key(|(key, _)| *key);
        let floor = match live.iter().map(|(_, location)| *location).filter(|location| location & RELOCATED_LOCATION == 0).max() {
            None => 0,
            Some(offset) => record_end(files.main(), offset)
                .ok_or_else(|| std::io::Error::other("entry file past 512 GiB: the read view cannot map it"))?,
        };
        let changes: Vec<(Hash, Option<u64>)> = live.into_iter().map(|(key, offset)| (key, Some(offset))).collect();
        let index = SharedOffsetIndex::default();
        // SAFETY: every location here is a live record of the tree at `head`,
        // flushed before the call (the caller's contract; a relocated group is
        // synced before any slot points at it, and `open` mapped the file),
        // and the tree tells this view before it cuts the file; the index only
        // reads the keys of locations it was given.
        index
            .apply_sorted(&changes, |location| unsafe { files.key(location) })
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let versions = Versions {
            valid: true,
            head,
            last_retarget: None,
            head_floor: floor,
            journals: VecDeque::new(),
            pending: None,
            held_from: None,
        };
        let frozen = versions.frozen();
        Ok(Arc::new(Self {
            files,
            index,
            versions: RwLock::new(versions),
            readers: (0..READER_SLOTS).map(|_| Slot(RwLock::new(frozen.clone()))).collect(),
            floor: AtomicU64::new(floor),
            cuts: AtomicU64::new(0),
            advancing: Mutex::new(()),
            filter_journals: std::sync::atomic::AtomicBool::new(journal_filter()),
        }))
    }

    /// Tests and benches: whether the journals filed from now on carry a
    /// filter, whatever `N42_VIEW_JOURNAL_FILTER` says.
    #[doc(hidden)]
    pub fn set_journal_filter(&self, on: bool) {
        self.filter_journals.store(on, Ordering::Relaxed);
    }

    /// The block the view stands at.
    pub fn head(&self) -> (u64, B256) {
        self.versions.read().unwrap_or_else(PoisonError::into_inner).head
    }

    /// Whether the view still answers.
    pub fn is_valid(&self) -> bool {
        self.versions.read().unwrap_or_else(PoisonError::into_inner).valid
    }

    /// Keys indexed at the head.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether no key is indexed.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Every reader slot's write lock, in order: a writer holding them has
    /// waited out every in-flight read. Taken after `versions`.
    fn lock_readers(&self) -> SlotsWrite<'_> {
        self.readers.iter().map(|slot| slot.0.write().unwrap_or_else(PoisonError::into_inner)).collect()
    }

    /// Publishes `versions` to the slots `readers` holds.
    fn publish_to(readers: &mut SlotsWrite<'_>, versions: &Versions) {
        let frozen = versions.frozen();
        for slot in readers.iter_mut() {
            **slot = frozen.clone();
        }
    }

    /// Publishes `versions` to every reader slot.
    fn publish(&self, versions: &Versions) {
        Self::publish_to(&mut self.lock_readers(), versions);
    }

    /// Reads `key` as of block `at`: `None` when the view cannot answer
    /// exactly, `Some(None)` for an absent key, else the decoded value. The
    /// thread's reader slot is held through the record read, so a truncation
    /// (and an index change) waits.
    fn read_at<T>(&self, key: &Hash, at: u64, decode: impl FnOnce(&[u8]) -> T) -> Option<Option<T>> {
        let frozen = read_slot(self.readers.get(reader_slot())?);
        if !frozen.valid || at > frozen.head {
            return None;
        }
        let behind = (frozen.head - at) as usize;
        if behind > frozen.journals.len() {
            return None;
        }
        let walk = behind + usize::from(frozen.pending.is_some());
        let undone = if walk == 0 {
            None
        } else {
            let filter_key = journal_key(key);
            let (mut searches, mut skips) = (0u64, 0u64);
            let found = frozen.journals.iter().skip(frozen.journals.len() - behind).chain(frozen.pending.iter()).find_map(|journal| {
                if journal.filter.as_ref().is_some_and(|filter| !filter.may_contain(filter_key)) {
                    skips += 1;
                    return None;
                }
                searches += 1;
                journal.before(key)
            });
            record_journal_walk(searches, skips);
            found
        };
        let offset = match undone {
            Some(offset) => offset,
            // SAFETY: the index holds offsets of records written at or below
            // the view's head, and the tree tells the view (`before_truncate`)
            // before it cuts any of them.
            None => self.index.get(key, |location| unsafe { self.files.key(location) }),
        };
        // SAFETY: an offset from the index or a journal, as above. A record
        // that does not have the shape of one (a broken offset invariant) is
        // declined, not a panic on this RPC or EVM thread (audit 2026-10 D-8).
        match offset {
            None => Some(None),
            Some(location) => Some(Some(decode(unsafe { self.files.try_record(location) }?.1))),
        }
    }

    /// An account as of block `at` (see [`Self::read_at`]). A record that does
    /// not decode is declined.
    pub fn account(&self, address: &Address, at: u64) -> Option<Option<Account>> {
        match self.read_at(&gov5_account_key(&address.0 .0), at, decode_account)? {
            None => Some(None),
            Some(Some(account)) => Some(Some(account)),
            Some(None) => None,
        }
    }

    /// A hint that the account at `address` will be read soon: its key
    /// derived as [`Self::account`] derives it and the index's bucket line
    /// for it prefetched (`SharedOffsetIndex::prefetch`, only when the
    /// shard's read lock is free). The entry file's record is not: its offset
    /// is in that bucket, which is the miss being hinted. No reader slot is
    /// taken and no counter moves. Returns whether the hint was issued.
    pub fn prefetch_account(&self, address: &Address) -> bool {
        self.index.prefetch(&gov5_account_key(&address.0 .0))
    }

    /// A storage slot as of block `at`; `Some(None)` for a zero (absent) slot.
    pub fn storage(&self, address: &Address, slot: &B256, at: u64) -> Option<Option<U256>> {
        match self.read_at(&gov5_storage_key(&address.0 .0, &slot.0), at, U256::try_from_be_slice)? {
            None => Some(None),
            Some(Some(value)) => Some(Some(value)),
            Some(None) => None,
        }
    }

    /// Where a persisted block stands against the view.
    pub fn position(&self, number: u64, hash: B256) -> Position {
        let versions = self.versions.read().unwrap_or_else(PoisonError::into_inner);
        if !versions.valid {
            return Position::Invalid;
        }
        let head = versions.head;
        if number == head.0 + 1 {
            Position::Next
        } else if number > head.0 + 1 {
            Position::Gap
        } else if number == head.0 {
            if hash == head.1 || head.1 == B256::ZERO { Position::Held } else { Position::Mismatch }
        } else {
            match versions.journals.iter().find(|step| step.number == number) {
                Some(step) if step.hash != hash => Position::Mismatch,
                _ => Position::Held,
            }
        }
    }

    /// Raises the floor past the records `changes` names. Called under the
    /// forest's lock, before the lock that could let the tree cut them is
    /// released; the result goes to [`Self::advance`].
    pub fn raise_floor(&self, changes: &[(Hash, Option<u64>)]) -> Raised {
        self.raise_floor_to(changes.iter().filter_map(|(_, offset)| *offset).max())
    }

    /// [`Self::raise_floor`] from the highest record offset the block's
    /// changes name (`None` for a block that appended nothing), for a caller
    /// that lists the changes only after the forest's lock is let go
    /// (`QmdbForest::block_changes_parts`). The same rule: under the lock,
    /// before anything that could cut the records.
    pub fn raise_floor_to(&self, max_offset: Option<u64>) -> Raised {
        let end = max_offset.map(|offset| record_end(self.files.main(), offset));
        let past_view = matches!(end, Some(None));
        let floor = end.flatten().unwrap_or(0);
        self.floor.fetch_max(floor, Ordering::SeqCst);
        Raised { floor, cuts: self.cuts.load(Ordering::SeqCst), past_view }
    }

    /// Moves the view to its head's child `number`, whose `changes` (sorted by
    /// key: the appended record's offset, or `None` for a deletion) are
    /// flushed to the file and covered by [`Self::raise_floor`], which gave `raised`.
    pub fn advance(&self, number: u64, hash: B256, changes: &[(Hash, Option<u64>)], raised: Raised) {
        let _one = self.advancing.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let versions = self.versions.read().unwrap_or_else(PoisonError::into_inner);
            if !versions.valid {
                return;
            }
            let why = if raised.past_view {
                Some("entry file past 512 GiB")
            } else if number != versions.head.0 + 1 {
                Some("advanced to a block that is not the head's child")
            } else if self.cuts.load(Ordering::SeqCst) != raised.cuts {
                Some("the tree cut records between a block's floor and its advance")
            } else {
                None
            };
            if let Some(why) = why {
                drop(versions);
                self.invalidate(why);
                return;
            }
        }
        // SAFETY: the index holds locations of written records the tree has
        // not cut: a cut tells the view first and waits on `advancing`, held
        // here; a punch waits for `moved_unreachable`.
        let key_at = |location: u64| unsafe { self.files.key(location) };
        let journal: Vec<(Hash, Option<u64>)> =
            changes.par_iter().with_min_len(1024).map(|(key, _)| (*key, self.index.get(key, key_at))).collect();
        let journal = Arc::new(JournalData::new(journal, self.filter_journals.load(Ordering::Relaxed)));
        {
            let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
            versions.pending = Some(journal.clone());
            // Every slot holds the journal before the index changes.
            self.publish(&versions);
        }
        let applied = self.index.apply_sorted(changes, key_at);
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        versions.pending = None;
        if let Err(err) = applied {
            // Part of the block is in the index: the view cannot answer for
            // it, and reads go to the database from here on.
            warn!(target: "n42.qmdb", %err, number, "the QMDB read view's key index refused a block's changes");
            Self::invalidate_locked(&mut versions, "the key index refused a block's changes");
            self.publish(&versions);
            return;
        }
        let floor_before = versions.head_floor;
        versions.journals.push_back(Step { number, hash, journal, floor_before });
        versions.head = (number, hash);
        versions.head_floor = floor_before.max(raised.floor);
        while versions.journals.len() > JOURNAL_DEPTH
            && versions.journals.front().is_some_and(|step| versions.held_from.is_none_or(|held| step.number <= held))
        {
            versions.journals.pop_front();
        }
        self.publish(&versions);
    }

    /// [`Self::advance`] through a persistence batch's consecutive blocks in
    /// one pass (`N42_PERSIST_QMDB_BATCH_ADVANCE=1`): one hold of
    /// `advancing`, one pending journal, one index write. Each block's journal
    /// is what [`Self::advance`] files for it -- a key's value before the
    /// block: from the index at the key's first block in the batch, from the
    /// previous block's change after that -- and the index ends with each
    /// key's last change, so the steps, floors, head and index are those of
    /// the block-by-block advance. Readers see the batch at once instead of a
    /// block at a time; the pending journal holds every changed key's value
    /// before the batch, so a reader at the old head is answered throughout.
    /// A batch any of whose blocks the block-by-block advance would refuse
    /// (not the head's child, a cut since its floor, past the mapping) goes
    /// block by block, so the refusal is the same.
    pub fn advance_batch(&self, steps: &[BatchStep]) {
        if steps.len() < 2 {
            for (number, hash, changes, raised) in steps {
                self.advance(*number, *hash, changes, *raised);
            }
            return;
        }
        let one = self.advancing.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let versions = self.versions.read().unwrap_or_else(PoisonError::into_inner);
            if !versions.valid {
                return;
            }
            let (head, cuts) = (versions.head.0, self.cuts.load(Ordering::SeqCst));
            let clean = steps.iter().enumerate().all(|(i, (number, _, _, raised))| {
                !raised.past_view && *number == head + 1 + i as u64 && raised.cuts == cuts
            });
            if !clean {
                drop(versions);
                drop(one);
                for (number, hash, changes, raised) in steps {
                    self.advance(*number, *hash, changes, *raised);
                }
                return;
            }
        }
        // SAFETY: as in `advance`: the index holds locations of written
        // records the tree has not cut (a cut waits on `advancing`, held here).
        let key_at = |location: u64| unsafe { self.files.key(location) };
        // The blocks' changes are each sorted by key: merge them k ways, the
        // key space cut into shards (first key byte) merged in parallel. For
        // each key, in block order: its value before the block (from the
        // index at its first block, else the previous block's change) goes
        // to that block's journal at the change's position; the first value
        // goes to the pending journal, the last change to the index write.
        const SHARDS: usize = 256;
        let n = steps.len();
        let bounds: Vec<Vec<usize>> = steps
            .par_iter()
            .map(|(_, _, changes, _)| {
                (0..=SHARDS)
                    .map(|s| if s == SHARDS { changes.len() } else { changes.partition_point(|(key, _)| (key[0] as usize) < s) })
                    .collect()
            })
            .collect();
        let mut journals: Vec<Vec<(Hash, Option<u64>)>> =
            steps.iter().map(|(_, _, changes, _)| Vec::with_capacity(changes.len())).collect();
        struct Dst(*mut (Hash, Option<u64>));
        // SAFETY: each (block, position) is written by exactly one shard.
        unsafe impl Send for Dst {}
        unsafe impl Sync for Dst {}
        let dst: Vec<Dst> = journals.iter_mut().map(|journal| Dst(journal.as_mut_ptr())).collect();
        type Changes = Vec<(Hash, Option<u64>)>;
        let parts: Vec<(Changes, Changes)> = (0..SHARDS)
            .into_par_iter()
            .map(|shard| {
                let mut cursor: Vec<usize> = bounds.iter().map(|b| b[shard]).collect();
                let ends: Vec<usize> = bounds.iter().map(|b| b[shard + 1]).collect();
                let (mut pending, mut merged) = (Vec::new(), Vec::new());
                loop {
                    let mut least: Option<Hash> = None;
                    for block in 0..n {
                        if cursor[block] < ends[block] {
                            let key = &steps[block].2[cursor[block]].0;
                            if least.as_ref().is_none_or(|least| key < least) {
                                least = Some(*key);
                            }
                        }
                    }
                    let Some(key) = least else { break };
                    let mut previous: Option<Option<u64>> = None;
                    for block in 0..n {
                        let at = cursor[block];
                        if at < ends[block] && steps[block].2[at].0 == key {
                            let before = match previous {
                                Some(value) => value,
                                None => {
                                    let value = self.index.get(&key, key_at);
                                    pending.push((key, value));
                                    value
                                }
                            };
                            // SAFETY: `at` < the block's change count, the journal's capacity.
                            unsafe { dst[block].0.add(at).write((key, before)) };
                            previous = Some(steps[block].2[at].1);
                            cursor[block] = at + 1;
                        }
                    }
                    if let Some(last) = previous {
                        merged.push((key, last));
                    }
                }
                (pending, merged)
            })
            .collect();
        drop(dst);
        for (journal, (_, _, changes, _)) in journals.iter_mut().zip(steps) {
            // SAFETY: the merge wrote every position below the change count.
            unsafe { journal.set_len(changes.len()) };
        }
        let pending: Vec<(Hash, Option<u64>)> = parts.par_iter().flat_map_iter(|(pending, _)| pending.iter().copied()).collect();
        let merged: Vec<(Hash, Option<u64>)> = parts.par_iter().flat_map_iter(|(_, merged)| merged.iter().copied()).collect();
        drop(parts);
        let filter = self.filter_journals.load(Ordering::Relaxed);
        {
            let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
            versions.pending = Some(Arc::new(JournalData::new(pending, filter)));
            self.publish(&versions);
        }
        let applied = self.index.apply_sorted(&merged, key_at);
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        versions.pending = None;
        if let Err(err) = applied {
            let (first, last) = (steps[0].0, steps[steps.len() - 1].0);
            warn!(target: "n42.qmdb", %err, first, last, "the QMDB read view's key index refused a batch's changes");
            Self::invalidate_locked(&mut versions, "the key index refused a block's changes");
            self.publish(&versions);
            return;
        }
        for ((number, hash, _, raised), journal) in steps.iter().zip(journals) {
            let floor_before = versions.head_floor;
            let journal = Arc::new(JournalData::new(journal, filter));
            versions.journals.push_back(Step { number: *number, hash: *hash, journal, floor_before });
            versions.head = (*number, *hash);
            versions.head_floor = floor_before.max(raised.floor);
        }
        while versions.journals.len() > JOURNAL_DEPTH
            && versions.journals.front().is_some_and(|step| versions.held_from.is_none_or(|held| step.number <= held))
        {
            versions.journals.pop_front();
        }
        self.publish(&versions);
        drop(versions);
        drop(one);
    }

    /// A digest of the view's whole state, for comparing two views built
    /// along different paths (`bin/n42/examples/persist_equiv.rs`): validity,
    /// head, floors, whether a journal is pending, every step's number, hash,
    /// floor and journal entries, the index's size and its answer for each of
    /// `keys`. Two views with equal digests answer every read alike.
    pub fn state_fingerprint(&self, keys: &[Hash]) -> B256 {
        let _one = self.advancing.lock().unwrap_or_else(PoisonError::into_inner);
        let versions = self.versions.read().unwrap_or_else(PoisonError::into_inner);
        let mut bytes = Vec::with_capacity(64 + keys.len() * 9);
        let put_offset = |bytes: &mut Vec<u8>, offset: Option<u64>| match offset {
            Some(offset) => {
                bytes.push(1);
                bytes.extend_from_slice(&offset.to_le_bytes());
            }
            None => bytes.push(0),
        };
        bytes.push(u8::from(versions.valid));
        bytes.extend_from_slice(&versions.head.0.to_le_bytes());
        bytes.extend_from_slice(versions.head.1.as_slice());
        bytes.extend_from_slice(&versions.head_floor.to_le_bytes());
        bytes.push(u8::from(versions.pending.is_some()));
        bytes.extend_from_slice(&(versions.journals.len() as u64).to_le_bytes());
        for step in &versions.journals {
            bytes.extend_from_slice(&step.number.to_le_bytes());
            bytes.extend_from_slice(step.hash.as_slice());
            bytes.extend_from_slice(&step.floor_before.to_le_bytes());
            bytes.extend_from_slice(&(step.journal.entries.len() as u64).to_le_bytes());
            for (key, offset) in &step.journal.entries {
                bytes.extend_from_slice(key);
                put_offset(&mut bytes, *offset);
            }
        }
        bytes.extend_from_slice(&(self.index.len() as u64).to_le_bytes());
        // SAFETY: as in `read_at`: locations of records the tree has not cut
        // (a cut waits on `advancing`, held here).
        let key_at = |location: u64| unsafe { self.files.key(location) };
        for key in keys {
            put_offset(&mut bytes, self.index.get(key, key_at));
        }
        alloy_primitives::keccak256(&bytes)
    }

    /// A persistence batch starts: the database's readers stand at `number`
    /// (the view's head, which the previous batch's commit made the
    /// database's version) until this batch commits, and the view advances
    /// ahead of that commit. The steps above `number` are kept past
    /// [`JOURNAL_DEPTH`] until the next batch, so those readers are answered
    /// however many blocks the batch holds.
    ///
    /// Without it a batch of more than [`JOURNAL_DEPTH`] blocks -- the lag
    /// reaches ~100 late in a fleet leg -- popped the journals the database's
    /// version needed while its commit was still in flight, and every read in
    /// that window was declined: with `N42_HASHED_TABLES=off` an error
    /// ("the QMDB reader did not answer slot 0x546 of 0x0000F908...", the
    /// history contract's first read in a block's execution), and the block
    /// was rejected as invalid (loop279 IDX/IDXP100, block 1351).
    pub fn hold_journals_from(&self, number: u64) {
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        versions.held_from = Some(number);
    }

    /// Steps the view back to block `number` (the database unwound the state
    /// above it). Returns whether the view is valid at or below `number`
    /// afterwards; a view whose journals do not reach that far is invalidated.
    pub fn revert_to(&self, number: u64) -> bool {
        let _one = self.advancing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        if !versions.valid {
            return false;
        }
        let mut readers = self.lock_readers();
        let held = self.step_back(&mut versions, number);
        if !held {
            Self::invalidate_locked(&mut versions, "the database unwound below the view's journals");
        }
        Self::publish_to(&mut readers, &versions);
        held
    }

    /// Undoes the journals above `number`, newest first, one key at a time
    /// (the caller may hold the forest's lock: no work goes to the worker pool,
    /// whose threads could take that lock while this one waits). Every offset
    /// the index compares is the view's own, below its floor, so still in the
    /// file. Callers hold `advancing`, the versions lock and every reader slot.
    fn step_back(&self, versions: &mut Versions, number: u64) -> bool {
        if number >= versions.head.0 {
            return true;
        }
        let depth = (versions.head.0 - number) as usize;
        if depth > versions.journals.len() {
            return false;
        }
        // A journal filed before the last retarget may hold a moved key's old
        // location, which a punch may take once that journal is gone; undoing
        // it would put that location back into the index.
        if let Some(moved_at) = versions.last_retarget
            && number < moved_at
            && versions.journals.front().is_some_and(|step| step.number <= moved_at)
        {
            return false;
        }
        // SAFETY: the index and the journals hold locations of records written
        // at or below the head being stepped back from, not yet cut.
        let key_at = |location: u64| unsafe { self.files.key(location) };
        let from = versions.head.0;
        for _ in 0..depth {
            let step = versions.journals.pop_back().expect("depth checked against the journals");
            for (key, before) in step.journal.iter() {
                match before {
                    Some(offset) => {
                        // A refusal leaves the view part way back: the
                        // caller invalidates it.
                        if self.index.insert(*key, *offset, key_at).is_err() {
                            return false;
                        }
                    }
                    None => {
                        self.index.remove(key, key_at);
                    }
                }
            }
            versions.head_floor = step.floor_before;
        }
        let hash = versions.journals.back().map_or(B256::ZERO, |step| step.hash);
        versions.head = (number, hash);
        self.floor.store(versions.head_floor, Ordering::SeqCst);
        info!(target: "n42.qmdb", from, to = number, journals = versions.journals.len(), "the QMDB read view stepped back");
        true
    }

    /// A compaction moved `moves` (`CompactReport::moves`: each live key of
    /// a compacted twig, its location before and after): the index takes the
    /// new locations, and every read that loaded an old one from it is waited
    /// out (the publish to every reader slot). The journals keep the old
    /// locations; [`Self::moved_unreachable`] says when none is left, and only
    /// then may the old bytes be punched. A key the index does not hold at
    /// its old location (the view standing below the compaction's horizon,
    /// which the caller rules out) invalidates the view.
    pub fn retarget(&self, moves: &[(Hash, u64, u64)]) -> Retargeted {
        let _one = self.advancing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        let head = versions.head.0;
        if !versions.valid || moves.is_empty() {
            return Retargeted { head };
        }
        let why = if let Err(error) = self.files.map_relocated() {
            warn!(target: "n42.qmdb", %error, "the QMDB read view could not map entries.relocated");
            Some("entries.relocated could not be mapped")
        } else {
            // SAFETY: an old location is a record the index holds, not punched
            // before this call returns and the journals let go of it; a new one
            // is in a group synced before the tree pointed a slot at it, and the
            // relocated file is mapped above.
            let key_at = |location: u64| unsafe { self.files.key(location) };
            let mut why = None;
            for (key, old, new) in moves {
                if self.index.get(key, key_at) != Some(*old) {
                    why = Some("a compaction moved a key the view does not hold where the tree did");
                    break;
                }
                if self.index.insert(*key, *new, key_at).is_err() {
                    why = Some("the key index refused a compacted key's location");
                    break;
                }
            }
            why
        };
        versions.last_retarget = Some(head);
        if let Some(why) = why {
            Self::invalidate_locked(&mut versions, why);
        }
        self.publish(&versions);
        Retargeted { head }
    }

    /// Whether nothing in the view can name a location the
    /// [`Self::retarget`] that returned `moved` replaced: every journal kept
    /// was filed after it (a journal's prior locations come from the index),
    /// and the retarget's publish waited out the reads that had loaded one.
    /// An invalidated view names nothing.
    pub fn moved_unreachable(&self, moved: Retargeted) -> bool {
        let versions = self.versions.read().unwrap_or_else(PoisonError::into_inner);
        !versions.valid || versions.journals.front().is_none_or(|step| step.number > moved.head)
    }

    /// Stops the view answering, for good.
    pub fn invalidate(&self, why: &str) {
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        Self::invalidate_locked(&mut versions, why);
        self.publish(&versions);
    }

    fn invalidate_locked(versions: &mut Versions, why: &str) {
        if versions.valid {
            versions.valid = false;
            warn!(target: "n42.qmdb", why, head = versions.head.0, "the QMDB read view is invalidated; state reads go to the database");
        }
    }
}

impl TruncationGuard for QmdbReadView {
    /// The tree is about to cut the entry file to `new_len`. Records the view
    /// reads at its head are among them only when the tree reverts below the
    /// head: the view steps back to the newest block whose records all lie
    /// below `new_len`, before they go. A block whose floor was raised and has
    /// not advanced is caught by the cut count ([`Raised`]).
    fn before_truncate(&self, new_len: u64) {
        if new_len >= self.floor.load(Ordering::SeqCst) {
            return;
        }
        let _one = self.advancing.lock().unwrap_or_else(PoisonError::into_inner);
        self.cuts.fetch_add(1, Ordering::SeqCst);
        let mut versions = self.versions.write().unwrap_or_else(PoisonError::into_inner);
        if !versions.valid || versions.head_floor <= new_len {
            return;
        }
        let mut readers = self.lock_readers();
        let target = versions.journals.iter().rev().find(|step| step.floor_before <= new_len).map(|step| step.number - 1);
        match target {
            Some(number) if self.step_back(&mut versions, number) => {}
            _ => Self::invalidate_locked(&mut versions, "the tree cuts entry-file records older than the view's journals"),
        }
        Self::publish_to(&mut readers, &versions);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n42_twig_core::qmdb_compat::encode_gov5_account_value;

    #[test]
    fn accounts_decode_as_gov5_encodes_them() {
        let code = B256::repeat_byte(7);
        for (nonce, balance, code_hash, expected_code) in [
            (0u64, U256::ZERO, B256::ZERO, None),
            (1, U256::from(1), alloy_primitives::KECCAK256_EMPTY, None),
            (300, U256::from(10u64).pow(U256::from(24)), code, Some(code)),
            (u64::MAX, U256::MAX, code, Some(code)),
        ] {
            let value = encode_gov5_account_value(nonce, &balance.to_be_bytes::<32>(), &code_hash.0);
            assert_eq!(decode_account(&value), Some(Account { nonce, balance, bytecode_hash: expected_code }));
        }
        assert_eq!(decode_account(&[]), None);
        assert_eq!(decode_account(&[2, 5, 1]), None, "a truncated balance");
    }

    /// A block whose records lie past the view's 512 GiB mapping invalidates
    /// the view (reads fall back) instead of reading past the mapping.
    #[test]
    fn a_block_past_the_mapping_invalidates_the_view() {
        use n42_twig_core::entry_view::VIEW_MAP_BYTES;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-past-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let key = [3u8; 32];
        {
            let mut file = std::fs::File::create(&path).expect("the entry file");
            file.write_all(&key).expect("write");
            file.write_all(&1u32.to_le_bytes()).expect("write");
            file.write_all(&[9]).expect("write");
        }
        let view = QmdbReadView::build(&path, (1, B256::ZERO), vec![(key, 0)]).expect("the view");
        assert!(view.is_valid());
        let changes = vec![([4u8; 32], Some(VIEW_MAP_BYTES))];
        let raised = view.raise_floor(&changes);
        view.advance(2, B256::repeat_byte(2), &changes, raised);
        assert!(!view.is_valid());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A compaction under a live view (`docs/QMDB_COMPACTION_DESIGN.md`,
    /// stage 1 fix): the view keeps locations, takes the moved keys' new ones
    /// from `retarget`, and answers the same values at its head and through
    /// its journals; the old bytes are reachable until every journal filed
    /// before the move is gone, and a step back across the move invalidates
    /// the view instead of putting an old location back.
    #[test]
    fn a_compaction_retargets_the_view_and_the_journals_let_go() {
        use n42_twig_core::qmdb_compat::{QmdbCompatTree, QmdbOperation, GOV5_EMPTY_CODE_HASH};
        let dir = std::env::temp_dir().join(format!("n42-view-retarget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let address = |i: u64| Address::from_word(B256::from(U256::from(i + 1)));
        let value = |nonce: u64| encode_gov5_account_value(nonce, &U256::from(nonce + 1).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
        let ops = |range: std::ops::Range<u64>, nonce: u64| {
            let mut ops: Vec<QmdbOperation> = range
                .map(|i| QmdbOperation { key: gov5_account_key(&address(i).0 .0), value: Some(value(nonce)) })
                .collect();
            ops.sort_unstable_by_key(|op| op.key);
            ops
        };
        // Applies a block and lists its changes as `on_persisted` does.
        let block = |tree: &mut QmdbCompatTree, ops: Vec<QmdbOperation>| {
            let first = tree.next_slot();
            let keys: Vec<Hash> = ops.iter().map(|op| op.key).collect();
            tree.apply_sorted_ops(ops).expect("apply");
            tree.flush_entries_for_sync().expect("flush");
            keys.into_iter().enumerate().map(|(i, key)| (key, Some(tree.entry_offset(first + i as u64).expect("appended")))).collect::<Vec<_>>()
        };
        let mut tree = QmdbCompatTree::new();
        tree.set_entry_file(&path).expect("the entry file");
        // Twig 0 is accounts 0..2048 at nonce 0; 1,400 of them are rewritten.
        block(&mut tree, ops(0..2_048, 0));
        block(&mut tree, ops(0..1_400, 1));
        let view = QmdbReadView::build(&path, (1, B256::ZERO), tree.live_entry_offsets().expect("file mode")).expect("the view");
        // Block 2 changes accounts 1,400..1,410, still in twig 0: its journal
        // names their twig-0 locations.
        let changes = block(&mut tree, ops(1_400..1_410, 2));
        let raised = view.raise_floor(&changes);
        view.advance(2, B256::with_last_byte(2), &changes, raised);

        let report = tree.compact_twigs(u64::MAX, 0.5, 4).expect("compact");
        assert_eq!(report.twigs, 1);
        assert_eq!(report.moves.len(), 2_048 - 1_410);
        let moved = view.retarget(&report.moves);
        assert!(view.is_valid());
        assert!(!view.moved_unreachable(moved), "block 2's journal names twig 0");
        let expect = |i: u64, at: u64| {
            let nonce = match i {
                0..1_400 => 1,
                1_400..1_410 if at >= 2 => 2,
                _ => 0,
            };
            assert_eq!(view.account(&address(i), at).map(|a| a.map(|a| a.nonce)), Some(Some(nonce)), "account {i} at {at}");
        };
        for i in (0..2_048).step_by(7).chain(1_400..1_410) {
            expect(i, 2);
            expect(i, 1);
        }
        // The relocated keys read through entries.relocated.
        let key = gov5_account_key(&address(2_000).0 .0);
        // SAFETY: a location the view's own index holds.
        let location = view.index.get(&key, |l| unsafe { view.files.key(l) }).expect("held");
        assert_ne!(location & RELOCATED_LOCATION, 0);

        // JOURNAL_DEPTH more blocks push block 2's journal out.
        for n in 3..=(JOURNAL_DEPTH as u64 + 2) {
            let changes = block(&mut tree, ops(3_000 + n..3_001 + n, n));
            let raised = view.raise_floor(&changes);
            view.advance(n, B256::with_last_byte(n as u8), &changes, raised);
            assert_eq!(view.moved_unreachable(moved), n == JOURNAL_DEPTH as u64 + 2, "at block {n}");
        }
        for i in (0..2_048).step_by(5) {
            expect(i, JOURNAL_DEPTH as u64 + 2);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A step back through a journal filed before a retarget invalidates the
    /// view: undoing it would put a moved key's old location back.
    #[test]
    fn a_step_back_across_a_retarget_invalidates_the_view() {
        use n42_twig_core::qmdb_compat::{QmdbCompatTree, QmdbOperation, GOV5_EMPTY_CODE_HASH};
        let dir = std::env::temp_dir().join(format!("n42-view-retarget-back-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let op = |i: u64, nonce: u64| QmdbOperation {
            key: gov5_account_key(&Address::from_word(B256::from(U256::from(i + 1))).0 .0),
            value: Some(encode_gov5_account_value(nonce, &[0; 32], &GOV5_EMPTY_CODE_HASH)),
        };
        let sorted = |mut ops: Vec<QmdbOperation>| {
            ops.sort_unstable_by_key(|op| op.key);
            ops
        };
        let mut tree = QmdbCompatTree::new();
        tree.set_entry_file(&path).expect("the entry file");
        tree.apply_sorted_ops(sorted((0..2_048).map(|i| op(i, 0)).collect())).expect("apply");
        tree.apply_sorted_ops(sorted((0..1_500).map(|i| op(i, 1)).collect())).expect("apply");
        tree.flush_entries_for_sync().expect("flush");
        let view = QmdbReadView::build(&path, (1, B256::ZERO), tree.live_entry_offsets().expect("file mode")).expect("the view");
        let first = tree.next_slot();
        tree.apply_sorted_ops(vec![op(1_600, 2)]).expect("apply");
        tree.flush_entries_for_sync().expect("flush");
        let changes = vec![(op(1_600, 2).key, Some(tree.entry_offset(first).expect("appended")))];
        let raised = view.raise_floor(&changes);
        view.advance(2, B256::with_last_byte(2), &changes, raised);
        let report = tree.compact_twigs(u64::MAX, 0.5, 4).expect("compact");
        view.retarget(&report.moves);
        assert!(view.is_valid());
        assert!(!view.revert_to(1));
        assert!(!view.is_valid());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_overflowing_account_nonce_is_declined() {
        for last in [2, 0x7f, 0x80, 0xff] {
            let mut value = vec![1];
            value.extend_from_slice(&[0x80; 9]);
            value.push(last);
            assert_eq!(decode_account(&value), None, "overflow must not become a different nonce");
        }
    }

    /// Concurrent reads of the view (plan v6, the read view's contention):
    /// 160k distinct keys of a 2M-key view read at 1, 4 and 16 threads, at the
    /// head (no journal walked) and 16 blocks behind it (16 journals walked),
    /// each on a fresh mapping (`cold`: every page faulted in by the reads) and
    /// again on the same mapping (`warm`), beside the same reads with no
    /// versions lock (`raw`: index and record only). Pinned:
    /// `taskset -c 0-31 cargo test -p n42-qmdb-reth --release --lib bench_concurrent_reads -- --ignored --nocapture`.
    /// A read whose reader slot a publish holds waits, is counted as a slot
    /// wait (`ViewLockWaits`), and answers what an unheld read answers.
    #[test]
    fn a_read_behind_a_publish_is_counted_and_answers_the_same() {
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-waits-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let address = Address::with_last_byte(0x24);
        let key = gov5_account_key(&address.0 .0);
        let value = encode_gov5_account_value(5, &U256::from(9u64).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
        {
            let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            file.flush().expect("flush");
        }
        let view = QmdbReadView::build(&path, (1, B256::ZERO), vec![(key, 0)]).expect("the view");
        let unheld = view.account(&address, 1);
        assert_eq!(unheld.map(|a| a.map(|a| a.nonce)), Some(Some(5)));
        let ready = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let held = view.lock_readers();
            let reader = scope.spawn(|| {
                ready.wait();
                let before = ViewLockWaits::now();
                let found = view.account(&address, 1);
                (found, ViewLockWaits::now().since(before))
            });
            ready.wait();
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(held);
            let (found, waits) = reader.join().expect("the reader");
            assert_eq!(found, unheld);
            assert_eq!(waits.slot_waits, 1);
            assert!(waits.slot_wait_ns > 0, "waited {} ns", waits.slot_wait_ns);
            assert_eq!(waits.index_waits, 0);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A persistence batch longer than the journals: the database's readers
    /// stay at the batch's start until it commits, and are answered.
    #[test]
    fn a_batch_longer_than_the_journals_keeps_the_readers_at_its_start() {
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-held-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
        let mut offset = 0u64;
        let address = Address::with_last_byte(0x42);
        let mut put = |file: &mut std::io::BufWriter<std::fs::File>, nonce: u64| {
            let key = gov5_account_key(&address.0 .0);
            let value = encode_gov5_account_value(nonce, &U256::from(nonce).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            let at = offset;
            offset += 36 + value.len() as u64;
            (key, at)
        };
        let live = vec![put(&mut file, 1)];
        let batch = JOURNAL_DEPTH as u64 + 20;
        let blocks: Vec<Vec<(Hash, Option<u64>)>> =
            (0..batch).map(|b| vec![put(&mut file, b + 2)]).map(|v| vec![(v[0].0, Some(v[0].1))]).collect();
        file.flush().expect("flush");
        drop(file);
        let nonce_at = |view: &QmdbReadView, at: u64| view.account(&address, at).map(|a| a.map(|a| a.nonce));
        for held in [false, true] {
            let view = QmdbReadView::build(&path, (1, B256::ZERO), live.clone()).expect("the view");
            if held {
                view.hold_journals_from(1);
            }
            for (b, changes) in blocks.iter().enumerate() {
                let raised = view.raise_floor(changes);
                view.advance(b as u64 + 2, B256::with_last_byte(b as u8 + 2), changes, raised);
            }
            assert_eq!(nonce_at(&view, batch + 1), Some(Some(batch + 1)), "the head answers");
            if held {
                assert_eq!(nonce_at(&view, 1), Some(Some(1)), "the batch's start answers until the next batch");
                // The next batch: the previous one committed, the journals trim.
                view.hold_journals_from(batch + 1);
                let changes = vec![{
                    let mut file = std::fs::OpenOptions::new().append(true).open(&path).expect("the entry file");
                    let key = gov5_account_key(&address.0 .0);
                    let value = encode_gov5_account_value(batch + 2, &U256::from(batch + 2).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
                    file.write_all(&key).expect("write");
                    file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
                    file.write_all(&value).expect("write");
                    (key, Some(offset))
                }];
                let raised = view.raise_floor(&changes);
                view.advance(batch + 2, B256::with_last_byte(0xEE), &changes, raised);
                assert_eq!(nonce_at(&view, 1), None, "trimmed to the depth once the batch is behind");
                assert_eq!(nonce_at(&view, batch + 1), Some(Some(batch + 1)));
            } else {
                assert_eq!(nonce_at(&view, 1), None, "without the hold the start is past the journals");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unwind's window between the database's commit and the view's step
    /// back (`on_state_unwound` runs after the commit and the wait for the
    /// readers that stood at the old head): a reader opened in it stands at
    /// the unwound block U while the view still stands at the old head H.
    /// The view answers it at U from the journals of U+1..=H, which nothing
    /// trims in the window (only `advance`, on the persistence thread that is
    /// committing, does). The old head still answers its own readers, and
    /// after the step back U answers the same and H is declined.
    #[test]
    fn a_reader_at_the_unwound_block_is_answered_before_the_view_steps_back() {
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-unwind-window-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
        let mut offset = 0u64;
        let changed = Address::with_last_byte(0x42);
        let created = Address::with_last_byte(0x43);
        let mut put = |file: &mut std::io::BufWriter<std::fs::File>, address: &Address, nonce: u64| {
            let key = gov5_account_key(&address.0 .0);
            let value = encode_gov5_account_value(nonce, &U256::from(nonce).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            let at = offset;
            offset += 36 + value.len() as u64;
            (key, Some(at))
        };
        // Block 1: `changed` at nonce 1. Blocks 2..=6 set it to the block's
        // number; block 5 also creates `created`.
        let live = vec![{
            let (key, at) = put(&mut file, &changed, 1);
            (key, at.expect("written"))
        }];
        let blocks: Vec<Vec<(Hash, Option<u64>)>> = (2..=6u64)
            .map(|b| {
                let mut changes = vec![put(&mut file, &changed, b)];
                if b == 5 {
                    changes.push(put(&mut file, &created, 50));
                }
                changes.sort_unstable_by_key(|(key, _)| *key);
                changes
            })
            .collect();
        file.flush().expect("flush");
        drop(file);
        let nonce_at = |view: &QmdbReadView, address: &Address, at: u64| view.account(address, at).map(|a| a.map(|a| a.nonce));

        let view = QmdbReadView::build(&path, (1, B256::ZERO), live).expect("the view");
        // Persisted in one batch, as `on_persisted` does it.
        view.hold_journals_from(1);
        for (i, changes) in blocks.iter().enumerate() {
            let number = i as u64 + 2;
            let raised = view.raise_floor(changes);
            view.advance(number, B256::with_last_byte(number as u8), changes, raised);
        }
        let (old_head, unwound) = (6u64, 3u64);
        assert_eq!(view.head().0, old_head);

        // The window: the database stands at block 3, the view at block 6.
        assert_eq!(nonce_at(&view, &changed, unwound), Some(Some(3)), "the reader at U gets U's value");
        assert_eq!(nonce_at(&view, &created, unwound), Some(None), "an account created above U is absent at U");
        assert_eq!(nonce_at(&view, &changed, old_head), Some(Some(6)), "the old head's readers are answered");

        // The step back after the commit changes no answer at U.
        assert!(view.revert_to(unwound));
        assert_eq!(nonce_at(&view, &changed, unwound), Some(Some(3)));
        assert_eq!(nonce_at(&view, &created, unwound), Some(None));
        assert_eq!(nonce_at(&view, &changed, old_head), None, "above the new head the view declines");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `N42_VIEW_JOURNAL_FILTER`: a view whose journals carry filters gives
    /// every read the answer a view without them gives, at the head and at
    /// every depth its journals reach, for keys the blocks changed (some
    /// several times), keys they never changed and keys that do not exist;
    /// and the filters skip journals.
    /// `prefetch_account` is a hint: for a key the view holds and one it does
    /// not, at the head and behind it, every read answers as before and no
    /// counter of the calling thread moves (journal walks, slot and index
    /// waits).
    #[test]
    fn the_account_hint_changes_no_read_and_no_counter() {
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-hint-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
        let mut offset = 0u64;
        let address = |i: u64| Address::from_slice(&alloy_primitives::keccak256(i.to_be_bytes())[12..]);
        let mut put = |file: &mut std::io::BufWriter<std::fs::File>, i: u64, nonce: u64| {
            let key = gov5_account_key(&address(i).0 .0);
            let value = encode_gov5_account_value(nonce, &U256::from(nonce).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            let at = offset;
            offset += 36 + value.len() as u64;
            (key, at)
        };
        let keys = 1_000u64;
        let live: Vec<(Hash, u64)> = (0..keys).map(|i| put(&mut file, i, 1)).collect();
        let mut changes: Vec<(Hash, Option<u64>)> = (0..keys)
            .step_by(3)
            .map(|i| {
                let (key, at) = put(&mut file, i, 2);
                (key, Some(at))
            })
            .collect();
        changes.sort_unstable_by_key(|(key, _)| *key);
        file.flush().expect("flush");
        drop(file);
        let view = QmdbReadView::build(&path, (1, B256::ZERO), live).expect("the view");
        let raised = view.raise_floor(&changes);
        view.advance(2, B256::with_last_byte(2), &changes, raised);
        // Present keys and absent ones (`keys..keys + 200`), at the head (2)
        // and one block behind it (1).
        let reads = |view: &QmdbReadView| -> Vec<_> {
            (0..keys + 200).flat_map(|i| [view.account(&address(i), 2), view.account(&address(i), 1)]).collect()
        };
        let before = reads(&view);
        assert!(before.iter().all(Option::is_some), "the view answers");
        assert!(before.iter().any(|a| matches!(a, Some(None))), "absent keys are read too");
        let counters = || (JOURNAL_LOCAL.with(std::cell::Cell::get), ViewLockWaits::now());
        let (journal, waits) = counters();
        let mut issued = 0;
        for i in 0..keys + 200 {
            issued += usize::from(view.prefetch_account(&address(i)));
        }
        let (journal_after, waits_after) = counters();
        assert_eq!(issued as u64, keys + 200, "an uncontended index takes every hint");
        assert_eq!(journal, journal_after, "no journal walk counted");
        assert_eq!(
            (waits.slot_waits, waits.index_waits),
            (waits_after.slot_waits, waits_after.index_waits),
            "no lock wait counted"
        );
        assert_eq!(before, reads(&view), "every read answers as before");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_filters_change_no_answer() {
        let _counters = JOURNAL_COUNTERS.lock().unwrap_or_else(PoisonError::into_inner);
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-filters-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
        let mut offset = 0u64;
        let address = |i: u64| Address::from_slice(&alloy_primitives::keccak256(i.to_be_bytes())[12..]);
        let mut put = |file: &mut std::io::BufWriter<std::fs::File>, i: u64, nonce: u64| {
            let key = gov5_account_key(&address(i).0 .0);
            let value = encode_gov5_account_value(nonce, &U256::from(nonce).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            let at = offset;
            offset += 36 + value.len() as u64;
            (key, at)
        };
        let keys = 4_000u64;
        let live: Vec<(Hash, u64)> = (0..keys).map(|i| put(&mut file, i, 1)).collect();
        // Six blocks, each re-writing a tenth of the keys (overlapping) and
        // creating a few new ones.
        let blocks: Vec<Vec<(Hash, Option<u64>)>> = (0..6u64)
            .map(|b| {
                let mut changes: Vec<(Hash, Option<u64>)> = (0..keys)
                    .filter(|i| (i * 7 + b * 3) % 10 == 0)
                    .chain((0..20).map(|n| keys + b * 20 + n))
                    .map(|i| {
                        let (key, at) = put(&mut file, i, b + 2);
                        (key, Some(at))
                    })
                    .collect();
                changes.sort_unstable_by_key(|(key, _)| *key);
                changes
            })
            .collect();
        file.flush().expect("flush");
        drop(file);
        let views: Vec<Arc<QmdbReadView>> = [false, true]
            .into_iter()
            .map(|filtered| {
                let view = QmdbReadView::build(&path, (1, B256::ZERO), live.clone()).expect("the view");
                view.set_journal_filter(filtered);
                for (b, changes) in blocks.iter().enumerate() {
                    let raised = view.raise_floor(changes);
                    view.advance(b as u64 + 2, B256::with_last_byte(b as u8 + 2), changes, raised);
                }
                view
            })
            .collect();
        for at in 1..=7u64 {
            for i in 0..keys + 200 {
                let (plain, filtered) = (views[0].account(&address(i), at), views[1].account(&address(i), at));
                assert_eq!(plain, filtered, "key {i} at {at}");
                assert!(plain.is_some(), "the view answers at {at}");
            }
        }
        // The filtered view alone, on a thread of its own: its counts fold in
        // whole every 4,096 reads.
        let _ = take_journal_counters();
        let filtered = Arc::clone(&views[1]);
        std::thread::spawn(move || {
            for i in 0..8192u64 {
                let _ = filtered.account(&address(i % keys), 1);
            }
        })
        .join()
        .expect("the reads");
        let (reads, searches, skips) = take_journal_counters();
        assert!(reads >= 8192, "every read had journals to walk ({reads})");
        assert!(skips > searches, "the filters skipped most journals ({skips} skipped, {searches} searched)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Held by the tests whose reads walk journals while one asserts on the
    /// process-wide journal counters (`journal_filters_change_no_answer`).
    static JOURNAL_COUNTERS: Mutex<()> = Mutex::new(());

    /// The view's whole state, for comparing two views: validity, head, floors
    /// and every step's journal entries, and the index's answer for `keys`.
    fn view_state(view: &QmdbReadView, keys: &[Hash]) -> String {
        let versions = view.versions.read().unwrap_or_else(PoisonError::into_inner);
        let key_at = |location: u64| unsafe { view.files.key(location) };
        let steps: Vec<_> = versions
            .journals
            .iter()
            .map(|step| (step.number, step.hash, step.floor_before, step.journal.entries.clone()))
            .collect();
        let index: Vec<_> = keys.iter().map(|key| view.index.get(key, key_at)).collect();
        format!(
            "{:?}",
            (versions.valid, versions.head, versions.head_floor, versions.pending.is_some(), steps, index, view.index.len())
        )
    }

    /// `N42_PERSIST_QMDB_BATCH_ADVANCE` (lever L2): batches advanced with
    /// `advance_batch` leave the view exactly as the block-by-block advance
    /// does -- head, floors, every step's journal, the index -- and answer
    /// every key at every height the same. Keys recur across the blocks of a
    /// batch (the senders of a transfer flood do), some are deleted and
    /// re-created inside one batch, batches come in several lengths, one is
    /// longer than the journal depth under a hold, and a filtered view too.
    #[test]
    fn a_batch_advance_is_the_block_by_block_advance() {
        // Its reads walk journals: keep them out of the counters another test asserts on.
        let _counters = JOURNAL_COUNTERS.lock().unwrap_or_else(PoisonError::into_inner);
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-batch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
        let mut offset = 0u64;
        let address = |i: u64| Address::from_slice(&alloy_primitives::keccak256(i.to_be_bytes())[12..]);
        let mut put = |file: &mut std::io::BufWriter<std::fs::File>, i: u64, nonce: u64| {
            let key = gov5_account_key(&address(i).0 .0);
            let value = encode_gov5_account_value(nonce, &U256::from(nonce).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            let at = offset;
            offset += 36 + value.len() as u64;
            (key, at)
        };
        let keys = 3_000u64;
        let live: Vec<(Hash, u64)> = (0..keys).map(|i| put(&mut file, i, 1)).collect();
        let blocks_n = JOURNAL_DEPTH as u64 + 30;
        let blocks: Vec<Vec<(Hash, Option<u64>)>> = (0..blocks_n)
            .map(|b| {
                let mut changes: Vec<(Hash, Option<u64>)> = (0..keys)
                    .filter(|i| i % 50 == 0 || (i * 7 + b * 3) % 10 == 0)
                    .chain((0..20).map(|n| keys + (b % 9) * 20 + n))
                    .map(|i| {
                        if (i + b) % 13 == 0 {
                            (gov5_account_key(&address(i).0 .0), None)
                        } else {
                            let (key, at) = put(&mut file, i, b + 2);
                            (key, Some(at))
                        }
                    })
                    .collect();
                changes.sort_unstable_by_key(|(key, _)| *key);
                changes
            })
            .collect();
        file.flush().expect("flush");
        drop(file);
        let all_keys: Vec<Hash> = (0..keys + 200).map(|i| gov5_account_key(&address(i).0 .0)).collect();
        let hash = |b: usize| B256::with_last_byte((b % 250) as u8 + 2);
        // Batch lengths: 1, 2, 3, 7, then one longer than the journals.
        let cuts = [0usize, 1, 3, 6, 13, blocks.len()];
        for filtered in [false, true] {
            let serial = QmdbReadView::build(&path, (1, B256::ZERO), live.clone()).expect("the view");
            let batched = QmdbReadView::build(&path, (1, B256::ZERO), live.clone()).expect("the view");
            for view in [&serial, &batched] {
                view.set_journal_filter(filtered);
            }
            for pair in cuts.windows(2) {
                let (from, to) = (pair[0], pair[1]);
                for view in [&serial, &batched] {
                    view.hold_journals_from(from as u64 + 1);
                }
                let mut steps = Vec::new();
                for (b, changes) in blocks.iter().enumerate().take(to).skip(from) {
                    let raised = serial.raise_floor(changes);
                    serial.advance(b as u64 + 2, hash(b), changes, raised);
                    steps.push((b as u64 + 2, hash(b), changes.clone(), batched.raise_floor(changes)));
                }
                batched.advance_batch(&steps);
                assert_eq!(view_state(&serial, &all_keys), view_state(&batched, &all_keys), "blocks {from}..{to}");
                let head = to as u64 + 1;
                for at in (from as u64 + 1)..=head {
                    for (i, address) in (0..keys + 200).map(|i| (i, address(i))) {
                        assert_eq!(serial.account(&address, at), batched.account(&address, at), "key {i} at {at}");
                    }
                }
            }
            assert!(serial.is_valid() && batched.is_valid());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A batch the block-by-block advance would refuse part way (a block that
    /// is not the head's child) is refused the same way.
    #[test]
    fn a_refused_batch_is_refused_as_block_by_block() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("n42-view-batch-refused-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let keys: Vec<Hash> = (0..4u8).map(|i| [i + 1; 32]).collect();
        {
            let mut file = std::fs::File::create(&path).expect("the entry file");
            for key in &keys {
                file.write_all(key).expect("write");
                file.write_all(&1u32.to_le_bytes()).expect("write");
                file.write_all(&[9]).expect("write");
            }
        }
        let live = vec![(keys[0], 0)];
        let serial = QmdbReadView::build(&path, (1, B256::ZERO), live.clone()).expect("the view");
        let batched = QmdbReadView::build(&path, (1, B256::ZERO), live).expect("the view");
        let block = |k: usize| vec![(keys[k], Some(37 * k as u64))];
        // Blocks 2, 3 and then 5: the third is not the head's child.
        let numbers = [2u64, 3, 5];
        let mut steps = Vec::new();
        for (k, number) in numbers.iter().enumerate() {
            let changes = block(k + 1);
            let raised = serial.raise_floor(&changes);
            serial.advance(*number, B256::with_last_byte(*number as u8), &changes, raised);
            steps.push((*number, B256::with_last_byte(*number as u8), changes.clone(), batched.raise_floor(&changes)));
        }
        batched.advance_batch(&steps);
        assert!(!serial.is_valid() && !batched.is_valid());
        assert_eq!(view_state(&serial, &keys), view_state(&batched, &keys));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "timing"]
    fn bench_concurrent_reads() {
        use alloy_primitives::keccak256;
        use n42_twig_core::qmdb_compat::GOV5_EMPTY_CODE_HASH;
        use std::io::Write as _;
        // `N42_BENCH_VIEW_KEYS` / `_READS` / `_THREADS` scale it (the stage 1
        // cost was measured at 50M keys, an offsets array past the last-level
        // cache); `N42_BENCH_VIEW_RELOCATED=1` puts every other key's record
        // in `entries.relocated` (a compacted twig's live record, read by a
        // relocated location).
        let env = |name: &str, default: u64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
        let keys = env("N42_BENCH_VIEW_KEYS", 2_000_000);
        let reads = env("N42_BENCH_VIEW_READS", 160_000) as usize;
        let relocate = env("N42_BENCH_VIEW_RELOCATED", 0) == 1;
        let thread_counts: Vec<usize> = std::env::var("N42_BENCH_VIEW_THREADS")
            .ok()
            .map(|v| v.split(',').filter_map(|t| t.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![1, 4, 16]);
        let behind = 16u64;
        let per_block = 10_000u64;
        let address_of = |i: u64| Address::from_slice(&keccak256(i.to_be_bytes())[12..]);
        let dir = std::env::temp_dir().join(format!("n42-bench-view-reads-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let path = dir.join("entries.log");
        let mut file = std::io::BufWriter::new(std::fs::File::create(&path).expect("the entry file"));
        let mut moved = std::io::BufWriter::new(std::fs::File::create(dir.join("entries.relocated")).expect("the relocated file"));
        let (mut offset, mut moved_at) = (0u64, 0u64);
        let mut put = |file: &mut std::io::BufWriter<std::fs::File>, address: &Address, nonce: u64| {
            let key = gov5_account_key(&address.0 .0);
            let value = encode_gov5_account_value(nonce, &U256::from(nonce + 1).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
            file.write_all(&key).expect("write");
            file.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
            file.write_all(&value).expect("write");
            let at = offset;
            offset += 36 + value.len() as u64;
            (key, at)
        };
        let mut live: Vec<(Hash, u64)> = (0..keys).map(|i| put(&mut file, &address_of(i), 0)).collect();
        file.flush().expect("flush");
        if relocate {
            // A live relocated record: [tag][slot u64][key][len][value]; its
            // location is its key's offset with bit 39 set.
            for (i, (key, location)) in live.iter_mut().enumerate().filter(|(i, _)| i % 2 == 0) {
                let value = encode_gov5_account_value(0, &U256::from(1).to_be_bytes::<32>(), &GOV5_EMPTY_CODE_HASH);
                moved.write_all(&[1]).expect("write");
                moved.write_all(&(i as u64).to_le_bytes()).expect("write");
                moved.write_all(key).expect("write");
                moved.write_all(&(value.len() as u32).to_le_bytes()).expect("write");
                moved.write_all(&value).expect("write");
                *location = (moved_at + 9) | RELOCATED_LOCATION;
                moved_at += 9 + 36 + value.len() as u64;
            }
        }
        moved.flush().expect("flush");
        drop(moved);
        // Blocks 2..=17 each rewrite `per_block` keys, so a reader at block 1 walks 16 journals.
        let mut blocks = Vec::new();
        for b in 0..behind {
            let mut changes: Vec<(Hash, Option<u64>)> = (0..per_block)
                .map(|j| put(&mut file, &address_of((b * 7_919 + j * 199) % keys), b + 1))
                .map(|(key, at)| (key, Some(at)))
                .collect();
            changes.sort_unstable_by_key(|(key, _)| *key);
            changes.dedup_by_key(|(key, _)| *key);
            blocks.push(changes);
        }
        file.flush().expect("flush");
        drop(file);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut picks: Vec<u64> = Vec::with_capacity(reads * 2);
        let mut seen = std::collections::HashSet::new();
        while picks.len() < reads * 2 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if seen.insert(seed % keys) {
                picks.push(seed % keys);
            }
        }
        let addresses: Vec<Address> = picks.iter().map(|i| address_of(*i)).collect();
        let (first, second) = addresses.split_at(reads);
        let build = || {
            let view = QmdbReadView::build(&path, (1, B256::ZERO), live.clone()).expect("the view");
            for (b, changes) in blocks.iter().enumerate() {
                let raised = view.raise_floor(changes);
                view.advance(b as u64 + 2, B256::with_last_byte(b as u8 + 2), changes, raised);
            }
            view
        };
        let time = |threads: usize, f: &(dyn Fn(&Address) -> bool + Sync), addresses: &[Address]| {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("a pool");
            let start = std::time::Instant::now();
            let found = pool.install(|| addresses.par_iter().with_min_len(64).filter(|a| f(a)).count());
            assert_eq!(found, addresses.len(), "every key answers");
            start.elapsed().as_secs_f64() * 1e6 * threads as f64 / addresses.len() as f64
        };
        println!("us a read of pool time (wall x threads / reads), {reads} distinct keys of {keys}, relocated half: {relocate}");
        println!("{:>7} {:>6} {:>9} {:>9} {:>9}", "threads", "at", "cold", "warm", "raw warm");
        for threads in thread_counts.iter().copied() {
            for at in [1 + behind, 1] {
                let view = build();
                let read = |a: &Address| matches!(view.account(a, at), Some(Some(_)));
                let raw = |a: &Address| {
                    let key = gov5_account_key(&a.0 .0);
                    // SAFETY: offsets of the built view's own flushed records.
                    view.index
                        .get(&key, |o| unsafe { view.files.key(o) })
                        .is_some_and(|o| unsafe { view.files.try_record(o) }.is_some_and(|(_, value)| decode_account(value).is_some()))
                };
                let cold = time(threads, &read, first);
                let warm = time(threads, &read, second);
                let raw_warm = time(threads, &raw, second);
                println!("{threads:>7} {:>6} {cold:>9.3} {warm:>9.3} {raw_warm:>9.3}", if at == 1 { "-16" } else { "head" });
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
