// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_QMDB_APPLY_FAST=1` (off by default): the pooled file-store block
//! apply with its per-block bookkeeping moved ahead of the tree and its
//! passes fused (`/data/n42-build/perf/rs/APPLY-FAST.md`).
//!
//! - Before the tree is leased, from the sorted operations alone
//!   ([`QmdbOps::prepare_apply`], [`ApplyPrep`]): the duplicate check, which
//!   operations append, every appended record's start relative to the
//!   block's first byte, and the undo record's appended keys.
//! - Under the lease: the undo record's retired slots, the retirement and
//!   the delta's sorted `changed` list in one bucketed pass
//!   ([`QmdbCompatTree::fast_undo_and_retire`]); the appends at their
//!   precomputed positions, keeping the offsets they wrote for the delta
//!   ([`QmdbCompatTree::fast_apply_writes`]).
//!
//! Every structure ends as the current apply leaves it -- the root, the entry
//! file and its offsets, the undo record, the index, the twigs, the delta --
//! (`apply_fast_tests`); anything the fast path does not cover falls back to
//! the current code before it changes the tree.

#![cfg_attr(not(feature = "rayon"), allow(dead_code, unused_imports))]

#[cfg(feature = "rayon")]
use super::{first_duplicate, ApplyPhases, DIRTY_BITS, LEAF_CHUNK, RETIRE_GROUP, TWIG_SIZE};
use super::{pooled, Hash, LeafOps, QmdbCompatTree, QmdbOps};

/// `N42_QMDB_APPLY_FAST=1` (off by default), or what
/// [`set_apply_fast_on_this_thread`] chose for the applying thread: the
/// block apply of [`super::parallel_apply`] with its operation-only work done
/// ahead and its passes fused (module documentation). The same tree, entry
/// file, undo record and delta either way.
pub fn apply_fast() -> bool {
    APPLY_FAST_HERE.try_with(std::cell::Cell::get).ok().flatten().unwrap_or_else(|| {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| n42_env::flag("N42_QMDB_APPLY_FAST", false))
    })
}

std::thread_local! {
    static APPLY_FAST_HERE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Tests and benches: the fast apply on or off for applies (and preps) made
/// on this thread, whatever the environment says (`None` follows it again).
#[doc(hidden)]
pub fn set_apply_fast_on_this_thread(on: Option<bool>) {
    let _ = APPLY_FAST_HERE.try_with(|here| here.set(on));
}

/// Applies that took the fast path since the process started.
static APPLY_FAST_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many block applies took the fast path ([`apply_fast`]) so far.
pub fn apply_fast_runs() -> u64 {
    APPLY_FAST_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Held slots per unit of the bucketing pass.
#[cfg(feature = "rayon")]
const HELD_CHUNK: usize = 8192;

/// What a block apply needs from its sorted operations alone, built before
/// the tree is leased ([`QmdbOps::prepare_apply`]) or, without that, at the
/// start of the fast apply. Tied to the operations' identity: a changed or
/// re-sorted set never meets a stale one.
#[derive(Debug)]
pub(crate) struct ApplyPrep {
    identity: Option<std::sync::Arc<()>>,
    count: usize,
    /// A key repeats: the current apply refuses the block, so it runs.
    pub(super) duplicate: bool,
    /// Operations that append a record (a value, so a leaf).
    pub(super) total: usize,
    /// The operation behind the `k`-th append; empty when every operation
    /// appends.
    pub(super) append_ops: Vec<u32>,
    /// `starts[k]`: the `k`-th appended record's first byte, relative to the
    /// block's first; `starts[total]` is the block's record bytes.
    pub(super) starts: Vec<u64>,
    /// The `k`-th appended key: the undo record's `appended_keys`.
    pub(super) keys: Vec<Hash>,
    /// The undo record's retired-slot list, from the pre-faulted pool.
    pub(super) undo_slots: Option<Vec<u64>>,
    /// Microseconds the build took.
    pub(super) build_us: u64,
    /// Built before the lease.
    pub(super) ahead: bool,
}

/// A raw pointer handed to the pool for writes to disjoint positions.
#[cfg(feature = "rayon")]
struct SyncPtr<T>(*mut T);

#[cfg(feature = "rayon")]
impl<T> Clone for SyncPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}

#[cfg(feature = "rayon")]
impl<T> Copy for SyncPtr<T> {}

// SAFETY: only used for writes to disjoint positions of one allocation that
// outlives the pool's scope (each use says why the positions are disjoint).
#[cfg(feature = "rayon")]
unsafe impl<T> Send for SyncPtr<T> {}
// SAFETY: see `Send`.
#[cfg(feature = "rayon")]
unsafe impl<T> Sync for SyncPtr<T> {}

#[cfg(feature = "rayon")]
impl<T> SyncPtr<T> {
    /// # Safety
    /// `i` is inside the allocation and no other thread writes it.
    unsafe fn write(self, i: usize, value: T) {
        // SAFETY: the caller's.
        unsafe { self.0.add(i).write(value) }
    }
}

impl ApplyPrep {
    /// Whether a block of `ops` operations gets a prep: the knob on, a block
    /// the pool takes, and op indices that fit the list.
    pub(crate) fn wanted(ops: usize) -> bool {
        cfg!(feature = "rayon") && apply_fast() && pooled(ops) && u32::try_from(ops).is_ok()
    }

    /// Builds the prep of sorted `operations` ahead of the lease.
    pub(crate) fn of_ops(operations: &QmdbOps) -> Self {
        Self::build(operations, Some(std::sync::Arc::clone(operations.identity())), true)
    }

    /// Whether this prep was built from exactly `operations` (this version).
    pub(crate) fn belongs_to(&self, operations: &QmdbOps) -> bool {
        self.count == operations.len()
            && self.identity.as_ref().is_some_and(|id| std::sync::Arc::ptr_eq(id, operations.identity()))
    }

    /// The prep of `operations` (sorted).
    #[cfg(feature = "rayon")]
    pub(crate) fn build<O: LeafOps + ?Sized>(operations: &O, identity: Option<std::sync::Arc<()>>, ahead: bool) -> Self {
        use rayon::prelude::*;
        let at = std::time::Instant::now();
        let count = operations.op_count();
        let duplicate = first_duplicate(operations).is_some();
        let chunks = count.div_ceil(LEAF_CHUNK);
        let range = |chunk: usize| chunk * LEAF_CHUNK..((chunk + 1) * LEAF_CHUNK).min(count);
        let record_len = |value: &[u8]| (crate::entry_store::RECORD_HEAD + value.len()) as u64;
        // Per chunk: its appends and their bytes.
        let sums: Vec<(usize, u64)> = (0..chunks)
            .into_par_iter()
            .map(|chunk| {
                range(chunk).filter_map(|i| operations.op_value(i)).fold((0usize, 0u64), |(n, bytes), value| (n + 1, bytes + record_len(value)))
            })
            .collect();
        let mut firsts = Vec::with_capacity(chunks);
        let (mut total, mut bytes) = (0usize, 0u64);
        for (n, b) in &sums {
            firsts.push((total, bytes));
            total += n;
            bytes += b;
        }
        let every = total == count;
        let (undo_slots, keys) = crate::prefault::take_undo_lists(count);
        let mut keys = keys.unwrap_or_default();
        keys.clear();
        keys.reserve_exact(total);
        let mut starts: Vec<u64> = Vec::with_capacity(total + 1);
        let mut append_ops: Vec<u32> = Vec::with_capacity(if every { 0 } else { total });
        {
            let (keys_out, starts_out, ops_out) =
                (SyncPtr(keys.as_mut_ptr()), SyncPtr(starts.as_mut_ptr()), SyncPtr(append_ops.as_mut_ptr()));
            (0..chunks).into_par_iter().for_each(|chunk| {
                let (mut k, mut start) = firsts[chunk];
                for i in range(chunk) {
                    let Some(value) = operations.op_value(i) else { continue };
                    // SAFETY: chunk `chunk`'s appends are `firsts[chunk].0..`
                    // up to the next chunk's first, disjoint between chunks
                    // and below `total`, the lists' capacity (`starts` has
                    // one more, written below).
                    unsafe {
                        keys_out.write(k, *operations.op_key(i));
                        starts_out.write(k, start);
                        if !every {
                            ops_out.write(k, i as u32);
                        }
                    }
                    k += 1;
                    start += record_len(value);
                }
            });
        }
        // SAFETY: every position below `total` was written above (each chunk
        // wrote its `sums[chunk].0` appends from its first), and `starts`
        // gets its last element below.
        unsafe {
            keys.set_len(total);
            starts.set_len(total);
            if !every {
                append_ops.set_len(total);
            }
        }
        starts.push(bytes);
        Self {
            identity,
            count,
            duplicate,
            total,
            append_ops,
            starts,
            keys,
            undo_slots,
            build_us: at.elapsed().as_micros() as u64,
            ahead,
        }
    }

    /// Without the pool there is no fast apply.
    #[cfg(not(feature = "rayon"))]
    pub(crate) fn build<O: LeafOps + ?Sized>(operations: &O, identity: Option<std::sync::Arc<()>>, ahead: bool) -> Self {
        let _ = (operations, ahead);
        Self {
            identity,
            count: 0,
            duplicate: true,
            total: 0,
            append_ops: Vec::new(),
            starts: Vec::new(),
            keys: Vec::new(),
            undo_slots: None,
            build_us: 0,
            ahead: false,
        }
    }

    /// The operation behind the `k`-th append.
    #[inline]
    pub(super) fn op_of(&self, k: usize) -> usize {
        if self.append_ops.is_empty() { k } else { self.append_ops[k] as usize }
    }

    /// Hands the pool lists back unused (a prep the apply did not take).
    pub(crate) fn recycle(self) {
        if let Some(slots) = self.undo_slots {
            crate::prefault::recycle_undo_lists(slots, self.keys);
        }
    }
}

/// What a fast apply hands the forest for the block's delta: the sorted
/// `changed` list and the appended records' offsets, for the undo record it
/// describes ([`QmdbCompatTree::take_fast_delta_parts`]).
#[derive(Debug)]
pub(crate) struct FastParts {
    pub(super) base: u64,
    pub(super) retired_len: usize,
    pub(super) changed: Option<Vec<(u64, bool)>>,
    pub(super) offsets: Option<Vec<u64>>,
}

#[cfg(test)]
std::thread_local! {
    /// Tests: corrupt the leaf the fast writes put in the `n`-th twig of
    /// the block's append range (a faulty shard), once.
    static FAULT_TWIG: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Tests: arm a one-shot fault in the next fast apply's twig writes on this
/// thread: the first leaf written into the `offset`-th twig of the append
/// range is flipped.
#[cfg(test)]
pub(crate) fn inject_twig_fault_on_this_thread(offset: Option<usize>) {
    FAULT_TWIG.with(|fault| fault.set(offset));
}

#[cfg(test)]
std::thread_local! {
    /// Tests: make the next fast retirement on this thread decline, once.
    static DECLINE_RETIRE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests: the next [`QmdbCompatTree::fast_undo_and_retire`] on this thread
/// returns `Err` before it changes anything (the fallback that recycles the
/// prep and runs the current code), once. Returns whether an armed decline
/// was left unused.
#[cfg(test)]
pub(crate) fn inject_retire_decline_on_this_thread(on: bool) -> bool {
    DECLINE_RETIRE.with(|decline| decline.replace(on))
}

impl QmdbCompatTree {
    /// The prep for this apply when the fast path applies to it: the knob
    /// on, a recorded block apply of a file store on the pooled path, no
    /// ceiling knob. Taken from `operations` when it was built ahead for
    /// them, built here otherwise. `None`: the current apply.
    pub(super) fn fast_prep<O: LeafOps + ?Sized>(&self, operations: &O, ceiling: bool, parallel: bool) -> Option<Box<ApplyPrep>> {
        if !parallel || ceiling || !apply_fast() || !ApplyPrep::wanted(operations.op_count()) {
            return None;
        }
        if !self.recording.as_ref().is_some_and(|record| record.slots_only) || self.entries.file_path().is_none() {
            return None;
        }
        let prep = operations.take_apply_prep().unwrap_or_else(|| Box::new(ApplyPrep::build(operations, None, false)));
        if prep.duplicate {
            (*prep).recycle();
            return None;
        }
        Some(prep)
    }

    /// The undo record's retired slots, the retirement of the slots `held`
    /// names (the entries' active bits, the twigs' bits, the dirty marks,
    /// the cursor of the last retirement) and the delta's sorted list, in
    /// one bucketed pass: the held slots are counted per group of
    /// [`RETIRE_GROUP`] twigs, scattered into their groups' runs (and, in
    /// operation order, into the undo list), then every group sorts its run,
    /// retires it and writes its part of `changed`. The same bits, marks,
    /// list and sorted retirements as the current retirement
    /// (`retire_sorted_parallel` over `sorted_retired_into`). `Err` (nothing
    /// changed) when a slot lies past the twigs or the active words -- the
    /// current code's case, which then runs.
    #[cfg(feature = "rayon")]
    #[allow(clippy::type_complexity)]
    pub(super) fn fast_undo_and_retire(
        &mut self,
        prep: &mut ApplyPrep,
        held: &[Option<u64>],
        dirty: &mut Vec<u8>,
        phases: &mut ApplyPhases,
    ) -> Result<Option<Vec<(u64, bool)>>, ()> {
        use rayon::prelude::*;
        const WORDS: usize = TWIG_SIZE / 64;
        #[cfg(test)]
        if DECLINE_RETIRE.with(|decline| decline.replace(false)) {
            return Err(());
        }
        let at = std::time::Instant::now();
        let twigs_len = self.twigs.len();
        let cursor = self.entries.len() as u64;
        let base = self.next_slot;
        let Some(active_len) = self.entries.active_words_mut().map(|active| active.len()) else { return Err(()) };
        if !self.recording.as_ref().is_some_and(|record| record.slots.is_empty() && record.entries.is_empty()) {
            return Err(());
        }
        let groups = twigs_len.div_ceil(RETIRE_GROUP).max(1);
        let limit = ((twigs_len * TWIG_SIZE) as u64).min(active_len as u64 * 64);
        // Per chunk of `held`: its slots per group; `None` for a slot past
        // the tree.
        let counts: Option<Vec<Vec<u32>>> = held
            .par_chunks(HELD_CHUNK)
            .map(|chunk| {
                let mut counts = vec![0u32; groups];
                for slot in chunk.iter().flatten() {
                    if *slot >= limit {
                        return None;
                    }
                    counts[(*slot as usize / TWIG_SIZE) / RETIRE_GROUP] += 1;
                }
                Some(counts)
            })
            .collect();
        let Some(mut counts) = counts else { return Err(()) };
        // Group runs and the chunks' places in them and in the undo list.
        let mut group_start = Vec::with_capacity(groups + 1);
        let mut undo_first = Vec::with_capacity(counts.len());
        let mut held_total = 0usize;
        for chunk in &counts {
            undo_first.push(held_total);
            held_total += chunk.iter().map(|n| *n as usize).sum::<usize>();
        }
        let mut running = 0usize;
        for group in 0..groups {
            group_start.push(running);
            for chunk in counts.iter_mut() {
                let n = chunk[group] as usize;
                chunk[group] = running as u32;
                running += n;
            }
        }
        group_start.push(running);
        // The runs below are exposed by `set_len(held_total)`: they must
        // cover exactly the slots counted.
        assert_eq!(running, held_total, "the group runs do not cover the held slots");
        let Some(record) = self.recording.as_mut() else { return Err(()) };
        let mut slots = prep.undo_slots.take().unwrap_or_default();
        slots.clear();
        slots.reserve_exact(held_total);
        let mut sorted = std::mem::take(&mut self.retired_sorted.1);
        sorted.clear();
        sorted.reserve(held_total);
        {
            let (slots_out, sorted_out) = (SyncPtr(slots.as_mut_ptr()), SyncPtr(sorted.as_mut_ptr()));
            held.par_chunks(HELD_CHUNK).zip(counts.par_iter_mut()).zip(undo_first.par_iter()).for_each(|((chunk, places), first)| {
                for (k, slot) in (*first..).zip(chunk.iter().flatten()) {
                    let group = (*slot as usize / TWIG_SIZE) / RETIRE_GROUP;
                    // SAFETY: a chunk's undo positions are `first..` its
                    // count, disjoint between chunks; its places in group
                    // `group` are `places[group]..` its count of them, the
                    // runs laid out above disjoint between chunks and
                    // groups; all below `held_total`, the capacity.
                    unsafe {
                        slots_out.write(k, *slot);
                        sorted_out.write(places[group] as usize, *slot);
                    }
                    places[group] += 1;
                }
            });
        }
        // SAFETY: every position below `held_total` of both was written once
        // above (the chunks' runs cover it exactly).
        unsafe {
            slots.set_len(held_total);
            sorted.set_len(held_total);
        }
        record.slots = slots;
        phases.undo_us = at.elapsed().as_micros() as u64;
        let bucket_at = std::time::Instant::now();
        if dirty.len() < twigs_len {
            dirty.resize(twigs_len, 0);
        }
        let mut changed: Vec<(u64, bool)> = Vec::with_capacity(held_total);
        let repeated = std::sync::atomic::AtomicBool::new(false);
        {
            let changed_out = SyncPtr(changed.as_mut_ptr());
            type Task<'a> = (usize, usize, &'a mut [super::Twig], &'a mut [u64], &'a mut [u8], &'a mut [u64]);
            let mut tasks: Vec<Task<'_>> = Vec::new();
            // A file store (checked above, nothing changed since).
            let active = self.entries.active_words_mut().unwrap_or_default();
            let (mut twigs_rest, mut active_rest, mut dirty_rest, mut sorted_rest) =
                (self.twigs.as_mut_slice(), active, dirty.as_mut_slice(), sorted.as_mut_slice());
            let mut at_twig = 0usize;
            for group in 0..groups {
                let (from, to) = (group_start[group], group_start[group + 1]);
                if from == to {
                    continue;
                }
                let first_twig = group * RETIRE_GROUP;
                let skip = first_twig - at_twig;
                let (twigs_left, dirty_left, active_left) = (twigs_rest.len(), dirty_rest.len(), active_rest.len());
                let (_, group_twigs) = std::mem::take(&mut twigs_rest).split_at_mut(skip.min(twigs_left));
                let (group_twigs, rest) = group_twigs.split_at_mut(RETIRE_GROUP.min(twigs_left.saturating_sub(skip)));
                twigs_rest = rest;
                let (_, group_dirty) = std::mem::take(&mut dirty_rest).split_at_mut(skip.min(dirty_left));
                let (group_dirty, rest) = group_dirty.split_at_mut(RETIRE_GROUP.min(dirty_left.saturating_sub(skip)));
                dirty_rest = rest;
                let (_, group_active) = std::mem::take(&mut active_rest).split_at_mut((skip * WORDS).min(active_left));
                let (group_active, rest) = group_active.split_at_mut((RETIRE_GROUP * WORDS).min(active_left.saturating_sub(skip * WORDS)));
                active_rest = rest;
                let (run, rest) = std::mem::take(&mut sorted_rest).split_at_mut(to - from);
                sorted_rest = rest;
                at_twig = first_twig + RETIRE_GROUP;
                tasks.push((first_twig, from, group_twigs, group_active, group_dirty, run));
            }
            tasks.into_par_iter().for_each(|(first_twig, from, twigs, active, dirty, run)| {
                run.sort_unstable();
                for (j, slot) in run.iter().enumerate() {
                    if j > 0 && run[j - 1] == *slot {
                        repeated.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    let slot = *slot as usize;
                    let (twig_id, local) = (slot / TWIG_SIZE - first_twig, slot % TWIG_SIZE);
                    let twig = &mut twigs[twig_id];
                    twig.bits[local / 8] &= !(1 << (local % 8));
                    twig.last_retired_at = cursor;
                    dirty[twig_id] = dirty[twig_id].max(DIRTY_BITS);
                    active[slot / 64 - first_twig * WORDS] &= !(1 << (slot % 64));
                    // SAFETY: the group's run is `from..from + run.len()`,
                    // disjoint between groups, below `held_total`.
                    unsafe { changed_out.write(from + j, (slot as u64, false)) };
                }
            });
        }
        // SAFETY: the groups' runs cover `0..held_total` exactly, each
        // position written once above.
        unsafe { changed.set_len(held_total) };
        let repeated = repeated.into_inner();
        if repeated {
            // A slot named twice (the index never does): the sorted list
            // without repeats, as the current one is; the delta is then the
            // forest's own.
            sorted.dedup();
        }
        let below = sorted.last().is_none_or(|last| *last < base);
        self.retired_sorted = (base, sorted);
        phases.fast_bucket_us = bucket_at.elapsed().as_micros() as u64;
        Ok((!repeated && below).then_some(changed))
    }

    /// [`Self::parallel_apply_writes`] from the prep: no counting pass, no
    /// append list, no record lengths and no serial layout under the lease.
    /// The appends' pairs (from the prep's keys), the entries (at the prep's
    /// relative starts, run by run as `push` seals the tail), and the twigs'
    /// leaves and bits (a twig to a task) beside each other; then the prep's
    /// keys become the undo record's appended keys. The same structures as
    /// the current writes. Returns the entries' result and the offsets they
    /// wrote, or `None` (nothing written) in the current writes' cases:
    /// nothing appended, or a twig in the range evicted. The second does not
    /// follow a block apply: the range starts in the cursor's twig, which
    /// eviction (below the cursor's twig), trimming (full twigs below the
    /// retention cursor), a snapshot's dead twigs (full) and an undo (it
    /// hydrates the twig it cuts into, drops those past it) never leave
    /// without its nodes, and the twigs past it are made here; were it
    /// reached, the current writes' serial fallback would panic on the
    /// unhydrated twig (`Twig::nodes_mut`) on either path.
    #[cfg(feature = "rayon")]
    pub(super) fn fast_apply_writes<O: LeafOps + ?Sized>(
        &mut self,
        operations: &O,
        leaves: &[Option<Hash>],
        appended: &mut Vec<(Hash, u64)>,
        dirty: &mut Vec<u8>,
        phases: &mut ApplyPhases,
        prep: &mut ApplyPrep,
    ) -> Option<(std::io::Result<()>, Vec<u64>)> {
        use rayon::prelude::*;
        let at = std::time::Instant::now();
        let total = prep.total;
        if total == 0 {
            return None;
        }
        let first_slot = self.next_slot;
        let (first_twig, last_twig) = (first_slot as usize / TWIG_SIZE, (first_slot as usize + total - 1) / TWIG_SIZE);
        self.ensure_twig(last_twig);
        if self.twigs.get(first_twig..=last_twig).is_none_or(|twigs| twigs.iter().any(|twig| twig.nodes.is_none())) {
            return None;
        }
        #[cfg(test)]
        let fault = FAULT_TWIG.with(|fault| fault.take());
        #[cfg(not(test))]
        let fault: Option<usize> = None;
        let prep_ref = &*prep;
        let record = |k: usize| {
            let i = prep_ref.op_of(k);
            (operations.op_key(i), operations.op_value(i).unwrap_or_default())
        };
        let mut offsets = Vec::new();
        let (twigs, entries) = (&mut self.twigs[first_twig..=last_twig], &mut self.entries);
        let ((), (pushed, ())) = rayon::join(
            || appended.par_extend(prep_ref.keys.par_iter().enumerate().with_min_len(4096).map(|(k, key)| (*key, first_slot + k as u64))),
            || {
                rayon::join(
                    || entries.push_batch_prepared(total, &prep_ref.starts, &record, &mut offsets),
                    || {
                        twigs.par_iter_mut().enumerate().for_each(|(offset, twig)| {
                            let twig_start = (first_twig + offset) * TWIG_SIZE;
                            let from = (first_slot as usize).max(twig_start);
                            let to = (first_slot as usize + total).min(twig_start + TWIG_SIZE);
                            let mut faulty = fault == Some(offset);
                            for slot in from..to {
                                let local = slot - twig_start;
                                if let (Some(nodes), Some(leaf)) = (twig.nodes.as_deref_mut(), leaves[prep_ref.op_of(slot - first_slot as usize)]) {
                                    nodes[TWIG_SIZE + local] = leaf;
                                    if faulty {
                                        nodes[TWIG_SIZE + local][0] ^= 1;
                                        faulty = false;
                                    }
                                }
                                twig.bits[local / 8] |= 1 << (local % 8);
                            }
                        });
                    },
                )
            },
        );
        for twig_id in first_twig..=last_twig {
            super::mark_dirty(dirty, twig_id, super::DIRTY_LEAVES);
        }
        if let Some(record) = self.recording.as_mut() {
            if record.appended_keys.is_empty() {
                record.appended_keys = std::mem::take(&mut prep.keys);
            } else {
                record.appended_keys.extend_from_slice(&prep.keys);
            }
        }
        phases.writes_entries_us = at.elapsed().as_micros() as u64;
        APPLY_FAST_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some((pushed, offsets))
    }

    /// What the last block apply left for its delta, if it was a fast apply
    /// of exactly the block `undo` records: the sorted `changed` list (when
    /// it is the list the forest would build: no slot named twice, all below
    /// the block's base) and the appended records' offsets (when the appends
    /// took the fast writes). Taken once.
    #[allow(clippy::type_complexity)]
    pub fn take_fast_delta_parts(&mut self, undo: &super::BlockUndo) -> (Option<Vec<(u64, bool)>>, Option<Vec<u64>>) {
        let Some(parts) = self.fast_parts.take() else { return (None, None) };
        if parts.base != undo.prev_next_slot || parts.retired_len != undo.retired_len() || !undo.entries.is_empty() {
            return (None, None);
        }
        let changed = parts.changed.filter(|changed| changed.len() == undo.retired_len());
        let appended = self.next_slot.saturating_sub(parts.base);
        let offsets = parts.offsets.filter(|offsets| offsets.len() as u64 == appended && appended == undo.appended_keys.len() as u64);
        (changed, offsets)
    }
}

impl QmdbOps {
    /// `N42_QMDB_APPLY_FAST`: builds what the block apply needs from these
    /// (sorted) operations alone -- the duplicate check, the appends and
    /// their record layout, the undo record's appended keys -- now, so the
    /// apply under the tree's lease does not. Kept with this version of the
    /// operations and taken by its first fast apply. Nothing with the knob
    /// off, for a small block, or for unsorted operations.
    pub fn prepare_apply(&self) {
        if !self.is_sorted() || !ApplyPrep::wanted(self.len()) {
            return;
        }
        let prep = ApplyPrep::of_ops(self);
        self.set_apply_prep(Box::new(prep));
    }
}

#[cfg(all(test, feature = "rayon"))]
mod tests {
    use super::*;
    use crate::qmdb_compat::{set_parallel_apply_on_this_thread, BlockUndo, LeafHashes, QmdbOperation};

    /// A xorshift stream.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn key_of(n: u64) -> Hash {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
        key[24..].copy_from_slice(&n.to_be_bytes());
        key
    }

    /// `count` distinct keys out of `0..space` (plus every key in `must`),
    /// a deletion one in `delete_one_in` (never in the first block), values
    /// of 0 to 119 bytes.
    fn block(rng: &mut Rng, count: usize, space: u64, delete_one_in: u64, must: &[u64]) -> QmdbOps {
        let mut seen = std::collections::HashSet::new();
        let mut operations = Vec::new();
        let mut push = |rng: &mut Rng, n: u64, operations: &mut Vec<QmdbOperation>| {
            if !seen.insert(n) {
                return;
            }
            let r = rng.next();
            let value = (delete_one_in == 0 || !r.is_multiple_of(delete_one_in)).then(|| (0..(r % 120) as usize).map(|i| (r as u8).wrapping_add(i as u8)).collect());
            operations.push(QmdbOperation { key: key_of(n), value });
        };
        for n in must {
            push(rng, *n, &mut operations);
        }
        while operations.len() < count {
            let n = rng.next() % space;
            push(rng, n, &mut operations);
        }
        let mut ops = QmdbOps::from(operations);
        ops.sort();
        ops
    }

    fn file_tree(dir: &std::path::Path, name: &str) -> QmdbCompatTree {
        let mut tree = QmdbCompatTree::new();
        tree.set_entry_file(&dir.join(name)).unwrap();
        tree
    }

    fn file_bytes(tree: &mut QmdbCompatTree) -> Vec<u8> {
        tree.sync_entries().unwrap();
        std::fs::read(tree.entry_file().unwrap()).unwrap()
    }

    /// The delta's parts the current code builds for `undo` on `tree`: the
    /// retired slots sorted without repeats, and the appended offsets.
    fn expected_parts(tree: &QmdbCompatTree, undo: &BlockUndo) -> (Vec<(u64, bool)>, Vec<u64>) {
        let mut slots: Vec<u64> = undo.retired_slots().filter(|slot| *slot < undo.prev_next_slot).collect();
        slots.sort_unstable();
        slots.dedup();
        let offsets = (undo.prev_next_slot..tree.next_slot()).map(|slot| tree.entry_offset(slot).unwrap()).collect();
        (slots.into_iter().map(|slot| (slot, false)).collect(), offsets)
    }

    /// How a block reaches the apply.
    #[derive(Clone, Copy, Debug)]
    enum Feed {
        /// Prep and leaf hashes built ahead, as the root job's
        /// `sort_and_hash_leaves` builds them.
        Ahead,
        /// Prep ahead, leaves hashed in the apply (`hash_in_apply`).
        PrepOnly,
        /// Nothing ahead: the apply builds its prep.
        Inline,
    }

    struct Pair {
        current: QmdbCompatTree,
        fast: QmdbCompatTree,
        undos: Vec<(BlockUndo, BlockUndo)>,
    }

    impl Pair {
        /// Applies `ops` on both trees (the current apply and the fast one,
        /// fed as `feed`) and checks that every structure agrees; returns
        /// whether the fast tree took the fast path.
        fn apply(&mut self, ops: &QmdbOps, feed: Feed, what: &str) -> bool {
            set_parallel_apply_on_this_thread(Some(true));
            set_apply_fast_on_this_thread(Some(false));
            let (root, undo, phases) = self.current.apply_ops_recorded_phased(ops).unwrap();
            assert!(!phases.apply_fast, "{what}: the knob off never takes the fast path");
            set_apply_fast_on_this_thread(Some(true));
            // A copy of the operations for a prep built here (a clone keeps
            // none); inline, the operations as given (a stale prep in them
            // must not be used).
            let copy = (!matches!(feed, Feed::Inline)).then(|| ops.clone());
            let fed = copy.as_ref().unwrap_or(ops);
            let leaves = match feed {
                Feed::Ahead => {
                    fed.prepare_apply();
                    Some(LeafHashes::of(fed))
                }
                Feed::PrepOnly => {
                    fed.prepare_apply();
                    None
                }
                Feed::Inline => None,
            };
            let (fast_root, fast_undo, fast_phases) = self.fast.apply_ops_recorded_phased_with(fed, leaves.as_ref()).unwrap();
            set_apply_fast_on_this_thread(None);
            set_parallel_apply_on_this_thread(None);
            assert_eq!(fast_root, root, "{what}: root");
            assert_eq!(fast_undo, undo, "{what}: undo record");
            assert_eq!(self.fast.next_slot(), self.current.next_slot(), "{what}: cursor");
            // (A cache the current apply keeps on its pooled path only; a
            // test elsewhere moving the process-wide small-apply bound
            // between the two applies decides whether it is kept.)
            if let (Some(fast), Some(current)) =
                (self.fast.retired_sorted(undo.prev_next_slot), self.current.retired_sorted(undo.prev_next_slot))
            {
                assert_eq!(fast, current, "{what}: sorted retirements");
            }
            for slot in undo.prev_next_slot..self.current.next_slot() {
                assert_eq!(self.fast.entry_offset(slot), self.current.entry_offset(slot), "{what}: offset of slot {slot}");
            }
            assert_eq!(file_bytes(&mut self.fast), file_bytes(&mut self.current), "{what}: entry file");
            assert_eq!(self.fast.snapshot(), self.current.snapshot(), "{what}: entries, bits and twigs");
            assert_eq!(fast_phases.prep_ahead, fast_phases.apply_fast && !matches!(feed, Feed::Inline), "{what}: prep ahead");
            // The delta: what the fast apply left equals what the forest
            // builds from the current apply.
            let (changed, offsets) = self.fast.take_fast_delta_parts(&fast_undo);
            let (want_changed, want_offsets) = expected_parts(&self.current, &undo);
            if fast_phases.apply_fast {
                assert_eq!(changed.as_ref(), Some(&want_changed), "{what}: delta changed");
                if undo.appended_keys.is_empty() {
                    assert!(offsets.is_none(), "{what}: no appends, no offsets");
                } else {
                    assert_eq!(offsets.as_ref(), Some(&want_offsets), "{what}: delta offsets");
                }
            } else {
                assert!(changed.is_none() && offsets.is_none(), "{what}: no parts without the fast path");
            }
            self.undos.push((undo, fast_undo));
            fast_phases.apply_fast
        }

        /// Reverts the last `n` blocks on both and checks they agree.
        fn revert(&mut self, n: usize, what: &str) {
            for _ in 0..n {
                let (undo, fast_undo) = self.undos.pop().unwrap();
                self.current.apply_undo(&undo).unwrap();
                self.fast.apply_undo(&fast_undo).unwrap();
                assert_eq!(self.fast.root(), self.current.root(), "{what}: root after a revert");
                assert_eq!(self.fast.next_slot(), self.current.next_slot(), "{what}: cursor after a revert");
            }
            assert_eq!(file_bytes(&mut self.fast), file_bytes(&mut self.current), "{what}: entry file after the reverts");
            assert_eq!(self.fast.snapshot(), self.current.snapshot(), "{what}: state after the reverts");
        }
    }

    /// The fast apply against the current one over randomized blocks:
    /// creates, updates, deletes and re-creates, the same keys churned block
    /// after block, empty and tiny blocks (the current path on both), a block
    /// whose writes and retirements stay inside one twig, and very large
    /// blocks that seal the (1 MiB in tests) entry chunks several times;
    /// each fed with its prep and leaves ahead, its prep only, or nothing.
    /// Every block's root, undo record, entry file bytes and offsets,
    /// snapshot, sorted retirements and delta parts are the same; reverts of
    /// several blocks and the replay after them agree too.
    #[test]
    fn fast_apply_equals_the_current_one() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pair = Pair { current: file_tree(&dir, "current.log"), fast: file_tree(&dir, "fast.log"), undos: Vec::new() };
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let feeds = [Feed::Ahead, Feed::PrepOnly, Feed::Inline];
        let runs_before = apply_fast_runs();
        let mut fast_blocks = 0;
        // Genesis-like fill, then a mix.
        let mut hot: Vec<u64> = (0..300).collect();
        let mut history: Vec<QmdbOps> = Vec::new();
        for n in 0..34u64 {
            let feed = feeds[n as usize % 3];
            let what = format!("block {n} ({feed:?})");
            let ops = match n {
                0 => block(&mut rng, 40_000, 40_000, 0, &[]),
                // Empty and tiny: the current path on both.
                5 => QmdbOps::new(),
                6 => block(&mut rng, 40, 50_000, 5, &[]),
                // Very large: chunks sealed inside the block.
                9 | 21 => block(&mut rng, 70_000, 90_000, 13, &[]),
                // Deletions only.
                12 => {
                    let mut ops = QmdbOps::new();
                    let mut keys: Vec<Hash> = (0..2_000u64).map(|i| key_of(i * 17 % 40_000)).collect();
                    keys.sort_unstable();
                    keys.dedup();
                    for key in keys {
                        ops.push(key, None);
                    }
                    ops.sort();
                    ops
                }
                _ => {
                    // The hot set every block (same-key churn), the rest
                    // spread, some deleted (and later re-created).
                    if n % 4 == 0 {
                        hot = (0..300).map(|_| rng.next() % 60_000).collect();
                    }
                    let count = 3_000 + (rng.next() % 9_000) as usize;
                    block(&mut rng, count, 60_000, 7, &hot)
                }
            };
            if pair.apply(&ops, feed, &what) {
                fast_blocks += 1;
            }
            history.push(ops);
            if n == 15 || n == 27 {
                // Revert three blocks, then replay them (fed inline, then
                // ahead: the first prep was taken by the first apply).
                pair.revert(3, &what);
                let replay: Vec<QmdbOps> = history[history.len() - 3..].to_vec();
                for (i, ops) in replay.iter().enumerate() {
                    pair.apply(ops, feeds[(n as usize + i) % 3], &format!("{what} replay {i}"));
                }
            }
        }
        // A block that touches a single twig: the cursor padded to a twig's
        // start, 500 fresh keys appended there, then all of them updated --
        // retired and appended again inside that one twig.
        let fresh = |from: u64, n: u64, byte: u8| {
            let mut ops = QmdbOps::from((from..from + n).map(|i| QmdbOperation { key: key_of(i), value: Some(vec![byte; (i % 50) as usize]) }).collect::<Vec<_>>());
            ops.sort();
            ops
        };
        let pad = (TWIG_SIZE as u64 - pair.current.next_slot() % TWIG_SIZE as u64) % TWIG_SIZE as u64;
        if pad > 0 {
            pair.apply(&fresh(2_000_000, pad, 1), Feed::Ahead, "pad to a twig");
        }
        let twig = pair.current.next_slot() / TWIG_SIZE as u64;
        assert!(pair.apply(&fresh(3_000_000, 500, 2), Feed::Ahead, "fill one twig"));
        assert!(pair.apply(&fresh(3_000_000, 500, 3), Feed::PrepOnly, "single-twig block"), "the single-twig block took the fast path");
        let undo = &pair.undos.last().unwrap().0;
        assert_eq!(undo.retired_len(), 500);
        assert!(undo.retired_slots().all(|slot| slot / TWIG_SIZE as u64 == twig), "retired inside the twig");
        assert_eq!((pair.current.next_slot() - 1) / TWIG_SIZE as u64, twig, "the appends stayed in the twig");
        history.push(fresh(2_000_000, pad, 1));
        history.push(fresh(3_000_000, 500, 2));
        history.push(fresh(3_000_000, 500, 3));
        if pad == 0 {
            history.remove(history.len() - 3);
        }
        assert!(fast_blocks >= 25, "only {fast_blocks} blocks took the fast path");
        assert!(apply_fast_runs() > runs_before);
        // A long revert, then the replay.
        let depth = 6;
        pair.revert(depth, "deep revert");
        let replay: Vec<QmdbOps> = history[history.len() - depth..].to_vec();
        for (i, ops) in replay.iter().enumerate() {
            pair.apply(ops, feeds[i % 3], &format!("deep replay {i}"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sorted operations: updates of the existing keys `updates` and fresh
    /// keys `fresh..fresh + fresh_n`, every one with a `len`-byte value, so
    /// every operation appends a record of `RECORD_HEAD + len` bytes.
    fn appends(updates: std::ops::Range<u64>, fresh: u64, fresh_n: u64, len: usize, byte: u8) -> QmdbOps {
        let keys = updates.chain(fresh..fresh + fresh_n);
        let mut ops = QmdbOps::from(keys.map(|n| QmdbOperation { key: key_of(n), value: Some(vec![byte; len]) }).collect::<Vec<_>>());
        ops.sort();
        ops
    }

    /// Blocks whose appends end exactly on a twig's last slot (from inside
    /// a twig and from a twig's first slot) and blocks that cross one twig
    /// boundary and several, each sized from the tree's cursor and mixing
    /// updates (retirements) with fresh keys, then reverted and replayed:
    /// the fast apply equals the current one at every step (`Pair::apply`).
    #[test]
    fn twig_edges_equal_the_current_apply() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-edges-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pair = Pair { current: file_tree(&dir, "current.log"), fast: file_tree(&dir, "fast.log"), undos: Vec::new() };
        let mut rng = Rng(31);
        let twig = TWIG_SIZE as u64;
        assert!(pair.apply(&block(&mut rng, 20_000, 20_000, 0, &[]), Feed::Ahead, "fill"));
        assert_ne!(pair.current.next_slot() % twig, 0, "the fill leaves the cursor inside a twig");
        let mut blocks = Vec::new();
        let mut fresh = 1_000_000u64;
        let mut updated = 0u64;
        // `n` appends: 300 updates, the rest fresh.
        let mut sized = |n: u64, byte: u8| {
            let ops = appends(updated..updated + 300, fresh, n - 300, 40, byte);
            updated += 300;
            fresh += n;
            ops
        };
        let room = |pair: &Pair| twig - pair.current.next_slot() % twig;
        // From inside a twig to its last slot (a whole twig more when the
        // room is too small for a pooled block).
        let n = room(&pair) + if room(&pair) < 600 { twig } else { 0 };
        let ops = sized(n, 1);
        assert!(pair.apply(&ops, Feed::Ahead, "inside to a twig's end"));
        assert_eq!(pair.current.next_slot() % twig, 0, "ended on a twig's last slot");
        blocks.push(ops);
        // A twig's first slot to its last.
        let ops = sized(twig, 2);
        assert!(pair.apply(&ops, Feed::PrepOnly, "a whole twig"));
        assert_eq!(pair.current.next_slot() % twig, 0, "ended on a twig's last slot");
        blocks.push(ops);
        // Into a twig, then across one boundary, then across several.
        let ops = sized(700, 3);
        assert!(pair.apply(&ops, Feed::Inline, "into a twig"));
        blocks.push(ops);
        for (what, extra, feed) in [("across one boundary", 500, Feed::Ahead), ("across three boundaries", 2 * twig + 1, Feed::PrepOnly)] {
            let first = pair.current.next_slot();
            let ops = sized(room(&pair) + extra, 4);
            assert!(pair.apply(&ops, feed, what));
            let last = pair.current.next_slot() - 1;
            assert!(last / twig > first / twig, "{what}: the appends crossed a twig boundary");
            assert_eq!(last % twig, (extra - 1) % twig, "{what}: the appends ended where sized");
            blocks.push(ops);
        }
        pair.revert(blocks.len(), "twig edges");
        for (i, ops) in blocks.iter().enumerate() {
            assert!(pair.apply(ops, [Feed::Inline, Feed::Ahead, Feed::PrepOnly][i % 3], &format!("twig edges replay {i}")));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Records that end exactly at a (test-sized) entry chunk's last byte:
    /// a block whose last record does, then blocks in which a record in the
    /// middle does -- with the tail empty and with the tail part full at the
    /// block's start. The chunks are sealed where the current apply seals
    /// them, and every structure agrees (`Pair::apply`).
    #[test]
    fn a_record_ending_on_a_chunk_edge_equals_the_current_apply() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-chunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pair = Pair { current: file_tree(&dir, "current.log"), fast: file_tree(&dir, "fast.log"), undos: Vec::new() };
        const CHUNK: u64 = 1 << 20;
        // 256-byte records: 4096 to a chunk.
        let (len, record) = (220usize, 256u64);
        assert_eq!((crate::entry_store::RECORD_HEAD + len) as u64, record);
        let check = |pair: &Pair, what: &str, bytes: u64, chunks: Option<u64>| {
            let (fast, current) = (pair.fast.entry_stats(), pair.current.entry_stats());
            assert_eq!(current.file_bytes, bytes, "{what}: record bytes");
            if let Some(chunks) = chunks {
                assert_eq!(current.chunks, chunks, "{what}: sealed chunks");
            }
            assert_eq!((fast.file_bytes, fast.chunks), (current.file_bytes, current.chunks), "{what}: the fast file");
        };
        assert!(pair.apply(&appends(0..0, 0, 1_000, len, 1), Feed::Ahead, "a quarter chunk"));
        check(&pair, "a quarter chunk", 1_000 * record, Some(0));
        // The block's last record ends on the chunk's last byte.
        let n = (CHUNK - 1_000 * record) / record;
        assert!(pair.apply(&appends(0..0, 1_000, n, len, 2), Feed::PrepOnly, "to the chunk's end"));
        check(&pair, "to the chunk's end", CHUNK, Some(0));
        // A full tail at the start (sealed first), a record ending on the
        // next chunk's last byte inside the block, 300 past it.
        assert!(pair.apply(&appends(0..1_000, 5_000, 4_096 + 300 - 1_000, len, 3), Feed::Inline, "through a chunk"));
        check(&pair, "through a chunk", 2 * CHUNK + 300 * record, Some(2));
        // From a part-full tail: a record ending on the chunk's last byte
        // inside the block.
        let n = (CHUNK - 300 * record) / record + 50;
        assert!(pair.apply(&appends(1_000..1_500, 10_000, n - 500, len, 4), Feed::Ahead, "from a part-full tail"));
        check(&pair, "from a part-full tail", 3 * CHUNK + 50 * record, Some(3));
        pair.revert(2, "chunk edges");
        // (A truncation may take sealed chunks back into the tail.)
        check(&pair, "chunk edges reverted", CHUNK, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fast retirement that declines (forced here; in the code a slot past
    /// the twigs or the active words) leaves the block to the current code
    /// with the prep's lists recycled -- built ahead or inline -- and the
    /// block still equals the current apply, as do the fast blocks after it.
    #[test]
    fn a_declined_fast_retirement_falls_back_to_the_current_apply() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-decline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pair = Pair { current: file_tree(&dir, "current.log"), fast: file_tree(&dir, "fast.log"), undos: Vec::new() };
        let mut rng = Rng(41);
        assert!(pair.apply(&block(&mut rng, 20_000, 20_000, 0, &[]), Feed::Ahead, "fill"));
        for feed in [Feed::Inline, Feed::Ahead, Feed::PrepOnly] {
            let what = format!("declined {feed:?}");
            assert!(!inject_retire_decline_on_this_thread(true));
            let fast = pair.apply(&block(&mut rng, 6_000, 30_000, 7, &[]), feed, &what);
            assert!(!inject_retire_decline_on_this_thread(false), "{what}: the decline was reached");
            assert!(!fast, "{what}: the block fell back to the current apply");
            assert!(pair.apply(&block(&mut rng, 6_000, 30_000, 7, &[]), feed, &format!("after {what}")), "the next block is fast again");
        }
        pair.revert(4, "declined");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The fast writes decline after a fast retirement when the block
    /// appends nothing (deletions only): the retirement stays the fast one,
    /// the writes are the current code's (none), and the block equals the
    /// current apply. (Their other decline, a twig of the append range
    /// evicted, cannot follow a block apply: see `fast_apply_writes`.)
    #[test]
    fn a_block_without_appends_after_a_fast_retirement() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-noappend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pair = Pair { current: file_tree(&dir, "current.log"), fast: file_tree(&dir, "fast.log"), undos: Vec::new() };
        let mut rng = Rng(43);
        assert!(pair.apply(&block(&mut rng, 20_000, 20_000, 0, &[]), Feed::Ahead, "fill"));
        for (i, feed) in [Feed::Ahead, Feed::Inline].into_iter().enumerate() {
            let what = format!("deletions only {feed:?}");
            let mut ops = QmdbOps::new();
            for n in (i as u64 * 3_000)..(i as u64 * 3_000 + 2_000) {
                ops.push(key_of(n), None);
            }
            ops.sort();
            let before = pair.current.next_slot();
            assert!(pair.apply(&ops, feed, &what), "{what}: the fast path");
            let undo = &pair.undos.last().unwrap().0;
            assert_eq!(undo.retired_len(), 2_000, "{what}: retired");
            assert!(undo.appended_keys.is_empty() && pair.current.next_slot() == before, "{what}: nothing appended");
            assert!(pair.apply(&block(&mut rng, 4_000, 30_000, 0, &[]), feed, &format!("after {what}")));
        }
        pair.revert(4, "deletions only");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The delta parts a fast apply leaves describe that apply only: a
    /// `set`, a `delete`, an undo or a new recording between the apply and
    /// `take_fast_delta_parts` drops them.
    #[test]
    fn delta_parts_do_not_outlive_their_apply() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut tree = file_tree(&dir, "tree.log");
        let mut rng = Rng(23);
        set_parallel_apply_on_this_thread(Some(true));
        set_apply_fast_on_this_thread(Some(true));
        tree.apply_ops_recorded_phased(&block(&mut rng, 5_000, 20_000, 0, &[])).unwrap();
        type Mutate = fn(&mut QmdbCompatTree, &BlockUndo);
        let mutations: [(&str, Mutate); 4] = [
            ("set", |tree, _| tree.set(key_of(9_000_001), vec![1]).unwrap()),
            ("delete", |tree, _| assert!(tree.delete(&key_of(3)) || tree.delete(&key_of(4)))),
            ("apply_undo", |tree, undo| tree.apply_undo(undo).unwrap()),
            ("start_undo_recording", |tree, _| {
                tree.start_undo_recording();
                tree.stop_undo_recording();
            }),
        ];
        for (what, mutate) in mutations {
            let (_, undo, phases) = tree.apply_ops_recorded_phased(&block(&mut rng, 3_000, 20_000, 7, &[])).unwrap();
            assert!(phases.apply_fast, "{what}: the block took the fast path");
            mutate(&mut tree, &undo);
            assert_eq!(tree.take_fast_delta_parts(&undo), (None, None), "{what}: the parts were dropped");
        }
        // Untouched, they are handed out (once).
        let (_, undo, phases) = tree.apply_ops_recorded_phased(&block(&mut rng, 3_000, 20_000, 7, &[])).unwrap();
        assert!(phases.apply_fast);
        assert!(tree.take_fast_delta_parts(&undo).0.is_some());
        assert_eq!(tree.take_fast_delta_parts(&undo), (None, None), "taken once");
        set_apply_fast_on_this_thread(None);
        set_parallel_apply_on_this_thread(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A duplicate key is refused by the fast-path knob exactly as by the
    /// current apply (the current check runs), and a prep built for other
    /// operations is never used.
    #[test]
    fn duplicates_and_stale_preps_fall_back() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut pair = Pair { current: file_tree(&dir, "current.log"), fast: file_tree(&dir, "fast.log"), undos: Vec::new() };
        let mut rng = Rng(7);
        pair.apply(&block(&mut rng, 5_000, 20_000, 0, &[]), Feed::Ahead, "fill");
        let mut operations: Vec<QmdbOperation> = (0..1_000u64).map(|n| QmdbOperation { key: key_of(n), value: Some(vec![1]) }).collect();
        operations.push(QmdbOperation { key: key_of(5), value: Some(vec![2]) });
        let mut dup = QmdbOps::from(operations);
        dup.sort();
        set_parallel_apply_on_this_thread(Some(true));
        set_apply_fast_on_this_thread(Some(false));
        let current = pair.current.apply_ops_recorded_phased(&dup).unwrap_err();
        set_apply_fast_on_this_thread(Some(true));
        dup.prepare_apply();
        let fast = pair.fast.apply_ops_recorded_phased(&dup).unwrap_err();
        assert_eq!(fast, current);
        // A prep of one version, then the operations changed: not used.
        let mut ops = block(&mut rng, 2_000, 20_000, 5, &[]);
        ops.prepare_apply();
        ops.push(key_of(1_000_001), Some(&[9]));
        ops.sort();
        set_apply_fast_on_this_thread(None);
        set_parallel_apply_on_this_thread(None);
        // Applied as given: the stale prep is dropped and one built inline.
        assert!(pair.apply(&ops, Feed::Inline, "changed after its prep"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shard of the fast writes that writes one wrong leaf (an injected
    /// fault in one twig of the append range) gives a root the current apply
    /// does not: the root comparison catches it. The tree, the entry file
    /// and the undo record still agree (only the twig's leaf is wrong).
    #[test]
    fn a_faulty_shard_is_caught_by_the_root_comparison() {
        let dir = std::env::temp_dir().join(format!("n42-twig-apply-fast-fault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut current = file_tree(&dir, "current.log");
        let mut fast = file_tree(&dir, "fast.log");
        let mut rng = Rng(11);
        let fill = block(&mut rng, 20_000, 20_000, 0, &[]);
        let next = block(&mut rng, 9_000, 30_000, 9, &[]);
        set_parallel_apply_on_this_thread(Some(true));
        for (i, ops) in [fill, next].iter().enumerate() {
            set_apply_fast_on_this_thread(Some(false));
            let (root, undo, _) = current.apply_ops_recorded_phased(ops).unwrap();
            set_apply_fast_on_this_thread(Some(true));
            // The second block's third twig of appends writes one bad leaf.
            inject_twig_fault_on_this_thread((i == 1).then_some(2));
            let (fast_root, fast_undo, phases) = fast.apply_ops_recorded_phased(ops).unwrap();
            inject_twig_fault_on_this_thread(None);
            assert!(phases.apply_fast);
            assert_eq!(fast_undo, undo, "block {i}: the undo record is not where the fault is");
            if i == 0 {
                assert_eq!(fast_root, root, "block {i}: no fault, the same root");
            } else {
                assert_ne!(fast_root, root, "block {i}: the faulty shard changed the root and the comparison sees it");
                assert_eq!(file_bytes(&mut fast), file_bytes(&mut current), "the entry file is not where the fault is");
            }
        }
        set_apply_fast_on_this_thread(None);
        set_parallel_apply_on_this_thread(None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
