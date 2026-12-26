// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! What a block's execution produced, by block hash, for deferred execution.
//!
//! Under deferred execution (`docs/PHASE_D_DEFERRED_EXECUTION.md`, the
//! genesis `deferredExecutionTime`) a header carries the execution of its
//! *parent*: `stateRoot`, `receiptsRoot`, `logsBloom` and `gasUsed` are the
//! parent's after execution (at `deferredExecutionDepth` 2, the parent's
//! parent's: `docs/DEFERRED_DEPTH_2_DESIGN.md`; "parent" below reads as "the
//! ancestor at the chain's depth"). So a builder needs the parent's result to
//! assemble a header, and a validator needs it to check one. Both come from
//! here: every path that executes a block -- the builder, the follower's
//! direct import, the engine's validator -- records the block's fields under
//! its hash, and the header of the child is assembled from or checked
//! against them. A registry rather than a database read because the parent
//! was executed milliseconds ago on this node and its receipts may not be
//! persisted yet; the database is the fallback a restart needs (`seed`).
//!
//! On a profile-1 chain (`docs/MIXED_PRODUCTION_STANDARD.md` AM25) the
//! EIP-7685 `requestsHash` is a deferred field too: header N carries the
//! requests hash of block N-1's execution. It rides with the receipt side
//! ([`remember_receipts_with_requests`]). On every other chain the requests
//! hash is not deferred (each header carries its own, checked after
//! execution) and [`ExecutedFields::requests_hash`] is the neutral
//! [`NO_REQUESTS_HASH`] on both sides of every comparison, so nothing there
//! changes.
//!
//! The state root and the receipt side arrive separately (the QMDB root from
//! the forest, the receipts from the post-execution check), so an entry is
//! complete only once both are in.
//!
//! Results are dropped by a mark, not by a count: what was filed well before
//! the last applied heads ([`note_applied_head`], `Registry::drop_settled`).

use alloy_primitives::{Bloom, B256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// A block's execution result, as its child's header carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutedFields {
    /// The state root after the block (the QMDB root on this chain).
    pub state_root: B256,
    /// gov5's receipts root of the block's receipts.
    pub receipts_root: B256,
    /// The logs bloom of the block's receipts.
    pub logs_bloom: Bloom,
    /// Gas used by the block.
    pub gas_used: u64,
    /// On a profile-1 chain (AM25), the EIP-7685 requests hash of the
    /// block's execution; [`NO_REQUESTS_HASH`] on every other chain, where
    /// the requests hash is not a deferred field.
    pub requests_hash: B256,
}

/// EIP-7685's hash of no requests, `sha256("")`: what a block that produced
/// no requests carries, and the neutral value of
/// [`ExecutedFields::requests_hash`] off profile 1.
pub const NO_REQUESTS_HASH: B256 = alloy_eips::eip7685::EMPTY_REQUESTS_HASH;

#[derive(Debug, Default, Clone, Copy)]
struct Partial {
    state_root: Option<B256>,
    receipts: Option<Receipts>,
    /// The unfinished run ([`in_run`]) that alone recorded the state root, if one did.
    root_run: Option<u64>,
    /// The run that alone recorded the receipt side, if one did.
    receipts_run: Option<u64>,
    /// The entry's place in the order of filing.
    filed: u64,
}

/// The receipt side: receipts root, logs bloom, gas used, requests hash.
type Receipts = (B256, Bloom, u64, B256);

impl Partial {
    /// Records the state root for the current writer. A run leaves alone what
    /// another writer recorded; any other writer makes the half its own.
    fn set_root(&mut self, state_root: B256) {
        let run = current_run();
        if run.is_none() || self.state_root.is_none() || self.root_run == run {
            (self.state_root, self.root_run) = (Some(state_root), run);
        }
    }

    /// [`Self::set_root`] for the receipt side.
    fn set_receipts(&mut self, receipts: Receipts) {
        let run = current_run();
        if run.is_none() || self.receipts.is_none() || self.receipts_run == run {
            (self.receipts, self.receipts_run) = (Some(receipts), run);
        }
    }

    /// The entry as the current reader may use it: without the halves only
    /// another, unfinished run recorded.
    fn readable(mut self) -> Self {
        let run = current_run();
        if self.root_run.is_some() && self.root_run != run {
            self.state_root = None;
        }
        if self.receipts_run.is_some() && self.receipts_run != run {
            self.receipts = None;
        }
        self
    }

    fn complete(&self) -> Option<ExecutedFields> {
        let entry = self.readable();
        let (receipts_root, logs_bloom, gas_used, requests_hash) = entry.receipts?;
        Some(ExecutedFields { state_root: entry.state_root?, receipts_root, logs_bloom, gas_used, requests_hash })
    }
}

/// Entries kept while no applied head was ever named ([`note_applied_head`]):
/// a process that does not follow a chain has no mark to drop by.
const KEEP_UNFOLLOWED: usize = 256;

/// Applied heads remembered. Nothing is dropped before this many are known.
/// The head can move back to a block below the last one applied; this is far
/// more than a reorganisation goes back.
const HEADS: usize = 128;

/// Entries kept below the oldest remembered head: its ancestors, and entries
/// filed a little out of order (a leader's own block is filed under its
/// builder's hash first and under its sealed one later).
const KEEP_BELOW: u64 = 1024;

/// Sealed-to-built aliases kept ([`note_built`]): a depth-2 build needs its
/// grandparent's, noted one block earlier; a few views of re-seals besides.
const ALIASES_KEPT: usize = 16;

struct Registry {
    by_hash: HashMap<B256, Partial>,
    /// `(place, block)` in the order of filing, oldest first.
    order: VecDeque<(u64, B256)>,
    /// The next entry's place.
    next: u64,
    /// The last [`HEADS`] applied heads with their entries' places.
    heads: VecDeque<(B256, u64)>,
    /// Whether an applied head was ever named here.
    follows: bool,
    /// `(sealed, built)`, oldest first: a leader's own block is filed under
    /// the hash its builder gave it and is known to its descendants by the
    /// hash consensus sealed.
    aliases: VecDeque<(B256, B256)>,
}

impl Registry {
    /// The complete entry under `hash`, or under the builder hash `hash` is
    /// an alias of.
    fn complete(&self, hash: &B256) -> Option<ExecutedFields> {
        self.by_hash.get(hash).and_then(Partial::complete).or_else(|| {
            let built = self.aliases.iter().rev().find(|(sealed, _)| sealed == hash)?.1;
            self.by_hash.get(&built).and_then(Partial::complete)
        })
    }

    /// The place of `hash`'s entry, whole or not, or of the builder hash it is
    /// an alias of.
    fn place(&self, hash: &B256) -> Option<u64> {
        self.by_hash.get(hash).map(|entry| entry.filed).or_else(|| {
            let built = self.aliases.iter().rev().find(|(sealed, _)| sealed == hash)?.1;
            self.by_hash.get(&built).map(|entry| entry.filed)
        })
    }

    /// See [`note_applied_head`].
    fn note_head(&mut self, block_hash: B256) {
        self.follows = true;
        // Without an entry the place is the next one: what is filed for this
        // head later comes no earlier. A chain whose heads are never filed
        // under their own hash (no deferred execution, a build taken over the
        // JSON engine) would otherwise never move the mark.
        let place = self.place(&block_hash).unwrap_or(self.next);
        self.heads.retain(|(known, _)| *known != block_hash);
        self.heads.push_back((block_hash, place));
        while self.heads.len() > HEADS {
            self.heads.pop_front();
        }
        self.drop_settled();
    }

    /// Drops the entries nothing can need any more.
    ///
    /// A block is executed on its parent's state, so its result is filed after
    /// its parent's. All that is still needed -- the applied head, the locked
    /// block, committed blocks not applied yet, their ancestors above the head
    /// -- was therefore filed no earlier than the head. Only what lies more
    /// than [`KEEP_BELOW`] places before the oldest of the last [`HEADS`]
    /// heads goes. Never by count: a head has as many executed children as
    /// there are views without a commit, and its own result outlasts them all.
    fn drop_settled(&mut self) {
        if !self.follows {
            while self.order.len() > KEEP_UNFOLLOWED {
                if let Some((_, old)) = self.order.pop_front() {
                    self.by_hash.remove(&old);
                }
            }
            return;
        }
        if self.heads.len() < HEADS {
            return;
        }
        let Some(mark) = self.heads.iter().map(|(_, place)| *place).min() else { return };
        while let Some(&(place, old)) = self.order.front() {
            if place.saturating_add(KEEP_BELOW) >= mark {
                break;
            }
            self.order.pop_front();
            self.by_hash.remove(&old);
        }
    }
}

static REGISTRY: Mutex<Option<Registry>> = Mutex::new(None);
type HistoricalReader = dyn Fn(&B256) -> Option<ExecutedFields> + Send + Sync;
static HISTORICAL_READER: Mutex<Option<std::sync::Arc<HistoricalReader>>> = Mutex::new(None);
/// Signalled on every access, for [`wait_for`].
static WRITTEN: std::sync::Condvar = std::sync::Condvar::new();

fn with_registry<T>(f: impl FnOnce(&mut Registry) -> T) -> T {
    let mut guard = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let registry = guard.get_or_insert_with(|| Registry {
        by_hash: HashMap::new(),
        order: VecDeque::new(),
        next: 0,
        heads: VecDeque::new(),
        follows: false,
        aliases: VecDeque::new(),
    });
    let out = f(registry);
    drop(guard);
    WRITTEN.notify_all();
    out
}

fn entry_mut(registry: &mut Registry, hash: B256) -> &mut Partial {
    if !registry.by_hash.contains_key(&hash) {
        let filed = registry.next;
        registry.next += 1;
        registry.order.push_back((filed, hash));
        registry.by_hash.insert(hash, Partial { filed, ..Default::default() });
        registry.drop_settled();
    }
    registry.by_hash.entry(hash).or_default()
}

/// Names a block the execution layer made its head: at the start, and at every
/// new head. It moves the mark below which results are dropped
/// ([`Registry::drop_settled`]). A call that is missed costs memory, not a
/// result.
pub fn note_applied_head(block_hash: B256) {
    with_registry(|registry| registry.note_head(block_hash));
}

/// Records the state root a block's execution produced.
pub fn remember_state_root(block_hash: B256, state_root: B256) {
    with_registry(|registry| entry_mut(registry, block_hash).set_root(state_root));
}

/// Records the receipt side of a block's execution, with the neutral
/// requests hash (a chain whose requests hash is not deferred).
pub fn remember_receipts(block_hash: B256, receipts_root: B256, logs_bloom: Bloom, gas_used: u64) {
    remember_receipts_with_requests(block_hash, receipts_root, logs_bloom, gas_used, NO_REQUESTS_HASH);
}

/// Records the receipt side of a block's execution with its requests hash:
/// on a profile-1 chain the EIP-7685 hash of the requests the execution
/// produced (AM25), [`NO_REQUESTS_HASH`] elsewhere.
pub fn remember_receipts_with_requests(block_hash: B256, receipts_root: B256, logs_bloom: Bloom, gas_used: u64, requests_hash: B256) {
    with_registry(|registry| {
        entry_mut(registry, block_hash).set_receipts((receipts_root, logs_bloom, gas_used, requests_hash));
    });
}

/// Records a block's whole result at once.
pub fn remember(block_hash: B256, fields: ExecutedFields) {
    with_registry(|registry| {
        let entry = entry_mut(registry, block_hash);
        entry.set_root(fields.state_root);
        entry.set_receipts((fields.receipts_root, fields.logs_bloom, fields.gas_used, fields.requests_hash));
    });
}

std::thread_local! {
    /// The run this thread records for ([`in_run`]).
    static RUN: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn current_run() -> Option<u64> {
    RUN.with(std::cell::Cell::get)
}

/// Runs `f`; what it records on this thread is the run `run`'s, read by that
/// run alone, until another writer records the same half or [`keep_run`];
/// [`forget_run`] removes it. For a run of blocks that may be refused as a whole.
pub fn in_run<T>(run: u64, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            RUN.with(|slot| slot.set(self.0));
        }
    }
    let _restore = Restore(RUN.with(|slot| slot.replace(Some(run))));
    f()
}

/// The run `run` was found good: what it recorded is read as any other result.
pub fn keep_run(run: u64) {
    with_registry(|registry| {
        for entry in registry.by_hash.values_mut() {
            for owner in [&mut entry.root_run, &mut entry.receipts_run] {
                if *owner == Some(run) {
                    *owner = None;
                }
            }
        }
    });
}

/// Removes what only the run `run` recorded: a refused execution's results are
/// not read by the block's child.
pub fn forget_run(run: u64) {
    with_registry(|registry| {
        for entry in registry.by_hash.values_mut() {
            if entry.root_run == Some(run) {
                (entry.state_root, entry.root_run) = (None, None);
            }
            if entry.receipts_run == Some(run) {
                (entry.receipts, entry.receipts_run) = (None, None);
            }
        }
        let Registry { by_hash, order, .. } = registry;
        by_hash.retain(|_, entry| entry.state_root.is_some() || entry.receipts.is_some());
        order.retain(|(_, hash)| by_hash.contains_key(hash));
    });
}

/// A block's execution result, once both halves are in: under `block_hash`,
/// or under the builder hash `block_hash` was noted as an alias of
/// ([`note_built`]).
pub fn get(block_hash: &B256) -> Option<ExecutedFields> {
    if let Some(fields) = with_registry(|registry| registry.complete(block_hash)) {
        return Some(fields);
    }
    let reader = HISTORICAL_READER.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()?;
    // Cold catch-up must not fill/evict the live result window with old blocks.
    // Invoke outside both locks: the reader may open a database transaction.
    reader(block_hash)
}

/// Installs a reader for already validated, persisted canonical ancestry.
/// It must return None for unknown or non-canonical hashes, never head fields.
pub fn set_historical_reader(reader: impl Fn(&B256) -> Option<ExecutedFields> + Send + Sync + 'static) {
    *HISTORICAL_READER.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(reader));
}

/// Reads deferred fields only from an exact, contiguous descendant chain.
/// The caller must obtain all headers from one canonical database snapshot and
/// enforce the chain's deferred fork/depth at the carrying header.
pub fn fields_from_descendants<H>(ancestor: &H, descendants: &[H], depth: u8) -> Option<ExecutedFields>
where
    H: alloy_consensus::Sealable + alloy_consensus::BlockHeader + AsRef<alloy_consensus::Header>,
{
    fields_from_descendants_deferring_requests(ancestor, descendants, depth, false)
}

/// [`fields_from_descendants`], reading the carried requests hash too when
/// `requests_deferred` (a profile-1 chain, AM25).
///
/// `H` is the chain's own header type: the links are compared by its hash,
/// which covers every field the chain's headers carry.
pub fn fields_from_descendants_deferring_requests<H>(
    ancestor: &H,
    descendants: &[H],
    depth: u8,
    requests_deferred: bool,
) -> Option<ExecutedFields>
where
    H: alloy_consensus::Sealable + alloy_consensus::BlockHeader + AsRef<alloy_consensus::Header>,
{
    if !(1..=2).contains(&depth) || descendants.len() != usize::from(depth) { return None; }
    let mut parent = ancestor;
    for child in descendants {
        if child.number() != parent.number().checked_add(1)? || child.parent_hash() != parent.hash_slow() { return None; }
        parent = child;
    }
    Some(fields_from_child_header_deferring_requests(parent.as_ref(), requests_deferred))
}

/// Notes that the block consensus sealed as `sealed` is the one this node's
/// builder filed as `built` (`docs/DEFERRED_DEPTH_2_DESIGN.md` item 5).
///
/// A leader's own block has two hashes: its result is filed under the
/// builder's the moment its build ends, and copied to the sealed one only at
/// the own-block hand-off, about two cycles after the seal. At depth 1 the
/// child's seal finds the parent through the builder hash it is handed; at
/// depth 2 the child needs its *grandparent's* result, named only by the
/// parent header's `parent_hash` (a sealed hash), before that hand-off has
/// run. Noted where a build on the block is requested -- one block before it
/// becomes a grandparent; a block re-sealed after a view change gets its new
/// sealed hash noted the same way. [`get`] and [`wait_for`] follow it.
pub fn note_built(sealed: B256, built: B256) {
    if sealed == built {
        return;
    }
    with_registry(|registry| {
        registry.aliases.retain(|(known, _)| *known != sealed);
        registry.aliases.push_back((sealed, built));
        while registry.aliases.len() > ALIASES_KEPT {
            registry.aliases.pop_front();
        }
    });
}

/// The builder hash `sealed` was noted as, if any.
pub fn built_of(sealed: &B256) -> Option<B256> {
    with_registry(|registry| registry.aliases.iter().rev().find(|(known, _)| known == sealed).map(|(_, built)| *built))
}

/// Which half of `block_hash`'s entry (or of the builder hash it was noted
/// as) is still missing: "none" when complete, "`state_root`", "receipts",
/// or "both" (no entry yet). Diagnostic: the builder's seal names what its
/// wait for the carried ancestor's fields was on.
#[allow(clippy::match_same_arms)] // arms are kept apart to document each case
pub fn missing_half(block_hash: &B256) -> &'static str {
    // Read only: no `with_registry`, whose notify would wake every waiter.
    let guard = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.as_ref().map_or("both", |registry| {
        let entry = registry.by_hash.get(block_hash).copied().or_else(|| {
            let built = registry.aliases.iter().rev().find(|(sealed, _)| sealed == block_hash)?.1;
            registry.by_hash.get(&built).copied()
        });
        match entry.map(Partial::readable) {
            None => "both",
            Some(Partial { state_root: None, receipts: None, .. }) => "both",
            Some(Partial { state_root: None, .. }) => "state_root",
            Some(Partial { receipts: None, .. }) => "receipts",
            Some(_) => "none",
        }
    })
}

/// [`get`], waiting up to `timeout` for the fields to be recorded: a parent
/// sealed before its finish (`docs/PHASE_D_DEFERRED_EXECUTION.md` section 13)
/// records them a moment after its child's build has started.
pub fn wait_for(block_hash: &B256, timeout: std::time::Duration) -> Option<ExecutedFields> {
    if let Some(fields) = get(block_hash) { return Some(fields); }
    let deadline = std::time::Instant::now() + timeout;
    let mut guard = REGISTRY.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        if let Some(found) = guard.as_ref().and_then(|registry| registry.complete(block_hash)) {
            return Some(found);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let (g, _) = WRITTEN.wait_timeout(guard, deadline - now).unwrap_or_else(std::sync::PoisonError::into_inner);
        guard = g;
    }
}

/// Seeds the registry with a block whose execution the chain already holds
/// -- at startup, the persisted head, so the first header after a restart
/// can be assembled and checked. Before the fork every header carries its
/// own execution, so a pre-fork block's fields are its header's.
pub fn seed_from_header(block_hash: B256, header: &alloy_consensus::Header) {
    remember(
        block_hash,
        ExecutedFields {
            state_root: header.state_root,
            receipts_root: header.receipts_root,
            logs_bloom: header.logs_bloom,
            gas_used: header.gas_used,
            requests_hash: NO_REQUESTS_HASH,
        },
    );
}

/// The execution fields a header at or past the fork carries, read from that
/// header. The name is historical: the fields are those of the header's
/// depth-D ancestor (`deferredExecutionDepth`, `docs/DEFERRED_DEPTH_2_DESIGN.md`),
/// the parent at depth 1 and the parent's parent at depth 2.
///
/// The requests hash is the neutral [`NO_REQUESTS_HASH`]: off profile 1 it is
/// not a deferred field. A profile-1 caller uses
/// [`fields_from_child_header_deferring_requests`].
pub const fn fields_from_child_header(child: &alloy_consensus::Header) -> ExecutedFields {
    fields_from_child_header_deferring_requests(child, false)
}

/// [`fields_from_child_header`], with the header's requests hash among the
/// carried fields when `requests_deferred` (a profile-1 chain, AM25: header N
/// carries block N-1's EIP-7685 requests hash). A header without one reads
/// as carrying the hash of no requests; the header rules refuse it anyway.
pub const fn fields_from_child_header_deferring_requests(child: &alloy_consensus::Header, requests_deferred: bool) -> ExecutedFields {
    let requests_hash = match (requests_deferred, child.requests_hash) {
        (true, Some(hash)) => hash,
        _ => NO_REQUESTS_HASH,
    };
    ExecutedFields {
        state_root: child.state_root,
        receipts_root: child.receipts_root,
        logs_bloom: child.logs_bloom,
        gas_used: child.gas_used,
        requests_hash,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The registry is process-global: the eviction test floods it past
    /// its bound, which would evict the alias test's entries mid-run.
    /// Tests that touch it hold this lock.
    static REGISTRY_TESTS: Mutex<()> = Mutex::new(());

    pub(crate) fn serialized() -> std::sync::MutexGuard<'static, ()> {
        REGISTRY_TESTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The registry's rules on a registry of the test's own.
    fn registry(follows: bool) -> Registry {
        Registry { by_hash: HashMap::new(), order: VecDeque::new(), next: 0, heads: VecDeque::new(), follows, aliases: VecDeque::new() }
    }

    fn block(line: &str, n: usize) -> B256 {
        alloy_primitives::keccak256(format!("{line} {n}"))
    }

    fn file(registry: &mut Registry, hash: B256) {
        let entry = entry_mut(registry, hash);
        entry.set_root(hash);
        entry.set_receipts((hash, Bloom::ZERO, 1, NO_REQUESTS_HASH));
    }

    fn apply(registry: &mut Registry, hash: B256) {
        assert!(registry.complete(&hash).is_some(), "an applied head has a result");
        registry.note_head(hash);
    }

    /// A chain of `n` applied blocks: enough of them and the mark moves.
    fn chain(registry: &mut Registry, n: usize) {
        for i in 0..n {
            file(registry, block("chain", i));
            apply(registry, block("chain", i));
        }
    }

    /// Ruling 54: no commit for thousands of views, a child of the head
    /// executed in every one. By count the head's own result went after 256
    /// of them, and no child could be checked any more.
    #[test]
    fn a_stall_costs_no_result_from_the_head_on() {
        let mut registry = registry(true);
        chain(&mut registry, HEADS + 10);
        let head = block("chain", HEADS + 9);
        for i in 0..8192 {
            file(&mut registry, block("child", i));
        }
        assert!(registry.complete(&head).is_some(), "the head");
        // The lock is on the first child; then its children, and the head's again.
        let locked = block("child", 0);
        for i in 0..8192 {
            file(&mut registry, block("grandchild", i));
            file(&mut registry, block("late child", i));
        }
        assert!(registry.complete(&locked).is_some(), "the locked block");
        assert!(registry.complete(&head).is_some(), "the head");
        // At depth 2 a child of the head carries the head's parent's result.
        assert!(registry.complete(&block("chain", HEADS + 8)).is_some(), "the head's parent");
    }

    /// A node just started: what was filed long before its first head stays
    /// until enough heads are known.
    #[test]
    fn nothing_is_dropped_before_enough_heads_are_known() {
        let mut registry = registry(true);
        let early = block("early", 0);
        file(&mut registry, early);
        for i in 0..4096 {
            file(&mut registry, block("child", i));
        }
        chain(&mut registry, HEADS - 1);
        assert!(registry.complete(&early).is_some(), "one head short");
        assert_eq!(registry.order.len(), 4096 + HEADS);
        file(&mut registry, block("chain", HEADS - 1));
        apply(&mut registry, block("chain", HEADS - 1));
        assert!(registry.complete(&early).is_none());
    }

    /// Heads never filed under their own hash, one build filed for each: the
    /// number kept is bounded all the same.
    #[test]
    fn heads_without_a_result_move_the_mark_too() {
        let mut registry = registry(true);
        for i in 0..10_000 {
            file(&mut registry, block("built", i));
            registry.note_head(block("sealed", i));
        }
        assert!(registry.order.len() <= HEADS + KEEP_BELOW as usize + 1, "{}", registry.order.len());
        assert!(registry.complete(&block("built", 9_999 - KEEP_BELOW as usize)).is_some());
    }

    #[test]
    fn a_running_chain_keeps_a_bounded_number() {
        let mut registry = registry(true);
        let n = 10 * (HEADS + KEEP_BELOW as usize);
        chain(&mut registry, n);
        let kept = HEADS + KEEP_BELOW as usize;
        assert_eq!((registry.order.len(), registry.by_hash.len()), (kept, kept));
        assert!(registry.complete(&block("chain", n - kept)).is_some());
        assert!(registry.complete(&block("chain", n - kept - 1)).is_none());
    }

    /// A head that moves back to an old block holds the mark there.
    #[test]
    fn the_mark_is_the_oldest_of_the_last_heads() {
        let mut registry = registry(true);
        chain(&mut registry, HEADS + 100);
        let back = block("chain", 100);
        apply(&mut registry, back);
        assert_eq!(registry.heads.iter().filter(|(hash, _)| *hash == back).count(), 1);
        for i in 0..HEADS - 1 {
            for j in 0..100 {
                file(&mut registry, block("fork", 100 * i + j));
            }
            apply(&mut registry, block("fork", 100 * i));
            assert!(registry.complete(&back).is_some(), "still among the last heads, {i}");
        }
        assert!(registry.order.len() > 10 * KEEP_BELOW as usize);
        // Out of the last heads: it goes once the oldest of them is far above it.
        for i in 0..2 * KEEP_BELOW as usize / 100 {
            file(&mut registry, block("later", i));
            apply(&mut registry, block("later", i));
        }
        assert!(registry.complete(&back).is_none(), "no longer one of them, and far below");
    }

    /// Through the public calls: a leader's own block is a head under its
    /// sealed hash while its result lies under the builder's; a head not whole
    /// yet has its entry's place, an unknown one the next; a refused run leaves
    /// no trace in the order.
    #[test]
    fn heads_take_the_place_of_their_entry() {
        let _serial = serialized();
        let saved = REGISTRY.lock().unwrap().take();
        let fields = |hash| ExecutedFields { state_root: hash, receipts_root: hash, logs_bloom: Bloom::ZERO, gas_used: 1, requests_hash: NO_REQUESTS_HASH };
        let (sealed, built, half) = (block("sealed", 0), block("built", 0), block("half", 0));
        remember(built, fields(built));
        note_built(sealed, built);
        note_applied_head(sealed);
        remember_state_root(half, half);
        note_applied_head(half);
        note_applied_head(block("unknown", 0));
        with_registry(|registry| assert_eq!(registry.heads, [(sealed, 0), (half, 1), (block("unknown", 0), 2)]));
        for i in 0..2 * KEEP_UNFOLLOWED {
            remember(block("child", i), fields(built));
        }
        assert_eq!(get(&sealed), Some(fields(built)));
        in_run(77, || remember(block("refused", 0), fields(built)));
        forget_run(77);
        with_registry(|registry| assert_eq!(registry.order.len(), registry.by_hash.len()));
        *REGISTRY.lock().unwrap() = saved;
    }

    #[test]
    fn deferred_history_requires_the_exact_descendant_ancestry_and_depth() {
        let ancestor = alloy_consensus::Header { number: 151, state_root: B256::repeat_byte(1), ..Default::default() };
        let child = alloy_consensus::Header { number: 152, parent_hash: ancestor.hash_slow(), state_root: B256::repeat_byte(2), ..Default::default() };
        let carrying = alloy_consensus::Header { number: 153, parent_hash: child.hash_slow(), state_root: B256::repeat_byte(3), gas_used: 21_000, ..Default::default() };
        assert_eq!(fields_from_descendants(&ancestor, &[child.clone(), carrying.clone()], 2), Some(fields_from_child_header(&carrying)));
        assert_ne!(fields_from_child_header(&ancestor), fields_from_child_header(&carrying));
        assert_eq!(fields_from_descendants(&ancestor, std::slice::from_ref(&child), 2), None);
        assert_eq!(fields_from_descendants(&ancestor, &[child.clone(), carrying.clone()], 1), None);
        let mut wrong = carrying;
        wrong.parent_hash = B256::ZERO;
        assert_eq!(fields_from_descendants(&ancestor, &[child.clone(), wrong], 2), None);
        let mut gap = child.clone();
        gap.number += 1;
        assert_eq!(fields_from_descendants(&ancestor, &[gap], 1), None);
        assert_eq!(fields_from_descendants(&ancestor, std::slice::from_ref(&child), 1), Some(fields_from_child_header(&child)));
    }

    #[test]
    fn historical_reads_do_not_evict_live_fields_or_replace_cached_aliases() {
        let _serial = serialized();
        let hot = alloy_primitives::keccak256(b"hot deferred historical resolver test");
        let live = ExecutedFields { state_root: B256::repeat_byte(9), receipts_root: B256::repeat_byte(8), logs_bloom: Bloom::default(), gas_used: 1, requests_hash: NO_REQUESTS_HASH };
        remember(hot, live);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        set_historical_reader(move |hash| {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (*hash != B256::ZERO).then_some(ExecutedFields { state_root: *hash, ..live })
        });
        assert_eq!(get(&hot), Some(live));
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        for n in 1..=(KEEP_UNFOLLOWED + 4) {
            let hash = alloy_primitives::keccak256(n.to_le_bytes());
            assert_eq!(get(&hash).unwrap().state_root, hash);
        }
        assert_eq!(get(&hot), Some(live), "cold history did not occupy the live window");
        assert_eq!(get(&B256::ZERO), None);
        let cold = alloy_primitives::keccak256(b"historical wait");
        assert_eq!(wait_for(&cold, std::time::Duration::ZERO).unwrap().state_root, cold);
        *HISTORICAL_READER.lock().unwrap() = None;
    }

    #[test]
    fn an_entry_is_complete_only_with_both_halves_and_old_ones_fall_out() {
        let _serial = serialized();
        let h = |b: u8| B256::repeat_byte(b);
        remember_state_root(h(1), h(0xA1));
        assert_eq!(get(&h(1)), None);
        remember_receipts(h(1), h(0xB1), Bloom::default(), 21_000);
        assert_eq!(
            get(&h(1)),
            Some(ExecutedFields { state_root: h(0xA1), receipts_root: h(0xB1), logs_bloom: Bloom::default(), gas_used: 21_000, requests_hash: NO_REQUESTS_HASH })
        );
        for i in 0..(KEEP_UNFOLLOWED as u32 + 8) {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&(i + 100).to_le_bytes());
            remember(B256::from(bytes), ExecutedFields { state_root: h(2), receipts_root: h(3), logs_bloom: Bloom::default(), gas_used: 1, requests_hash: NO_REQUESTS_HASH });
        }
        assert_eq!(get(&h(1)), None, "the oldest entries are evicted");
    }

    #[test]
    fn a_sealed_hash_noted_as_an_alias_finds_the_builders_entry() {
        let _serial = serialized();
        let h = |b: u8| B256::repeat_byte(b);
        let fields = ExecutedFields { state_root: h(0xC1), receipts_root: h(0xC2), logs_bloom: Bloom::default(), gas_used: 7, requests_hash: NO_REQUESTS_HASH };
        // Filed under the builder's hash only, as a leader's own block is.
        remember(h(0x31), fields);
        assert_eq!(get(&h(0x32)), None, "nothing under the sealed hash yet");
        note_built(h(0x32), h(0x31));
        assert_eq!(built_of(&h(0x32)), Some(h(0x31)));
        assert_eq!(get(&h(0x32)), Some(fields));
        // A waiter on the sealed hash is woken by the builder's entry.
        let waiter = std::thread::spawn(move || wait_for(&h(0x34), std::time::Duration::from_secs(2)));
        note_built(h(0x34), h(0x33));
        std::thread::sleep(std::time::Duration::from_millis(30));
        remember(h(0x33), fields);
        assert_eq!(waiter.join().expect("the waiter"), Some(fields));
        // Re-sealed after a view change: the new sealed hash follows too, and
        // re-noting a sealed hash replaces its builder hash.
        note_built(h(0x35), h(0x31));
        assert_eq!(get(&h(0x35)), Some(fields));
        note_built(h(0x35), h(0x36));
        assert_eq!(get(&h(0x35)), None, "the newer note wins");
        // A self-alias is never noted; old aliases fall out.
        note_built(h(0x37), h(0x37));
        assert_eq!(built_of(&h(0x37)), None);
        for i in 0..(ALIASES_KEPT as u8 + 2) {
            note_built(h(0x40 + i), h(0x31));
        }
        assert_eq!(built_of(&h(0x32)), None, "the oldest aliases are evicted");
    }

    /// What only an unfinished run recorded completes nobody else's result.
    #[test]
    fn a_runs_halves_are_read_by_the_run_alone() {
        let _serial = serialized();
        let block = B256::repeat_byte(0xe7);
        let (run, wrong, right) = (u64::MAX - 7, B256::repeat_byte(0xbd), B256::repeat_byte(0xbe));
        in_run(run, || remember_state_root(block, wrong));
        remember_receipts(block, B256::ZERO, Bloom::ZERO, 0);
        assert_eq!((missing_half(&block), get(&block)), ("state_root", None));
        assert_eq!(wait_for(&block, std::time::Duration::from_millis(1)), None);
        in_run(run + 1, || assert_eq!(get(&block), None, "another run"));
        in_run(run, || assert_eq!(get(&block).map(|fields| fields.state_root), Some(wrong)));
        // The live execution's own half replaces it, and is the one that stays.
        remember_state_root(block, right);
        in_run(run, || remember_state_root(block, wrong));
        forget_run(run);
        assert_eq!(get(&block).map(|fields| fields.state_root), Some(right));
        // A run found good: its halves are everybody's.
        let kept = B256::repeat_byte(0xe8);
        in_run(run, || {
            remember_state_root(kept, right);
            remember_receipts(kept, B256::ZERO, Bloom::ZERO, 0);
        });
        assert_eq!(missing_half(&kept), "both");
        keep_run(run);
        forget_run(run);
        assert_eq!(missing_half(&kept), "none");
    }
}
