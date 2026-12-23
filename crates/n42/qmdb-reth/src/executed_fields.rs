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
//! The registry holds the last [`KEEP`] results, and a block's children are
//! results too: a parent that gets more than that many of them (views that
//! end without a commit each build another) must not lose its own. A result
//! that is read is therefore as recent as one just recorded. Beside that three
//! blocks have a place of their own, which only their successor in the same
//! role takes: the applied head ([`set_applied_head`]), the last committed
//! block ([`set_last_committed`]) and the block consensus is locked on
//! ([`set_locked`]), which nothing reads while proposals on a lower parent
//! are executed. Places and not a shared window: blocks that move up in one
//! role must not push out the one execution has to go on from. No role is about an entry: a place given to a block not
//! executed yet holds its result once it is filed. Until then the last block
//! in that role with a result keeps its own ([`Role`]).
//!
//! At depth 2 a child carries its grandparent's result, and a place holds the
//! block's own only: what a child of a placed block needs is kept by the reads
//! of that block's siblings and by [`touch`], not by a place.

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

    /// Whether both halves are in and neither is an unfinished run's.
    const fn finished(&self) -> bool {
        self.state_root.is_some() && self.receipts.is_some() && self.root_run.is_none() && self.receipts_run.is_none()
    }

    fn complete(&self) -> Option<ExecutedFields> {
        let entry = self.readable();
        let (receipts_root, logs_bloom, gas_used, requests_hash) = entry.receipts?;
        Some(ExecutedFields { state_root: entry.state_root?, receipts_root, logs_bloom, gas_used, requests_hash })
    }
}

/// Blocks kept; a validator needs the parent, a builder the parent, a
/// restart the persisted head -- a few views' worth, generously.
const KEEP: usize = 256;

/// Sealed-to-built aliases kept ([`note_built`]): a depth-2 build needs its
/// grandparent's, noted one block earlier; a few views of re-seals besides.
const ALIASES_KEPT: usize = 16;

/// A block with a place of its own ([`Registry`]).
#[derive(Debug, Default, Clone, Copy)]
struct Role {
    /// The block in the role, executed here or not.
    block: Option<B256>,
    /// The last block in the role before it that had a result. The new one is
    /// executed on it or on its descendants, so it keeps its place while the
    /// new one has no result.
    before: Option<B256>,
}

struct Registry {
    by_hash: HashMap<B256, Partial>,
    /// The hashes of `by_hash`, the least recently recorded or read first.
    order: VecDeque<B256>,
    /// The block execution has made canonical.
    applied: Role,
    /// The last block consensus committed, as far as this node was told.
    committed: Role,
    /// Its number.
    committed_number: Option<u64>,
    /// The block consensus is locked on, committed or not.
    locked: Role,
    /// `(sealed, built)`, oldest first: a leader's own block is filed under
    /// the hash its builder gave it and is known to its descendants by the
    /// hash consensus sealed.
    aliases: VecDeque<(B256, B256)>,
}

impl Registry {
    fn new() -> Self {
        Self { by_hash: HashMap::new(), order: VecDeque::new(), applied: Role::default(), committed: Role::default(), committed_number: None, locked: Role::default(), aliases: VecDeque::new() }
    }

    /// The builder hash `hash` is an alias of, if it is one.
    fn built_of(&self, hash: &B256) -> Option<B256> {
        self.aliases.iter().rev().find(|(sealed, _)| sealed == hash).map(|(_, built)| *built)
    }

    /// The complete entry under `hash`, or under the builder hash `hash` is
    /// an alias of; found, it is the most recent one again.
    fn complete(&mut self, hash: &B256) -> Option<ExecutedFields> {
        let complete = |hash: B256| Some((hash, self.by_hash.get(&hash)?.complete()?));
        let (filed, fields) = complete(*hash).or_else(|| complete(self.built_of(hash)?))?;
        self.refresh(&filed);
        Some(fields)
    }

    /// Makes the entry filed under `hash` the most recent one.
    fn refresh(&mut self, hash: &B256) {
        // From the back: what is read is nearly always recent.
        if let Some(at) = self.order.iter().rposition(|known| known == hash)
            && at + 1 < self.order.len()
            && let Some(hash) = self.order.remove(at)
        {
            self.order.push_back(hash);
        }
    }

    /// Whether `hash`'s result is here, complete and readable by everybody.
    fn has_result(&self, hash: &B256) -> bool {
        let finished = |hash: &B256| self.by_hash.get(hash).is_some_and(Partial::finished);
        finished(hash) || self.built_of(hash).is_some_and(|built| finished(&built))
    }

    /// `role` with `block` in it.
    fn moved(&self, role: Role, block: B256) -> Role {
        match role.block {
            Some(old) if old == block => role,
            Some(old) if self.has_result(&old) => Role { block: Some(block), before: Some(old) },
            _ => Role { block: Some(block), before: role.before },
        }
    }

    /// Whether `hash` has a place: it is in one of the three roles, or was
    /// and the block that took over has no result yet.
    fn has_place(&self, hash: &B256) -> bool {
        [self.applied, self.committed, self.locked].iter().any(|role| {
            role.block.as_ref() == Some(hash)
                || (role.before.as_ref() == Some(hash) && !role.block.is_some_and(|block| self.has_result(&block)))
        })
    }

    /// Whether the entry filed under `hash` is the result of a block with a
    /// place, under its own hash or its builder's.
    fn is_kept(&self, hash: &B256) -> bool {
        self.has_place(hash) || self.aliases.iter().any(|(sealed, built)| built == hash && self.has_place(sealed))
    }

    /// Drops the oldest entries over [`KEEP`], passing over those with a place.
    fn evict(&mut self) {
        while self.order.len() > KEEP {
            let Some(at) = self.order.iter().position(|hash| !self.is_kept(hash)) else { return };
            if let Some(old) = self.order.remove(at) {
                self.by_hash.remove(&old);
            }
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
    let registry = guard.get_or_insert_with(Registry::new);
    let out = f(registry);
    drop(guard);
    WRITTEN.notify_all();
    out
}

fn entry_mut(registry: &mut Registry, hash: B256) -> &mut Partial {
    if !registry.by_hash.contains_key(&hash) {
        registry.order.push_back(hash);
        registry.evict();
    }
    registry.by_hash.entry(hash).or_default()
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
        order.retain(|hash| by_hash.contains_key(hash));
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
pub fn fields_from_descendants(ancestor: &alloy_consensus::Header, descendants: &[alloy_consensus::Header], depth: u8) -> Option<ExecutedFields> {
    fields_from_descendants_deferring_requests(ancestor, descendants, depth, false)
}

/// [`fields_from_descendants`], reading the carried requests hash too when
/// `requests_deferred` (a profile-1 chain, AM25).
pub fn fields_from_descendants_deferring_requests(
    ancestor: &alloy_consensus::Header,
    descendants: &[alloy_consensus::Header],
    depth: u8,
    requests_deferred: bool,
) -> Option<ExecutedFields> {
    if !(1..=2).contains(&depth) || descendants.len() != usize::from(depth) { return None; }
    let mut parent = ancestor;
    for child in descendants {
        if child.number != parent.number.checked_add(1)? || child.parent_hash != parent.hash_slow() { return None; }
        parent = child;
    }
    Some(fields_from_child_header_deferring_requests(parent, requests_deferred))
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
            // The result of a block with a place may be filed under its builder's hash alone.
            let at = registry.aliases.iter().position(|(known, _)| !registry.has_place(known)).unwrap_or(0);
            registry.aliases.remove(at);
        }
    });
}

/// The builder hash `sealed` was noted as, if any.
pub fn built_of(sealed: &B256) -> Option<B256> {
    with_registry(|registry| registry.built_of(sealed))
}

/// `block_hash` is the applied (canonical) head: its result stays, whatever
/// else is recorded or read, until another block is the head and has a result.
pub fn set_applied_head(block_hash: B256) {
    with_registry(|registry| {
        registry.applied = registry.moved(registry.applied, block_hash);
        registry.evict();
    });
}

/// `block_hash` is the last committed block this node was told of: its result
/// stays until a higher one is committed and has a result. A number not above
/// the last one is ignored. Never touches the other places.
///
/// The validator tells a commit once its forkchoice was answered VALID, so
/// commits ahead of execution do not come here from it; a block without a
/// result is taken all the same.
pub fn set_last_committed(number: u64, block_hash: B256) {
    with_registry(|registry| {
        if registry.committed_number.is_none_or(|last| number > last) {
            registry.committed = registry.moved(registry.committed, block_hash);
            registry.committed_number = Some(number);
            registry.evict();
        }
    });
}

/// Consensus is locked on `block_hash`: its result stays until the lock is on
/// another block that has a result, and does so from the moment it is filed
/// when the block is not executed, or not even held, here. The validator is
/// the one writer and its last word counts. Never touches the other places.
pub fn set_locked(block_hash: B256) {
    with_registry(|registry| {
        registry.locked = registry.moved(registry.locked, block_hash);
        registry.evict();
    });
}

/// The block that has the last committed block's place.
pub fn last_committed() -> Option<(u64, B256)> {
    with_registry(|registry| registry.committed_number.zip(registry.committed.block))
}

/// Makes `block_hash`'s result as recent as one just recorded, without
/// reading it: for a block whose children's children will ask for it.
pub fn touch(block_hash: &B256) {
    with_registry(|registry| {
        let built = registry.built_of(block_hash);
        for hash in std::iter::once(*block_hash).chain(built) {
            registry.refresh(&hash);
        }
    });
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
        if let Some(found) = guard.as_mut().and_then(|registry| registry.complete(block_hash)) {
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
    /// `KEEP` entries, which would evict the alias test's entries mid-run.
    /// Tests that touch it hold this lock.
    static REGISTRY_TESTS: Mutex<()> = Mutex::new(());

    pub(crate) fn serialized() -> std::sync::MutexGuard<'static, ()> {
        REGISTRY_TESTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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
        for n in 1..=(KEEP + 4) {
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
        for i in 0..(KEEP as u32 + 8) {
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

    fn numbered(tag: u8, n: usize) -> B256 {
        alloy_primitives::keccak256([&[tag][..], &n.to_le_bytes()].concat())
    }

    fn some_fields(b: u8) -> ExecutedFields {
        ExecutedFields { state_root: B256::repeat_byte(b), receipts_root: B256::repeat_byte(b), logs_bloom: Bloom::default(), gas_used: 1, requests_hash: NO_REQUESTS_HASH }
    }

    /// A parent every sibling's check reads stays, however many siblings are
    /// filed, each under the builder's hash and the sealed one.
    #[test]
    fn a_result_that_is_read_outlives_its_own_children() {
        let _serial = serialized();
        let (parent, fields) = (numbered(0x70, 0), some_fields(0x70));
        remember(parent, fields);
        for n in 0..=KEEP {
            assert_eq!(get(&parent), Some(fields), "build {n}");
            remember(numbered(0x71, n), some_fields(0x71));
            remember(numbered(0x72, n), some_fields(0x71));
        }
        assert_eq!(wait_for(&parent, std::time::Duration::ZERO), Some(fields));
        assert_eq!(get(&numbered(0x71, 0)), None, "an unread sibling falls out");
    }

    /// The same for a parent known by its sealed hash and filed under the
    /// builder's: the read refreshes the entry the alias leads to.
    #[test]
    fn a_result_read_through_its_alias_outlives_its_children() {
        let _serial = serialized();
        let (sealed, built, fields) = (numbered(0x73, 0), numbered(0x73, 1), some_fields(0x73));
        remember(built, fields);
        note_built(sealed, built);
        for n in 0..=KEEP {
            assert_eq!(get(&sealed), Some(fields), "build {n}");
            remember(numbered(0x74, n), some_fields(0x74));
        }
        assert_eq!(get(&sealed), Some(fields));
    }

    fn sizes() -> (usize, usize, usize) {
        with_registry(|registry| (registry.by_hash.len(), registry.order.len(), registry.aliases.len()))
    }

    /// Empties the places: the committed one only moves forward.
    fn no_places() {
        with_registry(|registry| {
            (registry.applied, registry.committed, registry.locked) = (Role::default(), Role::default(), Role::default());
            registry.committed_number = None;
        });
    }

    /// 257 children of a parent nobody reads: others' proposals (one entry
    /// each) and own builds (one under the builder's hash, one under the
    /// sealed), and as many noted aliases.
    fn many_children(tag: u8) {
        for n in 0..257 {
            remember(numbered(tag, n), some_fields(tag));
        }
        for n in 1_000..1_257 {
            remember(numbered(tag, n), some_fields(tag));
            remember(numbered(tag, n + 1_000), some_fields(tag));
            note_built(numbered(tag, n + 1_000), numbered(tag, n));
        }
        assert_eq!(sizes(), (KEEP, KEEP, ALIASES_KEPT), "bounded");
    }

    /// The applied head and the last committed block keep their results, read
    /// or not, filed under their own hash or their builder's; a successor in
    /// the role takes the place.
    #[test]
    fn the_head_and_the_last_commit_outlive_any_number_of_children() {
        let _serial = serialized();
        let chain = |n: usize| numbered(0x75, n);
        for under_alias in [false, true] {
            no_places();
            for n in [10, 12] {
                let at = if under_alias { numbered(0x76, n) } else { chain(n) };
                remember(at, some_fields(n as u8));
                note_built(chain(n), at);
            }
            // The same block in both roles, then a head ahead of the commit.
            set_applied_head(chain(10));
            set_last_committed(10, chain(10));
            many_children(0x77);
            assert_eq!(get(&chain(10)), Some(some_fields(10)), "alias {under_alias}");
            remember(numbered(0x76, 12), some_fields(12));
            note_built(chain(12), numbered(0x76, 12));
            set_applied_head(chain(12));
            many_children(0x78);
            assert_eq!(get(&chain(10)), Some(some_fields(10)), "the commit, alias {under_alias}");
            assert_eq!(get(&chain(12)), Some(some_fields(12)), "the head, alias {under_alias}");
            // The commit follows: block 10 has no place any more.
            set_last_committed(12, chain(12));
            set_last_committed(11, chain(10));
            many_children(0x79);
            assert_eq!(get(&chain(10)), None, "alias {under_alias}");
            assert_eq!(get(&chain(12)), Some(some_fields(12)));
        }
        no_places();
    }

    /// More blocks than the registry holds are named as committed ahead of the
    /// head (this node's validator names only applied ones): they do not cost
    /// the applied head its result, and the last one's is kept from the moment
    /// it is filed.
    #[test]
    fn commits_ahead_of_execution_do_not_push_out_the_applied_head() {
        let _serial = serialized();
        no_places();
        let chain = |n: usize| numbered(0x7a, n);
        let last = 2 * KEEP;
        remember(chain(0), some_fields(1));
        set_applied_head(chain(0));
        for n in 1..=last {
            set_last_committed(n as u64, chain(n));
        }
        many_children(0x7b);
        // Execution finds its parent and catches up, the committed blocks'
        // children crowding in at every step.
        for n in 1..=last {
            assert_eq!(get(&chain(n - 1)), Some(some_fields(1)), "the parent of block {n}");
            remember(chain(n), some_fields(1));
            set_applied_head(chain(n));
            if n % 100 == 0 {
                many_children(0x7c);
            }
            assert!(sizes().0 <= KEEP);
        }
        // The other order: the last commit is filed first, ahead of the head.
        set_last_committed(last as u64 + 9, chain(last + 9));
        many_children(0x7d);
        remember(chain(last + 9), some_fields(9));
        many_children(0x7e);
        assert_eq!(get(&chain(last + 9)), Some(some_fields(9)));
        assert_eq!(get(&chain(last)), Some(some_fields(1)), "the applied head, more than 256 entries later");
        no_places();
    }

    /// The head runs further ahead of the last commit than the registry is
    /// long: both ends stay, what lies between them goes with age.
    #[test]
    fn a_head_far_above_the_last_commit_costs_neither_its_result() {
        let _serial = serialized();
        no_places();
        let chain = |n: usize| numbered(0x84, n);
        set_last_committed(1, chain(1));
        for n in 1..=(2 * KEEP) {
            remember(chain(n), some_fields(1));
            set_applied_head(chain(n));
        }
        many_children(0x85);
        assert_eq!(get(&chain(1)), Some(some_fields(1)), "the last commit");
        assert_eq!(get(&chain(2 * KEEP)), Some(some_fields(1)), "the head");
        assert_eq!(get(&chain(2 * KEEP - 1)), None);
        no_places();
    }

    /// Locked on J while others' proposals on J's parent P are executed: J is
    /// read by nobody, and a child of it must still be checked. Its place is
    /// taken before J is executed, holds a result filed under the builder's
    /// hash through any number of later aliases, and is freed by the next lock.
    #[test]
    fn the_locked_blocks_result_outlives_the_children_of_its_parent() {
        let _serial = serialized();
        for under_alias in [false, true] {
            no_places();
            let block = |n: usize| numbered(0x86 + u8::from(under_alias), n);
            let (commit, head, lock, next) = (block(0), block(1), block(2), block(3));
            for hash in [commit, head] {
                remember(hash, some_fields(1));
            }
            set_last_committed(1, commit);
            set_applied_head(head);
            set_locked(lock);
            many_children(0x88);
            assert_eq!(missing_half(&lock), "both", "locked before it is executed");
            if under_alias {
                note_built(lock, block(4));
                remember(block(4), some_fields(2));
            } else {
                remember(lock, some_fields(2));
            }
            many_children(0x89);
            assert_eq!(get(&lock), Some(some_fields(2)), "a child of the lock has a verdict, alias {under_alias}");
            // The lock moves on; the others keep theirs.
            remember(next, some_fields(3));
            set_locked(next);
            many_children(0x8a);
            assert_eq!(get(&lock), None, "alias {under_alias}");
            assert_eq!(get(&next), Some(some_fields(3)));
            assert_eq!((get(&commit), get(&head)), (Some(some_fields(1)), Some(some_fields(1))));
            // A lock on a block with a place already costs nobody anything.
            set_locked(head);
            many_children(0x8b);
            assert_eq!((get(&commit), get(&head)), (Some(some_fields(1)), Some(some_fields(1))));
        }
        no_places();
    }

    /// A role that moves to a block without a result here (the lock on a block
    /// whose body has not come) leaves the last block that has one its place,
    /// through any number of such moves and until the new block's result is
    /// complete for everybody: the new block is executed on the old one.
    #[test]
    fn a_role_that_moves_to_a_block_without_a_result_keeps_the_old_ones() {
        let _serial = serialized();
        type Set = fn(u64, B256);
        let roles: [(&str, Set); 3] = [
            ("locked", |_, hash| set_locked(hash)),
            ("applied", |_, hash| set_applied_head(hash)),
            ("committed", set_last_committed),
        ];
        for (tag, (role, set)) in (0x90..).zip(roles) {
            no_places();
            let block = |n: usize| numbered(tag, n);
            let run = u64::MAX - 11;
            remember(block(1), some_fields(1));
            set(1, block(1));
            set(2, block(2));
            set(3, block(3));
            many_children(0x94);
            assert_eq!(get(&block(1)), Some(some_fields(1)), "{role}: the new block's body has not come");
            // Half of the new block's result, or an unfinished run's, is none.
            remember_state_root(block(3), B256::repeat_byte(3));
            in_run(run, || remember_receipts(block(3), B256::repeat_byte(3), Bloom::default(), 1));
            many_children(0x95);
            assert_eq!(get(&block(1)), Some(some_fields(1)), "{role}: the new block is being executed");
            keep_run(run);
            many_children(0x96);
            assert_eq!(get(&block(3)), Some(some_fields(3)), "{role}");
            assert_eq!(get(&block(1)), None, "{role}: the new block has its result, the old one's place is free");
        }
        no_places();
    }

    /// The same for a block whose result is filed under its builder's hash.
    #[test]
    fn a_result_under_the_builders_hash_counts_as_the_blocks_own() {
        let _serial = serialized();
        no_places();
        let block = |n: usize| numbered(0x97, n);
        note_built(block(1), block(11));
        remember(block(11), some_fields(1));
        set_locked(block(1));
        set_locked(block(2));
        many_children(0x98);
        assert_eq!(get(&block(1)), Some(some_fields(1)));
        note_built(block(2), block(12));
        remember(block(12), some_fields(2));
        many_children(0x99);
        assert_eq!((get(&block(1)), get(&block(2))), (None, Some(some_fields(2))));
        no_places();
    }

    /// A reorg of the head to a sibling: the place goes with the role.
    #[test]
    fn a_reorg_moves_the_applied_heads_place_to_the_sibling() {
        let _serial = serialized();
        no_places();
        let (commit, old, new) = (numbered(0x7f, 0), numbered(0x7f, 1), numbered(0x7f, 2));
        for (n, hash) in [commit, old, new].into_iter().enumerate() {
            remember(hash, some_fields(n as u8));
        }
        set_last_committed(1, commit);
        set_applied_head(old);
        set_applied_head(new);
        many_children(0x80);
        assert_eq!(get(&old), None, "the abandoned head is an entry like any other");
        assert_eq!(get(&new), Some(some_fields(2)));
        assert_eq!(get(&commit), Some(some_fields(0)));
        no_places();
    }

    /// A place changes nothing about what an entry means: a half stays a
    /// half, and an unfinished run's result is the run's alone and goes with
    /// it, the place taking the next one filed.
    #[test]
    fn a_place_keeps_the_meaning_of_runs_and_halves() {
        let _serial = serialized();
        no_places();
        let (half, block, run) = (numbered(0x81, 0), numbered(0x81, 1), u64::MAX - 9);
        set_applied_head(half);
        set_last_committed(1, block);
        remember_state_root(half, B256::repeat_byte(1));
        in_run(run, || remember(block, some_fields(2)));
        many_children(0x82);
        assert_eq!((missing_half(&half), get(&half)), ("receipts", None));
        assert_eq!(get(&block), None, "not the run's reader");
        assert_eq!(in_run(run, || get(&block)), Some(some_fields(2)));
        forget_run(run);
        assert_eq!(missing_half(&block), "both");
        remember(block, some_fields(3));
        remember_receipts(half, B256::ZERO, Bloom::ZERO, 0);
        many_children(0x83);
        assert_eq!(get(&block), Some(some_fields(3)));
        assert_eq!(missing_half(&half), "none");
        no_places();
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
