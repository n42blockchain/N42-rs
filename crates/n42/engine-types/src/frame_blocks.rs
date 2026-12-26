// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Frame-aligned blocks (`docs/BREAKTHROUGH_DESIGN.md` step 1, phase B).
//!
//! With `N42_FRAME_BLOCKS=1` on a chain whose genesis sets `frameBlocks`,
//! the builder pulls whole ingest frames in arrival order
//! ([`n42_tx_queue::TxQueue::frames_for_build`]), the last one possibly cut
//! to a prefix, and the block's transactions root is the frame tree
//! ([`crate::assembler::transactions_root_by_rule`] with the layout). The
//! follower assembles such a block from its frame description by reference
//! (`engine_validator::by_description`) and any body that arrives whole is
//! matched back to the frames this node indexed.
//!
//! Aligned or not is a property of each block, not of the chain (loop266:
//! the funding transactions arrive by RPC and belong to no frame, and a
//! chain that refused every other body never got past them). A body that is
//! a run of whole indexed frames, the last possibly cut to a prefix, carries
//! the frame-tree root and travels as a frame description (version 2); any
//! other body carries the ordinary MPT root and travels by hashes (version
//! 1). The seal derives the layout from the body it actually sealed
//! ([`seal_root`]); validation accepts a header whose root is the frame tree
//! of a layout it can check against the body's hashes -- the one a version-2
//! description names, one this node remembered for that root, or the one its
//! own frame index finds -- or else the MPT root ([`root_for_body`]).
//!
//! Off (the default), nothing here is consulted and every root is the MPT
//! root, byte for byte as before.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use alloy_primitives::B256;
use n42_tx_queue::FramePlan;
use n42_tx_types::FrameLayout;
use std::sync::Mutex;

static ACTIVE: OnceLock<bool> = OnceLock::new();

/// Decides the mode once, at start-up, from `N42_FRAME_BLOCKS` and the
/// chain's `frameBlocks` genesis flag. Refuses -- the caller must not start
/// -- when the variable asks for frame blocks on a chain that does not
/// enable them: a node that built frame-tree roots there would be proposing
/// blocks every other node refuses.
///
/// `layout_committed` is the chain's `frameLayoutCommitted`
/// (`reth_chainspec::qmdb::frame_layout_committed`): on such a chain a node
/// without frame blocks is refused too, as it would build and accept
/// Ethereum's root.
pub fn init(chain_enables: bool, layout_committed: bool) -> Result<bool, String> {
    init_from(n42_tx_types::frame_blocks_requested(), chain_enables, layout_committed)
}

fn init_from(requested: bool, chain_enables: bool, layout_committed: bool) -> Result<bool, String> {
    if layout_committed && !(requested && chain_enables) {
        return Err("the genesis sets `frameLayoutCommitted: true`: the node needs `frameBlocks: true` beside it \
                    and N42_FRAME_BLOCKS=1; refusing to start under another transactions-root rule"
            .to_owned());
    }
    if requested && !chain_enables {
        return Err("N42_FRAME_BLOCKS=1 on a chain whose genesis does not set `frameBlocks: true`; \
                    refusing to start rather than build blocks no other node accepts"
            .to_owned());
    }
    let on = requested && chain_enables;
    let _ = ACTIVE.set(on);
    let _ = LAYOUT_COMMITTED.set(layout_committed);
    Ok(on)
}

static LAYOUT_COMMITTED: OnceLock<bool> = OnceLock::new();

/// Whether every block's transactions root commits its frame layout
/// ([`n42_tx_types::frame_layout`]): the genesis's rule, set by [`init`].
pub fn layout_committed() -> bool {
    LAYOUT_COMMITTED_OVERRIDE
        .with(std::cell::Cell::get)
        .unwrap_or_else(|| LAYOUT_COMMITTED.get().copied().unwrap_or(false))
}

/// [`with_active`] on, with the committed rule on as well.
#[doc(hidden)]
pub fn with_layout_committed<R>(f: impl FnOnce() -> R) -> R {
    let before = LAYOUT_COMMITTED_OVERRIDE.with(|slot| slot.replace(Some(true)));
    let out = with_active(true, f);
    LAYOUT_COMMITTED_OVERRIDE.with(|slot| slot.set(before));
    out
}

/// Whether this node builds and checks frame-aligned blocks.
pub fn active() -> bool {
    if let Some(on) = OVERRIDE.with(std::cell::Cell::get) {
        return on;
    }
    ACTIVE.get().copied().unwrap_or(false)
}

std::thread_local! {
    static OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static LAYOUT_COMMITTED_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with the mode forced on or off for this thread only: what the
/// tests use, since the process-wide mode is decided once.
#[doc(hidden)]
pub fn with_active<R>(on: bool, f: impl FnOnce() -> R) -> R {
    let before = OVERRIDE.with(|slot| slot.replace(Some(on)));
    let out = f();
    OVERRIDE.with(|slot| slot.set(before));
    out
}

std::thread_local! {
    /// The plan of the frame build the selector just started on this
    /// thread: the selector and the build that consumes it run on one
    /// thread (`default_n42_payload` calls its selector synchronously).
    static PLAN: std::cell::RefCell<Option<FramePlan>> = const { std::cell::RefCell::new(None) };
}

/// The queue's selection for a build on `parent`: frames when the mode is
/// on (the plan left for [`take_plan`] on this thread), the ordinary walk
/// otherwise.
pub fn select<T: reth_transaction_pool::PoolTransaction>(
    queue: &n42_tx_queue::TxQueue<T>,
    parent: B256,
    gas_limit: u64,
) -> n42_tx_queue::QueueBest<T> {
    select_within(queue, parent, gas_limit, crate::payload::build_gas_cap())
}

/// [`select`] for a build that fills at most `cap` gas (0: no cap) of a block
/// whose header allows `header_gas_limit`: the plan is made for what the
/// build fills. One made for the header's limit takes frames the build then
/// refuses one transaction at a time, and a road frame that comes back so is
/// not recognised as a frame: its transactions stay at the lanes' heads
/// without one, and no later frame of their senders can be planned.
fn select_within<T: reth_transaction_pool::PoolTransaction>(
    queue: &n42_tx_queue::TxQueue<T>,
    parent: B256,
    header_gas_limit: u64,
    cap: u64,
) -> n42_tx_queue::QueueBest<T> {
    let gas_limit = crate::payload::fill_gas_limit(header_gas_limit, cap);
    let mut times = SelectTimes::default();
    let select_at = std::time::Instant::now();
    LATE_BODY.with(|slot| *slot.borrow_mut() = None);
    let best = if active() {
        let (mut best, plan, took) = queue.frames_for_build_timed(parent, gas_limit);
        times.select_us = took.lock_us + took.begin_us;
        times.walk_us = took.plan_us;
        times.check_us = took.check_us;
        times.ids_us = took.ids_us;
        times.settle_us = took.settle_us;
        times.by_ref = took.by_ref;
        times.slow = took.slow;
        times.ahead = took.ahead;
        times.ahead_age_us = took.ahead_age_us;
        times.ahead_prep_us = took.ahead_prep_us;
        times.ahead_topup_txs = took.ahead_topup_txs;
        times.ahead_depth = took.ahead_depth;
        times.ahead2 = took.ahead2;
        times.ahead_discard = took.ahead_discard.map_or("", n42_tx_queue::AheadDiscard::name);
        times.ahead_wait_us = took.ahead_wait_us;
        times.ahead_wait_timeout = took.ahead_wait_timeout;
        times.body_drop_us = took.ahead_body_drop_us;
        times.frames_index = took.frames_index;
        times.frames_swept_at_take = took.frames_swept_at_take;
        times.frames_refused_at_cap = took.frames_refused_at_cap;
        times.frames_skipped = plan.skipped;
        if !plan.frames.is_empty()
            && WANT_BULK.with(std::cell::Cell::get)
            && pull_by_frames()
            && !n42_tx_types::senders_claimed_at_ingest()
        {
            // The block's transactions out of its frames at once, each
            // frame's slice cloned on the build pool, instead of 200,000
            // `next` calls on the puller thread. Not with claimed senders:
            // those go through the check's wrapper one batch at a time.
            let at = std::time::Instant::now();
            let segments = best.take_frame_segments();
            // `N42_PLAN_AHEAD_BODY=1`: a plan used whole carries the body
            // made with it; its candidates are these segments' transactions,
            // already cloned, when the segments are the ones it was made from.
            if times.ahead == 1 && plan_ahead_body_wanted() {
                let (take, waited_us, late) = best.take_prepared_body_probed(plan_body_wait());
                times.body_wait_us = waited_us;
                if let Some(late) = late {
                    LATE_BODY.with(|slot| *slot.borrow_mut() = Some((select_at, late)));
                }
                match take {
                    n42_tx_queue::PreparedBodyTake::Ready(body, made_us) => {
                        times.body_ahead_us = made_us;
                        match body.downcast::<PreparedBuild<T>>() {
                            Ok(mut prepared) if prepared.made_from(&segments) => {
                                let all = std::mem::take(&mut prepared.cands);
                                times.body_ahead = 1;
                                times.bulk_txs = all.len();
                                times.bulk_us = at.elapsed().as_micros() as u64;
                                BULK.with(|slot| *slot.borrow_mut() = Some(Box::new(all)));
                                PREPARED.with(|slot| *slot.borrow_mut() = Some(prepared));
                                SELECT_TIMES.with(|slot| slot.set(times));
                                PLAN.with(|slot| *slot.borrow_mut() = Some(plan));
                                return best;
                            }
                            _ => times.body_ahead = 3,
                        }
                    }
                    n42_tx_queue::PreparedBodyTake::Late => times.body_ahead = 2,
                    n42_tx_queue::PreparedBodyTake::None => {}
                }
            }
            let parts: Vec<Vec<std::sync::Arc<reth_transaction_pool::ValidPoolTransaction<T>>>> =
                crate::parallel_transfer::build_pool().install(|| {
                    use rayon::prelude::*;
                    segments
                        .par_iter()
                        .map(|(txs, from, to)| txs.get(*from..*to).map_or_else(Vec::new, <[_]>::to_vec))
                        .collect()
                });
            let mut all = Vec::with_capacity(parts.iter().map(Vec::len).sum());
            for part in parts {
                all.extend(part);
            }
            times.bulk_txs = all.len();
            times.bulk_us = at.elapsed().as_micros() as u64;
            BULK.with(|slot| *slot.borrow_mut() = Some(Box::new(all)));
        }
        // Refuse the walk while frames are on their way into the index, or
        // already in it (frames a plan passed over): a flood's pool is never
        // frameless, so only a thin one (funding, RPC) is walked
        // (`docs/LANE_WALK_COLLAPSE.md` 5). The `indexed` refusal only under
        // `N42_FRAME_WALK_REFUSE_INDEXED=1` ([`frame_walk_refuse_indexed`]).
        // A debt sweep (`N42_ROAD_DEBT_SWEEP`): the plan is empty because
        // the road's gate is shut by lane debt no frame plan can take, with
        // nothing in the index; the queue took that debt as plain
        // transactions, and frames on the road are not frames arriving into
        // the index -- the build takes the sweep, neither refused nor walked.
        let debt_sweep = plan.frames.is_empty() && best.is_debt_sweep();
        let refuse_walk = if !plan.frames.is_empty() || debt_sweep {
            None
        } else if queue.frames_arriving() {
            Some("arriving")
        } else if frame_walk_refuse_indexed() && queue.frames_indexed() > 0 {
            Some("indexed")
        } else {
            None
        };
        if let Some(reason) = refuse_walk {
            // Frames are on their way into the index (a flood's first burst
            // still draining): this build takes nothing rather than walk the
            // lanes, whose heads are those frames' first transactions. A
            // walked block leaves one frame prefix per sender taken and
            // every later frame of those senders unusable to the planner
            // for the rest of the leg ([`n42_tx_queue::TxQueue::frames_arriving`]).
            FRAME_BUILDS_WALK_REFUSED.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                target: "n42.payload",
                refused = FRAME_BUILDS_WALK_REFUSED.load(Ordering::Relaxed),
                reason,
                "frame plan empty while frames are arriving; the build does not walk the lanes"
            );
            // No plan is left for the seal: an empty body takes the MPT
            // root, as a walked one that came out empty did.
            best
        } else if debt_sweep {
            // No plan is left for the seal: the body is sealed as a walked
            // one.
            FRAME_BUILDS_DEBT_SWEPT.fetch_add(1, Ordering::Relaxed);
            best
        } else if plan.frames.is_empty() {
            // No frame a build could take whole (the funding block, a thin
            // pool, transactions that came by RPC): the ordinary walk, and
            // the seal gives the body the MPT root unless it turns out
            // aligned anyway.
            drop(best);
            FRAME_BUILDS_WALKED.fetch_add(1, Ordering::Relaxed);
            let at = std::time::Instant::now();
            // Only what the lanes hold now: a walk that drained the inbox
            // would stream a flood's first burst in and cut senders at the
            // gas cap, leaving their later frames unusable
            // (`docs/STAGE_BR_ANALYSIS.md` Q1).
            let best = queue.best_for_walk(parent);
            times.pull_us = at.elapsed().as_micros() as u64;
            best
        } else {
            PLAN.with(|slot| *slot.borrow_mut() = Some(plan));
            best
        }
    } else {
        let at = std::time::Instant::now();
        let best = queue.best_for_build(parent);
        times.pull_us = at.elapsed().as_micros() as u64;
        best
    };
    SELECT_TIMES.with(|slot| slot.set(times));
    best
}

/// `N42_FRAME_WALK_REFUSE_INDEXED=1`: a build whose frame plan came back
/// empty also refuses to walk the lanes while frames are in the live index
/// (frames the plan passed over), not only while they are arriving.
/// Off by default: frames unusable for a reason other than a walk, beside
/// RPC lanes, would otherwise build empty blocks instead of walking them.
pub fn frame_walk_refuse_indexed() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_FRAME_WALK_REFUSE_INDEXED").is_ok_and(|v| v.trim() == "1"))
}

/// `N42_PLAN_AHEAD_BODY=1` (`docs/SHARED_EXECUTION_SCOPE.md` 16.4 item 2):
/// with `N42_PLAN_AHEAD=1`, `N42_PULL_BY_FRAMES=1` and
/// `N42_SEAL_ON_COUNTERS=1`, the next block's start, prep and gap are made
/// with its plan while the parent executes ([`PreparedBuild`]): the
/// candidates cloned out of the frames, the body's transactions and senders,
/// the transfer keys, the sender partition and the empty slot array, on a
/// pool of their own; and the parent's queue hand-off forgets a block that
/// sealed on its counters as its whole take in O(1)
/// ([`note_whole_take`]). Off by default.
pub fn plan_ahead_body() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_PLAN_AHEAD_BODY", false))
}

/// `N42_PLAN_BODY_WAIT_US` (default 0, the old behaviour): a build whose
/// plan's body the hook is still making waits up to this long for it before
/// making its own (`PreparedBodyTake::Late`). The body is due a few ms
/// after the request (FT4: made in 21 ms p50 / 24.6 p90), and a late build
/// pays its keys, partition, transactions root and body inline.
pub fn plan_body_wait() -> std::time::Duration {
    static WAIT: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *WAIT.get_or_init(|| std::time::Duration::from_micros(n42_env::parse::<u64>("N42_PLAN_BODY_WAIT_US", 0)))
}

/// Whether the build asks for the plan's prepared body: the switch and every
/// switch it stands on.
pub fn plan_ahead_body_wanted() -> bool {
    // The revm-era step reads the prepared body only on its counted seal
    // (`N42_SEAL_ON_COUNTERS`); the evm2 step takes it for its keys and
    // partition and lays its seal over it (F5g items 4 and 7), with no
    // counters to stand on. This gate used to be revm-only, so the evm2
    // hook was never installed and no fleet block took the plan body (E12).
    plan_body_gate(
        plan_ahead_body(),
        n42_tx_queue::plan_ahead(),
        pull_by_frames(),
    )
}

/// [`plan_ahead_body_wanted`] over its switches: the plan body and every
/// switch it stands on.
const fn plan_body_gate(body: bool, plan_ahead: bool, by_frames: bool) -> bool {
    body && plan_ahead && by_frames
}

/// What the plan-ahead hook makes of a prepared plan (`N42_PLAN_AHEAD_BODY=1`):
/// everything of the next block's start, prep and gap that is a function of
/// the plan alone. Its transactions are the plan's in plan order, the order
/// a build on the plan pulls them; `keys` is empty when not every one is a
/// plain transfer (the build then preps as before).
pub struct PreparedBuild<T: reth_transaction_pool::PoolTransaction> {
    /// The plan's segments it was made from (each frame and how many it
    /// takes): the build checks its own against them.
    pub segments: Vec<(n42_tx_queue::FrameTxs<T>, usize)>,
    /// The candidates, in plan order.
    pub cands: Vec<std::sync::Arc<reth_transaction_pool::ValidPoolTransaction<T>>>,
    /// Each candidate's (sender, recipient), as the prep's transfer key.
    pub keys: Vec<(alloy_primitives::Address, alloy_primitives::Address)>,
    /// The body's transactions, one a candidate.
    pub transactions: Vec<n42_tx_types::N42TxEnvelope>,
    /// Their senders.
    pub senders: Vec<alloy_primitives::Address>,
    /// The candidates' hashes (the pooled transactions' own, from ingest).
    pub hashes: Vec<B256>,
    /// The partition of `keys` at this beneficiary, when one was known.
    pub groups: Option<(alloy_primitives::Address, Vec<Vec<usize>>)>,
    /// The candidates' bytes in the block, as the builder's byte budget
    /// counts them ([`crate::byte_budget::payload_size`]), summed with the
    /// plan off the build's path.
    pub bytes: usize,
    /// The hook's time.
    pub made_us: u64,
    /// `N42_PLAN_AHEAD_PARTS=1`: the transactions root of `hashes` laid out
    /// by the plan the body was made with, found by the hook
    /// ([`root_ahead`]); the seal takes it when it seals exactly these
    /// hashes on that plan ([`seal_root_carried`]).
    pub root_ahead: Option<RootAhead>,
    /// Where the hook's time went.
    pub phases: BodyPhases,
}

/// Where a plan-ahead body's making went, us: the candidates cloned out of
/// the frames, their transfer keys, the body's transactions with their
/// senders and hashes, their bytes, the partition at the beneficiary and
/// the transactions root ahead.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyPhases {
    /// The candidates out of the frames.
    pub cands_us: u64,
    /// Their transfer keys.
    pub keys_us: u64,
    /// The body's transactions, senders and hashes.
    pub txs_us: u64,
    /// The candidates' block bytes.
    pub bytes_us: u64,
    /// The partition by sender.
    pub groups_us: u64,
    /// The transactions root ahead (`N42_PLAN_AHEAD_PARTS=1`).
    pub root_us: u64,
}

impl<T: reth_transaction_pool::PoolTransaction> std::fmt::Debug for PreparedBuild<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedBuild").field("cands", &self.cands.len()).field("made_us", &self.made_us).finish()
    }
}

impl<T: reth_transaction_pool::PoolTransaction> PreparedBuild<T> {
    /// Whether the build's segments (frame, from, to) are the ones this was
    /// made from: the same frames, each whole from its start to the plan's
    /// take.
    pub fn made_from(&self, segments: &[(n42_tx_queue::FrameTxs<T>, usize, usize)]) -> bool {
        segments.len() == self.segments.len()
            && segments
                .iter()
                .zip(&self.segments)
                .all(|((txs, from, to), (made, taken))| *from == 0 && to == taken && std::sync::Arc::ptr_eq(txs, made))
    }
}

/// A block that sealed on its counters as the whole take of its build
/// (`N42_PLAN_AHEAD_BODY=1`): the parent the build stood on, the take's
/// length and three (position, sender, nonce) points of it.
#[derive(Debug, Clone)]
pub struct WholeTake {
    /// The sealed block (the builder's hash).
    pub block: B256,
    /// The parent the build stood on (the queue's build key).
    pub parent: B256,
    /// The body's length, which is the take's.
    pub len: usize,
    /// First, middle and last (position, sender, nonce).
    pub checks: Vec<(usize, alloy_primitives::Address, u64)>,
}

static WHOLE_TAKES: Mutex<VecDeque<WholeTake>> = Mutex::new(VecDeque::new());

/// Records that `take.block` is its build's whole take, by construction.
pub fn note_whole_take(take: WholeTake) {
    let mut takes = WHOLE_TAKES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    while takes.len() >= 8 {
        takes.pop_front();
    }
    takes.push_back(take);
}

/// The record [`note_whole_take`] made for `block`, taken.
pub fn take_whole_take(block: B256) -> Option<WholeTake> {
    let mut takes = WHOLE_TAKES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let at = takes.iter().position(|take| take.block == block)?;
    takes.remove(at)
}

/// The beneficiary the last build on this node used: the plan-ahead body
/// partitions the next block's keys at it (the build checks it is its own).
static PLAN_BENEFICIARY: Mutex<Option<alloy_primitives::Address>> = Mutex::new(None);

/// Notes the beneficiary of the build on this node.
pub fn note_beneficiary(beneficiary: alloy_primitives::Address) {
    *PLAN_BENEFICIARY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(beneficiary);
}

/// The beneficiary [`note_beneficiary`] noted last.
pub fn noted_beneficiary() -> Option<alloy_primitives::Address> {
    *PLAN_BENEFICIARY.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

std::thread_local! {
    /// The plan's prepared build [`select`] found, for [`take_prepared`].
    static PREPARED: std::cell::RefCell<Option<Box<dyn std::any::Any>>> = const { std::cell::RefCell::new(None) };
}

/// The prepared build [`select`] took on this thread, if it did (its
/// candidates are already the bulk vector). Clears it either way.
pub fn take_prepared<T: reth_transaction_pool::PoolTransaction>() -> Option<Box<PreparedBuild<T>>> {
    let taken = PREPARED.with(|slot| slot.borrow_mut().take())?;
    taken.downcast::<PreparedBuild<T>>().ok()
}

std::thread_local! {
    /// Whether the build on this thread consumes a block's transactions in
    /// one vector ([`want_bulk`]).
    static WANT_BULK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The vector [`select`] made, for [`take_bulk`].
    static BULK: std::cell::RefCell<Option<Box<dyn std::any::Any>>> = const { std::cell::RefCell::new(None) };
}

/// `N42_PULL_BY_FRAMES`, read once: a frame build takes its block's
/// transactions out of the plan's frames at once ([`select`]) instead of
/// through the puller thread. Off by default.
pub fn pull_by_frames() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_PULL_BY_FRAMES", false))
}

/// Says whether the build about to select on this thread can take its
/// transactions as one vector (the parallel step with the puller on): only
/// then does [`select`] make one.
pub fn want_bulk(on: bool) {
    WANT_BULK.with(|slot| slot.set(on));
    if !on {
        BULK.with(|slot| slot.borrow_mut().take());
        // A prepared build nobody took goes with its bulk vector.
        PREPARED.with(|slot| slot.borrow_mut().take());
    }
}

/// The block's transactions [`select`] took out of its frames at once on
/// this thread, in plan order, if it did. Whoever takes them owns them as it
/// owns what the iterator hands out: anything not built goes back through
/// the iterator's refusals.
pub fn take_bulk<T: reth_transaction_pool::PoolTransaction>(
) -> Option<Vec<std::sync::Arc<reth_transaction_pool::ValidPoolTransaction<T>>>> {
    let taken = BULK.with(|slot| slot.borrow_mut().take())?;
    taken.downcast::<Vec<std::sync::Arc<reth_transaction_pool::ValidPoolTransaction<T>>>>().ok().map(|boxed| *boxed)
}

/// Where the last [`select`] on this thread spent its time, in
/// microseconds: the build's phase line splits `start_best_ms` with it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectTimes {
    /// The queue's frame take opening: the lanes' lock and the build's
    /// start under it (inbox drain, give-back, parked lanes readmitted).
    pub select_us: u64,
    /// The frame plan: the frames checked and taken
    /// ([`n42_tx_queue::FrameSelectTimes::plan_us`]).
    pub walk_us: u64,
    /// Of `walk_us`, the parallel check of the frames the gas reaches.
    pub check_us: u64,
    /// Of `walk_us`, the live frame ids listed in arrival order.
    pub ids_us: u64,
    /// Of `walk_us`, the parallel part's takes applied before a serial part.
    pub settle_us: u64,
    /// The ordinary walk's opening when no frame was usable, or the mode
    /// is off (`best_for_build`).
    pub pull_us: u64,
    /// Frames decided and taken by reference.
    pub by_ref: usize,
    /// Frames that needed the per-transaction check.
    pub slow: usize,
    /// `N42_PLAN_AHEAD`: 0 planned here, 1 prepared ahead, 2 prepared ahead
    /// and topped up ([`n42_tx_queue::FrameSelectTimes::ahead`]).
    pub ahead: u8,
    /// A used prepared plan's age at use, and its preparation's time.
    pub ahead_age_us: u64,
    /// Of a used prepared plan, its preparation's time.
    pub ahead_prep_us: u64,
    /// Transactions the top-up added.
    pub ahead_topup_txs: usize,
    /// `N42_PLAN_AHEAD_DEPTH=2`: the used plan's depth and what became of a
    /// second plan behind it ([`n42_tx_queue::FrameSelectTimes::ahead_depth`],
    /// [`n42_tx_queue::FrameSelectTimes::ahead2`]).
    pub ahead_depth: u8,
    /// See `ahead_depth`.
    pub ahead2: u8,
    /// Why a prepared plan was discarded, or "".
    pub ahead_discard: &'static str,
    /// `N42_PLAN_AHEAD_WAIT_MS`: how long the start waited for the
    /// continuously prepared plan, us.
    pub ahead_wait_us: u64,
    /// Whether that wait ran out before the plan was full.
    pub ahead_wait_timeout: bool,
    /// The live frame index's size at the start, the frames that left it
    /// at a take since the previous start (`N42_FRAME_SWEEP_AT_TAKE`), the
    /// frames refused at its bound since the process started, and the
    /// frames the plan passed over.
    pub frames_index: usize,
    /// Frames that left the index at a take since the previous start.
    pub frames_swept_at_take: u64,
    /// Frames refused at the index's bound, since the process started.
    pub frames_refused_at_cap: u64,
    /// Frames the plan passed over.
    pub frames_skipped: usize,
    /// `N42_PULL_BY_FRAMES`: the transactions taken out of the frames at
    /// once, and how long that took.
    pub bulk_txs: usize,
    /// How long taking them took, the parallel clone included.
    pub bulk_us: u64,
    /// `N42_PLAN_AHEAD_BODY=1`: 0 no prepared body, 1 used, 2 not ready at
    /// use, 3 not the build's segments.
    pub body_ahead: u8,
    /// The prepared body's making time (the hook's), us.
    pub body_ahead_us: u64,
    /// `N42_PLAN_BODY_WAIT_US`: how long the build waited for a body the
    /// hook was still making, us.
    pub body_wait_us: u64,
    /// A topped-up plan's discarded body freed on the build's thread, us
    /// ([`n42_tx_queue::FrameSelectTimes::ahead_body_drop_us`]).
    pub body_drop_us: u64,
}

std::thread_local! {
    static SELECT_TIMES: std::cell::Cell<SelectTimes> = const {
        std::cell::Cell::new(SelectTimes {
            select_us: 0,
            walk_us: 0,
            check_us: 0,
            ids_us: 0,
            settle_us: 0,
            pull_us: 0,
            by_ref: 0,
            slow: 0,
            ahead: 0,
            ahead_age_us: 0,
            ahead_prep_us: 0,
            ahead_topup_txs: 0,
            ahead_depth: 0,
            ahead2: 0,
            ahead_discard: "",
            ahead_wait_us: 0,
            ahead_wait_timeout: false,
            frames_index: 0,
            frames_swept_at_take: 0,
            frames_refused_at_cap: 0,
            frames_skipped: 0,
            bulk_txs: 0,
            bulk_us: 0,
            body_ahead: 0,
            body_ahead_us: 0,
            body_wait_us: 0,
            body_drop_us: 0,
        })
    };
    /// The body the last [`select`] on this thread found not ready, and when
    /// that select began: read at the build's phase line
    /// ([`take_late_body_done`]).
    static LATE_BODY: std::cell::RefCell<Option<(std::time::Instant, n42_tx_queue::LateBody)>> =
        const { std::cell::RefCell::new(None) };
}

/// The last [`select`] on this thread found its plan's body not ready
/// (`plan_body=2`): when the body's hook ended, us after that select began
/// (-1 while it still runs), and the hook's own time, us. `(0, 0)` when the
/// body was not late. Taken: a second call returns `(0, 0)`.
pub fn take_late_body_done() -> (i64, u64) {
    LATE_BODY.with(|slot| match slot.borrow_mut().take() {
        Some((select_at, late)) => match late.finished() {
            Some((done_at, made_us)) => {
                (done_at.saturating_duration_since(select_at).as_micros() as i64, made_us)
            }
            None => (-1, 0),
        },
        None => (0, 0),
    })
}

/// The last own-block hand-off's hold (`TxQueue::hold_own_block_timed`):
/// the whole hold with its eviction, and the evicted blocks' free,
/// microseconds. Written by the hand-off task, taken by the next build's
/// `seal-first build phases` line (`handoff_hold_us`, `evict_free_us`).
static HANDOFF_HOLD_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static HANDOFF_EVICT_FREE_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Records an own-block hand-off's hold times ([`take_handoff_hold`]).
pub fn note_handoff_hold(hold_us: u64, evict_free_us: u64) {
    HANDOFF_HOLD_US.store(hold_us, std::sync::atomic::Ordering::Relaxed);
    HANDOFF_EVICT_FREE_US.store(evict_free_us, std::sync::atomic::Ordering::Relaxed);
}

/// The last hand-off's (hold, eviction free) times, taken (reset to zero).
pub fn take_handoff_hold() -> (u64, u64) {
    (
        HANDOFF_HOLD_US.swap(0, std::sync::atomic::Ordering::Relaxed),
        HANDOFF_EVICT_FREE_US.swap(0, std::sync::atomic::Ordering::Relaxed),
    )
}

/// The times [`select`] left on this thread, taken (reset to zero).
pub fn take_select_times() -> SelectTimes {
    SELECT_TIMES.with(|slot| slot.replace(SelectTimes::default()))
}

/// Builds under the flag that found no usable frame and walked the queue.
pub static FRAME_BUILDS_WALKED: AtomicU64 = AtomicU64::new(0);
/// Builds under the flag that found no usable frame while frames were
/// arriving, and took nothing instead of walking the queue.
pub static FRAME_BUILDS_WALK_REFUSED: AtomicU64 = AtomicU64::new(0);
/// Builds under the flag whose empty plan the queue answered with a sweep
/// of the road's lane debt (`N42_ROAD_DEBT_SWEEP`).
pub static FRAME_BUILDS_DEBT_SWEPT: AtomicU64 = AtomicU64::new(0);
/// Blocks not made of frames, sealed cut into frames ([`layout_committed`]).
pub static SEALED_CUT: AtomicU64 = AtomicU64::new(0);
/// Non-empty blocks this node sealed with the frame-tree root.
pub static SEALED_ALIGNED: AtomicU64 = AtomicU64::new(0);
/// Non-empty blocks this node sealed under the flag with the MPT root (a
/// body that is not a run of indexed frames).
pub static SEALED_MPT: AtomicU64 = AtomicU64::new(0);
/// Whole bodies whose frame-tree root was checked from a layout.
pub static CHECKED_FRAME_ROOT: AtomicU64 = AtomicU64::new(0);
/// Whole bodies under the flag checked against the MPT root.
pub static CHECKED_MPT_ROOT: AtomicU64 = AtomicU64::new(0);
/// Bodies whose frame-tree root was refused because they hold a duplicate
/// transaction hash ([`body_has_duplicate`]).
pub static REFUSED_DUPLICATE: AtomicU64 = AtomicU64::new(0);

/// Whether a body's transaction hashes hold a duplicate, the check that
/// must pass before a frame-tree root is trusted to bind it: the frame
/// tree pairs an odd last node with itself, so `[a, b, c]` and
/// `[a, b, c, c]` share a root ([`n42_tx_types::has_duplicate_hash`]).
/// Sorted on the worker pool for a large body. Counts and warns on a hit.
pub fn body_has_duplicate(hashes: &[B256]) -> bool {
    hashes_have_duplicate(hashes.len(), |i| hashes[i])
}

/// [`body_has_duplicate`] over a body of `total` transactions whose `i`-th
/// hash is `hash_at(i)`, so a caller holding transactions rather than a
/// hash list does not collect one: only the eight-byte prefixes are
/// gathered and sorted, and the full hashes only on a prefix collision.
pub fn hashes_have_duplicate(total: usize, hash_at: impl Fn(usize) -> B256 + Sync) -> bool {
    use rayon::prelude::*;
    if total < 2 {
        return false;
    }
    let mut prefixes: Vec<u64> = if total < 4096 {
        (0..total).map(|i| n42_tx_types::hash_prefix(&hash_at(i))).collect()
    } else {
        (0..total).into_par_iter().map(|i| n42_tx_types::hash_prefix(&hash_at(i))).collect()
    };
    if total < 4096 {
        prefixes.sort_unstable();
    } else {
        prefixes.par_sort_unstable();
    }
    let duplicate = prefixes.windows(2).any(|pair| pair[0] == pair[1]) && {
        let hashes: Vec<B256> = (0..total).map(&hash_at).collect();
        n42_tx_types::has_duplicate_hash(&hashes)
    };
    if duplicate {
        let refused = REFUSED_DUPLICATE.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            target: "n42::frame_blocks",
            txs = total,
            refused,
            "a body with a duplicate transaction hash: its frame-tree root is not trusted"
        );
    }
    duplicate
}

/// The plan [`select`] left on this thread, taken.
pub fn take_plan() -> Option<FramePlan> {
    PLAN.with(|slot| slot.borrow_mut().take())
}

/// The frame layouts of the blocks this node built last, by transactions
/// root: what the execution layer hands its validator with the block, for
/// the frame description.
///
/// Retention (perf/carried-fields-fix, 12-16): every table below used to keep
/// the newest 64 entries by count. A node more than 64 blocks behind (CFRACE
/// TP3: 265) had the layout of the block it was importing evicted, rooted the
/// body by MPT and refused a valid block ("no gov5 header variant hashes to
/// the payload's block hash"); a restart emptied the tables and refused the
/// next block for good. Now an entry that names its block number is kept
/// until that block is at or below this node's persisted block
/// ([`set_settled_reader`]), under a hard cap ([`layouts_cap`],
/// `N42_FRAME_LAYOUTS_CAP`, default 4096 blocks) so a node lagging without
/// end cannot grow them unbounded; entries without a number (this node's own
/// build layouts) keep the old newest-[`LAYOUTS_KEPT`] rule. Claims and
/// verified roots are also appended to a sidecar file ([`open_sidecar`]) and
/// reloaded at start, so a node restarted while behind still holds them.
/// A block whose layout is not held is answered "pending", never refused
/// ([`LAYOUT_MISSING`]).
type LayoutTable = Mutex<VecDeque<(B256, Vec<(B256, u32)>, Option<u64>)>>;

static LAYOUTS: LayoutTable = Mutex::new(VecDeque::new());
/// Unnumbered entries (own builds) kept, newest first.
const LAYOUTS_KEPT: usize = 64;

/// The hard cap on numbered entries per table (claims: per root, times
/// [`CLAIMS_PER_ROOT`]): `N42_FRAME_LAYOUTS_CAP`, default 4096 blocks.
pub fn layouts_cap() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        std::env::var("N42_FRAME_LAYOUTS_CAP").ok().and_then(|v| v.trim().parse().ok()).filter(|v| *v > 0).unwrap_or(4096)
    })
}

type SettledReader = dyn Fn() -> u64 + Send + Sync;
static SETTLED: Mutex<Option<std::sync::Arc<SettledReader>>> = Mutex::new(None);

/// Installs the reader of this node's persisted block number: a numbered
/// entry at or below it is let go (its block is canonical and on disk, and
/// nothing converts it again).
pub fn set_settled_reader(reader: impl Fn() -> u64 + Send + Sync + 'static) {
    *SETTLED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(reader));
}

fn settled() -> Option<u64> {
    let reader = SETTLED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()?;
    Some(reader())
}

/// Whether a numbered entry is still wanted.
fn unsettled(number: Option<u64>, settled: Option<u64>) -> bool {
    match (number, settled) {
        (Some(number), Some(settled)) => number > settled,
        _ => true,
    }
}

/// Lets go of what `settled` covers, then trims to the caps: unnumbered
/// entries to [`LAYOUTS_KEPT`], all entries to `cap` (oldest first).
fn trim<T>(kept: &mut VecDeque<T>, number: impl Fn(&T) -> Option<u64>, cap: usize) {
    let settled = settled();
    if settled.is_some() {
        kept.retain(|entry| unsettled(number(entry), settled));
    }
    while kept.iter().filter(|entry| number(entry).is_none()).count() > LAYOUTS_KEPT {
        match kept.iter().position(|entry| number(entry).is_none()) {
            Some(oldest) => {
                kept.remove(oldest);
            }
            None => break,
        }
    }
    while kept.len() > cap {
        kept.pop_front();
        LAYOUTS_CAPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Entries let go by the cap rather than by settling: a node that far behind
/// may meet a block whose layout it no longer holds (then pending, see
/// [`LAYOUT_MISSING`]).
pub static LAYOUTS_CAPPED: AtomicU64 = AtomicU64::new(0);

fn remember_layout(root: B256, layout: Vec<(B256, u32)>) {
    file_layout(&LAYOUTS, root, layout, None);
}

/// Who claimed a layout: a stable 8-byte identifier of the peer whose
/// description carried it (the validator derives it from the peer's libp2p
/// id), or [`OWN_CLAIM_SOURCE`] for this node's own validator.
pub type ClaimSource = [u8; 8];

/// The reserved [`ClaimSource`] of this node's own claims: never evicted by
/// a foreign claim for the same root.
pub const OWN_CLAIM_SOURCE: ClaimSource = [0; 8];

/// One claimed layout: the root it was claimed for, who claimed it (`None`
/// for a caller that did not say), the layout, and the block number when the
/// caller knew it.
#[derive(Debug)]
struct Claim {
    root: B256,
    source: Option<ClaimSource>,
    layout: Vec<(B256, u32)>,
    number: Option<u64>,
}

/// Layouts a peer's description *claimed* for a root, unchecked (see
/// [`remember_claimed`]), oldest first. Kept apart from [`LAYOUTS`]: only
/// [`root_for_body`], which checks a layout against the body's own hashes,
/// reads them, never the description of a block this node seals from.
static CLAIMED_LAYOUTS: Mutex<VecDeque<Claim>> = Mutex::new(VecDeque::new());

/// Files `layout` under `root` in `table`, keeping the first filing.
fn file_layout(table: &LayoutTable, root: B256, layout: Vec<(B256, u32)>, number: Option<u64>) {
    let mut kept = table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if kept.iter().any(|(known, _, _)| *known == root) {
        return;
    }
    note_frame_len(&layout);
    kept.push_back((root, layout, number));
    trim(&mut kept, |(_, _, number)| *number, layouts_cap());
}

/// Claims kept per root, one per source. The layout is not in the header, so
/// a peer can claim a wrong one for a real root; keeping only the first let
/// a wrong claim that arrived first keep the right one out (audit 2026-10
/// round 2, R2-X4), and keeping a few distinct ones FIFO still let one peer
/// that sent several wrong layouts after the right one evict it. Keyed by
/// source: a source that claims again replaces its own claim, and only a
/// claim from a source not yet holding one evicts, the oldest foreign one
/// first; [`OWN_CLAIM_SOURCE`]'s is never evicted by a foreign claim. Four,
/// the validator's forwarding bound per block hash (`n42_h2_node`'s
/// `CLAIMS_PER_BLOCK`): the first compact body and three distinct ones from
/// other peers.
pub const CLAIMS_PER_ROOT: usize = 4;

/// Files a claimed `layout` under `root` for `source`, beside other
/// sources' claims for it. Returns whether anything was filed.
fn file_claim(root: B256, source: Option<ClaimSource>, layout: Vec<(B256, u32)>, number: Option<u64>) -> bool {
    let mut kept = CLAIMED_LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // The same layout once is enough, whoever claimed it: each kept layout
    // costs a frame tree on the whole-body fallback.
    if kept.iter().any(|claim| claim.root == root && claim.layout == layout) {
        return false;
    }
    if let Some(source) = source
        && let Some(own) = kept.iter_mut().find(|claim| claim.root == root && claim.source == Some(source))
    {
        own.layout = layout;
        own.number = own.number.or(number);
        return true;
    }
    if kept.iter().filter(|claim| claim.root == root).count() >= CLAIMS_PER_ROOT {
        let evictable = |claim: &Claim| claim.root == root && claim.source != Some(OWN_CLAIM_SOURCE);
        match kept.iter().position(evictable) {
            Some(oldest) => {
                kept.remove(oldest);
            }
            // Only this node's own claims are held for the root: a foreign
            // one never displaces them.
            None if source != Some(OWN_CLAIM_SOURCE) => return false,
            None => {}
        }
    }
    note_frame_len(&layout);
    kept.push_back(Claim { root, source, layout, number });
    trim(&mut kept, |claim| claim.number, layouts_cap() * CLAIMS_PER_ROOT);
    true
}

/// The layouts descriptions claimed for `root`, newest first.
fn claimed_layouts(root: &B256) -> Vec<Vec<(B256, u32)>> {
    CLAIMED_LAYOUTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .rev()
        .filter(|claim| claim.root == *root)
        .map(|claim| claim.layout.clone())
        .collect()
}

/// The frame layout of a block this node built, by its transactions root.
pub fn layout_by_root(root: &B256) -> Option<Vec<(B256, u32)>> {
    LAYOUTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(known, _, _)| known == root)
        .map(|(_, layout, _)| layout.clone())
}

/// The transactions roots of blocks whose frame layout this node verified,
/// by block hash: what the engine's conversion, which has the payload but
/// not the header's root, looks up.
static BLOCK_ROOTS: Mutex<VecDeque<(B256, B256, Option<u64>)>> = Mutex::new(VecDeque::new());

/// Remembers that block `block`'s root `root` was checked as the frame tree
/// of `layout` (a version-2 description this node verified), so a later
/// whole-body check of the same block -- the engine's conversion, the body
/// check -- can verify it again from the body's hashes without this node's
/// frame index.
pub fn remember_verified(block: B256, root: B256, layout: &[(B256, u32)]) {
    remember_verified_at(block, None, root, layout);
}

/// [`remember_verified`] for block number `number`: kept until that block is
/// settled ([`set_settled_reader`]) and written to the sidecar.
pub fn remember_verified_at(block: B256, number: Option<u64>, root: B256, layout: &[(B256, u32)]) {
    file_committed(root, layout.iter().map(|(_, count)| *count as usize));
    file_layout(&LAYOUTS, root, layout.to_vec(), number);
    remember_block_root(block, root, number);
    sidecar_append(SidecarRecord { block, number, root, source: None, layout: layout.to_vec() });
}

/// Files `root` as the transactions root of the own block `block` (its
/// sealed hash) when this node holds its own frame layout for `root`, the
/// one it sealed the block from: an own block's `newPayload` then converts
/// by that layout, checked over the body's hashes as any claim is, without
/// the queue's frame index. Without it, an own block whose executed insert
/// did not land had its payload rooted by the queue's index, which had let
/// go of the block's frames, fell back to the MPT root and failed as "no
/// gov5 header variant hashes to the payload's block hash" (loop351 FVAa,
/// block 1023). Returns whether a root was filed.
pub fn file_own_block_root(block: B256, root: B256) -> bool {
    if layout_by_root(&root).is_none() && committed_layout(&root).is_none() {
        return false;
    }
    remember_block_root(block, root, None);
    true
}

/// Records `root` as block `block`'s transactions root, keeping the first.
fn remember_block_root(block: B256, root: B256, number: Option<u64>) {
    let mut kept = BLOCK_ROOTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match kept.iter_mut().find(|(known, _, _)| *known == block) {
        Some(entry) => entry.2 = entry.2.or(number),
        None => kept.push_back((block, root, number)),
    }
    trim(&mut kept, |(_, _, number)| *number, layouts_cap());
}

/// Remembers the transactions root and frame layout a block's description
/// *claims*, before anything has checked them: the description of a block
/// whose transactions this node does not hold is refused (the vote road asks
/// for the whole body instead), and the whole body -- a payload, which does
/// not carry the header's root -- then had no layout to be rooted by. It fell
/// back to the MPT root and to "no gov5 header variant hashes to the
/// payload's block hash" (loop278 IDX, blocks 1033 and 1038: 13,000 of
/// 14,000 transactions not held after a view change, every node refusing the
/// block). Safe unchecked: [`root_for_body`] uses a claim only when the frame
/// tree over the body's own hashes reproduces it, and the block hash is
/// confirmed after that; a verified record made first is kept. The layout
/// goes to its own table, never the one this node describes the blocks it
/// seals from (audit 2026-10 C-1).
pub fn remember_claimed(block: B256, root: B256, layout: &[(B256, u32)]) {
    remember_claimed_from(block, root, layout, None);
}

/// [`remember_claimed`], with who claimed it (`None`: not said). One claim
/// per source per root is kept ([`CLAIMS_PER_ROOT`] sources at most), so a
/// source sending several layouts replaces only its own (audit 2026-10
/// round 2, R2-X4).
pub fn remember_claimed_from(block: B256, root: B256, layout: &[(B256, u32)], source: Option<ClaimSource>) {
    remember_claimed_from_at(block, None, root, layout, source);
}

/// [`remember_claimed_from`] for block number `number`: kept until that
/// block is settled and written to the sidecar.
pub fn remember_claimed_from_at(
    block: B256,
    number: Option<u64>,
    root: B256,
    layout: &[(B256, u32)],
    source: Option<ClaimSource>,
) {
    if layout.is_empty() {
        return;
    }
    let filed = file_claim(root, source, layout.to_vec(), number);
    remember_block_root(block, root, number);
    if filed {
        sidecar_append(SidecarRecord { block, number, root, source: Some(source), layout: layout.to_vec() });
    }
}

/// The transactions root [`remember_verified`] recorded for `block`.
pub fn root_of_block(block: &B256) -> Option<B256> {
    BLOCK_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(known, _, _)| known == block)
        .map(|(_, root, _)| *root)
}

// -------------------------------------------------------- committed layouts
//
// On a chain that commits the layout the transactions root names exactly one
// layout, so the layouts are kept by root and need no source, no vote and no
// trust: whatever is filed is tried over the body's own hashes.

/// Bytes of the key a layout is stored under
/// (`reth_storage_api::n42_frame_layout::key`).
pub const STORED_KEY_BYTES: usize = "n42_frame_layout/".len() + 64;

/// Encoded layouts by the transactions root computed from them, the newest
/// [`COMMITTED_KEPT`]: what persistence stores beside each block
/// (`reth_storage_api::n42_frame_layout`) and what a body checked again is
/// rooted by. A layout is a few runs, tens of bytes.
static COMMITTED: Mutex<VecDeque<(B256, Vec<u8>)>> = Mutex::new(VecDeque::new());
const COMMITTED_KEPT: usize = 8192;

/// Files the layout `counts` under `root`, which was computed from it; the
/// encoded length (0 when the chain does not commit layouts).
fn file_committed(root: B256, counts: impl IntoIterator<Item = usize>) -> usize {
    if !layout_committed() {
        return 0;
    }
    let Ok(layout) = FrameLayout::from_sizes(counts) else { return 0 };
    let bytes = layout.encode();
    let len = bytes.len();
    file_committed_bytes(root, bytes);
    len
}

fn file_committed_bytes(root: B256, bytes: Vec<u8>) {
    let mut kept = COMMITTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // The newest wins: an unchecked one read from disk never keeps a
    // checked one out.
    match kept.iter_mut().rev().find(|(known, _)| *known == root) {
        Some(entry) => entry.1 = bytes,
        None => kept.push_back((root, bytes)),
    }
    while kept.len() > COMMITTED_KEPT {
        kept.pop_front();
    }
}

/// The encoded layout filed for a transactions root.
pub fn committed_layout(root: &B256) -> Option<Vec<u8>> {
    let kept = COMMITTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    kept.iter().rev().find(|(known, _)| known == root).map(|(_, bytes)| bytes.clone())
}

/// Lets go of the layout filed for `root` (a restart, in tests).
#[cfg(test)]
pub(crate) fn forget_committed(root: &B256) {
    COMMITTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|(known, _)| known != root);
}

/// Lets go of the layouts claimed for `root` (a restart, in tests).
#[cfg(test)]
pub(crate) fn forget_claims(root: &B256) {
    CLAIMED_LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|claim| claim.root != *root);
}

/// A stored block's transactions root and layout, by the block's hash.
type StoredLayoutReader = dyn Fn(&B256) -> Option<(B256, Vec<u8>)> + Send + Sync;
static STORED_LAYOUTS: Mutex<Option<std::sync::Arc<StoredLayoutReader>>> = Mutex::new(None);

/// Installs the reader of the layouts stored beside the blocks.
pub fn set_stored_layout_reader(reader: impl Fn(&B256) -> Option<(B256, Vec<u8>)> + Send + Sync + 'static) {
    *STORED_LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(reader));
}

/// The transactions root to check `block`'s body by, with the layout stored
/// for it filed as a candidate when memory holds none (a restart). `known` is
/// the header's root when the caller has the header.
pub fn recall_stored(block: &B256, known: Option<B256>) -> Option<B256> {
    if !layout_committed() || known.is_some_and(|root| committed_layout(&root).is_some()) {
        return known;
    }
    let reader = STORED_LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let Some((root, bytes)) = reader.and_then(|reader| reader(block)) else { return known };
    file_committed_bytes(root, bytes);
    known.or(Some(root))
}

/// The root of a body that is not made of frames, on a chain that commits
/// the layout: the body cut into frames of the maximum size.
fn cut_root(hashes: &[B256]) -> Option<(B256, FrameLayout)> {
    let layout = FrameLayout::cut(hashes.len()).ok()?;
    root_of_hashes(hashes, &layout.sizes()).map(|root| (root, layout))
}

/// [`cut_root`], its layout filed: what the engine's conversion tries when
/// the layout it guessed first does not give the payload's block hash.
pub fn cut_root_filed(hashes: &[B256]) -> Option<B256> {
    let (root, layout) = cut_root(hashes)?;
    file_committed(root, layout.sizes());
    Some(root)
}

/// The marker a conversion's error starts with when the block's frame layout
/// is not held here (no claim, no verified root, nothing in the frame index
/// that reproduces the header): the block cannot be rooted *yet*. The
/// execution layer answers such a payload SYNCING -- pending, no verdict --
/// instead of INVALID; the validator retries it on its backoff and asks for
/// it again, and a later description (claim) of the block converts it.
pub const LAYOUT_MISSING: &str = "frame layout not held";

/// Conversions answered pending for a missing layout ([`LAYOUT_MISSING`]).
pub static LAYOUT_MISSES: AtomicU64 = AtomicU64::new(0);

/// Records a conversion that found no layout for `block` and returns the
/// error text, beginning with [`LAYOUT_MISSING`].
pub fn note_layout_miss(block: B256, number: u64, detail: &str) -> String {
    let misses = LAYOUT_MISSES.fetch_add(1, Ordering::Relaxed) + 1;
    let claimed = root_of_block(&block);
    tracing::warn!(
        target: "n42::frame_blocks",
        number, %block, ?claimed, misses, capped = LAYOUTS_CAPPED.load(Ordering::Relaxed),
        "frame block pending: its frame layout is not held here (a later description of the block converts it; \
         a node that never receives one -- range sync, a late join, gossip missed beyond the cap -- cannot import it)"
    );
    format!("{LAYOUT_MISSING} for block {number} ({block}): {detail}")
}

/// Whether an error text is a [`LAYOUT_MISSING`] conversion.
pub fn is_layout_missing(error: &str) -> bool {
    error.contains(LAYOUT_MISSING)
}

// ------------------------------------------------------------------ sidecar
//
// `<datadir>/frame-layouts.log`: one record per claim or verified root, so a
// node restarted while behind still holds the layouts of the blocks it has
// yet to import. Record: u32 LE payload length, 4 bytes of keccak256(payload),
// payload = kind (1 verified, 2 claimed) | block 32 | number u64 LE (u64::MAX:
// none) | root 32 | source flag u8 + 8 | frames u32 LE | frames x (id 32,
// count u32 LE). A torn or corrupt tail is skipped (the file is cut there on
// the next rewrite); nothing read from it is trusted: a reloaded claim is a
// claim, checked against the body's own hashes and the block hash at use, so
// a bad record can only leave a block pending. Rewritten at open (only what
// is unsettled) and whenever it holds more than twice the cap.

#[derive(Debug, Clone, PartialEq, Eq)]
struct SidecarRecord {
    block: B256,
    number: Option<u64>,
    root: B256,
    /// `None`: a verified layout; `Some(source)`: a claim.
    source: Option<Option<ClaimSource>>,
    layout: Vec<(B256, u32)>,
}

struct Sidecar {
    path: std::path::PathBuf,
    file: std::fs::File,
    records: usize,
}

static SIDECAR: Mutex<Option<Sidecar>> = Mutex::new(None);

/// Frame layouts this node will not keep more of in one record.
const SIDECAR_MAX_FRAMES: usize = 1 << 20;

impl SidecarRecord {
    fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(1 + 32 + 8 + 32 + 9 + 4 + self.layout.len() * 36);
        payload.push(if self.source.is_some() { 2 } else { 1 });
        payload.extend_from_slice(self.block.as_slice());
        payload.extend_from_slice(&self.number.unwrap_or(u64::MAX).to_le_bytes());
        payload.extend_from_slice(self.root.as_slice());
        match self.source.flatten() {
            Some(source) => {
                payload.push(1);
                payload.extend_from_slice(&source);
            }
            None => {
                payload.push(0);
                payload.extend_from_slice(&[0; 8]);
            }
        }
        payload.extend_from_slice(&(self.layout.len() as u32).to_le_bytes());
        for (id, count) in &self.layout {
            payload.extend_from_slice(id.as_slice());
            payload.extend_from_slice(&count.to_le_bytes());
        }
        let mut record = Vec::with_capacity(8 + payload.len());
        record.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        record.extend_from_slice(&alloy_primitives::keccak256(&payload)[..4]);
        record.extend_from_slice(&payload);
        record
    }

    /// One record from the front of `bytes` and its length, or `None` for a
    /// torn or corrupt record (the rest of the file is not read).
    fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        let len = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
        let check = bytes.get(4..8)?;
        let payload = bytes.get(8..8usize.checked_add(len)?)?;
        if &alloy_primitives::keccak256(payload)[..4] != check {
            return None;
        }
        let kind = *payload.first()?;
        let b32 = |at: usize| payload.get(at..at + 32).map(B256::from_slice);
        let block = b32(1)?;
        let number = u64::from_le_bytes(payload.get(33..41)?.try_into().ok()?);
        let root = b32(41)?;
        let flag = *payload.get(73)?;
        let source: ClaimSource = payload.get(74..82)?.try_into().ok()?;
        let frames = u32::from_le_bytes(payload.get(82..86)?.try_into().ok()?) as usize;
        if frames == 0 || frames > SIDECAR_MAX_FRAMES || payload.len() != 86 + frames * 36 {
            return None;
        }
        let layout = (0..frames)
            .map(|k| {
                let at = 86 + k * 36;
                Some((b32(at)?, u32::from_le_bytes(payload.get(at + 32..at + 36)?.try_into().ok()?)))
            })
            .collect::<Option<Vec<_>>>()?;
        let source = match kind {
            1 => None,
            2 => Some((flag == 1).then_some(source)),
            _ => return None,
        };
        Some((Self { block, number: (number != u64::MAX).then_some(number), root, source, layout }, 8 + len))
    }

    fn file(&self) {
        match self.source {
            None => {
                file_layout(&LAYOUTS, self.root, self.layout.clone(), self.number);
                remember_block_root(self.block, self.root, self.number);
            }
            Some(source) => {
                file_claim(self.root, source, self.layout.clone(), self.number);
                remember_block_root(self.block, self.root, self.number);
            }
        }
    }
}

/// Every whole record at the front of `bytes`, stopping at the first torn or
/// corrupt one; and how many bytes were good.
fn sidecar_records(bytes: &[u8]) -> (Vec<SidecarRecord>, usize) {
    let mut records = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match SidecarRecord::decode(&bytes[at..]) {
            Some((record, len)) => {
                records.push(record);
                at += len;
            }
            None => break,
        }
    }
    (records, at)
}

/// Opens (creating) the sidecar at `path`, files every unsettled record it
/// holds into the tables, and rewrites it with only those. Returns how many
/// records were reloaded and how many bytes of torn or corrupt tail were
/// dropped. Call after [`set_settled_reader`]; a failure leaves the node
/// without the sidecar (layouts then live in memory only), never refuses.
pub fn open_sidecar(path: &std::path::Path) -> std::io::Result<(usize, usize)> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(err),
    };
    let (records, good) = sidecar_records(&bytes);
    let settled = settled();
    let live: Vec<SidecarRecord> = records.into_iter().filter(|record| unsettled(record.number, settled)).collect();
    for record in &live {
        record.file();
    }
    let kept = rewrite_sidecar(path, &live)?;
    *SIDECAR.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(kept);
    Ok((live.len(), bytes.len() - good))
}

fn rewrite_sidecar(path: &std::path::Path, records: &[SidecarRecord]) -> std::io::Result<Sidecar> {
    use std::io::Write as _;
    let tmp = path.with_extension("log.tmp");
    {
        let mut out = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
        for record in records {
            out.write_all(&record.encode())?;
        }
        out.flush()?;
        out.get_ref().sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    let file = std::fs::OpenOptions::new().append(true).open(path)?;
    Ok(Sidecar { path: path.to_path_buf(), file, records: records.len() })
}

/// Appends `record` (numbered records only: an unnumbered one could never be
/// let go). A write failure is logged and the sidecar dropped; the tables
/// keep working in memory.
fn sidecar_append(record: SidecarRecord) {
    use std::io::Write as _;
    if record.number.is_none() {
        return;
    }
    let mut guard = SIDECAR.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(sidecar) = guard.as_mut() else { return };
    if let Err(err) = sidecar.file.write_all(&record.encode()) {
        tracing::warn!(target: "n42::frame_blocks", %err, path = %sidecar.path.display(), "frame-layout sidecar write failed; layouts kept in memory only");
        *guard = None;
        return;
    }
    sidecar.records += 1;
    if sidecar.records > 2 * layouts_cap() * CLAIMS_PER_ROOT {
        let path = sidecar.path.clone();
        let live = live_records();
        match rewrite_sidecar(&path, &live) {
            Ok(fresh) => *sidecar = fresh,
            Err(err) => {
                tracing::warn!(target: "n42::frame_blocks", %err, path = %path.display(), "frame-layout sidecar rewrite failed; layouts kept in memory only");
                *guard = None;
            }
        }
    }
}

/// What the tables hold that a sidecar rewrite keeps: every numbered claim
/// and verified layout still unsettled.
fn live_records() -> Vec<SidecarRecord> {
    let roots: Vec<(B256, B256, Option<u64>)> =
        BLOCK_ROOTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().copied().collect();
    let block_of = |root: &B256| roots.iter().rev().find(|(_, known, _)| known == root).map(|(block, _, _)| *block);
    let mut out = Vec::new();
    for (root, layout, number) in LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
        if let (Some(number), Some(block)) = (number, block_of(root)) {
            out.push(SidecarRecord { block, number: Some(*number), root: *root, source: None, layout: layout.clone() });
        }
    }
    for claim in CLAIMED_LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
        if let (Some(number), Some(block)) = (claim.number, block_of(&claim.root)) {
            out.push(SidecarRecord { block, number: Some(number), root: claim.root, source: Some(claim.source), layout: claim.layout.clone() });
        }
    }
    out
}

/// Empties every table (a restart, in tests).
#[doc(hidden)]
pub fn forget_all_layouts() {
    LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    CLAIMED_LAYOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    BLOCK_ROOTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    COMMITTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    *SIDECAR.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// `N42_PLAN_AHEAD_PARTS=1`: the plan-ahead hook also finds the body's
/// frame layout and transactions root with the plan ([`root_ahead`]), and a
/// build sealing exactly that body on that plan takes them instead of the
/// seal's prefix check and frame tree ([`seal_root_carried`]). Off by
/// default; only with [`plan_ahead_body_wanted`].
pub fn plan_ahead_parts() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_PLAN_AHEAD_PARTS").is_ok_and(|v| v.trim() == "1"))
}

/// The transactions root of a prepared body, found with its plan ahead of
/// the build ([`root_ahead`]): what [`seal_root_timed`]'s plan path finds at
/// the seal, and what identifies the plan and body it was found for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootAhead {
    /// The frame tree root.
    pub root: B256,
    /// The layout, (frame id, length) in body order.
    pub layout: Vec<(B256, usize)>,
    /// Leaves that were the plan's frame ids.
    pub indexed: usize,
    /// Leaves hashed from the body.
    pub hashed: usize,
    /// The body's length and its first and last hashes.
    pub len: usize,
    /// See `len`.
    pub first: B256,
    /// See `len`.
    pub last: B256,
    /// The plan's frame count and transaction count.
    pub plan_frames: usize,
    /// See `plan_frames`.
    pub plan_txs: usize,
    /// The hook's time on it, microseconds (off the build).
    pub made_us: u64,
}

/// [`seal_root_timed`]'s plan path for `body_hashes` on `plan`, with no
/// side effect: `None` when the body is empty or not a run of the plan's
/// frames (the seal then finds its root as before).
pub fn root_ahead(plan: &FramePlan, body_hashes: &[B256]) -> Option<RootAhead> {
    let at = std::time::Instant::now();
    let (&first, &last) = (body_hashes.first()?, body_hashes.last()?);
    let layout = plan.layout_for(body_hashes)?;
    let known: Vec<Option<B256>> =
        layout.iter().zip(&plan.frames).map(|((id, take), frame)| (*take == frame.len).then_some(*id)).collect();
    let counts: Vec<usize> = layout.iter().map(|(_, count)| *count).collect();
    let tree = frame_tree_root_known(&counts, &known, body_hashes.len(), |i| body_hashes[i])?;
    Some(RootAhead {
        root: tree.root,
        layout,
        indexed: tree.indexed,
        hashed: tree.hashed,
        len: body_hashes.len(),
        first,
        last,
        plan_frames: plan.frames.len(),
        plan_txs: plan.tx_count(),
        made_us: at.elapsed().as_micros() as u64,
    })
}

/// The seal's root from a [`RootAhead`], when it was found for this plan
/// and this body: the same plan's frame and transaction counts, the same
/// body length and end hashes (the caller seals the very hashes the hook
/// was given). Files the layout and counts the seal as
/// [`seal_root_timed`] does; `None` (nothing done) when it does not fit.
pub fn seal_root_carried(ahead: &RootAhead, plan: Option<&FramePlan>, body_hashes: &[B256]) -> Option<SealRoot> {
    let plan = plan?;
    let fits = ahead.plan_frames == plan.frames.len()
        && ahead.plan_txs == plan.tx_count()
        && ahead.len == body_hashes.len()
        && body_hashes.first() == Some(&ahead.first)
        && body_hashes.last() == Some(&ahead.last);
    if !fits {
        return None;
    }
    SEALED_ALIGNED.fetch_add(1, Ordering::Relaxed);
    let described: Vec<(B256, u32)> =
        ahead.layout.iter().map(|(id, count)| (*id, u32::try_from(*count).unwrap_or(u32::MAX))).collect();
    if body_hashes.len() >= 1000 {
        tracing::info!(
            target: "payload_builder",
            frames = described.len(),
            skipped = plan.skipped,
            txs = body_hashes.len(),
            last = described.last().map_or(0, |(_, count)| *count),
            indexed = ahead.indexed,
            hashed = ahead.hashed,
            layout_us = 0u64,
            root_us = 0u64,
            ahead_us = ahead.made_us,
            "frame build sealed"
        );
    }
    // This node's own body: its import does not check it for duplicates again.
    note_distinct_body(ahead.root, body_hashes.len());
    remember_layout(ahead.root, described);
    let commit_at = std::time::Instant::now();
    let layout_bytes = file_committed(ahead.root, ahead.layout.iter().map(|(_, count)| *count));
    Some(SealRoot {
        root: ahead.root,
        indexed: ahead.indexed,
        hashed: ahead.hashed,
        layout_bytes,
        commit_us: committed_us(commit_at, layout_bytes),
        ..SealRoot::default()
    })
}

/// What [`seal_root_timed`] did, for the build's phase line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SealRoot {
    /// The root the seal gives the body.
    pub root: B256,
    /// Microseconds spent finding the layout (the plan's prefix check, or
    /// the frame index's per-frame lookups).
    pub layout_us: u64,
    /// Microseconds spent on the root over the layout (or the MPT root).
    pub root_us: u64,
    /// Frames whose leaf was the id the ingest computed.
    pub indexed: usize,
    /// Frames whose leaf was hashed from the body (the cut last frame).
    pub hashed: usize,
    /// The encoded layout's length on a chain that commits it, else 0.
    pub layout_bytes: usize,
    /// Microseconds spent encoding and filing that layout. The committed
    /// root's own two hashes are in `root_us`.
    pub commit_us: u64,
}

/// The time since `at`, for a seal that committed a layout.
fn committed_us(at: std::time::Instant, layout_bytes: usize) -> u64 {
    if layout_bytes == 0 { 0 } else { at.elapsed().as_micros() as u64 }
}

/// A frame tree root and how its leaves were found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameTreeRoot {
    /// The root.
    pub root: B256,
    /// Leaves that were the frame's id as this node's index holds it -- the
    /// root the ingest computed once over the frame's hashes.
    pub indexed: usize,
    /// Leaves computed here over the body's hashes (a frame this node does
    /// not hold whole, a supplied one, the cut last frame).
    pub hashed: usize,
}

/// The frame tree over a body of `total` transactions laid out as `counts`
/// (each frame's length, in body order), where `known[k]` is frame `k`'s
/// root when this node already has it -- the frame's id from its index,
/// computed at ingest over exactly those hashes -- and `hash_at(i)` is the
/// body's `i`-th transaction hash. Only the frames without a known root are
/// hashed, on the worker pool. An empty body is the empty MPT root. `None`
/// when the layout does not cover the body.
///
/// A known root is only sound when the caller has established that the
/// frame's positions in the body hold exactly the indexed frame's
/// transactions (the queue's `take_frames` fetches them by hash; the index's
/// `layout_of` / `frames_held` compare the hashes).
///
/// On a chain that commits the layout ([`layout_committed`]) the root is the
/// committed one over that tree and `counts`: two hashes more, and `None` for
/// a layout outside the format's limits.
pub fn frame_tree_root_known(
    counts: &[usize],
    known: &[Option<B256>],
    total: usize,
    hash_at: impl Fn(usize) -> B256 + Sync,
) -> Option<FrameTreeRoot> {
    frame_tree_leaves_known(counts, known, total, hash_at).map(|(tree, _)| tree)
}

/// [`frame_tree_root_known`], with the tree's leaves (one per frame, in
/// body order) for [`frame_body_ambiguous`].
pub fn frame_tree_leaves_known(
    counts: &[usize],
    known: &[Option<B256>],
    total: usize,
    hash_at: impl Fn(usize) -> B256 + Sync,
) -> Option<(FrameTreeRoot, Vec<B256>)> {
    use rayon::prelude::*;
    if total == 0 {
        return counts
            .is_empty()
            .then_some((FrameTreeRoot { root: alloy_consensus::EMPTY_ROOT_HASH, indexed: 0, hashed: 0 }, Vec::new()));
    }
    if counts.len() != known.len() || counts.contains(&0) || counts.iter().sum::<usize>() != total {
        return None;
    }
    let mut starts = Vec::with_capacity(counts.len());
    let mut at = 0usize;
    for count in counts {
        starts.push(at);
        at += count;
    }
    let indexed = known.iter().filter(|leaf| leaf.is_some()).count();
    let hashed = counts.len() - indexed;
    let leaf = |k: usize| {
        known[k].unwrap_or_else(|| {
            let hashes: Vec<B256> = (starts[k]..starts[k] + counts[k]).map(&hash_at).collect();
            n42_tx_types::frame_root(&hashes)
        })
    };
    let leaves: Vec<B256> = if hashed <= 1 {
        (0..counts.len()).map(leaf).collect()
    } else {
        (0..counts.len()).into_par_iter().map(leaf).collect()
    };
    let mut root = n42_tx_types::frame_tree_root(&leaves);
    if layout_committed() {
        root = FrameLayout::from_sizes(counts.iter().copied()).ok()?.committed_root(root);
    }
    Some((FrameTreeRoot { root, indexed, hashed }, leaves))
}

/// Whether a frame-tree body could carry the root of a different body,
/// checked in O(frames + hashed transactions) rather than over every
/// transaction: the frame tree pairs an odd node with itself, so a list
/// whose tail repeats (a leaf, a run of leaves, or a transaction inside a
/// frame) shares its root with the list without the repeat.
///
/// - Two equal leaves: a frame (or a run of frames) named twice, or a hashed
///   frame with the same transactions as another. Every repeat at the frame
///   level shows up here.
/// - A duplicate among the transactions of the frames without a known leaf
///   (`known[k]` `None`: hashed here, the cut last frame or a supplied one).
///   A known leaf is an indexed frame whose positions hold exactly its
///   transactions, and the ingest never indexes a frame that names a
///   transaction twice, so its inside needs no check.
///
/// Not detected: one transaction in two different frames with distinct
/// leaves. That is no root ambiguity -- the root still binds that very
/// body -- only an invalid block (a repeated nonce), which every node
/// refuses alike at execution.
pub fn frame_body_ambiguous(
    counts: &[usize],
    known: &[Option<B256>],
    leaves: &[B256],
    hash_at: impl Fn(usize) -> B256 + Sync,
) -> bool {
    let mut hashed = Vec::new();
    let mut at = 0usize;
    for (k, count) in counts.iter().enumerate() {
        if known.get(k).copied().flatten().is_none() {
            hashed.extend((at..at + count).map(&hash_at));
        }
        at += count;
    }
    let ambiguous = n42_tx_types::has_duplicate_hash(leaves) || n42_tx_types::has_duplicate_hash(&hashed);
    if ambiguous {
        let refused = REFUSED_DUPLICATE.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            target: "n42::frame_blocks",
            frames = leaves.len(),
            hashed = hashed.len(),
            refused,
            "a frame-tree body with a repeated frame or transaction: its root is not trusted"
        );
    }
    ambiguous
}

/// Bodies already checked free of duplicates, by `(transactions root,
/// length)`: a described body checked by [`frame_body_ambiguous`], or a
/// body this node sealed. Two different lists under one frame-tree root
/// differ in length (a repeat makes the list longer), so the pair names one
/// body and its whole-body check later need not run again.
static DISTINCT_BODIES: Mutex<VecDeque<(B256, usize)>> = Mutex::new(VecDeque::new());
const DISTINCT_BODIES_KEPT: usize = 64;

/// Records that the body of `len` transactions under `root` holds no
/// duplicate.
pub fn note_distinct_body(root: B256, len: usize) {
    let mut kept = DISTINCT_BODIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if kept.contains(&(root, len)) {
        return;
    }
    kept.push_back((root, len));
    while kept.len() > DISTINCT_BODIES_KEPT {
        kept.pop_front();
    }
}

fn known_distinct_body(root: B256, len: usize) -> bool {
    DISTINCT_BODIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&(root, len))
}

/// The known leaves of a layout the frame index found for a body
/// (`frame_layout_of`, which compared every frame's hashes with the body's):
/// every frame but the last is whole, so its id is its root; the last may be
/// a prefix and is hashed (at most one frame's worth).
fn known_from_index_layout(layout: &[(B256, usize)]) -> Vec<Option<B256>> {
    let last = layout.len().saturating_sub(1);
    layout.iter().enumerate().map(|(k, (id, _))| (k != last).then_some(*id)).collect()
}

/// The transactions root the seal gives a body under the flag, derived from
/// the body it actually sealed: the frame tree when the body is a run of
/// whole frames (the last possibly cut) -- by the build's plan, or else by
/// this node's frame index -- with the layout remembered under the root for
/// the description; `mpt` (the ordinary root) for any other body. A frame
/// build whose execution skipped or reordered a planned transaction is not
/// refused: its body is sealed with the MPT root and described by hashes.
pub fn seal_root(plan: Option<&FramePlan>, body_hashes: &[B256], mpt: impl FnOnce() -> B256) -> B256 {
    seal_root_timed(plan, body_hashes, mpt).root
}

/// [`seal_root`], with where its time went. The frame tree's leaves are the
/// plan's frame ids (computed at ingest); only the frame the body ends in
/// part-way through is hashed. The index's layout is consulted only when
/// the body is not a prefix of the plan, and it costs one lookup per frame.
pub fn seal_root_timed(plan: Option<&FramePlan>, body_hashes: &[B256], mpt: impl FnOnce() -> B256) -> SealRoot {
    // An empty body keeps the empty MPT root (see `root_of_hashes`).
    if body_hashes.is_empty() {
        let at = std::time::Instant::now();
        let root = mpt();
        return SealRoot { root, root_us: at.elapsed().as_micros() as u64, ..SealRoot::default() };
    }
    let layout_at = std::time::Instant::now();
    let by_plan = plan.and_then(|plan| {
        plan.layout_for(body_hashes).map(|layout| {
            // `layout_for` walks the plan's frames in order, so entry k is
            // frame k of the plan: whole when it holds all of that frame.
            let known: Vec<Option<B256>> = layout
                .iter()
                .zip(&plan.frames)
                .map(|((id, take), frame)| (*take == frame.len).then_some(*id))
                .collect();
            (layout, known)
        })
    });
    let layout = by_plan.or_else(|| {
        n42_tx_queue::global::<crate::N42PooledTransaction>()
            .and_then(|queue| queue.frame_layout_of(body_hashes))
            .map(|layout| {
                let known = known_from_index_layout(&layout);
                (layout, known)
            })
    });
    let layout_us = layout_at.elapsed().as_micros() as u64;
    let root_at = std::time::Instant::now();
    let tree = layout.as_ref().and_then(|(layout, known)| {
        let counts: Vec<usize> = layout.iter().map(|(_, count)| *count).collect();
        frame_tree_root_known(&counts, known, body_hashes.len(), |i| body_hashes[i])
    });
    let (Some((layout, _)), Some(tree)) = (layout, tree) else {
        // One kind of root on a chain that commits the layout: a body that is
        // not a run of frames is cut into frames. It has no frame ids, so it
        // is described by its hashes, as before.
        if layout_committed()
            && let Some((root, layout)) = cut_root(body_hashes)
        {
            SEALED_CUT.fetch_add(1, Ordering::Relaxed);
            let root_us = root_at.elapsed().as_micros() as u64;
            let commit_at = std::time::Instant::now();
            let sizes = layout.sizes();
            let hashed = sizes.len();
            let layout_bytes = file_committed(root, sizes);
            let commit_us = committed_us(commit_at, layout_bytes);
            return SealRoot { root, layout_us, root_us, hashed, layout_bytes, commit_us, ..SealRoot::default() };
        }
        SEALED_MPT.fetch_add(1, Ordering::Relaxed);
        if let Some(plan) = plan {
            tracing::info!(
                target: "payload_builder",
                txs = body_hashes.len(),
                planned = plan.tx_count(),
                frames = plan.frames.len(),
                "frame build's body is not a run of frames; sealed with the MPT root"
            );
        }
        let root = mpt();
        return SealRoot { root, layout_us, root_us: root_at.elapsed().as_micros() as u64, ..SealRoot::default() };
    };
    let root_us = root_at.elapsed().as_micros() as u64;
    SEALED_ALIGNED.fetch_add(1, Ordering::Relaxed);
    let described: Vec<(B256, u32)> =
        layout.iter().map(|(id, count)| (*id, u32::try_from(*count).unwrap_or(u32::MAX))).collect();
    if body_hashes.len() >= 1000 {
        tracing::info!(
            target: "payload_builder",
            frames = described.len(),
            skipped = plan.map_or(0, |plan| plan.skipped),
            txs = body_hashes.len(),
            last = described.last().map_or(0, |(_, count)| *count),
            indexed = tree.indexed,
            hashed = tree.hashed,
            layout_us,
            root_us,
            "frame build sealed"
        );
    }
    // This node's own body: its import does not check it for duplicates again.
    note_distinct_body(tree.root, body_hashes.len());
    let commit_at = std::time::Instant::now();
    let layout_bytes = file_committed(tree.root, described.iter().map(|(_, count)| *count as usize));
    let commit_us = committed_us(commit_at, layout_bytes);
    remember_layout(tree.root, described);
    SealRoot { root: tree.root, layout_us, root_us, indexed: tree.indexed, hashed: tree.hashed, layout_bytes, commit_us }
}

/// What [`root_for_body_counted`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyRoot {
    /// The root accepted (or the MPT root, for the caller's mismatch).
    pub root: B256,
    /// Whether it is a frame-tree root.
    pub frame: bool,
    /// Leaves read from the frame index.
    pub indexed: usize,
    /// Leaves hashed from the body.
    pub hashed: usize,
}

/// The transactions root a frame chain accepts for a body that arrived
/// whole, and whether it is a frame-tree root.
///
/// With `claimed` (the header's root): a layout this node remembered for
/// that root (it verified the block's version-2 description, or built it)
/// is checked against the body's hashes first; then the layout this node's
/// frame index finds for the body; then the MPT root (`mpt`). The first
/// that equals `claimed` is returned, else the MPT root, for the caller's
/// mismatch. Without `claimed`: the frame tree when the index finds a
/// layout, the MPT root otherwise (the caller checks the result against
/// the block hash and falls back to the MPT root on a mismatch).
///
/// Every frame-tree root accepted here is computed from the body's own
/// hashes under a layout that covers them exactly -- a frame's leaf is its
/// indexed id only where the index holds that frame with exactly the body's
/// hashes at its positions, so the id is the root over them -- and so binds
/// the body as the MPT root does; which of the two a block carries is the
/// sealer's choice by its own index, and a follower whose index differs
/// still agrees on the block.
pub fn root_for_body(claimed: Option<B256>, hashes: &[B256], mpt: impl FnOnce() -> B256) -> (B256, bool) {
    let found = root_for_body_counted(claimed, hashes, mpt);
    (found.root, found.frame)
}

/// [`root_for_body`], with how many leaves were read and how many hashed.
pub fn root_for_body_counted(claimed: Option<B256>, hashes: &[B256], mpt: impl FnOnce() -> B256) -> BodyRoot {
    if hashes.is_empty() {
        return BodyRoot { root: alloy_consensus::EMPTY_ROOT_HASH, frame: false, indexed: 0, hashed: 0 };
    }
    // A body with a duplicate hash can reproduce the frame-tree root of the
    // body without it, so it never matches a header by a frame tree; it is
    // checked against its MPT root, which has no such ambiguity. Checked
    // once, only once a frame tree would be accepted, and not at all for a
    // body the description path or this node's seal already checked
    // ([`note_distinct_body`]). Serial after the root: it runs only when
    // the root matched, which a concurrent check could not know.
    let mut duplicate: Option<bool> = None;
    // Not where the root commits the layout: that fixes the number of leaves.
    let committed = layout_committed();
    let mut refuses = |root: B256| {
        !committed && *duplicate.get_or_insert_with(|| !known_distinct_body(root, hashes.len()) && body_has_duplicate(hashes))
    };
    let queue = n42_tx_queue::global::<crate::N42PooledTransaction>();
    if let Some(claimed) = claimed {
        // This node's own layout for the root, else every distinct claim
        // (R2-X4); the first that reproduces the root over the body is it.
        let layouts = match layout_by_root(&claimed) {
            Some(own) => vec![own],
            None => claimed_layouts(&claimed),
        };
        for layout in layouts {
            let layout: Vec<(B256, usize)> = layout.iter().map(|(id, count)| (*id, *count as usize)).collect();
            let known =
                queue.as_ref().map_or_else(|| vec![None; layout.len()], |queue| queue.frames_held(&layout, hashes));
            let counts: Vec<usize> = layout.iter().map(|(_, count)| *count).collect();
            if let Some(tree) = frame_tree_root_known(&counts, &known, hashes.len(), |i| hashes[i])
                && tree.root == claimed
                && !refuses(claimed)
            {
                CHECKED_FRAME_ROOT.fetch_add(1, Ordering::Relaxed);
                file_committed(claimed, counts);
                return BodyRoot { root: claimed, frame: true, indexed: tree.indexed, hashed: tree.hashed };
            }
        }
    }
    // Then the layout filed for exactly this root; without frame ids, so every
    // frame is hashed.
    if let Some(claimed) = claimed.filter(|_| committed)
        && let Some(layout) = committed_layout(&claimed).and_then(|bytes| FrameLayout::decode(&bytes, hashes.len()).ok())
        && let sizes = layout.sizes()
        && root_of_hashes(hashes, &sizes) == Some(claimed)
    {
        CHECKED_FRAME_ROOT.fetch_add(1, Ordering::Relaxed);
        return BodyRoot { root: claimed, frame: true, indexed: 0, hashed: sizes.len() };
    }
    let indexed = queue.and_then(|queue| queue.frame_layout_of(hashes)).and_then(|layout| {
        let counts: Vec<usize> = layout.iter().map(|(_, count)| *count).collect();
        frame_tree_root_known(&counts, &known_from_index_layout(&layout), hashes.len(), |i| hashes[i])
            .map(|tree| (tree, counts))
    });
    if let Some((tree, counts)) = indexed
        && claimed.is_none_or(|claimed| claimed == tree.root)
        && !refuses(tree.root)
    {
        CHECKED_FRAME_ROOT.fetch_add(1, Ordering::Relaxed);
        file_committed(tree.root, counts);
        return BodyRoot { root: tree.root, frame: true, indexed: tree.indexed, hashed: tree.hashed };
    }
    // No layout held for the body (a block fetched whole -- by hash or by
    // range -- whose description this node never received: it was down, or
    // behind beyond every cache): the bench's gateways cut frames of one
    // length, so the layout of whole frames of the length seen last, the
    // last one cut, is tried. Safe as every candidate here: accepted only
    // when it reproduces the claimed root, or (no claim) when the block hash
    // then confirms it -- a wrong guess falls back to the MPT root.
    if active()
        && let Some(counts) = uniform_counts(hashes.len())
        && let Some(root) = root_of_hashes(hashes, &counts)
        && claimed.is_none_or(|claimed| claimed == root)
        && !refuses(root)
    {
        UNIFORM_GUESSES.fetch_add(1, Ordering::Relaxed);
        CHECKED_FRAME_ROOT.fetch_add(1, Ordering::Relaxed);
        let hashed = counts.len();
        file_committed(root, counts);
        return BodyRoot { root, frame: true, indexed: 0, hashed };
    }
    // The committed rule never falls back to Ethereum's root: what is left is
    // the cut of a body that is not made of frames. It is a root of this very
    // body, so returning it for the caller's mismatch accepts nothing.
    if committed {
        let Some((root, layout)) = cut_root(hashes) else {
            // No layout covers it: any root but the one asked about.
            return BodyRoot { root: claimed.map_or(B256::ZERO, |claimed| !claimed), frame: false, indexed: 0, hashed: 0 };
        };
        let sizes = layout.sizes();
        let hashed = sizes.len();
        if claimed.is_none_or(|claimed| claimed == root) {
            CHECKED_FRAME_ROOT.fetch_add(1, Ordering::Relaxed);
            file_committed(root, sizes);
        }
        return BodyRoot { root, frame: claimed == Some(root), indexed: 0, hashed };
    }
    CHECKED_MPT_ROOT.fetch_add(1, Ordering::Relaxed);
    BodyRoot { root: mpt(), frame: false, indexed: 0, hashed: 0 }
}

/// The frame length of the layouts filed last (claims, verified, own
/// builds, a reloaded sidecar): the first frame's count. 0 until one is.
static FRAME_LEN_SEEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(test)]
std::thread_local! {
    /// The frame length [`uniform_counts`] reads on this test thread (the shared one moves under parallel tests).
    static FRAME_LEN_TEST: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with whole frames of `len` as the length seen last on this thread.
#[cfg(test)]
pub(crate) fn with_frame_len<R>(len: u32, f: impl FnOnce() -> R) -> R {
    let before = FRAME_LEN_TEST.with(|slot| slot.replace(Some(len)));
    let out = f();
    FRAME_LEN_TEST.with(|slot| slot.set(before));
    out
}

/// Bodies rooted by the uniform-length guess ([`root_for_body_counted`]).
pub static UNIFORM_GUESSES: AtomicU64 = AtomicU64::new(0);

fn note_frame_len(layout: &[(B256, u32)]) {
    if layout.len() > 1
        && let Some((_, count)) = layout.first()
        && *count > 0
    {
        FRAME_LEN_SEEN.store(*count, Ordering::Relaxed);
    }
}

/// Whole frames of the length seen last covering `total`, the last cut.
fn uniform_counts(total: usize) -> Option<Vec<usize>> {
    #[cfg(test)]
    let len = FRAME_LEN_TEST.with(std::cell::Cell::get).unwrap_or_else(|| FRAME_LEN_SEEN.load(Ordering::Relaxed)) as usize;
    #[cfg(not(test))]
    let len = FRAME_LEN_SEEN.load(Ordering::Relaxed) as usize;
    if len == 0 || total <= len {
        return None;
    }
    let mut counts = vec![len; total / len];
    if !total.is_multiple_of(len) {
        counts.push(total % len);
    }
    Some(counts)
}

/// The frame-tree root over a body's hashes laid out as `counts`, every
/// frame hashed (on the worker pool); an empty body keeps the empty MPT
/// root every empty block has, whichever path built it. `None` when the
/// layout does not cover the body.
pub fn root_of_hashes(hashes: &[B256], counts: &[usize]) -> Option<B256> {
    frame_tree_root_known(counts, &vec![None; counts.len()], hashes.len(), |i| hashes[i]).map(|tree| tree.root)
}

#[cfg(test)]
mod claimed_root_tests {
    /// F5g item 7: the evm2 step takes the plan body under X22's switches
    /// (plan body, plan ahead, pull by frames) and only with all three.
    #[test]
    fn the_plan_body_gate_opens_on_evm2_without_the_counted_seal() {
        assert!(super::plan_body_gate(true, true, true), "X22's switches");
        for (body, ahead, frames) in [(false, true, true), (true, false, true), (true, true, false)] {
            assert!(!super::plan_body_gate(body, ahead, frames), "{body} {ahead} {frames}");
        }
    }

    use super::*;

    /// A block whose description was refused here (its frames not held) is
    /// fetched whole; the payload's conversion roots it by the description's
    /// claim, checked against the body's own hashes (loop278: without it the
    /// MPT root, and "no gov5 header variant hashes to the payload's block
    /// hash" on every follower).
    #[test]
    fn a_refused_description_roots_the_whole_body_by_its_claim() {
        let hashes: Vec<B256> = (0..7u8).map(|i| B256::repeat_byte(0x40 + i)).collect();
        let counts = [3usize, 2, 2];
        let root = root_of_hashes(&hashes, &counts).expect("the layout covers the body");
        let layout: Vec<(B256, u32)> =
            counts.iter().zip(0u8..).map(|(count, k)| (B256::repeat_byte(0xa0 + k), *count as u32)).collect();
        let mpt = B256::repeat_byte(0x11);
        let block = B256::repeat_byte(0x77);
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (mpt, false));
        remember_claimed(block, root, &layout);
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (root, true));
        // A claim the body does not reproduce is not used.
        let lying = B256::repeat_byte(0x78);
        remember_claimed(lying, B256::repeat_byte(0x99), &layout);
        assert_eq!(root_for_body(root_of_block(&lying), &hashes, || mpt), (mpt, false));
        // No layout, no claim.
        let bare = B256::repeat_byte(0x79);
        remember_claimed(bare, root, &[]);
        assert_eq!(root_of_block(&bare), None);
    }

    /// An own block's payload, which does not carry the header's root, is
    /// rooted by the layout this node sealed it from once its sealed hash is
    /// filed -- with the queue's frame index no help (loop351 FVAa: the
    /// fallback `newPayload` of block 1023 fell back to the MPT root).
    #[test]
    fn an_own_block_payload_is_rooted_by_the_sealed_layout() {
        // Bytes no other test of the process-wide tables uses.
        let hashes: Vec<B256> = (0..5u8).map(|i| B256::repeat_byte(0x30 + i)).collect();
        let counts = [2usize, 3];
        let root = root_of_hashes(&hashes, &counts).expect("the layout covers the body");
        let mpt = B256::repeat_byte(0x12);
        let sealed = B256::repeat_byte(0x3F);
        // No own layout for the root: nothing is filed.
        assert!(!file_own_block_root(sealed, root));
        assert_eq!(root_for_body(root_of_block(&sealed), &hashes, || mpt), (mpt, false));
        // The seal filed its layout under the root.
        remember_layout(root, counts.iter().zip(0u8..).map(|(count, k)| (B256::repeat_byte(0xb0 + k), *count as u32)).collect());
        assert!(file_own_block_root(sealed, root));
        assert_eq!(root_for_body(root_of_block(&sealed), &hashes, || mpt), (root, true));
    }

    /// Audit 2026-10 round 2 (R2-X4): the layout is not in the header, so a
    /// peer can claim a wrong one for a real root. The first claim used to
    /// be the only one kept, and a wrong claim that arrived first kept the
    /// right one out: the whole body then fell back to the MPT root and was
    /// refused. Every distinct claim for a root is kept (a few at most) and
    /// each is tried.
    #[test]
    fn a_wrong_layout_claimed_first_does_not_keep_the_right_one_out() {
        let hashes: Vec<B256> = (0..7u8).map(|i| B256::repeat_byte(0x50 + i)).collect();
        let counts = [3usize, 2, 2];
        let root = root_of_hashes(&hashes, &counts).expect("the layout covers the body");
        let right: Vec<(B256, u32)> =
            counts.iter().zip(0u8..).map(|(count, k)| (B256::repeat_byte(0xb0 + k), *count as u32)).collect();
        let wrong = vec![(B256::repeat_byte(0xbe), 4u32), (B256::repeat_byte(0xbf), 3)];
        let mpt = B256::repeat_byte(0x12);
        let block = B256::repeat_byte(0x7a);
        remember_claimed(block, root, &wrong);
        remember_claimed(block, root, &right);
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (root, true));
    }

    /// A body of seven hashes, its frame-tree root under `[3, 2, 2]`, the
    /// right layout and `n` distinct wrong ones.
    fn claim_case(seed: u8, n: u8) -> (Vec<B256>, B256, Vec<(B256, u32)>, Vec<Vec<(B256, u32)>>) {
        let hashes: Vec<B256> = (0..7u8).map(|i| B256::repeat_byte(seed.wrapping_add(i))).collect();
        let counts = [3usize, 2, 2];
        let root = root_of_hashes(&hashes, &counts).expect("the layout covers the body");
        let right: Vec<(B256, u32)> =
            counts.iter().zip(0u8..).map(|(count, k)| (B256::repeat_byte(seed ^ (0xa0 + k)), *count as u32)).collect();
        let wrong = (0..n).map(|k| vec![(B256::repeat_byte(seed ^ (0xc0 + k)), 4u32), (B256::repeat_byte(seed ^ 0xee), 3)]).collect();
        (hashes, root, right, wrong)
    }

    /// R2-X4 remainder: claims are keyed by who claimed them. One peer that
    /// claims four wrong layouts after another peer's right one replaces
    /// only its own claim each time, and the right one is still found.
    #[test]
    fn one_peers_wrong_layouts_do_not_evict_another_peers_right_one() {
        let (hashes, root, right, wrong) = claim_case(0x10, CLAIMS_PER_ROOT as u8);
        let (block, mpt) = (B256::repeat_byte(0x7b), B256::repeat_byte(0x13));
        remember_claimed_from(block, root, &right, Some([1; 8]));
        for layout in &wrong {
            remember_claimed_from(block, root, layout, Some([2; 8]));
        }
        assert_eq!(claimed_layouts(&root).len(), 2, "one claim per source");
        assert_eq!(claimed_layouts(&root)[0], wrong[wrong.len() - 1], "the re-claim replaced its own slot");
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (root, true));
    }

    /// Sources are bounded per root, the oldest foreign one out first; this
    /// node's own claim is never evicted by a foreign one.
    #[test]
    fn foreign_sources_are_bounded_and_the_own_claim_survives_them() {
        let (hashes, root, right, wrong) = claim_case(0x20, 2 * CLAIMS_PER_ROOT as u8);
        let (block, mpt) = (B256::repeat_byte(0x7c), B256::repeat_byte(0x14));
        remember_claimed_from(block, root, &right, Some(OWN_CLAIM_SOURCE));
        for (k, layout) in wrong.iter().enumerate() {
            remember_claimed_from(block, root, layout, Some([0x30 + k as u8; 8]));
        }
        let kept = claimed_layouts(&root);
        assert_eq!(kept.len(), CLAIMS_PER_ROOT);
        assert!(kept.contains(&right), "the own claim is held");
        assert_eq!(kept[0], wrong[wrong.len() - 1], "the newest foreign claim is in");
        assert!(!kept.contains(&wrong[0]), "the oldest foreign one went");
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (root, true));

        // Without the own claim, foreign sources evict one another FIFO.
        let (hashes, root, right, wrong) = claim_case(0x88, CLAIMS_PER_ROOT as u8);
        let block = B256::repeat_byte(0x7d);
        remember_claimed_from(block, root, &right, Some([9; 8]));
        for (k, layout) in wrong.iter().enumerate() {
            remember_claimed_from(block, root, layout, Some([0x50 + k as u8; 8]));
        }
        assert!(!claimed_layouts(&root).contains(&right), "four new sources evict the oldest");
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (mpt, false));
    }

    /// A layout this node built or verified ([`LAYOUTS`]) is read before any
    /// claim, whatever peers claimed for the root.
    #[test]
    fn a_verified_layout_is_used_whatever_peers_claim() {
        let (hashes, root, right, wrong) = claim_case(0x98, 2 * CLAIMS_PER_ROOT as u8);
        let (block, mpt) = (B256::repeat_byte(0x7e), B256::repeat_byte(0x15));
        remember_verified(block, root, &right);
        for (k, layout) in wrong.iter().enumerate() {
            remember_claimed_from(block, root, layout, Some([0x70 + k as u8; 8]));
        }
        assert_eq!(root_for_body(Some(root), &hashes, || mpt), (root, true));
    }
}

#[cfg(test)]
mod duplicate_tests {
    use super::*;

    /// `[a, b, c]` and `[a, b, c, c]` share a frame tree root; a body with
    /// the duplicate is never accepted by it, even under a layout that
    /// covers it, and is checked against its MPT root instead.
    #[test]
    fn a_body_with_a_duplicated_last_transaction_is_refused_the_frame_root() {
        let a = B256::repeat_byte(0x51);
        let b = B256::repeat_byte(0x52);
        let c = B256::repeat_byte(0x53);
        let honest = vec![a, b, c];
        let forged = vec![a, b, c, c];
        let root = root_of_hashes(&honest, &[3]).expect("one frame");
        assert_eq!(root_of_hashes(&forged, &[4]), Some(root), "the collision the check guards against");
        // A layout that covers the forged body, remembered under the root.
        remember_claimed(B256::repeat_byte(0xd4), root, &[(B256::repeat_byte(0xd3), 4u32)]);
        let mpt = B256::repeat_byte(0x12);
        let before = REFUSED_DUPLICATE.load(Ordering::Relaxed);
        assert_eq!(root_for_body(Some(root), &forged, || mpt), (mpt, false));
        assert!(REFUSED_DUPLICATE.load(Ordering::Relaxed) > before);
        assert!(body_has_duplicate(&forged));
        assert!(!body_has_duplicate(&honest));
        // The parallel path for a large body.
        let mut big: Vec<B256> = (0..10_000u32).map(|i| alloy_primitives::keccak256(i.to_le_bytes())).collect();
        assert!(!body_has_duplicate(&big));
        big.push(big[17]);
        assert!(body_has_duplicate(&big));
    }

    /// The description path's check: a repeated leaf or a duplicate inside a
    /// hashed frame is caught; a known frame's inside is not read.
    #[test]
    fn a_repeated_frame_or_a_duplicate_in_a_hashed_frame_is_ambiguous() {
        let h: Vec<B256> = (0..9u8).map(|i| B256::repeat_byte(0x60 + i)).collect();
        let f = |r: std::ops::Range<usize>| n42_tx_types::frame_root(&h[r]);
        // Honest: three frames of three, the last hashed.
        let body = h.clone();
        let counts = [3usize, 3, 3];
        let known = [Some(f(0..3)), Some(f(3..6)), None];
        let (tree, leaves) = frame_tree_leaves_known(&counts, &known, 9, |i| body[i]).expect("covers");
        assert!(!frame_body_ambiguous(&counts, &known, &leaves, |i| body[i]));
        // The third frame named twice: the same root, refused.
        let forged: Vec<B256> = h.iter().chain(&h[6..9]).copied().collect();
        let counts4 = [3usize, 3, 3, 3];
        let known4 = [Some(f(0..3)), Some(f(3..6)), Some(f(6..9)), Some(f(6..9))];
        let (tree4, leaves4) = frame_tree_leaves_known(&counts4, &known4, 12, |i| forged[i]).expect("covers");
        assert_eq!(tree4.root, tree.root, "the collision");
        assert!(frame_body_ambiguous(&counts4, &known4, &leaves4, |i| forged[i]));
        // A hashed last frame with its last transaction repeated.
        let tail: Vec<B256> = h.iter().copied().chain(std::iter::once(h[8])).collect();
        let counts_t = [3usize, 3, 4];
        let known_t = [Some(f(0..3)), Some(f(3..6)), None];
        let (tree_t, leaves_t) = frame_tree_leaves_known(&counts_t, &known_t, 10, |i| tail[i]).expect("covers");
        assert_eq!(tree_t.root, tree.root, "the collision inside a frame");
        assert!(frame_body_ambiguous(&counts_t, &known_t, &leaves_t, |i| tail[i]));
    }

    /// A body checked once (by its root and length) is not checked again by
    /// the whole-body path; a longer body under the same root still is.
    #[test]
    fn a_body_noted_distinct_is_not_checked_again_but_a_longer_one_is() {
        let honest: Vec<B256> = (0..3u8).map(|i| B256::repeat_byte(0x71 + i)).collect();
        let root = root_of_hashes(&honest, &[3]).expect("one frame");
        note_distinct_body(root, 3);
        assert!(known_distinct_body(root, 3));
        assert!(!known_distinct_body(root, 4));
    }
}

#[cfg(test)]
mod bulk_tests {
    use super::*;
    use std::sync::Arc;

    type Valid = reth_transaction_pool::ValidPoolTransaction<crate::N42PooledTransaction>;

    /// The vector `select` leaves is taken once, only as the type it was
    /// made with, and a build that does not want it clears it.
    #[test]
    fn the_bulk_is_taken_once_and_cleared_when_not_wanted() {
        let made: Vec<Arc<Valid>> = Vec::new();
        BULK.with(|slot| *slot.borrow_mut() = Some(Box::new(made)));
        assert!(take_bulk::<crate::N42PooledTransaction>().is_some());
        assert!(take_bulk::<crate::N42PooledTransaction>().is_none(), "taken once");
        BULK.with(|slot| *slot.borrow_mut() = Some(Box::new(7u32)));
        assert!(take_bulk::<crate::N42PooledTransaction>().is_none(), "another type is not a block");
        BULK.with(|slot| *slot.borrow_mut() = Some(Box::new(Vec::<Arc<Valid>>::new())));
        want_bulk(false);
        assert!(take_bulk::<crate::N42PooledTransaction>().is_none(), "cleared when not wanted");
        assert!(!WANT_BULK.with(std::cell::Cell::get));
        assert!(!pull_by_frames(), "off unless N42_PULL_BY_FRAMES=1");
    }
}

#[cfg(test)]
mod frame_root_tests {
    use super::*;
    use alloy_consensus::EMPTY_ROOT_HASH;
    use n42_tx_queue::PlannedFrame;

    fn hashes(tag: u8, n: usize) -> Vec<B256> {
        (0..n).map(|i| B256::repeat_byte(tag.wrapping_add(i as u8))).collect()
    }

    #[test]
    fn the_mode_is_off_unless_forced_and_the_override_nests() {
        assert!(!active());
        with_active(true, || {
            assert!(active());
            with_active(false, || assert!(!active()));
            assert!(active(), "the outer override is restored");
        });
        assert!(!active());
    }

    #[test]
    fn a_layout_must_cover_the_body_exactly() {
        let h = hashes(0x10, 6);
        let by = |counts: &[usize], known: &[Option<B256>], total: usize| frame_tree_root_known(counts, known, total, |i| h[i]);
        // An empty body is the empty trie, and only with an empty layout.
        let empty = by(&[], &[], 0).expect("empty");
        assert_eq!((empty.root, empty.indexed, empty.hashed), (EMPTY_ROOT_HASH, 0, 0));
        assert!(by(&[3], &[None], 0).is_none());
        // Known leaves must be one per frame, frames non-empty, the counts must sum to the total.
        assert!(by(&[3, 3], &[None], 6).is_none(), "known and counts differ in length");
        assert!(by(&[3, 0, 3], &[None, None, None], 6).is_none(), "an empty frame");
        assert!(by(&[3, 2], &[None, None], 6).is_none(), "counts short of the body");
        assert!(by(&[3, 4], &[None, None], 6).is_none(), "counts past the body");
        assert!(by(&[6], &[None], 6).is_some());
    }

    #[test]
    fn a_known_leaf_is_used_as_is_and_hashing_counts_the_rest() {
        let h = hashes(0x20, 7);
        let counts = [3usize, 2, 2];
        let id0 = n42_tx_types::frame_root(&h[0..3]);
        let all_hashed = frame_tree_root_known(&counts, &[None, None, None], 7, |i| h[i]).expect("covers");
        assert_eq!((all_hashed.indexed, all_hashed.hashed), (0, 3));
        // A leaf that is the frame's true id changes nothing but the counters.
        let one_known = frame_tree_root_known(&counts, &[Some(id0), None, None], 7, |i| h[i]).expect("covers");
        assert_eq!((one_known.indexed, one_known.hashed), (1, 2));
        assert_eq!(one_known.root, all_hashed.root);
        // A known leaf is trusted without looking at the body: a different id gives a different root.
        let lie = frame_tree_root_known(&counts, &[Some(B256::repeat_byte(1)), None, None], 7, |i| h[i]).expect("covers");
        assert_ne!(lie.root, all_hashed.root);
        // The one-hashed (sequential) and many-hashed (parallel) paths agree on the same root.
        let sequential = frame_tree_root_known(&counts, &[Some(id0), Some(n42_tx_types::frame_root(&h[3..5])), None], 7, |i| h[i]).expect("covers");
        assert_eq!((sequential.indexed, sequential.hashed), (2, 1));
        assert_eq!(sequential.root, all_hashed.root);
        assert_eq!(root_of_hashes(&h, &counts), Some(all_hashed.root));
        assert_eq!(root_of_hashes(&h, &[3, 3]), None);
        assert_eq!(root_of_hashes(&[], &[]), Some(EMPTY_ROOT_HASH));
    }

    fn plan_of(tag: u8) -> (FramePlan, Vec<B256>) {
        let h = hashes(tag, 6);
        let (f0, f1) = (&h[0..3], &h[3..6]);
        let mut plan = FramePlan::default();
        plan.frames.push(PlannedFrame { id: n42_tx_types::frame_root(f0), len: 3, taken: 3 });
        plan.frames.push(PlannedFrame { id: n42_tx_types::frame_root(f1), len: 3, taken: 2 });
        plan.push_hashes(Arc::from(f0), 3);
        plan.push_hashes(Arc::from(f1), 2);
        (plan, h)
    }

    use std::sync::Arc;

    #[test]
    fn an_empty_body_keeps_the_mpt_root_without_a_layout() {
        let mpt = B256::repeat_byte(0xAB);
        let sealed = seal_root_timed(None, &[], || mpt);
        assert_eq!((sealed.root, sealed.indexed, sealed.hashed), (mpt, 0, 0));
        assert_eq!(seal_root(None, &[], || mpt), mpt);
    }

    #[test]
    fn a_body_that_is_a_prefix_of_the_plan_is_sealed_with_the_frame_tree() {
        let (plan, h) = plan_of(0x30);
        let mpt = B256::repeat_byte(0xAC);
        let aligned_before = SEALED_ALIGNED.load(Ordering::Relaxed);
        // The whole plan: frame 0 whole (its id is the leaf), frame 1 cut to 2 and hashed.
        let body = &h[0..5];
        let sealed = seal_root_timed(Some(&plan), body, || mpt);
        let expected = n42_tx_types::frame_tree_root(&[n42_tx_types::frame_root(&h[0..3]), n42_tx_types::frame_root(&h[3..5])]);
        assert_eq!(sealed.root, expected);
        assert_eq!((sealed.indexed, sealed.hashed), (1, 1));
        assert!(SEALED_ALIGNED.load(Ordering::Relaxed) > aligned_before);
        // The layout is remembered under the root for the block's description.
        assert_eq!(
            layout_by_root(&expected),
            Some(vec![(plan.frames[0].id, 3), (plan.frames[1].id, 2)])
        );
        // A body that stopped after frame 0 is that frame alone, all known.
        let short = seal_root_timed(Some(&plan), &h[0..3], || mpt);
        assert_eq!((short.indexed, short.hashed), (1, 0));
        assert_eq!(short.root, n42_tx_types::frame_tree_root(&[plan.frames[0].id]));
        // A body that ends inside frame 0 cuts it, so its leaf is hashed.
        let cut = seal_root_timed(Some(&plan), &h[0..2], || mpt);
        assert_eq!((cut.indexed, cut.hashed), (0, 1));
        assert_eq!(cut.root, n42_tx_types::frame_tree_root(&[n42_tx_types::frame_root(&h[0..2])]));
    }

    /// `N42_PLAN_AHEAD_PARTS=1`: the root and layout found with the plan
    /// ahead of the build are the ones the seal finds at the build, for
    /// every body the plan can give (whole, stopped after a frame, cut
    /// inside one); a carried root is refused for any other plan or body,
    /// and a body that is not a run of the plan has none.
    #[test]
    fn the_root_found_with_the_plan_is_the_one_the_seal_finds() {
        let (plan, h) = plan_of(0x38);
        let mpt = B256::repeat_byte(0xAE);
        for body in [&h[0..5], &h[0..3], &h[0..2]] {
            let ahead = root_ahead(&plan, body).expect("a run of the plan's frames");
            let at_build = seal_root_timed(Some(&plan), body, || mpt);
            let carried = seal_root_carried(&ahead, Some(&plan), body).expect("the same plan and body");
            // The same root and leaves; only the timers differ (0 when carried).
            assert_eq!((carried.root, carried.indexed, carried.hashed), (at_build.root, at_build.indexed, at_build.hashed));
            assert_eq!((carried.layout_us, carried.root_us), (0, 0));
            assert_eq!(
                ahead.layout,
                plan.layout_for(body).expect("the layout at the build"),
                "the layout carried is the build's"
            );
            assert_eq!(layout_by_root(&ahead.root), Some(ahead.layout.iter().map(|(id, n)| (*id, *n as u32)).collect()));
        }
        let ahead = root_ahead(&plan, &h[0..5]).expect("whole");
        // Another body of the same length, another plan, or no plan: not carried.
        let mut other = h[0..5].to_vec();
        other[4] = B256::repeat_byte(0x99);
        assert_eq!(seal_root_carried(&ahead, Some(&plan), &other), None);
        assert_eq!(seal_root_carried(&ahead, Some(&plan), &h[0..4]), None);
        let (other_plan, _) = plan_of(0x39);
        let mut longer = other_plan.clone();
        longer.push_hashes(Arc::from(&h[5..6]), 1);
        assert_eq!(seal_root_carried(&ahead, Some(&longer), &h[0..5]), None);
        assert_eq!(seal_root_carried(&ahead, None, &h[0..5]), None);
        // Not a prefix of the plan, or empty: nothing found ahead.
        let mut swapped = h[0..5].to_vec();
        swapped.swap(0, 1);
        assert_eq!(root_ahead(&plan, &swapped), None);
        assert_eq!(root_ahead(&plan, &[]), None);
    }

    #[test]
    fn a_body_that_is_not_a_run_of_the_plans_frames_is_sealed_with_the_mpt_root() {
        let (plan, h) = plan_of(0x40);
        let mpt = B256::repeat_byte(0xAD);
        let before = SEALED_MPT.load(Ordering::Relaxed);
        // Reordered: not a prefix of the plan.
        let mut body = h[0..5].to_vec();
        body.swap(0, 1);
        let sealed = seal_root_timed(Some(&plan), &body, || mpt);
        assert_eq!((sealed.root, sealed.indexed, sealed.hashed), (mpt, 0, 0));
        // Longer than the plan.
        assert_eq!(seal_root(Some(&plan), &h, || mpt), mpt);
        // No plan and no index that knows these hashes.
        assert_eq!(seal_root(None, &hashes(0x44, 4), || mpt), mpt);
        assert!(SEALED_MPT.load(Ordering::Relaxed) >= before + 3);
    }

    #[test]
    fn a_remembered_layout_roots_a_whole_body_and_a_wrong_claim_falls_back_to_mpt() {
        let h = hashes(0x50, 5);
        let counts = [3usize, 2];
        let root = root_of_hashes(&h, &counts).expect("covers");
        let layout = [(B256::repeat_byte(0xA1), 3u32), (B256::repeat_byte(0xA2), 2u32)];
        let mpt = B256::repeat_byte(0xAE);
        remember_verified(B256::repeat_byte(0x51), root, &layout);
        assert_eq!(root_of_block(&B256::repeat_byte(0x51)), Some(root));
        assert_eq!(layout_by_root(&root), Some(layout.to_vec()));
        // The claimed root's layout reproduces it from the body's own hashes.
        let found = root_for_body_counted(Some(root), &h, || mpt);
        assert!(found.frame);
        assert_eq!(found.root, root);
        assert_eq!(found.indexed + found.hashed, 2);
        // Another body under the same claim does not reproduce it.
        let other = hashes(0x60, 5);
        let refused = root_for_body_counted(Some(root), &other, || mpt);
        assert_eq!((refused.root, refused.frame), (mpt, false));
        // An empty body is the empty trie whatever is claimed.
        assert_eq!(root_for_body(Some(root), &[], || mpt), (EMPTY_ROOT_HASH, false));
        // A claim nothing remembers, with an index that knows nothing of the body.
        assert_eq!(root_for_body(Some(B256::repeat_byte(0xFE)), &h, || mpt), (mpt, false));
        assert_eq!(root_for_body(None, &h, || mpt), (mpt, false));
    }

    #[test]
    fn a_layout_is_remembered_once_per_root_and_a_claim_with_no_layout_is_ignored() {
        let root = B256::repeat_byte(0x71);
        remember_verified(B256::repeat_byte(0x72), root, &[(B256::repeat_byte(1), 2)]);
        // A second filing under the same root keeps the first layout.
        remember_verified(B256::repeat_byte(0x73), root, &[(B256::repeat_byte(2), 9)]);
        assert_eq!(layout_by_root(&root), Some(vec![(B256::repeat_byte(1), 2)]));
        assert_eq!(root_of_block(&B256::repeat_byte(0x73)), Some(root), "the block's root is still recorded");
        // The same block filed twice keeps its first root.
        remember_verified(B256::repeat_byte(0x72), B256::repeat_byte(0x74), &[(B256::repeat_byte(3), 1)]);
        assert_eq!(root_of_block(&B256::repeat_byte(0x72)), Some(root));
        assert_eq!(layout_by_root(&B256::repeat_byte(0x75)), None);
    }

    /// Audit 2026-10 C-1: a peer's description claims a layout for a root
    /// before anything checks it. The claim must not become the layout this
    /// node describes its own block by when it later seals that root: a
    /// Byzantine leader's wrong layout would otherwise make every honest
    /// leader's description of the same body fail at its followers.
    #[test]
    fn a_claimed_layout_never_describes_a_block_this_node_seals() {
        let root = B256::repeat_byte(0x81);
        remember_claimed(B256::repeat_byte(0x83), root, &[(B256::repeat_byte(0x82), 7)]);
        assert_eq!(layout_by_root(&root), None, "a claim is not this node's description");
        let sealed = vec![(B256::repeat_byte(0x84), 7u32)];
        remember_layout(root, sealed.clone());
        assert_eq!(layout_by_root(&root), Some(sealed));
        assert_eq!(root_of_block(&B256::repeat_byte(0x83)), Some(root), "the claim still roots the whole body");
    }
}

#[cfg(test)]
mod retention_tests {
    //! perf/carried-fields-fix (CFRACE, 12-16): a node far behind, or restarted while behind, still roots the frame
    //! blocks it has yet to import; a block whose layout is not held is pending, never refused.
    use super::*;

    /// The retention tests share the settled reader and the sidecar, process-wide.
    static RETENTION: Mutex<()> = Mutex::new(());

    fn layout_of(counts: &[usize], tag: u8) -> Vec<(B256, u32)> {
        counts.iter().zip(0u8..).map(|(count, k)| (B256::repeat_byte(tag.wrapping_add(k)), *count as u32)).collect()
    }

    fn body(first: u8, len: u8) -> Vec<B256> {
        (0..len)
            .map(|i| {
                let mut bytes = [0xc5u8; 32];
                bytes[1] = first;
                bytes[31] = first.wrapping_add(i);
                B256::from(bytes)
            })
            .collect()
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("n42-frame-layouts-{name}-{}-{nanos}.log", std::process::id()))
    }

    /// TP3: node3 imported block 863 when it was 265 blocks behind; the newest-64 tables had let its layout go and
    /// the valid block was refused. Kept now until the block is settled (persisted here), under the cap.
    #[test]
    fn a_layout_far_behind_is_kept_until_its_block_is_settled() {
        let _serial = RETENTION.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        set_settled_reader(|| 10_000);
        let hashes = body(0x01, 7);
        let counts = [3usize, 2, 2];
        let root = root_of_hashes(&hashes, &counts).expect("the layout covers the body");
        let target = B256::repeat_byte(0xd1);
        let mpt = B256::repeat_byte(0x13);
        remember_claimed_from_at(target, Some(10_863), root, &layout_of(&counts, 0xa0), Some([7; 8]));
        // 300 later blocks' claims (more than four times the old 64).
        for n in 0..300u64 {
            let mut fake = [0xd2u8; 32];
            fake[24..].copy_from_slice(&n.to_be_bytes());
            let block = B256::from(fake);
            fake[0] = 0xd3;
            remember_claimed_from_at(block, Some(10_864 + n), B256::from(fake), &layout_of(&[1], 0xe0), Some([7; 8]));
        }
        assert_eq!(root_for_body(root_of_block(&target), &hashes, || mpt), (root, true), "still held 300 blocks later");
        // Once the block is persisted here it is let go.
        set_settled_reader(|| 10_863);
        remember_claimed_from_at(B256::repeat_byte(0xda), Some(20_000), B256::repeat_byte(0xdb), &layout_of(&[1], 0xe8), None);
        assert_eq!(root_of_block(&target), None, "settled: let go");
        set_settled_reader(|| 0);
    }

    /// A restart empties the tables (PIN 807, TP1 1212 were refused for good). The sidecar brings back every unsettled
    /// claim; a torn tail is skipped; a corrupt record is dropped and its block stays pending, never refused.
    #[test]
    fn a_restart_while_behind_reloads_the_sidecar_and_a_bad_record_leaves_the_block_pending() {
        let _serial = RETENTION.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        set_settled_reader(|| 0);
        let hashes = body(0x21, 5);
        let counts = [2usize, 3];
        let root = root_of_hashes(&hashes, &counts).expect("the layout covers the body");
        let block = B256::repeat_byte(0xd6);
        let mpt = B256::repeat_byte(0x14);
        let good = SidecarRecord { block, number: Some(30_001), root, source: Some(Some([9; 8])), layout: layout_of(&counts, 0xa8) };
        let other_hashes = body(0x41, 4);
        let other_root = root_of_hashes(&other_hashes, &[4]).expect("one frame");
        let other = B256::repeat_byte(0xd7);
        let mut corrupt = SidecarRecord { block: other, number: Some(30_002), root: other_root, source: None, layout: layout_of(&[4], 0xb8) }.encode();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        // The fresh process: nothing held for either block.
        assert_eq!(root_of_block(&block), None);
        assert_eq!(root_of_block(&other), None);
        let path = scratch("reload");
        let mut bytes = good.encode();
        let good_len = bytes.len();
        bytes.extend_from_slice(&corrupt);
        bytes.extend_from_slice(&good.encode()[..9]); // a torn tail
        std::fs::write(&path, &bytes).expect("scratch file");
        let (reloaded, dropped) = open_sidecar(&path).expect("sidecar opens");
        assert_eq!((reloaded, dropped), (1, bytes.len() - good_len), "the good record back, the rest skipped");
        assert_eq!(root_for_body(root_of_block(&block), &hashes, || mpt), (root, true), "converts after the restart");
        // The corrupt record's block: nothing filed, so its conversion is a layout miss -- pending.
        assert_eq!(root_of_block(&other), None);
        let before = LAYOUT_MISSES.load(Ordering::Relaxed);
        let error = note_layout_miss(other, 30_002, "no gov5 header variant hashes to the payload's block hash");
        assert!(is_layout_missing(&error) && LAYOUT_MISSES.load(Ordering::Relaxed) > before);
        // The rewrite kept only what is whole; a later claim is appended after it and reloads too.
        assert_eq!(std::fs::read(&path).expect("rewritten").len(), good_len);
        remember_claimed_from_at(other, Some(30_002), other_root, &layout_of(&[4], 0xb8), Some([9; 8]));
        let (records, good_bytes) = sidecar_records(&std::fs::read(&path).expect("appended"));
        assert_eq!((records.len(), good_bytes), (2, std::fs::read(&path).expect("appended").len()));
        assert_eq!(root_for_body(root_of_block(&other), &other_hashes, || mpt), (other_root, true), "the late claim converts it");
        *SIDECAR.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let _ = std::fs::remove_file(&path);
    }

    /// A frame block whose layout never arrives stays pending: every conversion is a layout miss (counted), never a
    /// different error a caller would take for a verdict.
    #[test]
    fn a_frame_block_whose_layout_never_arrives_stays_pending() {
        let block = B256::repeat_byte(0xd8);
        for _ in 0..3 {
            let error = note_layout_miss(block, 40_000, "no gov5 header variant hashes to the payload's block hash");
            assert!(error.starts_with(LAYOUT_MISSING), "{error}");
        }
        assert!(!is_layout_missing("no gov5 header variant hashes to the payload's block hash"));
    }

    #[test]
    fn sidecar_records_round_trip() {
        let record = SidecarRecord {
            block: B256::repeat_byte(1),
            number: None,
            root: B256::repeat_byte(2),
            source: Some(None),
            layout: vec![(B256::repeat_byte(3), 500), (B256::repeat_byte(4), 1)],
        };
        let bytes = record.encode();
        assert_eq!(SidecarRecord::decode(&bytes), Some((record, bytes.len())));
        assert_eq!(SidecarRecord::decode(&bytes[..bytes.len() - 1]), None);
    }

    /// A block fetched whole whose description never reached this node (down during its gossip, FIX1): the layout of
    /// whole frames of the length seen last is tried, accepted only when it reproduces the root.
    #[test]
    fn a_body_with_no_layout_is_rooted_by_whole_frames_of_the_length_seen() {
        let _serial = RETENTION.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        with_active(true, || {
            let hashes = body(0x61, 11);
            let root = root_of_hashes(&hashes, &[4, 4, 3]).expect("covers");
            let mpt = B256::repeat_byte(0x15);
            FRAME_LEN_TEST.with(|len| len.set(Some(4)));
            assert_eq!(root_for_body(Some(root), &hashes, || mpt), (root, true));
            assert_eq!(root_for_body(None, &hashes, || mpt), (root, true), "no claim: the hash check confirms it");
            // A body cut otherwise is not reproduced: the claimed root is not met, the MPT root comes back.
            let other = root_of_hashes(&hashes, &[3, 4, 4]).expect("covers");
            assert_eq!(root_for_body(Some(other), &hashes, || mpt), (mpt, false));
            FRAME_LEN_TEST.with(|len| len.set(None));
        });
    }
}

#[cfg(test)]
mod layout_committed_tests {
    use super::*;
    use n42_tx_queue::PlannedFrame;

    /// `n` hashes no other test uses.
    fn body(tag: u64, n: u64) -> Vec<B256> {
        (0..n).map(|i| alloy_primitives::keccak256([tag.to_be_bytes(), i.to_be_bytes()].concat())).collect()
    }

    fn no_mpt() -> B256 {
        panic!("the committed rule asked for Ethereum's root")
    }

    fn committed(body: &[B256], sizes: &[usize]) -> B256 {
        FrameLayout::from_sizes(sizes.iter().copied()).and_then(|layout| layout.root_over(body)).expect("covers")
    }

    /// A plan of two frames of three, the second cut to two.
    fn plan(body: &[B256]) -> FramePlan {
        let mut plan = FramePlan::default();
        for (frame, taken) in [(&body[0..3], 3), (&body[3..6], 2)] {
            plan.frames.push(PlannedFrame { id: n42_tx_types::frame_root(frame), len: 3, taken });
            plan.push_hashes(std::sync::Arc::from(frame), taken);
        }
        plan
    }

    /// Off, the seal and the check give the old roots, pinned as bytes.
    #[test]
    fn off_the_roots_are_the_old_ones_byte_for_byte() {
        let h: Vec<B256> = (0..6u8).map(|i| alloy_primitives::keccak256([i])).collect();
        let mpt = B256::repeat_byte(0x5a);
        with_active(true, || {
            assert!(!layout_committed());
            let sealed = seal_root_timed(Some(&plan(&h)), &h[..5], || mpt);
            // keccak(keccak(keccak(h0 h1) keccak(h2 h2)) keccak(h3 h4)), by hand.
            let node = |a: B256, b: B256| alloy_primitives::keccak256([a, b].concat());
            assert_eq!(sealed.root, node(node(node(h[0], h[1]), node(h[2], h[2])), node(h[3], h[4])));
            assert_eq!((sealed.layout_bytes, sealed.commit_us), (0, 0));
            assert_eq!(committed_layout(&sealed.root), None, "nothing is filed to be stored");
            let loose = body(0xb0, 4);
            assert_eq!(seal_root(None, &loose, || mpt), mpt);
            assert_eq!(root_for_body(Some(mpt), &loose, || mpt), (mpt, false));
        });
    }

    /// The seal commits the plan's layout from the ingest's frame ids: only
    /// the cut frame is hashed. The root found ahead of the build is the same.
    #[test]
    fn the_seal_commits_the_layout_without_hashing_whole_frames() {
        with_layout_committed(|| {
            let h = body(0xb1, 6);
            let plan = plan(&h);
            let root = committed(&h[..5], &[3, 2]);
            let ahead = root_ahead(&plan, &h[..5]).expect("a run of the plan");
            assert_eq!(ahead.root, root);
            let carried = seal_root_carried(&ahead, Some(&plan), &h[..5]).expect("the same plan and body");
            assert_eq!((carried.root, carried.layout_bytes), (root, 7));
            forget_committed(&root);
            let sealed = seal_root_timed(Some(&plan), &h[..5], no_mpt);
            assert_eq!((sealed.root, sealed.indexed, sealed.hashed), (root, 1, 1));
            assert_eq!(sealed.layout_bytes, 7);
            let layout = FrameLayout::from_sizes([3, 2]).expect("within the limits");
            assert_eq!(committed_layout(&root), Some(layout.encode()));
            assert_eq!(layout_by_root(&root).map(|layout| layout.len()), Some(2), "described by its frames");
        });
    }

    #[test]
    fn a_body_without_frames_is_sealed_cut_and_checked_by_any_node() {
        with_layout_committed(|| {
            let h = body(0xb2, 10_003);
            let root = committed(&h, &[10_000, 3]);
            let sealed = seal_root_timed(None, &h, no_mpt);
            assert_eq!((sealed.root, sealed.indexed, sealed.hashed), (root, 0, 2));
            assert_eq!(layout_by_root(&root), None, "no frame ids: described by hashes");
            assert!(file_own_block_root(B256::repeat_byte(0xb2), root));
            // Another node, which was told no layout.
            forget_committed(&root);
            assert_eq!(root_for_body(Some(root), &h, no_mpt), (root, true));
            assert!(committed_layout(&root).is_some(), "filed, to be stored with the block");
            // An empty block has no layout and Ethereum's empty root.
            let empty = alloy_consensus::EMPTY_ROOT_HASH;
            assert_eq!(seal_root_timed(None, &[], || empty), SealRoot { root: empty, root_us: 0, ..SealRoot::default() });
            assert_eq!(root_for_body(Some(empty), &[], no_mpt), (empty, false));
        });
    }

    /// Only the header's own layout is accepted: not Ethereum's root, not the
    /// bare frame tree, not another layout, claimed or read from disk.
    #[test]
    fn a_verifier_accepts_the_committed_root_only() {
        with_layout_committed(|| {
            let h = body(0xb3, 7);
            let sizes = [3usize, 1, 3];
            let root = committed(&h, &sizes);
            let accepts = |root: B256, body: &[B256]| {
                let found = root_for_body(Some(root), body, no_mpt);
                assert_eq!(found.0 == root, found.1);
                found.1
            };
            let claim = |root: B256, sizes: &[usize]| {
                let layout: Vec<(B256, u32)> = sizes.iter().map(|size| (B256::ZERO, *size as u32)).collect();
                remember_claimed_from(B256::repeat_byte(0xb3), root, &layout, Some([sizes[0] as u8; 8]));
            };
            assert!(!accepts(root, &h), "no layout held");
            claim(root, &[1, 3, 3]);
            claim(root, &[4, 3]);
            assert!(!accepts(root, &h), "wrong layouts only");
            for bad in [vec![0xc3, 0xc2, 0x81, 0x07], vec![], FrameLayout::from_sizes([7]).expect("one").encode()] {
                file_committed_bytes(root, bad);
                assert!(!accepts(root, &h), "a wrong or malformed stored layout");
            }
            claim(root, &sizes);
            assert!(accepts(root, &h));
            let mut other = h.clone();
            other.swap(3, 4);
            assert!(!accepts(root, &other), "another body");
            // Headers of the two other rules, over layouts that are held.
            let bare = n42_tx_types::frame_tree_root_of(&h, &sizes).expect("covers");
            claim(bare, &sizes);
            assert!(!accepts(bare, &h), "the bare frame tree");
            assert!(!accepts(B256::repeat_byte(0x5b), &h), "Ethereum's root");
        });
    }

    #[test]
    fn a_layout_past_the_formats_limits_is_never_a_root() {
        with_layout_committed(|| {
            let h = body(0xb4, 10_001);
            assert_eq!(root_of_hashes(&h, &[10_001]), None);
            with_active(true, || assert!(root_of_hashes(&h, &[10_000, 1]).is_some()));
        });
        assert!(root_of_hashes(&body(0xb4, 10_001), &[10_001]).is_some(), "the old tree has no such limit");
    }

    #[test]
    fn a_node_does_not_start_beside_a_committed_genesis_with_another_rule() {
        for (requested, chain) in [(false, true), (true, false), (false, false)] {
            assert!(init_from(requested, chain, true).is_err(), "{requested} {chain}");
        }
        assert!(init_from(true, false, false).is_err());
    }
}

#[cfg(test)]
#[path = "corpus_frames_tests.rs"]
mod corpus_frames_tests;
