// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connects the HotStuff-2 state machine to an execution layer.
//!
//! The consensus engine speaks in two directions and this driver services both:
//!
//! | Consensus says | Driver does | Consensus hears back |
//! |---|---|---|
//! | (leader for this view) | FCU-with-attrs, then resolve the build | [`ConsensusEvent::BlockReady`] |
//! | [`EngineOutput::ExecuteBlock`] | `new_payload` for that hash | [`ConsensusEvent::BlockImported`] |
//! | [`EngineOutput::BlockCommitted`] | FCU with head = the committed block, safe = certified, finalized = certified and persisted ([`crate::settlement`]; `N42_SETTLEMENT_TAGS=legacy`: head = safe = finalized) | — |
//!
//! The middle row is the one that matters for safety: N42 votes are
//! *import-gated*, so a follower only votes after its own execution layer has
//! accepted the block. That is what stops a validator from endorsing a block it
//! cannot execute.

use std::collections::{HashMap, VecDeque};

use alloy_primitives::B256;
use alloy_rpc_types_engine::{
    ExecutionData, ForkchoiceState, PayloadAttributes, PayloadStatusEnum,
};
use n42_h2_consensus::{ConsensusEvent, EngineOutput};
use tracing::{debug, error, info, warn};

use crate::{
    el::{BuiltBlock, ElError, ExecutionLayer, ForeignBody, ResolveKind},
    ExecutionPath,
};

/// What the driver produced for one consensus output.
///
/// Not `Clone`/`PartialEq`: [`ConsensusEvent`] is neither, and wrapping it in
/// something that is would mean cloning payloads on a path that never needs to.
/// Tests use the accessors below.
/// What a follower import running on a task reports to the loop, through
/// the channel [`ExecutionDriver::take_foreign_imports`] hands out.
#[derive(Debug)]
pub enum ImportReport {
    /// Under deferred execution: the execution layer checked the block
    /// (header fields against its result for the parent, transactions
    /// includable on the parent's state) and is executing it -- the vote
    /// may go out.
    Checked(B256),
    /// The import finished, with the verdict an awaited import would have
    /// returned.
    Done(B256, ImportVerdict),
}

/// How a spawned import ended.
#[derive(Debug)]
pub enum ImportVerdict {
    /// The execution layer holds the block.
    Imported,
    /// The block cannot be executed from what this node holds (a compact
    /// body it could not assemble, a held body the layer would not take):
    /// the block is asked for again.
    NotYet,
    /// The execution layer has not executed it (SYNCING/ACCEPTED), or the
    /// exchange failed (a timeout, a dropped connection, a task that died):
    /// no verdict on the block, which is executed again after a pause from
    /// what the driver holds (audit 2026-10 round 2, R2-R3). With what went
    /// wrong, when the exchange or the execution layer said.
    NoVerdict(Option<String>),
    /// The execution layer called it INVALID, or this driver dropped it (a
    /// held import whose parent lost its height).
    Invalid(String),
    /// A compact body the execution layer could not assemble: these
    /// positions of the block are transactions it does not hold, and it will
    /// take the same body again with them supplied. Nothing was checked and
    /// no vote went out.
    NeedTxns(Vec<u32>),
}

impl ImportVerdict {
    fn of(outcome: Result<alloy_rpc_types_engine::PayloadStatus, ElError>) -> Self {
        match outcome {
            Ok(status) => match status.status {
                PayloadStatusEnum::Valid => Self::Imported,
                PayloadStatusEnum::Syncing | PayloadStatusEnum::Accepted => Self::NoVerdict(None),
                // The execution layer could only say INVALID; the text says
                // the carried ancestor's result is not known there yet (AM25):
                // no verdict, executed again after a pause.
                PayloadStatusEnum::Invalid { validation_error }
                    if n42_h2_consensus::is_no_verdict_parent_unknown(&validation_error) =>
                {
                    Self::NoVerdict(Some(validation_error))
                }
                PayloadStatusEnum::Invalid { validation_error } => Self::Invalid(validation_error.to_string()),
            },
            Err(error) if error.0 == HELD_IMPORT_DROPPED => Self::Invalid(error.to_string()),
            // A timeout (an import that outlasts the raw channel's 8 s in a
            // page-cache stall), a dropped connection, an answer that could
            // not be read: nothing about the block. Rejecting it withdrew a
            // valid block's evidence and dropped its payload; gov5 marks a
            // block bad only on a deterministic execution failure and
            // retries every other error (audit 2026-10 B-5).
            Err(error) => Self::NoVerdict(Some(error.to_string())),
        }
    }
}

#[cfg(test)]
mod import_verdict_tests {
    use super::*;
    use alloy_rpc_types_engine::PayloadStatus;

    #[test]
    fn an_unknown_parent_result_is_no_verdict() {
        let invalid = |text: String| Ok(PayloadStatus::from_status(PayloadStatusEnum::Invalid { validation_error: text }));
        let unknown = format!("{} parent 0x7e's executed requests hash is not known here yet", n42_h2_consensus::NO_VERDICT_PARENT_UNKNOWN);
        assert!(matches!(ImportVerdict::of(invalid(unknown)), ImportVerdict::NoVerdict(Some(_))));
        assert!(matches!(ImportVerdict::of(invalid("block gas used mismatch".into())), ImportVerdict::Invalid(_)));
    }
}

/// Reports a spawned import that ended without a verdict (a panic, a
/// dropped runtime), so the driver never waits on it forever.
struct ReportGuard {
    block_hash: B256,
    report: Option<tokio::sync::mpsc::UnboundedSender<ImportReport>>,
}

impl ReportGuard {
    fn done(mut self, verdict: ImportVerdict) {
        if let Some(report) = self.report.take() {
            let _ = report.send(ImportReport::Done(self.block_hash, verdict));
        }
    }
}

impl Drop for ReportGuard {
    fn drop(&mut self) {
        // Not executed, rather than INVALID: a local failure says nothing
        // about the block, and INVALID withdrew the evidence for a block
        // that may be valid (audit 2026-10 round 2, R2-I7).
        if let Some(report) = self.report.take() {
            let why = "the import task ended without a verdict".to_owned();
            let _ = report.send(ImportReport::Done(self.block_hash, ImportVerdict::NoVerdict(Some(why))));
        }
    }
}

/// Imports in flight at once under deferred execution: the one executing
/// and the one being checked behind it. The rest queue -- the pipeline is
/// one block deep by design, and every block admitted is a payload, a
/// sender recovery and an executed state held at once.
///
/// The default of [`deferred_in_flight`] (`N42_DEFERRED_IN_FLIGHT`).
pub const DEFERRED_IN_FLIGHT: usize = 2;

/// The largest in-flight cap [`deferred_in_flight`] accepts.
///
/// A slot is freed only when the block has landed in the engine, so with
/// `C` imports in flight the next block's check reads its parent's
/// post-state through up to `C` unlanded ancestors (`C - 1` when it takes
/// a slot itself, `C` when it votes before one, `N42_VOTE_BEFORE_SLOT`).
/// The execution layer stacks at most four published outputs over the
/// nearest landed ancestor and keeps only the last four
/// (`PARENT_OUTPUTS_KEPT` in `bin/n42/src/follower_import.rs`); past that
/// the check declines the stack and waits for the engine -- the stall the
/// cap exists to avoid. Four is therefore the arithmetic limit with no
/// slack (one published sibling would push an ancestor's output out);
/// three keeps one.
pub const DEFERRED_IN_FLIGHT_MAX: usize = 3;

/// Follower lag under `N42_VOTE_BEFORE_SLOT`: imports in flight plus blocks
/// voted for but not yet admitted to a slot (docs/PHASE_D_DEFERRED_EXECUTION.md
/// 17.4, P3). A block arriving past it waits for a slot with its vote, as
/// every queued block does without the switch -- the backpressure.
pub const FOLLOWER_LAG_CAP: usize = 4;

/// `N42_DEFERRED_IN_FLIGHT`, read once: how many deferred follower imports
/// run at once (see [`DEFERRED_IN_FLIGHT`]). Valid `1..=`
/// [`DEFERRED_IN_FLIGHT_MAX`]; anything else is refused loudly and the
/// default kept.
pub fn deferred_in_flight() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| match std::env::var("N42_DEFERRED_IN_FLIGHT") {
        Err(_) => DEFERRED_IN_FLIGHT,
        Ok(raw) => match parse_in_flight(&raw) {
            Ok(cap) => cap,
            Err(err) => {
                warn!(target: "n42.h2.el", %err, default = DEFERRED_IN_FLIGHT, "N42_DEFERRED_IN_FLIGHT refused");
                DEFERRED_IN_FLIGHT
            }
        },
    })
}

/// An in-flight cap, checked against `1..=`[`DEFERRED_IN_FLIGHT_MAX`].
pub fn parse_in_flight(raw: &str) -> Result<usize, String> {
    let cap: usize = raw.trim().parse().map_err(|_| format!("{raw:?} is not a count"))?;
    if (1..=DEFERRED_IN_FLIGHT_MAX).contains(&cap) {
        Ok(cap)
    } else {
        Err(format!("{cap} is outside 1..={DEFERRED_IN_FLIGHT_MAX}"))
    }
}

/// `N42_VOTE_BEFORE_SLOT`, read once (off by default): a deferred block
/// that arrives while every import slot is taken runs its vote road at once
/// -- the body's assembly, the check, the vote -- and only its execution and
/// landing wait for a slot, in the order they always did. See
/// [`ExecutionDriver::set_vote_before_slot`].
pub fn vote_before_slot() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_VOTE_BEFORE_SLOT").is_ok_and(|v| v == "1"))
}

/// `N42_CHECK_BEFORE_SLOT`, read once (off by default): a deferred block
/// that arrives while every import slot is taken is *checked* at once by a
/// check-only request ([`ExecutionLayer::check_only`],
/// `raw_engine::request::CHECK_ONLY`) and its vote goes out on that answer;
/// the block itself waits in the queue for its slot and is imported exactly
/// as without the switch -- same order, same slot bound, same request. See
/// [`ExecutionDriver::set_check_before_slot`].
///
/// Unlike [`vote_before_slot`] nothing is held on the execution layer's side
/// (no release byte, no registry entry), so it composes with
/// `N42_IMPORT_ONCE`, where several validator keys share one execution layer.
pub fn check_before_slot() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_CHECK_BEFORE_SLOT", false))
}

/// Blocks a check-ahead may queue past the in-flight cap before the service's
/// far-ahead hold applies again (`N42_CHECK_AHEAD_QUEUE`, see
/// [`ExecutionDriver::check_ahead_admits`]).
pub const CHECK_AHEAD_QUEUE: usize = 2;

/// Parses `N42_CHECK_AHEAD_QUEUE`: a count in `0..=8`.
pub fn parse_check_ahead_queue(raw: &str) -> Result<usize, String> {
    let n: usize = raw.trim().parse().map_err(|_| format!("{raw:?} is not a count"))?;
    if n <= 8 { Ok(n) } else { Err(format!("{n} is outside 0..=8")) }
}

/// `N42_CHECK_AHEAD_QUEUE`, read once (default [`CHECK_AHEAD_QUEUE`]): under
/// the service's `N42_CHECK_AHEAD_UNHELD=1`, how many blocks may wait in the
/// import queue beside a full set of in-flight imports and still be handed
/// to the driver (and checked ahead) instead of being held as far ahead.
pub fn check_ahead_queue() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| match std::env::var("N42_CHECK_AHEAD_QUEUE") {
        Err(_) => CHECK_AHEAD_QUEUE,
        Ok(raw) => parse_check_ahead_queue(&raw).unwrap_or_else(|err| {
            warn!(target: "n42.h2.el", %err, default = CHECK_AHEAD_QUEUE, "N42_CHECK_AHEAD_QUEUE refused");
            CHECK_AHEAD_QUEUE
        }),
    })
}

/// How many released checks the driver remembers, so a block checked ahead
/// of its slot does not release its vote a second time when its import's own
/// check arrives.
const RELEASED_CHECKS_KEPT: usize = 64;

/// What the check-ahead requests did since start (`N42_CHECK_BEFORE_SLOT`),
/// for the import line: sent, vouched for, and declined (the vote then waits
/// for the import's own check, as without the switch).
#[derive(Debug, Default)]
struct CheckAheadCounts {
    sent: std::sync::atomic::AtomicU64,
    vouched: std::sync::atomic::AtomicU64,
    declined: std::sync::atomic::AtomicU64,
}

/// A block voted for ahead of its import slot (`N42_VOTE_BEFORE_SLOT`): its
/// import task is running, the execution layer has (or is about to have)
/// assembled and checked it, and its execution waits for `release`.
#[derive(Debug)]
struct HeldImport {
    /// The block number, for the prerequisite rule and the drop rule.
    number: u64,
    /// `true` admits the execution to a slot, `false` drops it.
    release: Option<tokio::sync::oneshot::Sender<bool>>,
    /// When the block was held, for the slot wait.
    since: std::time::Instant,
    /// Where the slot wait goes once the block is released, for the
    /// import's line.
    slot_wait_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// What a deferred import's line says about its slot.
#[derive(Debug, Clone)]
struct SlotNote {
    /// The vote ran before an import slot was free.
    voted_before_slot: bool,
    /// Blocks voted for and waiting for a slot when this one arrived.
    held_at_arrival: usize,
    /// How long the import waited for its slot, set when it got one.
    slot_wait_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl SlotNote {
    fn new(voted_before_slot: bool, held_at_arrival: usize, slot_wait: Option<std::time::Duration>) -> Self {
        Self {
            voted_before_slot,
            held_at_arrival,
            slot_wait_ms: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(
                slot_wait.map_or(0, |wait| wait.as_millis() as u64),
            )),
        }
    }
}

/// What the execution layer is told when a held import is dropped, and what
/// its answer then carries.
/// Counter: blocks this node built that its own execution layer called
/// invalid (a builder/executor divergence on the leader).
pub const METRIC_OWN_BLOCK_REFUSED_TOTAL: &str = "n42_h2_own_block_refused_total";

/// How the error of [`ExecutionDriver::pulled_new_payload`] begins when the
/// execution layer answered INVALID.
const BLOCK_REJECTED: &str = "execution layer rejected block";

/// Whether a failed import's reason is the execution layer's INVALID on the
/// block: not a transport error, SYNCING, an import dropped before it ran, or
/// a parent whose result is not known yet. `reason` is an error of
/// [`ExecutionDriver::pulled_new_payload`].
pub fn is_block_rejection(reason: &str) -> bool {
    reason.starts_with(BLOCK_REJECTED) && !n42_h2_consensus::is_no_verdict_parent_unknown(reason)
}

pub const HELD_IMPORT_DROPPED: &str = "the held import was dropped before its execution";

/// A commit whose forkchoice has not been sent yet
/// (`N42_COMMIT_FCU_ASYNC=1`). One forkchoice is in flight at a time and
/// this is what goes next, so the engine never sees two commits out of
/// order.
#[derive(Debug)]
struct PendingCommit {
    block_hash: B256,
    /// Where this block sits in the order the driver heard commits (see
    /// [`ExecutionDriver::commit_order_of`]). The slot keeps the highest,
    /// because a commit for a lower order is a commit for an ancestor.
    order: u64,
    /// When the commit was heard, for the `queued_ms` of the measurement
    /// line.
    heard_at: std::time::Instant,
    /// Commits folded into this one, oldest first. Each has a lower commit
    /// order than `block_hash` and is therefore an ancestor of it: HotStuff-2
    /// commits a chain, one block per decided view, so the block committed at
    /// an earlier view is an ancestor of the one committed later. A forkchoice
    /// to a descendant makes its ancestors canonical and finalised too, so
    /// these need no forkchoice of their own -- only their bookkeeping, which
    /// [`ExecutionDriver::finish_commit`] does when the answer arrives.
    skipped: Vec<B256>,
}

/// What a commit forkchoice sent from a task reports back to the loop,
/// through the channel [`ExecutionDriver::take_commit_reports`] hands out.
///
/// The loop feeds it to [`ExecutionDriver::finish_commit`], which applies
/// every state effect the awaited `commit` applied when it returned.
#[derive(Debug)]
pub struct CommitReport {
    block_hash: B256,
    /// The commit order this forkchoice was sent under (see
    /// [`ExecutionDriver::commit_order_of`]).
    order: u64,
    skipped: Vec<B256>,
    /// Whether this commit ran before the block's import landed, for the log
    /// line the awaited path writes.
    ahead_of_import: bool,
    answer: Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError>,
    /// Heard to sent.
    queued: std::time::Duration,
    /// Sent to answered.
    in_flight: std::time::Duration,
}

/// Reports a commit forkchoice whose task ended without an answer (a panic,
/// a dropped runtime), so the one-in-flight slot is never held for good.
struct CommitGuard {
    report: Option<tokio::sync::mpsc::UnboundedSender<CommitReport>>,
    block_hash: B256,
    order: u64,
    skipped: Vec<B256>,
    ahead_of_import: bool,
    queued: std::time::Duration,
    started: std::time::Instant,
}

impl CommitGuard {
    fn answer(mut self, answer: Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError>) {
        self.send(answer);
    }

    fn send(&mut self, answer: Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError>) {
        if let Some(report) = self.report.take() {
            let _ = report.send(CommitReport {
                block_hash: self.block_hash,
                order: self.order,
                skipped: std::mem::take(&mut self.skipped),
                ahead_of_import: self.ahead_of_import,
                answer,
                queued: self.queued,
                in_flight: self.started.elapsed(),
            });
        }
    }
}

impl Drop for CommitGuard {
    fn drop(&mut self) {
        self.send(Err(ElError::new("the commit forkchoice ended without an answer")));
    }
}

#[derive(Debug)]
pub enum DriverAction {
    /// Feed this back into [`n42_h2_consensus::ConsensusEngine::process_event`].
    ///
    /// Boxed because [`ConsensusEvent`] is ~800 bytes (its `Message` variant
    /// carries a whole consensus message) while every other action here is a
    /// hash or a string. Unboxed, every `DriverAction` would cost that much —
    /// and the driver only ever produces the tiny `BlockImported` variant.
    Consensus(Box<ConsensusEvent>),
    /// The execution layer accepted a commit; nothing to feed back.
    Finalized {
        /// The finalised block.
        block_hash: B256,
    },
    /// A compact body named transactions this node does not hold. The loop
    /// asks a peer for those positions alone and hands the body back with
    /// them supplied; the whole body stays the last resort.
    TransactionsMissing {
        /// The block.
        block_hash: B256,
        /// The positions wanted, in block order.
        indices: Vec<u32>,
    },
    /// Consensus asked to execute a block whose payload the driver has not seen.
    ///
    /// Not an error: the proposal carries only a hash, and the block body
    /// arrives separately (direct push or fetch-on-miss). The caller should
    /// fetch it, call [`ExecutionDriver::cache_payload`], and retry.
    PayloadMissing {
        /// The block that could not be executed yet.
        block_hash: B256,
    },
    /// The execution layer rejected a block. Consensus must not vote for it.
    Rejected {
        /// The block that was rejected.
        block_hash: B256,
        /// Why.
        reason: String,
    },
    /// The output needed nothing from the execution layer.
    Ignored,
}

impl DriverAction {
    /// The block this action says was imported, if it is an import event.
    pub fn imported_block(&self) -> Option<B256> {
        match self {
            Self::Consensus(event) => match event.as_ref() {
                ConsensusEvent::BlockImported(hash) => Some(*hash),
                _ => None,
            },
            _ => None,
        }
    }

    /// The block this action finalised, if any.
    pub fn finalized_block(&self) -> Option<B256> {
        match self {
            Self::Finalized { block_hash } => Some(*block_hash),
            _ => None,
        }
    }

    /// The block whose payload is still missing, if any.
    pub fn missing_block(&self) -> Option<B256> {
        match self {
            Self::PayloadMissing { block_hash } => Some(*block_hash),
            _ => None,
        }
    }

    /// The rejection reason, if the execution layer refused the block.
    pub fn rejection(&self) -> Option<(B256, &str)> {
        match self {
            Self::Rejected { block_hash, reason } => Some((*block_hash, reason.as_str())),
            _ => None,
        }
    }
}

/// Rewrites a freshly built payload into the block this node will propose.
///
/// Called with the payload and the view it is proposed in. The execution
/// layer builds without knowing the view, and on a chain whose header
/// commits to it (gov5's HotStuff profile) the header has to be finished —
/// view stamped, seal signed, hash re-formed — before anyone else sees it.
/// The result is what gets cached, imported, and proposed.
pub type PayloadNormalizer = dyn Fn(&ExecutionData, Option<&n42_h2_consensus::N42Header>, u64)
        -> Result<(ExecutionData, Option<n42_h2_consensus::N42Header>), String>
    + Send
    + Sync;

/// Told the number and hash of each committed block whose forkchoice the
/// execution layer answered `Valid` (`n42Engine_committed`, the logs
/// wrapper's committed marker). Called on the consensus loop or on the
/// commit report's path, synchronously: it must return at once and never
/// wait on anything (the validator's implementation only records the value
/// for a task of its own; `n42_h2_el_rpc::committed_marker`).
pub type CommitObserver = std::sync::Arc<dyn Fn(u64, B256) + Send + Sync>;

/// Decodes a held [`ForeignBody`] into the payload the `NEW_PAYLOAD`
/// fallback sends. The wire form belongs to the node (`n42-h2-net`), not
/// here, so the node installs it.
type Decode = dyn Fn(&ForeignBody) -> Result<ExecutionData, String> + Send + Sync;

#[derive(Clone)]
pub struct BodyDecoder(std::sync::Arc<Decode>);

impl BodyDecoder {
    /// Wraps the node's decode.
    pub fn new(
        decode: impl Fn(&ForeignBody) -> Result<ExecutionData, String> + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(decode))
    }

    /// The payload a held body describes.
    pub fn decode(&self, body: &ForeignBody) -> Result<ExecutionData, String> {
        (self.0)(body)
    }
}

impl std::fmt::Debug for BodyDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BodyDecoder")
    }
}

/// The installed [`CommitObserver`], with a `Debug` of its own.
#[derive(Clone)]
struct Observer(CommitObserver);

impl std::fmt::Debug for Observer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommitObserver")
    }
}

#[derive(Clone)]
struct Normalizer(std::sync::Arc<PayloadNormalizer>);

/// Encodes a block this node built and sealed into the body the fleet is
/// sent, from its payload and its sealed header. Installed by the node, which
/// owns the wire format; run in a build ahead's task so the body is ready
/// when the proposal wants it.
pub type OwnBodyEncoder =
    dyn Fn(&ExecutionData, &n42_h2_consensus::N42Header) -> Option<alloy_primitives::Bytes> + Send + Sync;

/// A build ahead finished for the view it was expected to be proposed in:
/// the header sealed, the payload's cache copy made and the body encoded in
/// the build's task, between its seal and the pacing tick, instead of on the
/// proposal's path after the tick (`docs/BREAKTHROUGH_DESIGN.md` 10.34: 7 ms
/// of sealing, 2 of the cache copy and 6 of the body a proposal).
#[derive(Debug)]
struct Presealed {
    /// The view the header was stamped with.
    view: u64,
    /// The hash of the block as built, before the seal.
    raw_hash: B256,
    execution: ExecutionData,
    header: Option<n42_h2_consensus::N42Header>,
    /// A second copy of `execution`, for the payload cache.
    cached: ExecutionData,
    body: Option<alloy_primitives::Bytes>,
}

type PresealSlot = std::sync::Arc<std::sync::Mutex<Option<Presealed>>>;

#[derive(Clone)]
struct BodyEncoder(std::sync::Arc<OwnBodyEncoder>);

impl std::fmt::Debug for BodyEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnBodyEncoder")
    }
}

/// Seals `built` for `view` into `slot`. The task's own result stays the
/// block as built, so the proposal path decides: the sealed block when the
/// view is the one it proposes in, the ordinary seal of the raw block when
/// not.
fn preseal(
    built: &BuiltBlock,
    view: u64,
    normalizer: &Normalizer,
    encoder: Option<&OwnBodyEncoder>,
    slot: &PresealSlot,
) {
    let (execution, header) = match (normalizer.0)(&built.execution_data, built.header.as_ref(), view) {
        Ok(finished) => finished,
        Err(err) => {
            debug!(target: "n42.h2.el", %err, view, "could not seal the build ahead early; sealing at the proposal");
            return;
        }
    };
    let cached = execution.clone();
    // An elided block's payload lists no transactions: a body encoded from
    // it would be a different block. Its compact body is made at the
    // proposal from the hashes instead.
    let body = match (encoder, header.as_ref()) {
        (Some(encode), Some(header)) if !built.elided => encode(&execution, header),
        _ => None,
    };
    if let Ok(mut slot) = slot.lock() {
        *slot = Some(Presealed { view, raw_hash: built.hash, execution, header, cached, body });
    }
}

/// Where the last [`ExecutionDriver::build_block_on`] spent its time, in
/// microseconds: the leader's path from the pacing tick to the proposal,
/// named part by part (`docs/BREAKTHROUGH_DESIGN.md` 10.34).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildTiming {
    /// Taking the block: the wait for a build prepared ahead (its seal, when
    /// it had not sealed yet), or the whole build when none was prepared.
    pub take_us: u64,
    /// The normalizer: the view stamped into the header and the header sealed.
    pub seal_us: u64,
    /// Caching the finished payload for the block's own import.
    pub cache_us: u64,
    /// Whether the header was sealed ahead, in the prepared build's task.
    pub presealed: bool,
    /// When the block's build started and what started it.
    pub start: Option<crate::el::BuildStart>,
    /// The size of the answer the block came in, and when the proposer
    /// read and decoded it (see [`crate::el::AnswerStamps`]).
    pub answer: Option<crate::el::AnswerStamps>,
    /// Whether that answer left the transactions out (`N42_TAKE_COMPACT`).
    pub elided: bool,
}

impl std::fmt::Debug for Normalizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PayloadNormalizer")
    }
}

/// A block being built before this node is leader.
///
/// Resolved the moment its first build is done rather than when the proposal
/// wants it, because a payload job that is still open holds a build lease in
/// reth's engine, and the engine (2.5.1, `wait_for_event`) stops taking any
/// message at all -- imports, forkchoice, everything -- from the moment a
/// persistence completes until every lease is released. A job left open for
/// the rest of the view therefore deadlocks with the very loop that would
/// close it, and the deadlock is only broken by the 8-second RPC timeout.
/// Measured as seven of those per round with a tenure of 16. Resolved at once,
/// the job lives for one build.
#[derive(Debug)]
struct AheadBuild {
    parent: B256,
    attrs: PayloadAttributes,
    task: tokio::task::JoinHandle<Result<BuiltBlock, ElError>>,
    /// Set by a build on the sealed block that the execution layer refused:
    /// this entry then counts as *no* build ahead, so the request that
    /// follows the own import replaces it with a forkchoice build instead of
    /// finding it "already prepared" (loop110 S1: a forkchoice sent before
    /// the import had landed was answered SYNCING and the leader built on
    /// its critical path 38 times).
    refused: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The block sealed ahead for the view it is expected in, when the
    /// build's task could (see [`Presealed`]).
    presealed: PresealSlot,
    /// Set when the build is given up. A build a forkchoice started holds a
    /// payload job in the execution layer until the job is resolved or its
    /// deadline passes (12 s at `--builder.deadline 3` once the chain's clock
    /// runs ahead of the wall clock), and reth takes no engine message while
    /// a persistence hand-off waits for every payload job to end: an aborted
    /// task left its job running, and a new leader's commit forkchoice and
    /// own block sat 10-11 s in front of the tree until a TC (loop161 W,
    /// node3 and node4). Such a task is told instead, and resolves its job
    /// before it ends. `None` for a build on the sealed block, which starts
    /// no job.
    give_up: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// When it was asked for and why; what the "proposal sent" line reports
    /// when the build itself does not say (a chained build does).
    requested: crate::el::BuildStart,
    /// What the block holds, once it is built.
    size: std::sync::Arc<std::sync::OnceLock<BuiltSize>>,
}

/// What a built block holds.
#[derive(Debug, Clone, Copy)]
struct BuiltSize {
    transactions: usize,
    gas_used: u64,
    gas_limit: u64,
}

impl BuiltSize {
    /// `None` where the layer does not tell the block's own gas.
    fn of(built: &BuiltBlock) -> Option<Self> {
        let gas_limit = built.execution_data.payload.as_v1().gas_limit;
        built.own_gas_used.map(|gas_used| Self { transactions: built.tx_count, gas_used, gas_limit })
    }

    /// Whether no transaction has room any more.
    fn is_full(&self) -> bool {
        self.gas_limit.saturating_sub(self.gas_used) < SMALLEST_TRANSACTION
    }
}

/// The least gas a transaction takes under any rules of the chain: a transfer
/// to oneself under Amsterdam (EIP-2780). Before that it is 21,000.
const SMALLEST_TRANSACTION: u64 = 12_000;

#[cfg(test)]
mod size_tests {
    use super::BuiltSize;

    #[test]
    fn a_block_with_room_for_a_transfer_to_oneself_is_not_full() {
        let used = |gas_used| BuiltSize { transactions: 1, gas_used, gas_limit: 30_000_000 };
        assert!(!used(29_988_000).is_full());
        assert!(used(29_988_001).is_full());
        assert!(used(30_000_001).is_full());
    }
}

/// The longest a second build waits to hear which transactions are ready: one
/// answer from memory on a local connection.
const READY_LIMIT: std::time::Duration = std::time::Duration::from_millis(50);

/// The block built ahead, built once more with the transactions that came
/// since ([`ExecutionDriver::start_second_build`]). It belongs to one view:
/// dropped, its task resolves the payload job and throws the block away.
#[derive(Debug)]
struct SecondBuild {
    parent: B256,
    attrs: PayloadAttributes,
    view: u64,
    /// The block, or why there is none.
    task: tokio::task::JoinHandle<Result<BuiltBlock, String>>,
    give_up: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for SecondBuild {
    fn drop(&mut self) {
        self.give_up.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// A build ahead waiting for its parent's commit
/// ([`ExecutionDriver::prepare_build_on`]).
#[derive(Debug)]
struct DeferredAhead {
    parent: B256,
    attrs: PayloadAttributes,
    /// When the build was asked for: the wait until the commit is what this
    /// costs against a build started at once, and is logged when it starts.
    asked_at: std::time::Instant,
}

impl AheadBuild {
    /// Drops this build: a task holding a payload job resolves the job and
    /// discards the block (see `give_up`); any other is aborted.
    fn discard(self) {
        match self.give_up {
            Some(flag) => flag.store(true, std::sync::atomic::Ordering::Release),
            None => self.task.abort(),
        }
    }

    /// Whether this build is for a later block than `attrs` asks for. The
    /// chain's attributes carry the block's number as `slot_number`, so two
    /// requests compare without either block being known here.
    fn is_newer_than(&self, attrs: &PayloadAttributes) -> bool {
        matches!((self.attrs.slot_number, attrs.slot_number), (Some(mine), Some(theirs)) if mine > theirs)
    }

    fn covers(&self, parent: B256, attrs: &PayloadAttributes) -> bool {
        self.parent == parent
            && self.attrs == *attrs
            && !self.refused.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Takes an own block off [`ExecutionDriver::is_importing_own_block`]'s set
/// when its import task ends, however it ends.
/// The pauses before each retry of an own import that ended without a verdict
/// (an error, SYNCING or ACCEPTED): about eight seconds in all, past the raw
/// channel's deadline during a page-cache stall or an execution layer's
/// restart. See [`ExecutionDriver::spawn_import_own_block`].
pub const OWN_IMPORT_BACKOFF: [std::time::Duration; 5] = [
    std::time::Duration::from_millis(200),
    std::time::Duration::from_millis(500),
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(2),
    std::time::Duration::from_secs(4),
];

/// An own import that ended without a Valid report
/// ([`ExecutionDriver::take_own_import_ends`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnImportEnd {
    /// The own block.
    pub block_hash: B256,
    /// The execution layer called it INVALID, with its reason. `None` is not a
    /// verdict: every attempt ended in an error, SYNCING or ACCEPTED, or the
    /// task died.
    pub refused: Option<String>,
}

/// The execution layer's verdict on an own block, or `None` when the answer
/// is not one: an error, or what [`ImportVerdict::of`] reads as no verdict.
fn own_verdict(outcome: &Result<alloy_rpc_types_engine::PayloadStatus, ElError>) -> Option<Result<(), String>> {
    match ImportVerdict::of(Ok(outcome.as_ref().ok()?.clone())) {
        ImportVerdict::Imported => Some(Ok(())),
        ImportVerdict::Invalid(reason) => Some(Err(reason)),
        ImportVerdict::NotYet | ImportVerdict::NoVerdict(_) | ImportVerdict::NeedTxns(_) => None,
    }
}

struct OwnImportDone {
    importing: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<B256>>>,
    hash: B256,
    /// Set once the import was reported Valid on the own-imports channel.
    reported: bool,
    /// The reason, once the execution layer called the block INVALID.
    refused: Option<String>,
    /// Where an import that ends without that report says so, after the
    /// block is off the set ([`ExecutionDriver::take_own_import_ends`]).
    ended: tokio::sync::mpsc::UnboundedSender<OwnImportEnd>,
}

impl Drop for OwnImportDone {
    fn drop(&mut self) {
        self.importing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&self.hash);
        if !self.reported {
            let _ = self.ended.send(OwnImportEnd { block_hash: self.hash, refused: self.refused.take() });
        }
    }
}

/// Drives an [`ExecutionLayer`] on behalf of the consensus engine.
#[derive(Debug)]
pub struct ExecutionDriver<E> {
    /// Shared so a leader's import of its own block can be handed to a task
    /// instead of awaited. See [`Self::spawn_import_own_block`].
    el: std::sync::Arc<E>,
    /// Finishes a built payload before it is proposed. `None` proposes the
    /// payload exactly as built.
    normalizer: Option<Normalizer>,
    /// Encodes an own block's body in a build ahead's task; see
    /// [`OwnBodyEncoder`].
    body_encoder: Option<BodyEncoder>,
    /// The body the last [`Self::build_block_on`] took encoded, by block hash.
    encoded_body: Option<(B256, alloy_primitives::Bytes)>,
    /// A build started before this node needed the block. See
    /// [`Self::prepare_build_on`].
    prepared: Option<AheadBuild>,
    /// A build ahead asked for on a block consensus has not committed yet:
    /// it starts when that block's commit is heard (see
    /// [`Self::prepare_build_on`]), so the forkchoice that starts it never
    /// names an uncommitted block as the head.
    deferred_ahead: Option<DeferredAhead>,
    /// The second build of the block prepared ahead, for one view.
    second: Option<SecondBuild>,
    /// The parent the last second build was started on. Its payload job has
    /// the id of every other build with the same attributes.
    second_on: Option<B256>,
    /// Said once: the layer does not tell what a block holds.
    size_unknown_said: bool,
    /// The ready transactions ([`crate::ReadyTransactions::state`]) over which
    /// the last second build brought no more than the first. The builder
    /// leaves the difference out, so there is no other second build until the
    /// set changes. Written by the build's task.
    nothing_over: std::sync::Arc<std::sync::Mutex<Option<B256>>>,
    /// The blocks consensus has committed that this driver has heard of
    /// (commits and pulled heads), newest last, bounded: what
    /// [`Self::is_committed`] reads besides the last landed commit.
    committed_heard: std::collections::VecDeque<B256>,
    /// What the last [`Self::build_block_on`] did: whether it took a build
    /// prepared ahead and, when it did not, why. See [`Self::last_build_path`].
    last_build: (bool, Option<String>),
    /// Where the last [`Self::build_block_on`] spent its time.
    last_build_timing: BuildTiming,
    /// Where [`Self::spawn_import_own_block`] reports a block the execution
    /// layer has taken, for the loop to build ahead on: a leader's own block
    /// raises no `BlockImported` -- that event belongs to the follower path
    /// -- and with a tenure the next build waits for exactly this.
    own_imports: tokio::sync::mpsc::UnboundedSender<B256>,
    /// The receiving end, until the loop takes it.
    own_imports_rx: Option<tokio::sync::mpsc::UnboundedReceiver<B256>>,
    /// Where an own import that ends without a Valid report -- refused, no
    /// verdict after every retry, or a task that died -- says so, for the
    /// loop to run a commit held for it ([`Self::own_import_ended`]).
    own_import_ends: tokio::sync::mpsc::UnboundedSender<OwnImportEnd>,
    /// The receiving end, until the loop takes it.
    own_import_ends_rx: Option<tokio::sync::mpsc::UnboundedReceiver<OwnImportEnd>>,
    /// Commits to own blocks held unsent while their import ran (see
    /// `commit`): run by [`Self::own_block_imported`] or
    /// [`Self::own_import_ended`], whichever comes.
    held_for_own_import: std::collections::HashSet<B256>,
    /// This node's own blocks whose import task has not ended. See
    /// [`Self::is_importing_own_block`].
    own_importing: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<B256>>>,
    /// Own blocks the execution layer called invalid. See
    /// [`Self::own_blocks_refused`].
    own_refused: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The pauses before each retry of an own import that ended without a
    /// verdict. See [`Self::set_own_import_backoff`].
    own_import_backoff: std::sync::Arc<[std::time::Duration]>,
    /// The pauses before each new execution of a follower import that ended
    /// without a verdict. See [`Self::set_import_retry_backoff`].
    import_retry_backoff: Vec<std::time::Duration>,
    /// Retries taken so far, by block.
    import_retries: HashMap<B256, usize>,
    /// What was said of blocks without a verdict
    /// ([`Self::first_no_verdict`]).
    no_verdict_said: VecDeque<(B256, String)>,
    /// Imports to run again, and when.
    import_retry_due: Vec<(std::time::Instant, B256)>,
    /// **Bench only** (`N42_VOTE_BEFORE_IMPORT=1`): a follower's import runs
    /// on a task instead of being awaited by the loop, so the loop can vote
    /// on the next proposal while the block executes -- what deferred
    /// execution would give the cycle. Imports still run one at a time, in
    /// order; the rest queue.
    spawn_imports: bool,
    /// The chain's `deferredExecutionTime`
    /// (docs/PHASE_D_DEFERRED_EXECUTION.md), if it has one: a block stamped
    /// at or past it is *checked* before it is executed, the check releases
    /// the vote ([`ImportReport::Checked`]), and the import runs on a task
    /// beside the loop and beside the next block's check -- the execution
    /// layer orders them by parent. Blocks before the fork take the path
    /// above.
    deferred_execution_time: Option<u64>,
    /// The chain's `deferredExecutionDepth` (docs/DEFERRED_DEPTH_2_DESIGN.md):
    /// a gated header carries the result of its ancestor this many blocks
    /// back, so a commit certifies that ancestor ([`crate::settlement`]). 1
    /// unless set.
    deferred_depth: u64,
    /// Where a spawned import reports.
    foreign_imports: tokio::sync::mpsc::UnboundedSender<ImportReport>,
    /// The receiving end, until the loop takes it.
    foreign_imports_rx: Option<tokio::sync::mpsc::UnboundedReceiver<ImportReport>>,
    /// Blocks waiting for the import in flight to finish (spawned mode).
    /// Under `N42_VOTE_BEFORE_SLOT` it also holds, in the same order, the
    /// blocks voted for ahead of their slot ([`Self::held`]).
    import_queue: std::collections::VecDeque<B256>,
    /// When each queued block was queued and how many blocks were held
    /// then, for its import's line.
    queued_at: HashMap<B256, (std::time::Instant, usize)>,
    /// Deferred imports in flight at once ([`deferred_in_flight`]).
    in_flight_cap: usize,
    /// `N42_VOTE_BEFORE_SLOT` ([`vote_before_slot`]).
    vote_before_slot: bool,
    /// The profile-1 vote rules ([`n42_h2_consensus::VoteRules`]): under
    /// profile 1 `vote_before_slot` stays off and the settlement tags stay
    /// `split`.
    vote_rules: n42_h2_consensus::VoteRules,
    /// `N42_CHECK_BEFORE_SLOT` ([`check_before_slot`]).
    check_before_slot: bool,
    /// Blocks the check-ahead may queue past the in-flight cap
    /// ([`check_ahead_queue`]).
    check_ahead_queue: usize,
    /// Blocks whose check has released a vote, newest last, bounded
    /// ([`RELEASED_CHECKS_KEPT`]): under [`Self::check_before_slot`] a block
    /// checked ahead of its slot is checked again by its import, and that
    /// second check releases nothing.
    released_checks: std::collections::VecDeque<B256>,
    /// The check-ahead requests' counts, shared with their tasks.
    check_ahead: std::sync::Arc<CheckAheadCounts>,
    /// Blocks voted for ahead of their import slot, by hash; each is in
    /// `import_queue` too, where its turn is.
    held: HashMap<B256, HeldImport>,
    /// Held blocks dropped while their import task still runs: its reports
    /// are swallowed when they arrive.
    dropped_held: std::collections::HashSet<B256>,
    /// Blocks dropped because a sibling was committed at their height (and
    /// their queued descendants), newest last, bounded: a late child of one
    /// is refused at once instead of waiting out its parent.
    dead: std::collections::VecDeque<B256>,
    /// Payloads seen but not yet executed, keyed by block hash. Populated from
    /// proposals, direct pushes, and our own builds.
    payloads: HashMap<B256, ExecutionData>,
    /// Foreign blocks held as the bytes they arrived in, for
    /// [`ExecutionLayer::new_payload_body_checked`] (`N42_BODY_ONCE=1`). A
    /// block here has no entry in `payloads`: the whole point is that the
    /// body is decoded once, on the execution layer's side. If that side
    /// refuses the request the body is decoded here instead -- on the
    /// import's task, off the consensus loop -- by `body_decoder`.
    bodies: HashMap<B256, ForeignBody>,
    /// Turns a held body into the payload the fallback sends. Installed by
    /// the node, which owns the wire format; without one a refused body
    /// cannot fall back and the block is asked for again.
    body_decoder: Option<BodyDecoder>,
    /// Current head, as consensus understands it.
    head: B256,
    /// Last block consensus committed.
    finalized: B256,
    /// The blocks `execute` is importing right now: one on the awaited and
    /// the queued paths, any number under deferred execution.
    executing: std::collections::HashSet<B256>,
    /// Imports [`Self::execute`] awaited, see [`Self::imports_awaited`].
    imports_awaited: u64,
    /// Commits that arrived while their import was in flight (a follower
    /// that voted before importing): the forkchoice waits for the import,
    /// since the engine would answer SYNCING for a block it has not seen.
    /// Only an import in flight defers a commit -- a block imported by
    /// another path (the leader's own block by header, a synced range)
    /// commits at once, as before.
    pending_commits: std::collections::HashSet<B256>,
    /// Blocks whose import landed here (any path), newest last, bounded:
    /// what a commit checks to know whether the engine had the block.
    imported: std::collections::VecDeque<B256>,
    /// Commits that ran before the block reached this node at all -- a
    /// follower hears the Decide before the body channel delivers (tens of
    /// milliseconds apart under load, and block after block: loop152-154).
    /// The forkchoice the engine answered then made nothing canonical; it
    /// runs again when the block's import lands.
    commits_ahead: std::collections::HashSet<B256>,
    /// [`Self::commits_ahead`] in the order remembered, for its bound.
    commits_ahead_order: std::collections::VecDeque<B256>,
    /// Bounds `payloads` so a peer cannot make us buffer without limit.
    max_cached_payloads: usize,
    /// Insertion order, for evicting the oldest cached payload.
    payload_order: Vec<B256>,
    /// Blocks cached though nobody has named them ([`Self::set_spare`]).
    spare: std::collections::HashSet<B256>,
    /// `N42_COMMIT_FCU_ASYNC`: send the commit's forkchoice from a task and
    /// apply its outcome when the report arrives, instead of awaiting it
    /// inside the consensus loop. Measured (loop189 X0a) as 37 ms of the
    /// 51 ms between the next view opening and the leader's proposal
    /// preamble -- time in which the loop processes no proposal, no vote and
    /// no body. Off, every commit takes the awaited path byte for byte.
    commit_async: bool,
    /// The commit whose forkchoice is on the wire, if any. One at a time, so
    /// the engine never sees two out of order.
    commit_in_flight: Option<B256>,
    /// The newest commit whose forkchoice failed (an error, not a verdict),
    /// to be sent again: how many times it failed and when it is next due.
    /// A later commit that lands makes it moot (it finalises its ancestors).
    commit_retry: Option<CommitRetry>,
    /// Commit forkchoices refused as Invalid since start (see `apply_commit`).
    commits_refused: u64,
    /// The first commit forkchoice refused as Invalid, if any.
    first_commit_refusal: Option<CommitRefusal>,
    /// The last one.
    last_commit_refusal: Option<CommitRefusal>,
    /// The commit that goes next (see [`PendingCommit`]).
    commit_pending: Option<PendingCommit>,
    /// The order the driver first heard each block's commit in, so a commit
    /// re-asked for an ancestor (the pending-commit replay after an import
    /// lands) is never sent after a descendant's.
    commit_orders: HashMap<B256, u64>,
    /// Insertion order of `commit_orders`, for bounding it.
    commit_order_seen: std::collections::VecDeque<B256>,
    /// The next commit order to hand out.
    commit_seq: u64,
    /// The highest commit order whose forkchoice the engine has taken. A
    /// commit re-asked for a block at or below it is a commit for a block
    /// already canonical, and sending it would move the engine's head
    /// backwards.
    commit_landed: u64,
    /// Commit forkchoices answered so far, for rate-limiting the
    /// measurement line to every sixteenth.
    commits_answered: u64,
    /// Commits to an own block kept unsent because its import was still in
    /// flight (see `commit`).
    commits_held_for_own_import: u64,
    /// Where a spawned commit forkchoice reports.
    commit_reports: tokio::sync::mpsc::UnboundedSender<CommitReport>,
    /// The receiving end, until the loop takes it.
    commit_reports_rx: Option<tokio::sync::mpsc::UnboundedReceiver<CommitReport>>,
    /// What the forkchoice's safe and finalized hashes are (see
    /// [`crate::settlement`]).
    settlement: crate::settlement::Settlement,
    /// Set by [`Self::halt`]: no forkchoice and no import leaves the driver
    /// again.
    halted: bool,
    /// Told every commit that landed ([`Self::set_commit_observer`]).
    commit_observer: Option<Observer>,
}

/// `N42_BODY_ONCE`, read once: opt-in, and read on the validator's side,
/// because that is the side that stops decoding the body. Off, everything
/// takes the `NEW_PAYLOAD` path it always took.
pub fn body_once() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BODY_ONCE", false))
}

/// `N42_COMPACT_BODY`, read once: opt-in, and read on the leader's side,
/// because that is the side that decides what a block's body looks like on
/// the direct push channel. Off, a body carries its transactions exactly as
/// it always did.
///
/// It implies [`body_once`]: a compact body has no payload road to fall
/// back to on this node, so the whole path only exists where the body is
/// handed to the execution layer as it arrived.
///
/// `N42_BLOCK_BY_DESCRIPTION=1` implies it as well: the wire is the same
/// compact body, and only the follower's execution layer reads it otherwise.
pub fn compact_body() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        (n42_env::flag("N42_COMPACT_BODY", false)
            || n42_env::flag("N42_BLOCK_BY_DESCRIPTION", false))
            && body_once()
    })
}

/// Imports a block this node built. A whole payload goes the way it always
/// went ([`ExecutionLayer::import_own_block`]: the sealed header, then the
/// payload). An elided one (`elided` = the block's transaction count) has
/// no payload to fall back on: the sealed header first, and when that is
/// refused the body is fetched from the execution layer
/// ([`ExecutionLayer::own_block_body`]) and the payload made whole from it.
pub async fn import_own<E: ExecutionLayer + ?Sized>(
    el: &E,
    header: Option<&n42_h2_consensus::N42Header>,
    payload: &ExecutionData,
    elided: Option<usize>,
) -> Result<alloy_rpc_types_engine::PayloadStatus, ElError> {
    // Borrowed: an elided block reaches the layer by its header and needs no
    // copy of the payload, which every attempt used to make first (audit
    // 2026-10 round 3, R3-G4).
    let Some(tx_count) = elided else {
        return el.import_own_block(header, payload.clone()).await;
    };
    let header = header.ok_or_else(|| ElError::new("an elided own block without its sealed header"))?;
    if let Some(status) = el.import_own_block_by_header(header).await {
        return Ok(status);
    }
    let block = el
        .own_block_body(header)
        .await?
        .ok_or_else(|| ElError::new(format!("the execution layer no longer holds own block {}", header.number)))?;
    let whole = crate::el::fill_elided(payload, &block, tx_count)?;
    el.new_payload_for(ExecutionPath::LIVE_SEQUENTIAL, whole).await
}

/// `N42_TAKE_COMPACT`, read once: the proposer asks its execution layer for
/// a build-on-own answer *without the transactions* -- the header, the small
/// fields and the transaction hashes / frame layout the compact body is made
/// of -- instead of the ~26 MB block (`docs/INDUSTRY_SURVEY_2026_10.md`
/// 11.7: encode, write, read and decode of that answer were ~75 ms of a
/// 160 ms `send`-trigger chain). Off by default.
///
/// It implies [`compact_body`]: without a compact body to publish, the
/// proposer needs the whole body on its proposal path and there is nothing
/// to save. What needs the bytes afterwards -- a peer's fetch by hash, a
/// fill, the own import's fallback -- fetches them from the execution layer
/// by the sealed header ([`crate::ExecutionLayer::own_block_body`]).
pub fn take_compact() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_TAKE_COMPACT", false) && compact_body())
}

/// `N42_ANSWER_LAYOUT_ONLY`, read once: the proposer tells its execution
/// layer that a compact build-on-own answer may leave the transaction hash
/// list out when the block's frame layout covers it (~6.4 MB at 200,000
/// transactions: encoded, written, read and decoded on the seal -> proposal
/// road, and nothing on the proposer's side reads it under frame blocks: the
/// frame description names the layout). Off by default.
///
/// It implies [`take_compact`]; the caller also has to be building frame
/// blocks (`N42_FRAME_BLOCKS=1`), which this crate cannot see, so it
/// combines the two. An execution layer that predates the request's mark
/// answers with the hashes as ever, and a block whose layout is empty gets
/// them too.
pub fn answer_layout_only() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_ANSWER_LAYOUT_ONLY", false) && take_compact())
}

/// `N42_COMMIT_FCU_ASYNC`, read once: opt-in, and only the *default* for a
/// driver -- [`ExecutionDriver::set_commit_fcu_async`] is what a test uses,
/// so the two paths are exercised without the process environment deciding
/// for them.
pub fn commit_fcu_async() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_COMMIT_FCU_ASYNC", false))
}

/// Releases a deferred block's vote: the execution layer said the header
/// carries its result for the parent and the transactions are includable.
/// Anything but VALID is not a vote and is left to the import's verdict.
fn release_check(
    report: &tokio::sync::mpsc::UnboundedSender<ImportReport>,
    block_hash: B256,
    size: BlockSize,
    started: std::time::Instant,
    checked: Option<alloy_rpc_types_engine::PayloadStatus>,
) {
    let Some(status) = checked else { return };
    if !matches!(status.status, PayloadStatusEnum::Valid) {
        return;
    }
    if size.worth_logging() {
        info!(target: "n42.h2.el", block = ?block_hash, txs = size.txs, bytes = size.bytes, check_ms = started.elapsed().as_millis() as u64, "checked a block; executing");
    }
    let _ = report.send(ImportReport::Checked(block_hash));
}

/// How big the block being imported is, in whichever unit this node knows
/// it: a payload's transaction count, or a body's bytes -- a body is held
/// undecoded, which is the whole point, so its transactions have not been
/// counted.
#[derive(Debug, Clone, Copy, Default)]
struct BlockSize {
    txs: usize,
    bytes: usize,
}

impl BlockSize {
    /// The size of a block arriving as a payload or a body. A compact body is
    /// a few kilobytes whatever the block holds, so its transactions are
    /// counted from its listing (the header and the hashes or frames, no
    /// transaction decoded); otherwise a held compact import never reaches
    /// [`Self::worth_logging`] and its lines never print (loop325).
    fn of(payload: Option<&ExecutionData>, body: Option<&ForeignBody>) -> Self {
        let txs = match (payload, body) {
            (Some(payload), _) => payload.payload.as_v1().transactions.len(),
            (None, Some(body)) if body.compact => {
                n42_h2_consensus::compact_body::decode_compact_body(&body.rlp, body.profile)
                    .map_or(0, |compact| compact.len())
            }
            _ => 0,
        };
        Self { txs, bytes: body.map_or(0, |b| b.rlp.len()) }
    }

    /// Big enough for the per-block lines, which exist for the bench tier.
    const fn worth_logging(self) -> bool {
        self.txs >= 10_000 || self.bytes >= 1_000_000
    }
}

impl<E: ExecutionLayer> ExecutionDriver<E> {
    /// Default payload cache size — a few views' worth of blocks.
    pub const DEFAULT_MAX_CACHED_PAYLOADS: usize = 16;

    /// Builds a driver whose head and finalised block are `genesis`.
    pub fn new(el: E, genesis: B256) -> Self {
        let (own_imports_tx, own_imports_rx) = tokio::sync::mpsc::unbounded_channel();
        let (own_ends_tx, own_ends_rx) = tokio::sync::mpsc::unbounded_channel();
        let (foreign_tx, foreign_rx) = tokio::sync::mpsc::unbounded_channel();
        let (commit_tx, commit_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            el: std::sync::Arc::new(el),
            normalizer: None,
            body_encoder: None,
            encoded_body: None,
            prepared: None,
            last_build: (false, None),
            last_build_timing: BuildTiming::default(),
            own_imports: own_imports_tx,
            own_imports_rx: Some(own_imports_rx),
            own_import_ends: own_ends_tx,
            own_import_ends_rx: Some(own_ends_rx),
            held_for_own_import: std::collections::HashSet::new(),
            own_importing: Default::default(),
            own_refused: Default::default(),
            own_import_backoff: OWN_IMPORT_BACKOFF.into(),
            import_retry_backoff: OWN_IMPORT_BACKOFF.into(),
            import_retries: HashMap::new(),
            no_verdict_said: VecDeque::new(),
            import_retry_due: Vec::new(),
            spawn_imports: false,
            deferred_execution_time: None,
            deferred_depth: 1,
            foreign_imports: foreign_tx,
            foreign_imports_rx: Some(foreign_rx),
            import_queue: std::collections::VecDeque::new(),
            queued_at: HashMap::new(),
            in_flight_cap: deferred_in_flight(),
            vote_before_slot: vote_before_slot(),
            vote_rules: n42_h2_consensus::VoteRules::TODAY,
            check_before_slot: check_before_slot(),
            check_ahead_queue: check_ahead_queue(),
            released_checks: std::collections::VecDeque::new(),
            check_ahead: std::sync::Arc::default(),
            held: HashMap::new(),
            dropped_held: std::collections::HashSet::new(),
            dead: std::collections::VecDeque::new(),
            payloads: HashMap::new(),
            bodies: HashMap::new(),
            body_decoder: None,
            head: genesis,
            finalized: genesis,
            deferred_ahead: None,
            second: None,
            second_on: None,
            size_unknown_said: false,
            nothing_over: Default::default(),
            committed_heard: std::collections::VecDeque::new(),
            executing: std::collections::HashSet::new(),
            imports_awaited: 0,
            pending_commits: std::collections::HashSet::new(),
            imported: std::collections::VecDeque::new(),
            commits_ahead: std::collections::HashSet::new(),
            commits_ahead_order: std::collections::VecDeque::new(),
            max_cached_payloads: Self::DEFAULT_MAX_CACHED_PAYLOADS,
            payload_order: Vec::new(),
            spare: Default::default(),
            commit_async: commit_fcu_async(),
            commit_in_flight: None,
            commit_retry: None,
            commits_refused: 0,
            first_commit_refusal: None,
            last_commit_refusal: None,
            commit_pending: None,
            commit_orders: HashMap::new(),
            commit_order_seen: std::collections::VecDeque::new(),
            commit_seq: 0,
            commit_landed: 0,
            commits_answered: 0,
            commits_held_for_own_import: 0,
            commit_reports: commit_tx,
            commit_reports_rx: Some(commit_rx),
            settlement: crate::settlement::Settlement::new(crate::settlement::settlement_tags()),
            halted: false,
            commit_observer: None,
        }
    }

    /// Stops the driver for good on a safety halt (a conflicting commit,
    /// sync standard 3.3): every commit forkchoice and every import asked of
    /// it from now on is dropped, and the commits and imports it was holding
    /// are forgotten, so nothing this node has not already committed reaches
    /// the execution layer and nothing committed is reorged. A forkchoice or
    /// an import already on a task finishes; its report changes nothing
    /// more. Only a restart (after the operator's decision) undoes it.
    pub fn halt(&mut self) {
        if self.halted {
            return;
        }
        self.halted = true;
        self.pending_commits.clear();
        self.commits_ahead.clear();
        self.commits_ahead_order.clear();
        self.commit_retry = None;
        self.commit_pending = None;
        self.import_retry_due.clear();
        self.discard_prepared();
        warn!(target: "n42.h2.el", "driver halted: no further forkchoice or import is sent to the execution layer");
    }

    /// Whether [`Self::halt`] stopped the driver.
    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    /// Installs a [`PayloadNormalizer`] applied to every block this node builds.
    pub fn set_payload_normalizer(
        &mut self,
        normalizer: impl Fn(&ExecutionData, Option<&n42_h2_consensus::N42Header>, u64) -> Result<(ExecutionData, Option<n42_h2_consensus::N42Header>), String>
            + Send
            + Sync
            + 'static,
    ) {
        self.normalizer = Some(Normalizer(std::sync::Arc::new(normalizer)));
    }

    /// Installs the [`OwnBodyEncoder`] a build ahead runs once it has sealed
    /// its block early.
    pub fn set_own_body_encoder(
        &mut self,
        encoder: impl Fn(&ExecutionData, &n42_h2_consensus::N42Header) -> Option<alloy_primitives::Bytes>
            + Send
            + Sync
            + 'static,
    ) {
        self.body_encoder = Some(BodyEncoder(std::sync::Arc::new(encoder)));
    }

    /// The body of `block_hash` encoded ahead, when the last
    /// [`Self::build_block_on`] took it that way.
    pub fn take_encoded_body(&mut self, block_hash: B256) -> Option<alloy_primitives::Bytes> {
        match self.encoded_body.take() {
            Some((hash, body)) if hash == block_hash => Some(body),
            _ => None,
        }
    }

    /// Overrides the payload cache bound.
    pub fn with_max_cached_payloads(mut self, max: usize) -> Self {
        self.max_cached_payloads = max.max(1);
        self
    }

    /// The execution layer this driver owns.
    pub fn execution_layer(&self) -> &E {
        &self.el
    }

    /// The execution layer as a shared handle, for work spawned off the
    /// consensus loop (serving peers' block and range requests).
    pub fn execution_layer_arc(&self) -> std::sync::Arc<E> {
        std::sync::Arc::clone(&self.el)
    }

    /// Current head.
    pub fn head(&self) -> B256 {
        self.head
    }

    /// Last committed block. Under the split settlement tags this is the
    /// forkchoice's head, not its finalized hash: see [`Self::safe_tag`] and
    /// [`Self::finalized_tag`].
    pub fn finalized(&self) -> B256 {
        self.finalized
    }

    /// Picks the settlement tags mode; the default is
    /// [`crate::settlement::settlement_tags`] (`N42_SETTLEMENT_TAGS`). This is
    /// how a test picks it without the process environment.
    ///
    /// Under profile 1 ([`Self::set_vote_rules`]) `legacy` is refused: the
    /// mode stays `split` (E14, AM19).
    pub fn set_settlement_tags(&mut self, mode: crate::settlement::SettlementTags) {
        if mode == crate::settlement::SettlementTags::Legacy && !self.vote_rules.legacy_settlement_allowed() {
            warn!(target: "n42.h2.el", "legacy settlement tags are not available on a profile-1 chain; keeping split");
            return;
        }
        self.settlement.set_mode(mode);
    }

    /// Sets the vote rules ([`n42_h2_consensus::VoteRules`]); once, before the
    /// driver runs. Profile 1 turns `N42_VOTE_BEFORE_SLOT` off, puts the
    /// settlement tags on `split` whatever the environment said, and holds
    /// `finalized` until the execution layer reports a persisted height.
    pub fn set_vote_rules(&mut self, rules: n42_h2_consensus::VoteRules) {
        self.vote_rules = rules;
        if !rules.vote_before_slot_allowed() {
            self.vote_before_slot = false;
        }
        if !rules.legacy_settlement_allowed() {
            self.settlement.set_mode(crate::settlement::SettlementTags::Split);
        }
        self.settlement.set_needs_reported_persistence(rules.finalized_needs_reported_persistence());
    }

    /// The vote rules in force; see [`Self::set_vote_rules`].
    pub const fn vote_rules(&self) -> n42_h2_consensus::VoteRules {
        self.vote_rules
    }

    /// The settlement tags mode in use.
    pub fn settlement_tags(&self) -> crate::settlement::SettlementTags {
        self.settlement.mode()
    }

    /// Installs the reading of this node's last persisted block, which
    /// caps the finalized tag. Without one the finalized tag follows the
    /// safe tag.
    pub fn set_persisted_height(&mut self, source: crate::settlement::PersistedSource) {
        self.settlement.set_persisted(source);
    }

    /// Installs the [`CommitObserver`], told the number and hash of every
    /// commit whose forkchoice landed (`Valid`), after the driver applied it.
    /// The observer must not block: nothing on the commit path waits for it.
    pub fn set_commit_observer(&mut self, observer: CommitObserver) {
        self.commit_observer = Some(Observer(observer));
    }

    /// This node's last persisted block as the installed source reads it
    /// ([`Self::set_persisted_height`]); not reported without one.
    pub fn persisted_height(&self) -> crate::settlement::PersistedHeight {
        self.settlement.persisted_height()
    }

    /// The last block consensus is proven to have committed when the node
    /// starts: the journal's commit QC block, a bundle's pivot, or genesis on
    /// a fresh chain. [`Self::new`] takes the start head for it; a start head
    /// that is only where the execution layer stands (no journal, no pivot)
    /// is not proven, and the caller sets this to `B256::ZERO` so that head
    /// is neither reported committed ([`Self::is_committed`]) nor sent as
    /// legacy safe and finalized (zero is "unchanged").
    pub fn set_last_committed(&mut self, block: B256) {
        self.finalized = block;
    }

    /// A node starting on a fresh chain: genesis is the floor of both tags.
    /// A restarted node leaves this out, so its first forkchoices do not
    /// move the tags its execution layer restored back to genesis.
    pub fn set_settlement_floor(&mut self, genesis: B256) {
        self.settlement.set_floor(genesis);
    }

    /// A node on its first start from a CP1 snapshot bundle: the bundle's
    /// pivot (committed, its execution certified by the anchor CommitQC,
    /// persisted by the init) is the floor of both tags, held until a commit
    /// certifies a block above it. Leave it out on any other start.
    pub fn set_settlement_pivot(&mut self, number: u64, hash: B256) {
        self.settlement.set_floor_at(crate::settlement::Tag { number, hash });
    }

    /// The safe and finalized blocks the execution layer held at the start
    /// ([`ExecutionLayer::held_settlement_tags`]): no forkchoice names a tag
    /// below either (it sends zero, "unchanged", instead), so nothing this
    /// node derives can move a tag the execution layer already persisted
    /// back. Split mode only; legacy sends what it always sent.
    pub fn set_settlement_held(&mut self, held: crate::settlement::HeldTags) {
        self.settlement.set_held(held.safe.map(|tag| tag.number), held.finalized.map(|tag| tag.number));
    }

    /// The floor of the settlement tags this node set, if any
    /// ([`Self::set_settlement_floor`], [`Self::set_settlement_pivot`]).
    pub fn settlement_floor(&self) -> Option<crate::settlement::Tag> {
        self.settlement.floor()
    }

    /// The newest block whose execution is certified, as the forkchoice
    /// carries it under the split tags; `None` until known.
    pub fn safe_tag(&self) -> Option<crate::settlement::Tag> {
        self.settlement.safe()
    }

    /// The newest certified block at or below this node's persisted block;
    /// `None` until known.
    pub fn finalized_tag(&self) -> Option<crate::settlement::Tag> {
        self.settlement.finalized()
    }

    /// The forkchoice a commit of `head` sends: legacy, head = safe =
    /// finalized; split, the tags this commit moves (see
    /// [`crate::settlement`]).
    fn commit_forkchoice(&mut self, head: B256) -> ForkchoiceState {
        if self.settlement.mode() == crate::settlement::SettlementTags::Legacy {
            return ForkchoiceState { head_block_hash: head, safe_block_hash: head, finalized_block_hash: head };
        }
        self.note_lineage_of(head);
        let deferred_from = self.deferred_execution_time;
        let depth = self.deferred_depth;
        self.settlement
            .advance_at_depth(head, |timestamp| if deferred_from.is_some_and(|at| timestamp >= at) { depth } else { 0 });
        let (safe, finalized) = self.settlement.tags_for(head);
        ForkchoiceState { head_block_hash: head, safe_block_hash: safe, finalized_block_hash: finalized }
    }

    /// Records `block_hash`'s place in the chain from a payload or body this
    /// driver still holds, if it has not been recorded already. Bodies are
    /// read for the header alone.
    fn note_lineage_of(&mut self, block_hash: B256) {
        if self.settlement.knows(&block_hash) {
            return;
        }
        if let Some(payload) = self.payloads.get(&block_hash) {
            let (number, parent, timestamp) =
                (payload.payload.block_number(), payload.payload.parent_hash(), payload.payload.timestamp());
            self.settlement.note(block_hash, number, parent, timestamp);
            return;
        }
        if let (Some(body), Some(parent)) = (self.bodies.get(&block_hash), self.parent_of(&block_hash)) {
            let (number, timestamp) = (body.number, body.timestamp);
            self.settlement.note(block_hash, number, parent, timestamp);
        }
    }

    /// Records a block payload so a later `ExecuteBlock` for it can proceed.
    pub fn cache_payload(&mut self, block_hash: B256, payload: ExecutionData) {
        if self.settlement.mode() == crate::settlement::SettlementTags::Split {
            self.settlement.note(
                block_hash,
                payload.payload.block_number(),
                payload.payload.parent_hash(),
                payload.payload.timestamp(),
            );
        }
        if self.payloads.insert(block_hash, payload).is_none() {
            self.payload_order.push(block_hash);
            self.evict_payloads();
        }
    }

    /// Drops the payloads and bodies past the bound, oldest first; the spare
    /// ones ([`Self::set_spare`]) have a bound of their own.
    fn evict_payloads(&mut self) {
        for oldest in crate::spare::evict(&mut self.payload_order, &self.spare, self.max_cached_payloads) {
            self.payloads.remove(&oldest);
            self.bodies.remove(&oldest);
            self.spare.remove(&oldest);
        }
    }

    /// Says whether `block_hash` is a block no consensus message has named:
    /// its payload is then kept in a room of its own, where it takes nothing
    /// from the named ones. Set before the payload is cached.
    pub fn set_spare(&mut self, block_hash: B256, spare: bool) {
        if spare {
            self.spare.insert(block_hash);
        } else {
            self.spare.remove(&block_hash);
        }
    }

    /// How many imports of blocks of `timestamp` run at once.
    pub fn import_slots(&self, timestamp: u64) -> usize {
        if self.is_deferred_at(timestamp) { self.in_flight_cap } else { 1 }
    }

    /// Whether a payload is cached for `block_hash`.
    pub fn has_payload(&self, block_hash: &B256) -> bool {
        self.payloads.contains_key(block_hash)
    }

    /// Records a foreign block as the bytes it arrived in, so its import
    /// can hand the execution layer those bytes rather than a payload
    /// re-encoded from them. Bounded exactly as the payload cache is.
    pub fn cache_body(&mut self, body: ForeignBody) {
        let block_hash = body.block_hash;
        let split = self.settlement.mode() == crate::settlement::SettlementTags::Split;
        if self.bodies.insert(block_hash, body).is_none() {
            if split {
                // The header alone; the lineage is what a commit of this
                // block, or of a descendant, walks to set the tags.
                self.note_lineage_of(block_hash);
            }
            self.payload_order.push(block_hash);
            self.evict_payloads();
        }
    }

    /// Hands the execution layer another peer's compact frame description of
    /// a block whose first compact body is cached here
    /// ([`ExecutionLayer::claim_layout`]): only its layout claim, filed under
    /// its sender, for the whole-body fallback to try (audit 2026-10 round 2,
    /// R2-X4). Nothing is cached or imported; the answer is not waited for.
    pub fn forward_claim(&self, body: ForeignBody) {
        let el = std::sync::Arc::clone(&self.el);
        tokio::spawn(async move {
            let block_hash = body.block_hash;
            let filed = el.claim_layout(body).await;
            debug!(target: "n42.h2.el", block = ?block_hash, filed, "another peer's layout claim forwarded");
        });
    }

    /// Installs the decoder the `NEW_PAYLOAD` fallback needs. See
    /// [`BodyDecoder`].
    pub fn set_body_decoder(&mut self, decoder: BodyDecoder) {
        self.body_decoder = Some(decoder);
    }

    /// The payload for a block on the paths that have no body request of
    /// their own (the awaited import, the queued one): the cached payload,
    /// or a held body decoded here. Decoding on the loop is the price of
    /// those paths; the deferred path, the one the fleet runs, decodes only
    /// on its own task and only when the execution layer refused the body.
    fn payload_for(&self, block_hash: B256) -> Result<ExecutionData, DriverAction> {
        if let Some(payload) = self.payloads.get(&block_hash) {
            return Ok(payload.clone());
        }
        match (self.bodies.get(&block_hash), &self.body_decoder) {
            // A compact body names its transactions instead of carrying
            // them, so there is no payload to be made from it here: the
            // block is missing until a peer sends the whole body.
            (Some(body), _) if body.compact => Err(DriverAction::PayloadMissing { block_hash }),
            (Some(body), Some(decode)) => decode.decode(body).map_err(|err| {
                warn!(target: "n42.h2.el", block = ?block_hash, %err, "a held body could not be decoded");
                DriverAction::Rejected { block_hash, reason: err }
            }),
            _ => Err(DriverAction::PayloadMissing { block_hash }),
        }
    }

    /// Whether a body is held for `block_hash`.
    pub fn has_body(&self, block_hash: &B256) -> bool {
        self.bodies.contains_key(block_hash)
    }

    /// Whether consensus has committed `block_hash`, as far as this driver
    /// has heard: the last commit that landed, a commit heard (sent, queued,
    /// or waiting for the block's import), or a block a caller vouched for
    /// ([`Self::note_committed`]: a pulled head a commit QC proves).
    pub fn is_committed(&self, block_hash: &B256) -> bool {
        *block_hash == self.finalized || self.committed_heard.contains(block_hash)
    }

    /// Whether the execution layer has `block_hash`: its import ended VALID
    /// here, or it is the head this driver was started on or moved to, and no
    /// import of it is still open.
    fn landed_here(&self, block_hash: &B256) -> bool {
        (self.imported.contains(block_hash) || self.head == *block_hash)
            && !self.is_importing(block_hash)
            && !self.is_importing_own_block(block_hash)
    }

    /// Records a block consensus committed, bounded to the last 256. Called
    /// for every commit heard; a caller outside the driver calls it only for
    /// a block a verified commit QC proves (a pulled head below the unproven
    /// tail), since a build ahead on a noted block names it the head.
    pub fn note_committed(&mut self, block_hash: B256) {
        if self.committed_heard.back() == Some(&block_hash) {
            return;
        }
        self.committed_heard.push_back(block_hash);
        while self.committed_heard.len() > 256 {
            self.committed_heard.pop_front();
        }
    }

    /// Starts the build ahead that was waiting for `block_hash`'s commit
    /// ([`Self::prepare_build_on`]), if one was.
    async fn start_deferred_ahead(&mut self, block_hash: B256) {
        if self.halted || !self.deferred_ahead.as_ref().is_some_and(|deferred| deferred.parent == block_hash) {
            return;
        }
        // The block must be in the execution layer: imported, and no own
        // import of it still on the way (a commit held for that import, or
        // replayed after it failed, starts nothing).
        if !self.imported.contains(&block_hash)
            || self.is_importing(&block_hash)
            || self.is_importing_own_block(&block_hash)
        {
            debug!(target: "n42.h2.el", block = ?block_hash, "the held build ahead's parent is not imported here yet; it stays held");
            return;
        }
        let Some(DeferredAhead { parent, attrs, asked_at }) = self.deferred_ahead.take() else { return };
        info!(
            target: "n42.h2.el",
            ?parent,
            held_ms = asked_at.elapsed().as_millis() as u64,
            "the parent of a held build ahead is committed; starting it"
        );
        if let Err(err) = self.prepare_build_on(parent, attrs).await {
            warn!(target: "n42.h2.el", %err, ?parent, "could not start a held build ahead");
        }
    }

    /// The forkchoice this driver would send right now.
    fn forkchoice(&self, head: B256) -> ForkchoiceState {
        if self.settlement.mode() == crate::settlement::SettlementTags::Split {
            let (safe, finalized) = self.settlement.tags_for(head);
            return ForkchoiceState { head_block_hash: head, safe_block_hash: safe, finalized_block_hash: finalized };
        }
        ForkchoiceState {
            head_block_hash: head,
            safe_block_hash: self.finalized,
            finalized_block_hash: self.finalized,
        }
    }

    /// Starts a build now for a block this node expects to propose later.
    ///
    /// The execution layer needs time to fill a block -- measured at the 480M
    /// tier as 95 ms of a 195 ms leader path, which is the largest single
    /// piece of it -- and that time is only on the critical path because the
    /// build starts when the node becomes leader. It does not have to.
    ///
    /// The parent of the block a leader proposes is the block committed in the
    /// view before it, and a node knows that block when it *imports* it, which
    /// is before the fleet has finished voting on it. Starting the build there
    /// overlaps it with the rest of the consensus round, so by the time this
    /// node is leader the payload is waiting.
    ///
    /// Speculative and cheap to be wrong about: if that view ends in a timeout
    /// instead of a commit, the parent this was started on is not the parent
    /// the proposal needs, the prepared build is discarded on the mismatch, and
    /// the leader starts one the old way.
    ///
    /// The forkchoice that starts the build names `parent` as the head, and
    /// the head is what the execution layer serves as `latest`: so it is sent
    /// only once consensus has committed `parent` (`latest` is the committed
    /// head, coordinator ruling F1). A request on a block not committed yet
    /// -- the own block imported before its CommitQC -- is kept and started
    /// by that block's commit ([`Self::commit`]); a block that is never
    /// committed (no QC, then a TC) never becomes the head through it (round
    /// mxb2: rs1's uncertifiable block was `latest` for 38 s). The build on
    /// the sealed block ([`Self::prepare_build_on_sealed`]) sends no
    /// forkchoice at all and is not held back.
    pub async fn prepare_build_on(
        &mut self,
        parent: B256,
        attrs: PayloadAttributes,
    ) -> Result<(), ElError> {
        if self.prepared.as_ref().is_some_and(|ahead| ahead.covers(parent, &attrs)) {
            return Ok(());
        }
        if !self.is_committed(&parent) {
            if self.prepared.as_ref().is_some_and(|ahead| ahead.is_newer_than(&attrs))
                || self.deferred_ahead.as_ref().is_some_and(|deferred| {
                    matches!((deferred.attrs.slot_number, attrs.slot_number), (Some(mine), Some(theirs)) if mine > theirs)
                })
            {
                info!(target: "n42.h2.el", ?parent, "a build ahead is already prepared on a newer parent; the request is stale");
                return Ok(());
            }
            if let Some(stale) = self.prepared.take() {
                stale.discard();
            }
            info!(target: "n42.h2.el", ?parent, "build ahead held until its parent is committed");
            self.deferred_ahead = Some(DeferredAhead { parent, attrs, asked_at: std::time::Instant::now() });
            return Ok(());
        }
        if self.deferred_ahead.as_ref().is_some_and(|deferred| deferred.parent == parent) {
            self.deferred_ahead = None;
        }
        if self.prepared.as_ref().is_some_and(|ahead| ahead.is_newer_than(&attrs)) {
            // A request for a parent older than the build already prepared:
            // the own import of block N completing after N+1 was sealed and
            // its build started (loop116 S2: a hand-off held 491 ms by a QMDB
            // checkpoint). Replacing the build would abort N+2's, and the
            // forkchoice to N that started the replacement made reth unwind
            // N+1 as a reorg -- 11 s on the engine, the validator's request
            // timing out, the chain forking on the rebuilt block.
            info!(target: "n42.h2.el", ?parent, "a build ahead is already prepared on a newer parent; the request is stale");
            return Ok(());
        }
        if let Some(stale) = self.prepared.take() {
            stale.discard();
        }
        // Off the caller's loop entirely: the forkchoice call that starts the
        // build is answered by the same engine the loop's other calls queue
        // behind, and a loop that awaits it here is the loop that cannot
        // resolve the build when the engine waits for that.
        let el = std::sync::Arc::clone(&self.el);
        let state = self.forkchoice(parent);
        let task_attrs = attrs.clone();
        info!(target: "n42.h2.el", ?parent, "starting a build ahead of leading");
        let give_up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let given_up = std::sync::Arc::clone(&give_up);
        let size = std::sync::Arc::new(std::sync::OnceLock::new());
        let measured = std::sync::Arc::clone(&size);
        let task = tokio::spawn(async move {
            // Given up before it started: no forkchoice, so no job to end.
            if given_up.load(std::sync::atomic::Ordering::Acquire) {
                return Err(ElError::new("the build ahead was given up before it started"));
            }
            let started = std::time::Instant::now();
            let updated = el
                .fork_choice_updated_with_attrs_for(ExecutionPath::LIVE_SEQUENTIAL, state, task_attrs)
                .await?;
            let id = updated.payload_id.ok_or_else(|| {
                ElError::new(format!(
                    "forkchoiceUpdated started no build ahead of leading (status {:?})",
                    updated.payload_status.status
                ))
            })?;
            let after_fcu = started.elapsed();
            let built = el
                .resolve_payload_for(ExecutionPath::LIVE_SEQUENTIAL, id, ResolveKind::WaitForPending)
                .await
                .ok_or_else(|| ElError::new(format!("no payload build for id {id}")))??;
            if given_up.load(std::sync::atomic::Ordering::Acquire) {
                info!(target: "n42.h2.el", ?parent, number = built.number, "a build ahead that was given up resolved its payload job");
                return Err(ElError::new("the build ahead was given up"));
            }
            info!(
                target: "n42.h2.el",
                ?parent,
                number = built.number,
                fcu_ms = after_fcu.as_millis() as u64,
                build_ms = (started.elapsed() - after_fcu).as_millis() as u64,
                "built a block ahead of leading"
            );
            if let Some(size) = BuiltSize::of(&built) {
                let _ = measured.set(size);
            }
            Ok(built)
        });
        let requested = crate::el::BuildStart { at: std::time::Instant::now(), trigger: crate::el::BuildTrigger::Other };
        self.prepared = Some(AheadBuild {
            parent,
            attrs,
            task,
            refused: Default::default(),
            presealed: Default::default(),
            give_up: Some(give_up),
            requested,
            size,
        });
        Ok(())
    }

    /// [`Self::prepare_build_on`] for a block this node built and has just
    /// sealed: the build starts on the builder's own post-state at once
    /// (`ExecutionLayer::build_on_own_block`), instead of after the engine
    /// has imported the block and answered a forkchoice on it -- own import
    /// 62 ms and forkchoice 72 ms on the leader's chain at the bench tier,
    /// with the leader then waiting for the build on nearly every block
    /// (loop108, `docs/FLEET7_PLAN_V2.md`). An execution layer that does not
    /// offer the direct build, or no longer holds the parent, falls back to
    /// the forkchoice path inside the same task, so the prepared build is
    /// there either way.
    /// `chain` says the height after the one being built is this node's as
    /// well (`N42_BUILD_CHAIN`): the execution layer may hand the block's
    /// header back the moment it seals it, and the build after it starts on
    /// that header instead of on the request the proposal makes ~110 ms
    /// later (loop190/191: 68-84 ms with the builder idle, then 33-42 ms of
    /// request overhead). `None` chains nothing.
    pub async fn prepare_build_on_sealed(
        &mut self,
        parent: B256,
        header: n42_h2_consensus::N42Header,
        attrs: PayloadAttributes,
        chain: Option<crate::el::ChainAhead>,
    ) -> Result<(), ElError> {
        let view = chain.map(|chain| chain.view);
        self.prepare_build_on_sealed_for_view(parent, header, attrs, chain, view).await
    }

    /// [`Self::prepare_build_on_sealed`] for a block expected to be proposed
    /// in `view`: the build's task seals it for that view, caches its copy
    /// and encodes its body as soon as it is built, off the proposal's path.
    /// A proposal in another view seals it the ordinary way.
    pub async fn prepare_build_on_sealed_for_view(
        &mut self,
        parent: B256,
        header: n42_h2_consensus::N42Header,
        attrs: PayloadAttributes,
        chain: Option<crate::el::ChainAhead>,
        view: Option<u64>,
    ) -> Result<(), ElError> {
        self.prepare_on_sealed(parent, header, attrs, chain, view, crate::el::BuildTrigger::Send).await
    }

    /// [`Self::prepare_build_on_sealed_for_view`], naming what asked for it.
    async fn prepare_on_sealed(
        &mut self,
        parent: B256,
        header: n42_h2_consensus::N42Header,
        attrs: PayloadAttributes,
        chain: Option<crate::el::ChainAhead>,
        view: Option<u64>,
        trigger: crate::el::BuildTrigger,
    ) -> Result<(), ElError> {
        if self.prepared.as_ref().is_some_and(|ahead| ahead.covers(parent, &attrs)) {
            return Ok(());
        }
        if self.prepared.as_ref().is_some_and(|ahead| ahead.is_newer_than(&attrs)) {
            info!(target: "n42.h2.el", ?parent, "a build ahead is already prepared on a newer parent; the request is stale");
            return Ok(());
        }
        if let Some(stale) = self.prepared.take() {
            stale.discard();
        }
        let el = std::sync::Arc::clone(&self.el);
        let task_attrs = attrs.clone();
        let refused = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mark_refused = std::sync::Arc::clone(&refused);
        let presealed = PresealSlot::default();
        let seal_ahead = view.zip(self.normalizer.clone());
        let encoder = self.body_encoder.clone();
        let slot = std::sync::Arc::clone(&presealed);
        let size = std::sync::Arc::new(std::sync::OnceLock::new());
        let measured = std::sync::Arc::clone(&size);
        info!(target: "n42.h2.el", ?parent, "starting a build ahead on the sealed block");
        let task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            match el.build_on_own_block_chaining(&header, task_attrs, chain).await {
                Some(Ok(built)) => {
                    // The same line the forkchoice path logs, so the leader
                    // analysis reads both; `fcu_ms` is zero here by design.
                    info!(
                        target: "n42.h2.el",
                        ?parent,
                        number = built.number,
                        fcu_ms = 0u64,
                        build_ms = started.elapsed().as_millis() as u64,
                        on_seal = true,
                        "built a block ahead of leading"
                    );
                    if let Some((view, normalizer)) = &seal_ahead {
                        preseal(&built, *view, normalizer, encoder.as_ref().map(|encoder| &*encoder.0), &slot);
                    }
                    if let Some(size) = BuiltSize::of(&built) {
                let _ = measured.set(size);
            }
                    Ok(built)
                }
                // No forkchoice fallback here: the parent's import is still in
                // flight, and a forkchoice on a block the engine has not seen
                // is answered SYNCING. Marked refused instead, so the request
                // the own import makes afterwards builds ahead the ordinary
                // way, on a parent the engine then knows.
                Some(Err(err)) => {
                    mark_refused.store(true, std::sync::atomic::Ordering::Release);
                    warn!(target: "n42.h2.el", %err, ?parent, "the build on the sealed block failed; the own import will build ahead");
                    Err(err)
                }
                None => {
                    mark_refused.store(true, std::sync::atomic::Ordering::Release);
                    info!(target: "n42.h2.el", ?parent, "no build on the sealed block; the own import will build ahead");
                    Err(ElError::new("build on the sealed block refused"))
                }
            }
        });
        let requested = crate::el::BuildStart { at: std::time::Instant::now(), trigger };
        self.prepared = Some(AheadBuild { parent, attrs, task, refused, presealed, give_up: None, requested, size });
        Ok(())
    }

    /// The first build of a tenure on the parent's published output
    /// (`N42_TENURE_FIRST_ON_OUTPUT`, defect 18b): a build request on the
    /// sealed parent -- a peer's block, which the execution layer serves from
    /// its follower execution of it -- in place of the forkchoice the ordinary
    /// path starts with, which is answered SYNCING until the engine's tree has
    /// the parent and then waits on a payload job.
    ///
    /// A build already prepared on this parent with these attributes is kept
    /// when it cannot be the slow kind: a build on the sealed block, or a
    /// forkchoice build that has already finished. Anything else is discarded
    /// (a forkchoice build's job is resolved at once) and replaced. A refusal
    /// is not an error here: [`Self::build_block_on`] then builds the ordinary
    /// way, and [`Self::last_build_path`] says why.
    ///
    /// Returns what was done, for the caller's line.
    pub async fn prepare_first_build_on_output(
        &mut self,
        parent: B256,
        header: n42_h2_consensus::N42Header,
        attrs: PayloadAttributes,
        chain: Option<crate::el::ChainAhead>,
    ) -> Result<&'static str, ElError> {
        if let Some(prepared) = self.prepared.as_ref()
            && prepared.covers(parent, &attrs)
            && !prepared.refused.load(std::sync::atomic::Ordering::Acquire)
        {
            if prepared.give_up.is_none() {
                return Ok("a build on the sealed parent is already prepared");
            }
            if prepared.task.is_finished() {
                return Ok("a forkchoice build ahead on this parent has already finished");
            }
        }
        if let Some(stale) = self.prepared.take() {
            stale.discard();
        }
        // Asked for on the proposal's own path, which follows the quorum.
        let view = chain.map(|chain| chain.view);
        self.prepare_on_sealed(parent, header, attrs, chain, view, crate::el::BuildTrigger::Commit).await?;
        Ok("requested")
    }

    /// Builds the block prepared ahead on `parent` once more, for the proposal
    /// of `view`: same parent, same attributes, with the transactions that
    /// came since. Returns at once; [`Self::build_block_on`] takes the block
    /// if it is there by then and holds more than the first, and otherwise
    /// the first. `Err` says why there is no second build.
    ///
    /// Nothing waits for it, whatever the execution layer does with it. No
    /// forkchoice is sent, so it cannot move the head, however late it is
    /// answered. Neither block has a view or a seal before one of them is
    /// taken, and one sealed already is not built again.
    pub fn start_second_build(&mut self, parent: B256, view: u64) -> Result<(), &'static str> {
        if self.halted {
            return Err("halted");
        }
        if self.second.as_ref().is_some_and(|second| second.parent == parent && second.view == view) {
            return Err("already started");
        }
        self.second = None;
        let Some(first) = self.prepared.as_ref().filter(|first| {
            first.parent == parent && !first.refused.load(std::sync::atomic::Ordering::Acquire)
        }) else {
            return Err("no block is prepared ahead on this parent");
        };
        // Its payload job has the same id: the first has to be resolved.
        if !first.task.is_finished() {
            return Err("the block prepared ahead is not built yet");
        }
        let Some(size) = first.size.get().copied() else {
            if !std::mem::replace(&mut self.size_unknown_said, true) {
                warn!(target: "n42.h2.el", "no second builds: this execution layer does not tell what a built block holds (the raw payload channel does not)");
            }
            return Err("the size of the block prepared ahead is not known");
        };
        if first.presealed.lock().is_ok_and(|slot| slot.is_some()) {
            return Err("the block prepared ahead is sealed");
        }
        if size.is_full() {
            return Err("the block prepared ahead is full");
        }
        if !self.is_committed(&parent) || !self.landed_here(&parent) {
            return Err("the parent is not committed and imported here");
        }
        let attrs = first.attrs.clone();
        let task_attrs = attrs.clone();
        let el = std::sync::Arc::clone(&self.el);
        let nothing_over = std::sync::Arc::clone(&self.nothing_over);
        let give_up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let given_up = std::sync::Arc::clone(&give_up);
        let task = tokio::spawn(async move {
            let started = std::time::Instant::now();
            // Read before the build: what comes during it changes the next answer.
            let ready = tokio::time::timeout(READY_LIMIT, el.ready_transactions())
                .await
                .map_err(|_| "asking for the ready transactions took too long".to_owned())?
                .map_err(|err| format!("asking for the ready transactions failed: {err}"))?;
            // Without a name for the set (the builder's own queue) the count
            // may leave out what the first build took.
            let Some((count, state)) = ready.and_then(|ready| Some((ready.count, ready.state?))) else {
                return Err("the execution layer does not name its ready transactions".to_owned());
            };
            let ready_us = started.elapsed().as_micros() as u64;
            if count <= size.transactions as u64 {
                return Err("nothing came since".to_owned());
            }
            let nothing_over = || nothing_over.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if *nothing_over() == Some(state) {
                return Err("the last second build brought nothing over the same transactions".to_owned());
            }
            if given_up.load(std::sync::atomic::Ordering::Acquire) {
                return Err("given up before it started".to_owned());
            }
            let id = el
                .start_build(parent, task_attrs)
                .await
                .map_err(|err| format!("the second build did not start: {err}"))?
                .ok_or("the execution layer starts no build without a forkchoice")?;
            // Resolved also when it was given up: a payload job lives until then.
            let built = el
                .resolve_payload_for(ExecutionPath::LIVE_SEQUENTIAL, id, ResolveKind::WaitForPending)
                .await
                .ok_or_else(|| format!("no payload build for id {id}"))?
                .map_err(|err| format!("the second build failed: {err}"))?;
            if built.execution_data.payload.parent_hash() != parent {
                return Err("the second build extends another parent".to_owned());
            }
            let second = BuiltSize::of(&built).ok_or("the size of the second build is not known")?;
            if second.gas_used <= size.gas_used {
                *nothing_over() = Some(state);
                return Err("the second build holds no more than the first".to_owned());
            }
            info!(target: "n42.h2.el", view, number = built.number, first_txs = size.transactions, txs = second.transactions,
                ready_us, total_ms = started.elapsed().as_millis() as u64, "built the next block again");
            Ok(built)
        });
        self.second_on = Some(parent);
        self.second = Some(SecondBuild { parent, attrs, view, task, give_up });
        Ok(())
    }

    /// Drops what is prepared ahead, the first build and the second: the view
    /// they were made for is over.
    pub fn drop_builds_ahead(&mut self) {
        self.second = None;
        self.deferred_ahead = None;
        if let Some(stale) = self.prepared.take() {
            stale.discard();
        }
    }

    /// The second build for `view` on `parent`, if it is there now: asked
    /// once, at the choice. One that is not there yet is given up.
    async fn take_second_build(&mut self, parent: B256, attrs: &PayloadAttributes, view: u64) -> Option<BuiltBlock> {
        let mut second = self.second.take()?;
        if second.parent != parent || second.attrs != *attrs || second.view != view {
            return None;
        }
        if !second.task.is_finished() {
            debug!(target: "n42.h2.el", view, "the second build is not ready; the first goes out");
            return None;
        }
        match (&mut second.task).await {
            Ok(Ok(built)) => Some(built),
            Ok(Err(why)) => {
                debug!(target: "n42.h2.el", view, %why, "no second build");
                None
            }
            Err(err) => {
                debug!(target: "n42.h2.el", view, %err, "the second build was lost");
                None
            }
        }
    }

    /// Whether the last [`Self::build_block_on`] took a build prepared ahead,
    /// and, when it did not, why.
    pub fn last_build_path(&self) -> (bool, Option<&str>) {
        (self.last_build.0, self.last_build.1.as_deref())
    }

    /// Where the last [`Self::build_block_on`] spent its time.
    pub const fn last_build_timing(&self) -> BuildTiming {
        self.last_build_timing
    }

    /// Leader path: builds a block on top of the current head.
    ///
    /// Returns the built block *and* caches its payload, so the subsequent
    /// `ExecuteBlock` for our own proposal is served locally rather than
    /// requiring a round trip.
    pub async fn build_block(
        &mut self,
        attrs: PayloadAttributes,
        view: u64,
    ) -> Result<BuiltBlock, ElError> {
        self.build_block_on(self.head, attrs, view).await
    }

    /// Builds on `parent` rather than on the head: what a leader does when the
    /// block its highest QC certifies is not the last block its execution
    /// layer imported. The forkchoice that starts the build makes `parent`
    /// the head (safe and finalized stay where they are), so the execution
    /// layer has to know the block already.
    /// Asks the execution layer for a block on `parent` now, and waits for it.
    async fn build_now(
        &self,
        parent: B256,
        attrs: PayloadAttributes,
        started: std::time::Instant,
    ) -> Result<(BuiltBlock, std::time::Duration), ElError> {
        let unknown = || ElError::new("no payload build for the id the forkchoice answered");
        if let Some(built) = self.build_once(parent, attrs.clone(), started).await? {
            return Ok(built);
        }
        // A second build that was given up has the same id: where its job was
        // still there, the forkchoice started none, and the job ended with the
        // second build's own resolve. Now there is none, so this starts one.
        if self.second_on != Some(parent) {
            return Err(unknown());
        }
        self.build_once(parent, attrs, started).await?.ok_or_else(unknown)
    }

    /// One forkchoice with attributes and its payload; `None` when the layer
    /// does not know the id it answered.
    async fn build_once(
        &self,
        parent: B256,
        attrs: PayloadAttributes,
        started: std::time::Instant,
    ) -> Result<Option<(BuiltBlock, std::time::Duration)>, ElError> {
        if !self.is_committed(&parent) {
            // The proposal extends its justify QC: a certified block whose
            // commit this node has not heard (a view that ended between the
            // PrepareQC and the CommitQC), or a pulled head no certificate
            // proves yet. The Engine API builds only on the
            // head, so the execution layer serves it as `latest` until the
            // next commit.
            info!(target: "n42.h2.el", ?parent, "building on a certified block not committed yet; it becomes the execution layer's head");
        }
        let updated = self
            .el
            .fork_choice_updated_with_attrs_for(
                ExecutionPath::LIVE_SEQUENTIAL,
                self.forkchoice(parent),
                attrs,
            )
            .await?;
        let after_fcu = started.elapsed();
        let payload_id = updated.payload_id.ok_or_else(|| {
            ElError::new(format!(
                "forkchoiceUpdated returned no payload id (status {:?})",
                updated.payload_status.status
            ))
        })?;
        let built = self
            .el
            .resolve_payload_for(
                ExecutionPath::LIVE_SEQUENTIAL,
                payload_id,
                ResolveKind::WaitForPending,
            )
            .await;
        let Some(built) = built else {
            warn!(target: "n42.h2.el", ?parent, %payload_id, "no payload build for the id the forkchoice answered");
            return Ok(None);
        };
        Ok(Some((built?, after_fcu)))
    }

    pub async fn build_block_on(
        &mut self,
        parent: B256,
        attrs: PayloadAttributes,
        view: u64,
    ) -> Result<BuiltBlock, ElError> {
        // Timed in four parts because the leader's whole path is 396.5 ms
        // against 82.7 ms of block execution, and which part holds the rest
        // decides between two different fixes: building ahead of being leader
        // (so the wait leaves the critical path) or not building the block
        // twice (so the work is not done twice). Guessing between them is how
        // this file has been wrong before.
        let started = std::time::Instant::now();
        let mut miss: Option<String> = None;
        let mut preseal_slot: Option<PresealSlot> = None;
        // A build ahead still held for its parent's commit is this one, or
        // one for a parent the proposal does not extend: either way it is
        // done with.
        if let Some(deferred) = self.deferred_ahead.take() {
            miss = Some(if deferred.parent == parent {
                "the build ahead was held for its parent's commit".to_owned()
            } else {
                "a build ahead held for another parent's commit".to_owned()
            });
        }
        // A build prepared earlier counts only if it was started on this exact
        // parent with these exact attributes. Anything else and the block it
        // assembled is not the block this node is about to propose. One that
        // failed is reported and replaced, not propagated: the proposal is
        // worth more than the shortcut.
        let ahead = match self.prepared.take() {
            // A build on the sealed block the execution layer refused, and
            // that nothing replaced: the same as no build ahead.
            Some(prepared) if prepared.refused.load(std::sync::atomic::Ordering::Acquire) => {
                prepared.discard();
                miss = Some("the execution layer refused the build on the sealed parent".to_owned());
                None
            }
            Some(prepared) if prepared.parent == parent && prepared.attrs == attrs => {
                let slot = std::sync::Arc::clone(&prepared.presealed);
                let requested = prepared.requested;
                match prepared.task.await {
                    Ok(Ok(mut built)) => {
                        preseal_slot = Some(slot);
                        built.started = built.started.or(Some(requested));
                        Some(built)
                    }
                    Ok(Err(err)) => {
                        warn!(target: "n42.h2.el", %err, ?parent, "the build prepared ahead failed; building now");
                        miss = Some(format!("the build prepared ahead failed: {err}"));
                        None
                    }
                    Err(err) => {
                        warn!(target: "n42.h2.el", %err, ?parent, "the build prepared ahead was lost; building now");
                        miss = Some(format!("the build prepared ahead was lost: {err}"));
                        None
                    }
                }
            }
            Some(prepared) => {
                info!(
                    target: "n42.h2.el",
                    prepared_on = ?prepared.parent,
                    asked = ?parent,
                    same_parent = prepared.parent == parent,
                    same_attrs = prepared.attrs == attrs,
                    "a build prepared ahead does not match the proposal; discarded"
                );
                prepared.discard();
                miss = Some("a build prepared ahead did not match the proposal".to_owned());
                None
            }
            None => {
                miss = miss.or_else(|| Some("no build was prepared ahead".to_owned()));
                None
            }
        };
        // With a build from ahead, fcu_ms below is the wait for one still in
        // flight and build_ms is nothing. Without, the status is reported
        // rather than a bare "no payload id": VALID-without-an-id and SYNCING
        // mean very different things to an operator.
        // A build prepared ahead is trusted only if the block it delivered
        // really extends the parent asked for: round 38 saw a build ahead
        // resolve in 2 ms with a block on the previous parent, which every
        // voter then refused as not extending the justify QC.
        let ahead = match ahead {
            Some(built) if built.execution_data.payload.parent_hash() == parent => Some(built),
            Some(built) => {
                warn!(
                    target: "n42.h2.el",
                    asked = ?parent,
                    delivered_on = ?built.execution_data.payload.parent_hash(),
                    block = ?built.hash,
                    "the build prepared ahead extends another parent; building now"
                );
                miss = Some("the build prepared ahead extends another parent".to_owned());
                None
            }
            None => None,
        };
        // The one choice between the two builds. Below, the taken one gets its
        // view and seal, and the other is gone.
        let second = self.take_second_build(parent, &attrs, view).await;
        let ahead = match (ahead, second) {
            (Some(first), Some(second))
                if !preseal_slot.as_ref().is_some_and(|slot| slot.lock().is_ok_and(|slot| slot.is_some()))
                    && second.own_gas_used > first.own_gas_used =>
            {
                info!(target: "n42.h2.el", view, number = second.number, first_txs = first.tx_count, txs = second.tx_count, "taking the second build");
                Some(BuiltBlock { started: second.started.or(first.started), ..second })
            }
            (first, _) => first,
        };
        self.last_build = (ahead.is_some(), miss);
        let (mut built, after_fcu, after_resolve, ahead) = match ahead {
            Some(built) => (built, started.elapsed(), started.elapsed(), true),
            None => {
                let (mut built, after_fcu) = self.build_now(parent, attrs, started).await?;
                // Built on the proposal's path: started by the proposal,
                // which follows the quorum on the parent.
                built.started = Some(crate::el::BuildStart { at: started, trigger: crate::el::BuildTrigger::Commit });
                (built, after_fcu, started.elapsed(), false)
            }
        };
        if built.execution_data.payload.parent_hash() != parent {
            return Err(ElError::new(format!(
                "the execution layer built on {} when asked for {parent}",
                built.execution_data.payload.parent_hash()
            )));
        }

        // The block the execution layer built is not necessarily the block
        // this node proposes: a chain whose header carries the view needs it
        // stamped and sealed first, and that changes the hash. From here on
        // only the finished block exists — it is what gets imported, and the
        // hash consensus sees.
        // Sealed ahead for this very view and this very block: taken as is.
        let presealed = if ahead {
            preseal_slot
                .and_then(|slot| slot.lock().ok().and_then(|mut slot| slot.take()))
                .filter(|early| early.view == view && early.raw_hash == built.hash)
        } else {
            None
        };
        let mut cached = None;
        self.encoded_body = None;
        let was_presealed = presealed.is_some();
        if let Some(early) = presealed {
            built.hash = early.execution.block_hash();
            built.execution_data = early.execution;
            built.header = early.header;
            cached = Some(early.cached);
            self.encoded_body = early.body.map(|body| (built.hash, body));
        } else if let Some(normalize) = &self.normalizer {
            // The header the execution layer handed over, when it did: the
            // seal then touches the header alone and never decodes the block.
            let (finished, header) = (normalize.0)(&built.execution_data, built.header.as_ref(), view)
                .map_err(|e| ElError::new(format!("finishing the built block: {e}")))?;
            built.hash = finished.block_hash();
            built.execution_data = finished;
            built.header = header;
        }

        let after_seal = started.elapsed();
        // The settlement tags need every own block's place in the chain, and
        // an elided one is never cached below: without this a leader's
        // commits of its own blocks found no lineage and moved no tag for
        // its whole tenure (loop326 SPLIT, node 0).
        if self.settlement.mode() == crate::settlement::SettlementTags::Split {
            self.settlement.note(
                built.hash,
                built.execution_data.payload.block_number(),
                built.execution_data.payload.parent_hash(),
                built.execution_data.payload.timestamp(),
            );
        }
        // An elided block's payload lists no transactions, and a cached
        // payload is what an import of the block would send: it is never
        // cached. Its own import goes by the sealed header, and fetches the
        // body when that is refused (`spawn_import_own_block`).
        if !built.elided {
            let cached = cached.unwrap_or_else(|| built.execution_data.clone());
            self.cache_payload(built.hash, cached);
        }
        let after_cache = started.elapsed();
        self.last_build_timing = BuildTiming {
            take_us: after_resolve.as_micros() as u64,
            seal_us: after_seal.saturating_sub(after_resolve).as_micros() as u64,
            cache_us: after_cache.saturating_sub(after_seal).as_micros() as u64,
            presealed: was_presealed,
            start: built.started,
            answer: built.answer,
            elided: built.elided,
        };

        info!(
            target: "n42.h2.el",
            view,
            ahead,
            fcu_ms = after_fcu.as_millis() as u64,
            build_ms = (after_resolve - after_fcu).as_millis() as u64,
            seal_ms = (after_seal - after_resolve).as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            "leader build path"
        );
        Ok(built)
    }

    /// Inserts a block this node built into its own execution layer.
    ///
    /// Separate from building, and called *after* the proposal has gone out,
    /// because it is not on the fleet's critical path and used to be on it.
    /// `getPayload` builds a block without inserting it, and the leader never
    /// receives its own proposal back over gossip, so nothing else ever will:
    /// the block would be committed by consensus and then rejected by the
    /// leader's own execution layer, which answers the commit's
    /// forkchoiceUpdated with SYNCING and leaves the chain stuck at the parent.
    /// So it has to happen -- it just does not have to happen first.
    ///
    /// It costs a second full execution of the block. Sealing the view into
    /// the header changes the hash, so the execution layer cannot recognise
    /// the block as the one it assembled and runs every transaction again;
    /// reth short-circuits a block already in its tree, and a block from
    /// `getPayload` is not in it. Measured at the 480M tier as 80 ms of a
    /// 195 ms leader path, against 95 ms of waiting for the build and 17 ms of
    /// sealing. Ahead of the proposal it delayed every follower by that much;
    /// behind it, the followers have had the body for 80 ms already and are
    /// executing it in parallel with this.
    /// Starts the import of a block this node built, without waiting for it.
    ///
    /// The wait was the point of moving it behind the proposal and it is not
    /// enough on its own: at the 163,000-transaction tier the import is 710 ms,
    /// and awaiting it holds the consensus loop for that long -- during which
    /// the leader cannot read the votes for the block it has just proposed.
    ///
    /// Nothing needs to come back from it. The consensus engine asks for the
    /// block to be executed like any other, and that request finds it already
    /// in the execution layer's tree and returns at once; if this task has not
    /// finished by then, the request executes the block itself and the only
    /// cost is that the saving did not happen. gov5's sibling client calls
    /// those the two cases and falls back the same way.
    ///
    /// Two `newPayload` calls for one block cannot race: reth serialises engine
    /// requests through one channel, and the second finds the block in the tree.
    pub fn spawn_import_own_block(&self, built: &BuiltBlock) {
        let el = std::sync::Arc::clone(&self.el);
        let payload = built.execution_data.clone();
        let header = built.header.clone();
        let hash = built.hash;
        let elided = built.elided.then_some(built.tx_count);
        let imported = self.own_imports.clone();
        let refused = std::sync::Arc::clone(&self.own_refused);
        let backoff = std::sync::Arc::clone(&self.own_import_backoff);
        self.own_importing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(hash);
        let done = OwnImportDone {
            importing: std::sync::Arc::clone(&self.own_importing),
            hash,
            reported: false,
            refused: None,
            ended: self.own_import_ends.clone(),
        };
        tokio::spawn(async move {
            let mut done = done;
            let started = std::time::Instant::now();
            // An outcome that is not a verdict -- the layer down or past its
            // deadline, SYNCING, ACCEPTED -- is tried again: the service
            // already counts the block as imported, and a commit answered
            // SYNCING waits for this report (`own_block_imported`). Given up
            // on, the leader stayed on its own block until a restart (audit
            // 2026-10 round 2, R2-I4).
            let mut outcome = import_own(el.as_ref(), header.as_ref(), &payload, elided).await;
            for (attempt, pause) in backoff.iter().enumerate() {
                if own_verdict(&outcome).is_some() {
                    break;
                }
                debug!(target: "n42.h2.el", block = ?hash, attempt = attempt + 1, ?pause, "own import ended without a verdict; trying again");
                tokio::time::sleep(*pause).await;
                outcome = import_own(el.as_ref(), header.as_ref(), &payload, elided).await;
            }
            let verdict = own_verdict(&outcome);
            match outcome {
                Ok(status) => {
                    info!(
                        target: "n42.h2.el",
                        block = ?hash,
                        import_ms = started.elapsed().as_millis() as u64,
                        status = ?status.status,
                        "imported our own block"
                    );
                    if let Some(Ok(())) = verdict {
                        let _ = imported.send(hash);
                        done.reported = true;
                    } else if let Some(Err(validation_error)) = verdict {
                        // The builder and the executor of one node disagree:
                        // the block this node proposed is one it would not
                        // vote for. The loop hears it on the end channel and
                        // tells the engine, which withholds the commit vote.
                        refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        metrics::counter!(METRIC_OWN_BLOCK_REFUSED_TOTAL).increment(1);
                        error!(
                            target: "n42.h2.el",
                            block = ?hash, %validation_error,
                            "our own execution layer calls the block we built invalid"
                        );
                        done.refused = Some(validation_error);
                    }
                }
                Err(err) => error!(
                    target: "n42.h2.el",
                    block = ?hash, %err, attempts = backoff.len() + 1,
                    "our own execution layer would not take the block we built"
                ),
            }
        });
    }

    /// Imports a block this node built and waits for the verdict.
    /// Drops a build prepared ahead, if any. A leader whose proposal timed out
    /// prepared its next build on the block that was not voted for; the next
    /// proposal extends the last QC's block instead, and a build on the wrong
    /// parent is discarded on the mismatch anyway -- this only stops the
    /// execution layer finishing a build nobody will collect -- or, for a
    /// build a forkchoice started, has its payload job resolved at once
    /// rather than left to its deadline (see `AheadBuild::give_up`).
    pub fn discard_prepared(&mut self) {
        self.second = None;
        self.deferred_ahead = None;
        if let Some(prepared) = self.prepared.take() {
            prepared.discard();
        }
    }

    /// This node's own block has reached the execution layer.
    ///
    /// The own import runs on a task of its own
    /// ([`Self::spawn_import_own_block`]) and never came back through the
    /// driver, so the state a follower import moves did not move for it: the
    /// block was not recorded as imported, and a commit for it that was
    /// answered SYNCING -- because the forkchoice reached the engine while
    /// the import was still landing -- was kept in `pending_commits` and
    /// never run again. Nothing else ever runs it, and the driver's head
    /// then stays at the block *before* this node's own last one for the
    /// rest of the node's life. The node keeps receiving bodies and Decides
    /// and never imports another block, because every block after it looks
    /// like it runs ahead of the execution layer (defect 12, loop190 Y1a
    /// node5: head stuck at 381, block 383 and everything after it held).
    ///
    /// Returns the action the replayed commit produced, if there was one.
    pub async fn own_block_imported(&mut self, block_hash: B256) -> Option<DriverAction> {
        self.note_imported(block_hash);
        // Only a commit that is still waiting. In the ordinary order the
        // import lands first and the commit runs on its own a moment later,
        // so there is nothing here and no second forkchoice is sent.
        self.commits_ahead.remove(&block_hash);
        self.held_for_own_import.remove(&block_hash);
        if !self.pending_commits.remove(&block_hash) {
            return None;
        }
        info!(
            target: "n42.h2.el",
            block = ?block_hash,
            "our own block landed; the commit that was answered SYNCING runs again"
        );
        Some(self.commit(block_hash).await)
    }

    /// Whether this node's own block `block_hash` is still on its way into the
    /// execution layer ([`Self::spawn_import_own_block`]). A leader whose next
    /// proposal builds on it is answered SYNCING until it lands, and asks again
    /// then instead of losing the view (loop162 C13: view 276 timed out after
    /// "could not build a block to propose" while the parent's own import was
    /// still landing). Kept apart from [`Self::is_importing`] on purpose: a
    /// commit for a block counted there waits for a follower import's report,
    /// which an own import never sends.
    pub fn is_importing_own_block(&self, block_hash: &B256) -> bool {
        self.own_importing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(block_hash)
    }

    /// Own blocks [`Self::spawn_import_own_block`] found the execution layer
    /// calling invalid since start (also [`METRIC_OWN_BLOCK_REFUSED_TOTAL`]).
    pub fn own_blocks_refused(&self) -> u64 {
        self.own_refused.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The pauses before each retry of an own import that ended without a
    /// verdict (default [`OWN_IMPORT_BACKOFF`]); one retry per entry.
    pub fn set_own_import_backoff(&mut self, pauses: Vec<std::time::Duration>) {
        self.own_import_backoff = pauses.into();
    }

    /// The pauses before each new execution of a follower import that ended
    /// without a verdict (default [`OWN_IMPORT_BACKOFF`]); one per entry,
    /// then the block is asked for again.
    pub fn set_import_retry_backoff(&mut self, pauses: Vec<std::time::Duration>) {
        self.import_retry_backoff = pauses;
    }

    /// An import that ended without a verdict: executed again after the
    /// next pause, from the payload or body still held -- the body is here,
    /// so asking the fleet for it would only bring a duplicate nothing
    /// executes, and a compact body would be given up for a whole one
    /// (audit 2026-10 round 2, R2-R3). Asked for again once the pauses run
    /// out. `why` is what the execution layer or the exchange said.
    fn schedule_import_retry(&mut self, block_hash: B256, why: Option<String>) -> DriverAction {
        if let Some(why) = why
            && self.first_no_verdict(block_hash, &why)
        {
            warn!(target: "n42.h2.el", block = ?block_hash, error = %why, "the import ended without a verdict; executing it again (said once for this block and reason)");
        }
        if self.parent_waits_for_a_verdict(&block_hash) {
            self.import_retries.entry(block_hash).or_insert(0);
            self.wait_for_the_parent(block_hash);
            return DriverAction::Ignored;
        }
        let attempt = self.import_retries.entry(block_hash).or_insert(0);
        match self.import_retry_backoff.get(*attempt) {
            Some(pause) => {
                *attempt += 1;
                debug!(target: "n42.h2.el", block = ?block_hash, attempt = *attempt, ?pause, "import ended without a verdict; executing it again after a pause");
                self.import_retry_due.push((std::time::Instant::now() + *pause, block_hash));
                DriverAction::Ignored
            }
            None => {
                self.import_retries.remove(&block_hash);
                DriverAction::PayloadMissing { block_hash }
            }
        }
    }

    /// Whether the parent of `block_hash` is itself executed again until it has a verdict: before
    /// that this block can have none. An unknown parent is not one that waits.
    fn parent_waits_for_a_verdict(&self, block_hash: &B256) -> bool {
        self.parent_of(block_hash).is_some_and(|parent| {
            self.import_retry_pending(&parent) || (self.import_retries.contains_key(&parent) && self.executing.contains(&parent))
        })
    }

    /// Looks at `block_hash` again after the first pause, without counting an attempt.
    fn wait_for_the_parent(&mut self, block_hash: B256) {
        if !self.import_retry_pending(&block_hash) {
            let pause = self.import_retry_backoff.first().copied().unwrap_or_default();
            self.import_retry_due.push((std::time::Instant::now() + pause, block_hash));
        }
    }

    /// Whether `why` is said for the first time about `block_hash`: a block
    /// this node cannot execute is tried every few seconds for as long as
    /// that lasts, and a line per try hides the one that matters.
    fn first_no_verdict(&mut self, block_hash: B256, why: &str) -> bool {
        const KEPT: usize = 64;
        if self.no_verdict_said.iter().any(|(block, said)| *block == block_hash && said == why) {
            return false;
        }
        if self.no_verdict_said.len() >= KEPT {
            self.no_verdict_said.pop_front();
        }
        self.no_verdict_said.push_back((block_hash, why.to_owned()));
        true
    }

    /// The blocks the log names as without a verdict, each with the reason
    /// said, oldest first.
    pub fn no_verdict_said(&self) -> impl Iterator<Item = (&B256, &str)> {
        self.no_verdict_said.iter().map(|(block, why)| (block, why.as_str()))
    }

    /// Runs the imports whose pause has passed (see
    /// [`Self::schedule_import_retry`]); the loop applies what they return.
    pub async fn retry_failed_imports(&mut self) -> Vec<DriverAction> {
        if self.halted || self.import_retry_due.is_empty() {
            return Vec::new();
        }
        let now = std::time::Instant::now();
        let (due, later): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.import_retry_due).into_iter().partition(|(at, _)| *at <= now);
        self.import_retry_due = later;
        let mut actions = Vec::with_capacity(due.len());
        for (_, block_hash) in due {
            if self.imported.contains(&block_hash) {
                self.import_retries.remove(&block_hash);
                continue;
            }
            if self.parent_waits_for_a_verdict(&block_hash) {
                self.wait_for_the_parent(block_hash);
                continue;
            }
            let action = self.execute(block_hash).await;
            // The payload is gone and the fleet is asked: no retry follows
            // (audit 2026-10 round 3, R3-G5, as the verdicts above).
            if action.missing_block() == Some(block_hash) {
                self.import_retries.remove(&block_hash);
            }
            actions.push(action);
        }
        actions
    }

    /// When [`Self::retry_failed_imports`] next has something to do; the loop
    /// wakes for it. A time already past is cleared by that call.
    pub fn next_import_retry(&self) -> Option<std::time::Instant> {
        if self.halted {
            return None;
        }
        self.import_retry_due.iter().map(|(at, _)| *at).min()
    }

    /// Whether `block_hash` ended without a verdict and waits out its pause:
    /// [`Self::retry_failed_imports`] executes it again, and nothing else
    /// needs to.
    pub fn import_retry_pending(&self, block_hash: &B256) -> bool {
        self.import_retry_due.iter().any(|(_, due)| due == block_hash)
    }

    /// Blocks with a retry count held, for diagnostics.
    pub fn import_retries_held(&self) -> usize {
        self.import_retries.len()
    }

    /// The channel [`Self::spawn_import_own_block`] reports on, once.
    pub fn take_own_imports(&mut self) -> Option<tokio::sync::mpsc::UnboundedReceiver<B256>> {
        self.own_imports_rx.take()
    }

    /// The channel an own import that ended without a Valid report says so
    /// on, once. A loop that takes both this and [`Self::take_own_imports`]
    /// hears every own import's end, and only then does `commit` hold a
    /// commit to an own block whose import is in flight.
    pub fn take_own_import_ends(&mut self) -> Option<tokio::sync::mpsc::UnboundedReceiver<OwnImportEnd>> {
        self.own_import_ends_rx.take()
    }

    /// Whether a loop hears every own import's end (both channels taken).
    fn own_import_ends_heard(&self) -> bool {
        self.own_imports_rx.is_none() && self.own_import_ends_rx.is_none()
    }

    /// An own import ended without a Valid report. A commit held for it is
    /// sent now, as it was before it was held: the engine answers it --
    /// Valid if the block reached the tree after all, SYNCING (kept, as
    /// ever) if it did not -- instead of it waiting for a report that will
    /// not come.
    pub async fn own_import_ended(&mut self, block_hash: B256) -> Option<DriverAction> {
        if !self.held_for_own_import.remove(&block_hash) {
            return None;
        }
        self.pending_commits.remove(&block_hash);
        info!(target: "n42.h2.el", block = ?block_hash, "own import ended without a verdict; the commit held for it is sent");
        Some(self.commit(block_hash).await)
    }

    /// The channel a spawned follower import reports on, once.
    pub fn take_foreign_imports(&mut self) -> Option<tokio::sync::mpsc::UnboundedReceiver<ImportReport>> {
        self.foreign_imports_rx.take()
    }

    /// The channel a spawned commit forkchoice reports on, once. A loop that
    /// does not take it must leave [`Self::set_commit_fcu_async`] off, or the
    /// commits' outcomes are never applied.
    pub fn take_commit_reports(&mut self) -> Option<tokio::sync::mpsc::UnboundedReceiver<CommitReport>> {
        self.commit_reports_rx.take()
    }

    /// Runs the commit's forkchoice on a task instead of awaiting it (see the
    /// `commit_async` field). The default is [`commit_fcu_async`]; this is how
    /// a test picks the path without the process environment.
    pub fn set_commit_fcu_async(&mut self, on: bool) {
        self.commit_async = on;
    }

    /// Whether a commit forkchoice is on the wire or waiting to go.
    pub fn is_committing(&self) -> bool {
        self.commit_in_flight.is_some() || self.commit_pending.is_some()
    }

    /// **Bench only**: run follower imports on a task (see the field).
    pub fn set_spawn_imports(&mut self, on: bool) {
        self.spawn_imports = on;
    }

    /// The chain's `deferredExecutionTime` (see the field); `None` keeps
    /// every block on the import-gated path.
    pub fn set_deferred_execution_time(&mut self, at: Option<u64>) {
        self.deferred_execution_time = at;
    }

    /// Whether a block of `timestamp` is under deferred execution: its
    /// header's execution fields are its parent's.
    pub fn is_deferred_at(&self, timestamp: u64) -> bool {
        self.deferred_execution_time.is_some_and(|at| timestamp >= at)
    }

    /// The chain's `deferredExecutionDepth` (see the field): 1 or 2. Anything
    /// else is refused and leaves the depth as it was.
    pub fn set_deferred_depth(&mut self, depth: u64) -> Result<(), String> {
        if !(1..=n42_h2_consensus::deferred_depth::MAX_DEPTH).contains(&depth) {
            return Err(format!("deferred execution depth {depth}: expected 1..={}", n42_h2_consensus::deferred_depth::MAX_DEPTH));
        }
        self.deferred_depth = depth;
        Ok(())
    }

    /// The depth [`Self::set_deferred_depth`] set (1 by default).
    pub const fn deferred_depth(&self) -> u64 {
        self.deferred_depth
    }

    /// The deferred in-flight cap (see [`deferred_in_flight`], whose value is
    /// the default): how a test picks it without the process environment.
    pub fn set_deferred_in_flight(&mut self, cap: usize) -> Result<(), String> {
        self.in_flight_cap = parse_in_flight(&cap.to_string())?;
        Ok(())
    }

    /// `N42_VOTE_BEFORE_SLOT` (see [`vote_before_slot`], whose value is the
    /// default). On: a deferred block arriving with every import slot taken
    /// is handed to the execution layer at once with its execution held
    /// ([`ExecutionLayer::new_payload_body_held`]), so the body is assembled
    /// and checked and the vote goes out now; the execution is released into
    /// a slot in queue order, exactly where the block would have started
    /// without the switch. Only when the execution layer can hold an
    /// execution ([`ExecutionLayer::holds_execution`]), the block came as a
    /// body, no block one below it is still queued or held here (its fields,
    /// which the check reads, would not exist yet), and fewer than
    /// [`FOLLOWER_LAG_CAP`] imports are in flight or held. Otherwise the
    /// block waits for its slot, vote and all, as without the switch.
    ///
    /// Never on under profile 1 ([`Self::set_vote_rules`]).
    pub fn set_vote_before_slot(&mut self, on: bool) {
        self.vote_before_slot = on && self.vote_rules.vote_before_slot_allowed();
    }

    /// `N42_CHECK_BEFORE_SLOT` (see [`check_before_slot`], whose value is the
    /// default). On: a deferred block arriving with every import slot taken
    /// is queued for its slot exactly as without the switch, and beside that
    /// its sealed header goes to the execution layer as a check-only request
    /// ([`ExecutionLayer::check_only`]). When the execution layer vouches for
    /// that very block (one of its own kept builds, or a check another key's
    /// request already made there), the check is reported at once
    /// ([`ImportReport::Checked`]) and the vote goes out; the import's own
    /// check later releases nothing more. When it does not, nothing happens
    /// and the vote waits for the import's check, as today. Only when the
    /// execution layer answers check-only requests
    /// ([`ExecutionLayer::checks_only`]) and the block came as a body.
    pub fn set_check_before_slot(&mut self, on: bool) {
        self.check_before_slot = on;
    }

    /// The check-ahead queue bound (see [`check_ahead_queue`], whose value is
    /// the default): how a test picks it without the process environment.
    pub fn set_check_ahead_queue(&mut self, n: usize) -> Result<(), String> {
        self.check_ahead_queue = parse_check_ahead_queue(&n.to_string())?;
        Ok(())
    }

    /// Whether a block the service would hold as far ahead of the execution
    /// layer can instead be handed to this driver, queued and checked ahead
    /// at once (the service's `N42_CHECK_AHEAD_UNHELD=1`).
    ///
    /// Yes only when the check-ahead would run for it: `N42_CHECK_BEFORE_SLOT`
    /// is on, the layer answers check-only requests, the block came as a body
    /// and is under deferred execution. And only for a block whose parent is
    /// already in this driver's pipeline (importing or queued), so no block is
    /// sent whose parent the layer has not been given; a block already in the
    /// pipeline is admitted as is. Bounded: the pipeline (imports in flight plus
    /// queued) holds at most the in-flight cap plus [`check_ahead_queue`]
    /// blocks; one arriving past that is refused, and the service holds it as
    /// before, so a lagging layer still throttles the leader.
    pub fn check_ahead_admits(&self, block_hash: &B256) -> bool {
        if !self.check_before_slot || !self.el.checks_only() {
            return false;
        }
        let Some(body) = self.bodies.get(block_hash) else { return false };
        if !self.deferred_at(body.timestamp) {
            return false;
        }
        if self.is_importing(block_hash) {
            return true;
        }
        let Some(parent) = self.parent_of(block_hash) else { return false };
        if !self.is_importing(&parent) {
            return false;
        }
        self.executing.len() + self.import_queue.len() < self.in_flight_cap + self.check_ahead_queue
    }

    /// The check-ahead counts since start: (sent, vouched for, declined).
    pub fn check_ahead_counts(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.check_ahead.sent.load(Relaxed), self.check_ahead.vouched.load(Relaxed), self.check_ahead.declined.load(Relaxed))
    }

    /// Sends the check-only request for a block queued behind busy slots
    /// (see [`Self::set_check_before_slot`]); the import is not touched.
    fn spawn_check_ahead(&self, block_hash: B256) {
        if !self.check_before_slot || !self.el.checks_only() {
            return;
        }
        let Some(body) = self.bodies.get(&block_hash) else { return };
        // The sealed header the body carries, proved to be the block
        // consensus named before anything is asked: a header that does not
        // hash to it is no reason to vote.
        let decoded = if body.compact {
            n42_h2_consensus::decode_compact_body_header(&body.rlp, body.profile)
        } else {
            n42_h2_consensus::decode_block_body_header(&body.rlp, body.profile)
        };
        let Some(header) = decoded.ok().filter(|(hash, _)| *hash == block_hash).map(|(_, header)| header) else {
            return;
        };
        let number = header.number;
        let size = BlockSize::of(None, Some(body));
        let header_rlp = alloy_primitives::Bytes::from(alloy_rlp::encode(&header));
        let el = std::sync::Arc::clone(&self.el);
        let report = self.foreign_imports.clone();
        let counts = std::sync::Arc::clone(&self.check_ahead);
        let busy = self.executing.len();
        let queued = self.import_queue.len();
        let queued_at = std::time::Instant::now();
        counts.sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(async move {
            let vouched = el.check_only(block_hash, header_rlp).await;
            let check_us = queued_at.elapsed().as_micros() as u64;
            if vouched {
                counts.vouched.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // The vote goes out on this report; the stamp is from the
                // block's arrival in the queue (its body was in hand).
                let _ = report.send(ImportReport::Checked(block_hash));
            } else {
                counts.declined.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            // `check_us`: the block's arrival in the queue (its body in
            // hand) to the answer, i.e. to the vote's release when vouched.
            if size.worth_logging() {
                info!(target: "n42.h2.el", block = ?block_hash, number, vouched, check_us, slots_busy = busy, queued, bytes = size.bytes, "check ahead of the import slot");
            } else {
                debug!(target: "n42.h2.el", block = ?block_hash, number, vouched, check_us, slots_busy = busy, queued, "check ahead of the import slot");
            }
        });
    }

    /// Whether a check report releases a vote now: always without
    /// `N42_CHECK_BEFORE_SLOT`; with it, only the first check of a block
    /// (its check ahead of the slot or its import's, whichever came first).
    fn first_check(&mut self, block_hash: B256) -> bool {
        if !self.check_before_slot {
            return true;
        }
        if self.released_checks.contains(&block_hash) {
            return false;
        }
        self.released_checks.push_back(block_hash);
        while self.released_checks.len() > RELEASED_CHECKS_KEPT {
            self.released_checks.pop_front();
        }
        true
    }

    /// Blocks voted for ahead of their import slot and not yet admitted.
    pub fn voted_ahead(&self) -> usize {
        self.held.len()
    }

    /// Whether `block_hash` was voted for ahead of its slot and still waits
    /// for one.
    pub fn is_voted_ahead(&self, block_hash: &B256) -> bool {
        self.held.contains_key(block_hash)
    }

    /// How many blocks may be held at once: the lag cap less the slots.
    fn held_cap(&self) -> usize {
        FOLLOWER_LAG_CAP.saturating_sub(self.in_flight_cap)
    }

    /// The block number of a block this driver holds a payload or a body for.
    fn number_of(&self, block_hash: &B256) -> Option<u64> {
        if let Some(held) = self.held.get(block_hash) {
            return Some(held.number);
        }
        self.payloads
            .get(block_hash)
            .map(|payload| payload.payload.block_number())
            .or_else(|| self.bodies.get(block_hash).map(|body| body.number))
    }

    /// The parent of a block this driver holds a payload or a body for: the
    /// payload says it, a body's header is read for it (the header alone,
    /// not the transactions).
    fn parent_of(&self, block_hash: &B256) -> Option<B256> {
        if let Some(payload) = self.payloads.get(block_hash) {
            return Some(payload.payload.parent_hash());
        }
        let body = self.bodies.get(block_hash)?;
        let decoded = if body.compact {
            n42_h2_consensus::decode_compact_body_header(&body.rlp, body.profile)
        } else {
            n42_h2_consensus::decode_block_body_header(&body.rlp, body.profile)
        };
        decoded.ok().map(|(_, header)| header.parent_hash)
    }

    /// Whether `block_hash` may vote before its slot now (see
    /// [`Self::set_vote_before_slot`]); the body to hand over if so.
    fn may_vote_before_slot(&self, block_hash: &B256) -> Option<ForeignBody> {
        if !self.vote_before_slot || !self.el.holds_execution() {
            return None;
        }
        if self.held.len() >= self.held_cap() || self.executing.len() + self.held.len() >= FOLLOWER_LAG_CAP {
            return None;
        }
        let body = self.bodies.get(block_hash)?.clone();
        // The check reads the parent's execution fields. A parent still
        // queued here -- held or not -- has not executed, so the block waits
        // for its slot exactly as it would without the switch. Read by
        // number, not by parent hash: a sibling of the parent queued here
        // holds the block back too, which errs on the side of today's road.
        let below = body.number.checked_sub(1)?;
        for queued in &self.import_queue {
            if queued == block_hash {
                continue;
            }
            match self.number_of(queued) {
                Some(number) if number != below => {}
                _ => return None,
            }
        }
        Some(body)
    }

    /// Hands `block_hash` to the execution layer with its execution held.
    fn hold_import(&mut self, block_hash: B256, body: ForeignBody, held_at_arrival: usize) {
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let note = SlotNote::new(true, held_at_arrival, None);
        self.held.insert(
            block_hash,
            HeldImport {
                number: body.number,
                release: Some(release_tx),
                since: std::time::Instant::now(),
                slot_wait_ms: std::sync::Arc::clone(&note.slot_wait_ms),
            },
        );
        if !self.import_queue.contains(&block_hash) {
            self.import_queue.push_back(block_hash);
        }
        self.queued_at.remove(&block_hash);
        self.spawn_deferred_task(block_hash, Some(body), None, Some(release_rx), note);
    }

    /// Admits a held block's execution to a free slot.
    fn release_held(&mut self, block_hash: B256) {
        let Some(mut held) = self.held.remove(&block_hash) else { return };
        held.slot_wait_ms
            .store(held.since.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
        self.executing.insert(block_hash);
        if let Some(release) = held.release.take() {
            // A task that already ended has its report on the channel; it
            // frees this slot when it is read.
            let _ = release.send(true);
        }
    }

    /// Plain queued blocks whose prerequisites have since arrived (their
    /// parent took a slot) vote now, in queue order.
    fn promote_queued(&mut self) {
        if !self.vote_before_slot {
            return;
        }
        let queued: Vec<B256> = self.import_queue.iter().filter(|h| !self.held.contains_key(*h)).copied().collect();
        for block_hash in queued {
            if self.executing.len() < self.in_flight_cap {
                // A free slot takes the queue's front on its own road.
                break;
            }
            if let Some(body) = self.may_vote_before_slot(&block_hash) {
                let held_at_arrival = self.queued_at.get(&block_hash).map_or(self.held.len(), |(_, held)| *held);
                self.hold_import(block_hash, body, held_at_arrival);
            }
        }
    }

    /// Drops what a commit has made dead: a held block at the committed
    /// block's height that is not it can never be canonical (a commit is
    /// final), and neither can anything queued here that descends from it.
    /// A held block's execution layer is told to drop it -- it frees the
    /// assembled block and its senders without executing -- and the
    /// task's report is swallowed. Under `N42_VOTE_BEFORE_SLOT` only; without
    /// it a queued sibling is imported as a side block as before.
    fn drop_losers_of(&mut self, committed: B256) {
        if !self.vote_before_slot || self.held.is_empty() {
            return;
        }
        let Some(height) = self.number_of(&committed) else { return };
        let mut dead: Vec<B256> =
            self.held.iter().filter(|(hash, held)| held.number == height && **hash != committed).map(|(h, _)| *h).collect();
        if dead.is_empty() {
            return;
        }
        // Their queued descendants, transitively, by the parent each names.
        let mut grew = true;
        while grew {
            grew = false;
            for queued in self.import_queue.clone() {
                if dead.contains(&queued) {
                    continue;
                }
                if self.parent_of(&queued).is_some_and(|parent| dead.contains(&parent)) {
                    dead.push(queued);
                    grew = true;
                }
            }
        }
        for block_hash in dead {
            if let Some(mut held) = self.held.remove(&block_hash) {
                if let Some(release) = held.release.take() {
                    let _ = release.send(false);
                }
                self.dropped_held.insert(block_hash);
            }
            info!(target: "n42.h2.el", block = ?block_hash, committed = ?committed, height, "a block voted ahead of its slot lost its height to a commit; dropped");
            self.import_queue.retain(|queued| queued != &block_hash);
            self.queued_at.remove(&block_hash);
            self.pending_commits.remove(&block_hash);
            self.forget_payload(block_hash);
            self.dead.push_back(block_hash);
            while self.dead.len() > 64 {
                self.dead.pop_front();
            }
        }
    }

    /// Whether `block_hash`'s import is in flight: a commit for it is not
    /// dropped as "not imported" but deferred to the import's success.
    pub fn is_importing(&self, block_hash: &B256) -> bool {
        self.executing.contains(block_hash) || self.import_queue.contains(block_hash)
    }

    /// How many imports the caller was held for since start. One that runs on
    /// a task ([`Self::is_importing`]) is not among them.
    pub const fn imports_awaited(&self) -> u64 {
        self.imports_awaited
    }

    /// A commit heard before this block's import started (the Decide came
    /// ahead of the execute request): nothing is sent now, since the engine
    /// does not have the block, and the import that brings it in runs the
    /// commit's forkchoice. Dropped instead, the block was imported but never
    /// canonical, the next block's direct import waited out its parent, and a
    /// node that fell behind stayed behind: by then most Decides came before
    /// the import started (loop160 C10 node5: 187 of 318; V10 node1: 96).
    pub fn commit_when_imported(&mut self, block_hash: B256) {
        self.note_committed(block_hash);
        self.drop_losers_of(block_hash);
        self.remember_commit_ahead(block_hash);
    }

    /// Remembers a commit to repeat when `block_hash`'s import lands. Bounded:
    /// a block imported by a path the driver does not see (a synced range)
    /// stays in the set until it is bounded away, harmlessly.
    /// The oldest is the one bounded away: a set's own order is arbitrary
    /// and could drop the newest commit (round 3, R3-C4).
    fn remember_commit_ahead(&mut self, block_hash: B256) {
        if self.commits_ahead.insert(block_hash) {
            self.commits_ahead_order.push_back(block_hash);
        }
        while self.commits_ahead.len() > 64 {
            let Some(oldest) = self.commits_ahead_order.pop_front() else { break };
            self.commits_ahead.remove(&oldest);
        }
        // Entries taken out of the set elsewhere leave their place behind.
        if self.commits_ahead_order.len() > 256 {
            let kept = &self.commits_ahead;
            self.commits_ahead_order.retain(|hash| kept.contains(hash));
        }
    }

    /// The blocks whose imports are in flight, and those voted for ahead of
    /// their slot (`N42_VOTE_BEFORE_SLOT`), whose import tasks run too.
    pub fn importing(&self) -> impl Iterator<Item = &B256> {
        self.executing.iter().chain(self.held.keys())
    }

    /// Whether a block stamped `timestamp` is under deferred execution.
    fn deferred_at(&self, timestamp: u64) -> bool {
        self.deferred_execution_time.is_some_and(|at| timestamp >= at)
    }

    /// Deferred execution: sends the block to the execution layer on a task
    /// at once -- no queue; the execution layer checks it against the
    /// parent's result as soon as the parent is in, and executes it after --
    /// and reports the check and then the import on the channel.
    fn spawn_execute_deferred(&mut self, block_hash: B256) -> DriverAction {
        if self.executing.contains(&block_hash) || self.held.contains_key(&block_hash) {
            return DriverAction::Ignored;
        }
        if self.vote_before_slot
            && !self.dead.is_empty()
            && self.parent_of(&block_hash).is_some_and(|parent| self.dead.contains(&parent))
        {
            // Its parent lost its height to a commit: it can never be
            // canonical, and its import would only wait out a parent that
            // will not come.
            self.import_queue.retain(|queued| queued != &block_hash);
            self.queued_at.remove(&block_hash);
            self.forget_payload(block_hash);
            return DriverAction::Rejected {
                block_hash,
                reason: "its parent lost its height to a committed block".to_owned(),
            };
        }
        if self.executing.len() >= self.in_flight_cap {
            if !self.import_queue.contains(&block_hash) {
                let held_at_arrival = self.held.len();
                if let Some(body) = self.may_vote_before_slot(&block_hash) {
                    self.hold_import(block_hash, body, held_at_arrival);
                    return DriverAction::Ignored;
                }
                self.import_queue.push_back(block_hash);
                self.queued_at.insert(block_hash, (std::time::Instant::now(), held_at_arrival));
                // `N42_CHECK_BEFORE_SLOT`: the vote need not wait for the
                // slot; the import does.
                self.spawn_check_ahead(block_hash);
            }
            return DriverAction::Ignored;
        }
        // The body when this node kept one (`N42_BODY_ONCE=1`), the payload
        // otherwise; a body's payload is only made if the execution layer
        // refuses the body.
        let note = match self.queued_at.remove(&block_hash) {
            Some((since, held_at_arrival)) => SlotNote::new(false, held_at_arrival, Some(since.elapsed())),
            None => SlotNote::new(false, self.held.len(), None),
        };
        let body = self.bodies.get(&block_hash).cloned();
        let payload = self.payloads.get(&block_hash).cloned();
        if body.is_none() && payload.is_none() {
            return DriverAction::PayloadMissing { block_hash };
        }
        self.executing.insert(block_hash);
        self.spawn_deferred_task(block_hash, body, payload, None, note);
        DriverAction::Ignored
    }

    /// The deferred import's task: the body (or the payload), the check
    /// reported ahead of the import, then the verdict. With `release` the
    /// execution layer holds the execution until the driver says (see
    /// [`Self::set_vote_before_slot`]); such a block always goes as a body.
    fn spawn_deferred_task(
        &mut self,
        block_hash: B256,
        body: Option<ForeignBody>,
        payload: Option<ExecutionData>,
        release: Option<tokio::sync::oneshot::Receiver<bool>>,
        note: SlotNote,
    ) {
        let el = std::sync::Arc::clone(&self.el);
        let report = self.foreign_imports.clone();
        let guard = ReportGuard { block_hash, report: Some(report.clone()) };
        let decoder = self.body_decoder.clone();
        let check_ahead = std::sync::Arc::clone(&self.check_ahead);
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let size = BlockSize::of(payload.as_ref(), body.as_ref());
            // The body first. `None` is the execution layer saying "not this
            // way" before it answered anything, so nothing has been checked
            // and the payload below is the same block sent again; a failure
            // after the check comes back as `Some(Err(..))` and is not
            // retried.
            let mut answered = None;
            let held = release.is_some();
            if let Some(body) = &body {
                let (checked_tx, checked_rx) = tokio::sync::oneshot::channel();
                let call = async {
                    match release {
                        Some(release) => {
                            el.new_payload_body_held(ExecutionPath::LIVE_SEQUENTIAL, body, checked_tx, release).await
                        }
                        None => el.new_payload_body_checked(ExecutionPath::LIVE_SEQUENTIAL, body, checked_tx).await,
                    }
                };
                tokio::pin!(call);
                let outcome = tokio::select! {
                    checked = checked_rx => {
                        release_check(&report, block_hash, size, started, checked.ok());
                        call.await
                    }
                    answer = &mut call => answer,
                };
                match outcome {
                    crate::BodyOutcome::Answered(answer) => answered = Some(answer),
                    // A held block has no payload road: its release went to
                    // the call that refused, and the payload road would run
                    // the execution outside the slot. Asked for again, it
                    // takes the ordinary road when its turn comes.
                    crate::BodyOutcome::NotThisWay if held => {
                        debug!(target: "n42.h2.el", block = ?block_hash, "the execution layer would not hold the body; asking again");
                        guard.done(ImportVerdict::NotYet);
                        return;
                    }
                    crate::BodyOutcome::NotThisWay => {}
                    // The block is this block; it is only incomplete here.
                    // The loop fetches what is named and hands the body back.
                    crate::BodyOutcome::NeedTxns(indices) => {
                        guard.done(ImportVerdict::NeedTxns(indices));
                        return;
                    }
                }
                if answered.is_none() {
                    debug!(
                        target: "n42.h2.el",
                        block = ?block_hash,
                        compact = body.compact,
                        "the execution layer would not take the body; sending the payload"
                    );
                }
                // A compact body has no payload road on this node: the
                // transactions it names are ones this node does not hold
                // (or the execution layer refused the shape), and the way
                // on is the whole body from a peer. Reported as "not yet",
                // which is what makes the loop ask for it.
                if answered.is_none() && body.compact && payload.is_none() {
                    // Debug: the node logs one info line per fallback where
                    // the whole body is asked for, and two lines for one
                    // event in one process is noise.
                    debug!(
                        target: "n42.h2.el",
                        block = ?block_hash,
                        bytes = body.rlp.len(),
                        "the compact body could not be assembled here; asking for the whole body"
                    );
                    guard.done(ImportVerdict::NotYet);
                    return;
                }
            }
            let outcome = match answered {
                Some(outcome) => outcome,
                None => {
                    // The payload: the one this node already held, or the
                    // body decoded here -- on this task, not on the loop.
                    let payload = match payload {
                        Some(payload) => Ok(payload),
                        None => match (&body, &decoder) {
                            (Some(body), Some(decode)) => decode.decode(body).map_err(ElError::new),
                            (Some(_), None) => Err(ElError::new(
                                "the body cannot be sent as a payload: no decoder installed",
                            )),
                            (None, _) => Err(ElError::new("no payload and no body for this block")),
                        },
                    };
                    match payload {
                        Ok(payload) => {
                            let (checked_tx, checked_rx) = tokio::sync::oneshot::channel();
                            let import = el.new_payload_checked(ExecutionPath::LIVE_SEQUENTIAL, payload, checked_tx);
                            tokio::pin!(import);
                            // The check, when the execution layer offers one, arrives while
                            // the import is still running; a dropped sender means it does
                            // not, and the vote waits for the import as before.
                            tokio::select! {
                                checked = checked_rx => {
                                    release_check(&report, block_hash, size, started, checked.ok());
                                    import.await
                                }
                                outcome = &mut import => outcome,
                            }
                        }
                        // The body itself cannot be made into a payload
                        // here: a verdict on this copy, unlike an exchange
                        // that failed (see `ImportVerdict::of`).
                        Err(err) => {
                            warn!(target: "n42.h2.el", block = ?block_hash, %err, "a held body could not be sent");
                            guard.done(ImportVerdict::Invalid(err.to_string()));
                            return;
                        }
                    }
                }
            };
            if size.worth_logging() {
                info!(
                    target: "n42.h2.el",
                    block = ?block_hash,
                    txs = size.txs,
                    bytes = size.bytes,
                    import_ms = started.elapsed().as_millis() as u64,
                    // `N42_VOTE_BEFORE_SLOT`: whether the vote went out before
                    // the block had an import slot, how long the import then
                    // waited for one (for a block queued without voting, its
                    // time in the queue), and how many blocks were voted for
                    // and waiting for a slot when it arrived.
                    vote_before_slot = note.voted_before_slot,
                    slot_wait_ms = note.slot_wait_ms.load(std::sync::atomic::Ordering::Relaxed),
                    held_at_arrival = note.held_at_arrival,
                    // `N42_CHECK_BEFORE_SLOT`, since start: check-only
                    // requests sent for blocks queued behind busy slots, and
                    // of them vouched for (the vote went out at once) and
                    // declined (the vote waited for the import's check).
                    check_ahead_sent = check_ahead.sent.load(std::sync::atomic::Ordering::Relaxed),
                    check_ahead_vouched = check_ahead.vouched.load(std::sync::atomic::Ordering::Relaxed),
                    check_ahead_declined = check_ahead.declined.load(std::sync::atomic::Ordering::Relaxed),
                    "imported a block"
                );
            }
            guard.done(ImportVerdict::of(outcome));
        });
    }

    /// Starts `block_hash`'s import on a task, or queues it behind the one in
    /// flight. The verdict arrives on the channel and goes through
    /// [`Self::finish_execute`].
    fn spawn_execute(&mut self, block_hash: B256) -> DriverAction {
        if self.executing.contains(&block_hash) {
            // Asked again for the block in flight: its verdict is coming.
            return DriverAction::Ignored;
        }
        if !self.executing.is_empty() {
            if !self.import_queue.contains(&block_hash) {
                self.import_queue.push_back(block_hash);
            }
            return DriverAction::Ignored;
        }
        let payload = match self.payload_for(block_hash) {
            Ok(payload) => payload,
            Err(missing) => return missing,
        };
        self.executing.insert(block_hash);
        let el = std::sync::Arc::clone(&self.el);
        let guard = ReportGuard { block_hash, report: Some(self.foreign_imports.clone()) };
        let txs = payload.payload.as_v1().transactions.len();
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let outcome = el.new_payload_for(ExecutionPath::LIVE_SEQUENTIAL, payload).await;
            if txs >= 10_000 {
                info!(target: "n42.h2.el", block = ?block_hash, txs, import_ms = started.elapsed().as_millis() as u64, "imported a block");
            }
            guard.done(ImportVerdict::of(outcome));
        });
        DriverAction::Ignored
    }

    /// The event a VALID import of `block_hash` gives the engine. On
    /// profile 1 (`vote_gate_executed`, docs/P1_INCLUDABILITY_DRAFT.md 3.1)
    /// the Round-1 vote needs the includability check as well as the
    /// execution: the execution layer's verdict is asked for, and a refusal
    /// -- or no verdict -- is `BlockNotIncludable` (import evidence, no
    /// Round-1 vote). Elsewhere `BlockImported`.
    pub async fn imported_event(&self, block_hash: B256) -> ConsensusEvent {
        if !self.vote_rules.round1_needs_own_execution() {
            return ConsensusEvent::BlockImported(block_hash);
        }
        let verdict = match self.el.includability(block_hash).await {
            Ok(Some(verdict)) => verdict,
            Ok(None) => Err("no includability verdict from the execution layer".to_owned()),
            Err(err) => Err(format!("includability query failed: {err}")),
        };
        match verdict {
            Ok(()) => ConsensusEvent::BlockImported(block_hash),
            Err(reason) => {
                warn!(target: "n42.h2.el", block = ?block_hash, %reason, "profile 1: executed but not includable; no Round-1 vote");
                ConsensusEvent::BlockNotIncludable(block_hash)
            }
        }
    }

    /// A spawned import's report. A check releases the vote and nothing
    /// else. A verdict: the head moves, a commit that waited runs its
    /// forkchoice, the next queued import starts, and the loop gets the same
    /// action an awaited import would have returned -- plus, when the next
    /// queued block's payload is gone from the cache, the `PayloadMissing`
    /// that makes the loop fetch it (dropping that would leave the block
    /// unimported for good).
    pub async fn finish_execute(&mut self, report: ImportReport) -> Vec<DriverAction> {
        let (block_hash, verdict) = match report {
            // A block dropped while held: its vote is moot, its height was
            // committed to a sibling.
            ImportReport::Checked(block_hash) if self.dropped_held.contains(&block_hash) => return Vec::new(),
            ImportReport::Checked(block_hash) if !self.first_check(block_hash) => return Vec::new(),
            ImportReport::Checked(block_hash) => {
                return vec![DriverAction::Consensus(Box::new(ConsensusEvent::BlockChecked(block_hash)))];
            }
            ImportReport::Done(block_hash, _) if self.dropped_held.remove(&block_hash) => {
                // It held no slot, and what it held is freed with the task.
                self.promote_queued();
                return Vec::new();
            }
            ImportReport::Done(block_hash, verdict) => (block_hash, verdict),
        };
        // A held block whose task ended before its release -- its check
        // failed, its body did not assemble, or the execution layer would
        // not hold it: it took no slot, so none is freed, and its turn in
        // the queue is gone with it.
        let ended_held = self.held.remove(&block_hash).is_some();
        if ended_held {
            self.import_queue.retain(|queued| queued != &block_hash);
        }
        self.executing.remove(&block_hash);
        let mut actions = Vec::with_capacity(2);
        actions.push(match verdict {
            ImportVerdict::Imported => {
                self.import_retries.remove(&block_hash);
                self.head = block_hash;
                self.note_imported(block_hash);
                if self.pending_commits.remove(&block_hash) || self.commits_ahead.remove(&block_hash) {
                    // The commit that waited for this import -- or one that
                    // ran before the body arrived, against an engine that
                    // did not have the block (loop152: the forkchoice was
                    // answered, the block was imported a moment later and
                    // never made canonical, the next block's direct import
                    // could not see its parent, the node fell behind). The
                    // forkchoice is idempotent; it runs again now.
                    let _ = self.commit(block_hash).await;
                }
                DriverAction::Consensus(Box::new(self.imported_event(block_hash).await))
            }
            // Not executed: asked for again, as the awaited path does. A
            // commit that waited keeps waiting for the import that follows.
            ImportVerdict::NotYet => DriverAction::PayloadMissing { block_hash },
            ImportVerdict::NoVerdict(why) => self.schedule_import_retry(block_hash, why),
            ImportVerdict::NeedTxns(indices) => DriverAction::TransactionsMissing { block_hash, indices },
            ImportVerdict::Invalid(reason) => {
                self.import_retries.remove(&block_hash);
                // The verdict is on the bytes that were sent (audit 2026-10
                // R2-I3): a payload for it is dropped so a fresh copy is
                // executed again, and a commit that waited runs when that
                // copy imports. Dropped, the block a quorum committed was not
                // made canonical here until a descendant was (round 3, R3-C4).
                if self.pending_commits.remove(&block_hash) {
                    warn!(target: "n42.h2.el", block = ?block_hash, %reason, "a commit waited for an import that failed; it runs when another copy imports");
                    self.remember_commit_ahead(block_hash);
                }
                self.forget_payload(block_hash);
                DriverAction::Rejected { block_hash, reason }
            }
        });
        if !self.vote_before_slot {
            // The next block queued behind the imports in flight, on whichever
            // path its timestamp puts it.
            if let Some(next) = self.import_queue.pop_front() {
                match self.execute(next).await {
                    DriverAction::Ignored => {}
                    other => actions.push(other),
                }
            }
            return actions;
        }
        // `N42_VOTE_BEFORE_SLOT`: the free slots go to the queue's front in
        // order -- a held block's execution is released, any other block
        // starts as it would have -- and then the queued blocks whose parent
        // now has a slot vote.
        if !ended_held {
            let mut budget = self.import_queue.len();
            while self.executing.len() < self.in_flight_cap && budget > 0 {
                budget -= 1;
                let Some(next) = self.import_queue.pop_front() else { break };
                if self.held.contains_key(&next) {
                    self.release_held(next);
                    continue;
                }
                match self.execute(next).await {
                    DriverAction::Ignored => {}
                    other => actions.push(other),
                }
            }
        }
        self.promote_queued();
        actions
    }

    /// Drops a cached payload (a rejected block's), so a block seen again
    /// is fetched and executed afresh.
    pub fn forget_payload(&mut self, block_hash: B256) {
        let had_body = self.bodies.remove(&block_hash).is_some();
        if self.payloads.remove(&block_hash).is_some() || had_body {
            self.payload_order.retain(|h| h != &block_hash);
        }
    }

    pub async fn import_own_block(&mut self, built: &BuiltBlock) -> Result<(), ElError> {
        let started = std::time::Instant::now();
        let status = if built.elided {
            import_own(self.el.as_ref(), built.header.as_ref(), &built.execution_data, Some(built.tx_count))
                .await?
        } else {
            self.el
                .new_payload_for(ExecutionPath::LIVE_SEQUENTIAL, built.execution_data.clone())
                .await?
        };
        info!(
            target: "n42.h2.el",
            block = ?built.hash,
            import_ms = started.elapsed().as_millis() as u64,
            "imported our own block"
        );
        match status.status {
            PayloadStatusEnum::Valid => {
                self.head = built.hash;
                Ok(())
            }
            // A block this node's own execution layer will not accept has
            // already been proposed by the time we know. The view is lost
            // either way; what matters is that it is loud.
            PayloadStatusEnum::Invalid { validation_error } => Err(ElError::new(format!(
                "our own execution layer rejected the block we built: {validation_error}"
            ))),
            other => Err(ElError::new(format!(
                "our own execution layer did not accept the block we built: {other:?}"
            ))),
        }
    }

    /// Imports a block pulled from a peer to catch up and makes it the head.
    ///
    /// Head only, not safe and not finalized, in either settlement mode: the
    /// peer says this is the fleet's chain, execution says the block is
    /// valid, and the service checked the certificate its header carries
    /// (which vouches for an ancestor, never for the block itself), but none
    /// of that is a commit of this block. Safe and finalized follow the next
    /// commit this node sees, which settles the block it names and, with it,
    /// everything pulled beneath; until then a peer that served a sibling
    /// chain costs a reorg rather than a node stuck behind a wrong safe or
    /// finalized block. Returns the
    /// hash on success; any verdict but VALID is an error, because a
    /// catch-up that skips a block leaves every later one without a parent.
    pub async fn import_pulled(&mut self, payload: ExecutionData) -> Result<B256, ElError> {
        let block_hash = payload.block_hash();
        self.note_pulled(&payload);
        Self::pulled_new_payload(&*self.el, payload).await?;
        self.head_to_pulled(block_hash).await?;
        Ok(block_hash)
    }

    /// The settlement bookkeeping of a pulled block (split mode), which the
    /// forkchoice of [`Self::head_to_pulled`] reads its tags from. Every
    /// pulled block below the head that forkchoice names must be noted
    /// first, in height order.
    pub fn note_pulled(&mut self, payload: &ExecutionData) {
        if self.settlement.mode() == crate::settlement::SettlementTags::Split {
            self.settlement.note(
                payload.block_hash(),
                payload.payload.block_number(),
                payload.payload.parent_hash(),
                payload.payload.timestamp(),
            );
        }
    }

    /// The `newPayload` of a pulled block alone, on the historical path:
    /// any verdict but VALID is an error. Holds no driver state, so a task
    /// off the consensus loop can run it on the shared execution layer
    /// ([`Self::execution_layer_arc`]); the caller keeps pulled blocks in
    /// height order and moves the head afterwards on the loop
    /// ([`Self::head_to_pulled`]).
    pub async fn pulled_new_payload(el: &E, payload: ExecutionData) -> Result<(), ElError> {
        let block_hash = payload.block_hash();
        let status = el.new_payload_for(ExecutionPath::HISTORICAL_SEQUENTIAL, payload).await?;
        match status.status {
            PayloadStatusEnum::Valid => Ok(()),
            PayloadStatusEnum::Invalid { validation_error } => {
                Err(ElError::new(format!("{BLOCK_REJECTED} {block_hash}: {validation_error}")))
            }
            other => Err(ElError::new(format!("execution layer did not accept block {block_hash}: {other:?}"))),
        }
    }

    /// Makes an executed pulled block the head (head only: see
    /// [`Self::import_pulled`]). One call after a run of pulled blocks
    /// covers all of them: the forkchoice names the highest.
    pub async fn head_to_pulled(&mut self, block_hash: B256) -> Result<(), ElError> {
        // A pulled block is neither committed nor certified here, so it
        // moves neither tag in either mode: split carries the tags the
        // driver has, when they are on the pulled block's chain; legacy
        // carries the last commit as safe and finalized (head = safe =
        // finalized stays the rule for commits, byte for byte).
        let state = self.forkchoice(block_hash);
        let updated = self
            .el
            .fork_choice_updated_for(ExecutionPath::HISTORICAL_SEQUENTIAL, state)
            .await?;
        if let PayloadStatusEnum::Invalid { validation_error } = updated.payload_status.status {
            return Err(ElError::new(format!("forkchoice to {block_hash} refused: {validation_error}")));
        }
        self.head = block_hash;
        // Not noted as committed: a pull can run above the height a
        // certificate proves (the service's unproven tail). The caller notes
        // what is proven ([`Self::note_committed`]).
        Ok(())
    }

    /// Handles one consensus output.
    pub async fn handle_output(&mut self, output: &EngineOutput) -> DriverAction {
        match output {
            EngineOutput::ExecuteBlock(block_hash) => self.execute(*block_hash).await,
            EngineOutput::BlockCommitted { block_hash, .. } => self.commit(*block_hash).await,
            _ => DriverAction::Ignored,
        }
    }

    /// Follower path: executes a proposed block and, on acceptance, produces the
    /// event that releases the import-gated vote.
    async fn execute(&mut self, block_hash: B256) -> DriverAction {
        if self.halted {
            debug!(target: "n42.h2.el", block = ?block_hash, "driver halted; block not imported");
            return DriverAction::Ignored;
        }
        let timestamp = self
            .payloads
            .get(&block_hash)
            .map(|p| p.payload.timestamp())
            .or_else(|| self.bodies.get(&block_hash).map(|body| body.timestamp));
        if let Some(timestamp) = timestamp
            && self.deferred_at(timestamp)
        {
            return self.spawn_execute_deferred(block_hash);
        }
        if self.spawn_imports {
            return self.spawn_execute(block_hash);
        }
        let payload = match self.payload_for(block_hash) {
            Ok(payload) => payload,
            Err(missing) => return missing,
        };
        let txs = payload.payload.as_v1().transactions.len();
        let started = std::time::Instant::now();
        self.executing.insert(block_hash);
        self.imports_awaited += 1;
        let outcome = self
            .el
            .new_payload_for(ExecutionPath::LIVE_SEQUENTIAL, payload)
            .await;
        self.executing.remove(&block_hash);
        if txs >= 10_000 {
            info!(
                target: "n42.h2.el",
                block = ?block_hash,
                txs,
                import_ms = started.elapsed().as_millis() as u64,
                "imported a block"
            );
        }
        match outcome {
            Ok(status) => match status.status {
                PayloadStatusEnum::Valid => {
                    self.import_retries.remove(&block_hash);
                    self.head = block_hash;
                    self.note_imported(block_hash);
                    if self.pending_commits.remove(&block_hash) || self.commits_ahead.remove(&block_hash) {
                        // The commit that waited for this import, or one that
                        // ran before the block arrived (see `finish_execute`);
                        // its own action is a log line the node does nothing
                        // with.
                        let _ = self.commit(block_hash).await;
                    }
                    DriverAction::Consensus(Box::new(self.imported_event(block_hash).await))
                }
                // SYNCING/ACCEPTED are not a verdict: the EL has not executed the
                // block yet, so voting now would be voting blind. Treat it the
                // same as a missing payload — the caller retries.
                PayloadStatusEnum::Syncing | PayloadStatusEnum::Accepted => self.schedule_import_retry(block_hash, None),
                // Not a verdict either (see `ImportVerdict::of`): the carried
                // ancestor's result is not known there yet.
                PayloadStatusEnum::Invalid { validation_error }
                    if n42_h2_consensus::is_no_verdict_parent_unknown(&validation_error) =>
                {
                    self.schedule_import_retry(block_hash, Some(validation_error))
                }
                PayloadStatusEnum::Invalid { validation_error } => {
                    self.import_retries.remove(&block_hash);
                    DriverAction::Rejected { block_hash, reason: validation_error.to_string() }
                }
            },
            // No verdict on the block: executed again, as above.
            Err(error) => self.schedule_import_retry(block_hash, Some(error.to_string())),
        }
    }

    /// Commit path: makes a committed block the head and the finalised block.
    /// Records an import that landed, bounded to the last 256.
    fn note_imported(&mut self, block_hash: B256) {
        if self.imported.contains(&block_hash) {
            return;
        }
        self.imported.push_back(block_hash);
        while self.imported.len() > 256 {
            self.imported.pop_front();
        }
    }

    async fn commit(&mut self, block_hash: B256) -> DriverAction {
        if self.halted {
            debug!(target: "n42.h2.el", block = ?block_hash, "driver halted; commit not sent");
            return DriverAction::Ignored;
        }
        self.note_committed(block_hash);
        let (action, landed) = self.send_commit(block_hash).await;
        // Only after the commit's forkchoice has landed, so the execution
        // layer takes the two in order -- the commit's, then the build's, on
        // the same head. Awaited here because nothing else orders them: the
        // build's forkchoice goes out on a task of its own. A commit queued
        // off the loop starts it when its report lands (`finish_commit`); one
        // held for an import, or not sent, does not start it at all.
        if landed {
            self.start_deferred_ahead(block_hash).await;
        }
        action
    }

    /// [`Self::commit`] past its bookkeeping: the commit's forkchoice, sent,
    /// queued, or kept for the block's import. `true` with the action when
    /// the forkchoice was sent here and the engine answered VALID.
    async fn send_commit(&mut self, block_hash: B256) -> (DriverAction, bool) {
        self.drop_losers_of(block_hash);
        if self.is_importing(&block_hash) {
            // Still importing, or queued behind the imports in flight: the
            // forkchoice follows the import's success.
            self.pending_commits.insert(block_hash);
            return (DriverAction::Ignored, false);
        }
        if self.own_import_ends_heard()
            && !self.imported.contains(&block_hash)
            && self.is_importing_own_block(&block_hash)
        {
            // This node's own block, its import still on the way into the
            // execution layer: the Decide came before the import's answer (a
            // leader hears its commit ~11 ms after the proposal; an own import
            // that is not answered at once takes 20-70 ms). The forkchoice
            // would be answered SYNCING and kept in `pending_commits` for
            // `own_block_imported` to run again -- and reth would also start a
            // download of the block for every such answer, which on a layer
            // without peers never ends and is never cleared
            // (`active_block_downloads` grew by one per answer, ~2000 a bench
            // leg, every one polled on each engine-task wake). So the commit
            // is kept without being sent, in exactly the state that answer
            // left it in: in `pending_commits`, remembered as ahead, its
            // commit order fixed now (the order it was heard in, as a send
            // would have fixed it). `own_block_imported` runs it when the
            // import lands; an import that ends without landing sends it
            // through `own_import_ended`, as it would have gone unheld. Only
            // while a loop hears both channels (`own_import_ends_heard`).
            self.commit_order_of(block_hash);
            self.remember_commit_ahead(block_hash);
            self.pending_commits.insert(block_hash);
            self.held_for_own_import.insert(block_hash);
            self.commits_held_for_own_import = self.commits_held_for_own_import.saturating_add(1);
            debug!(target: "n42.h2.el", block = ?block_hash, "commit to an own block whose import is in flight; it runs when the import lands");
            return (DriverAction::Ignored, false);
        }
        // `finalized` moves only on the engine's Valid answer (`apply_commit`):
        // a forkchoice that failed or was refused did not make the block
        // canonical, and later forkchoices must not name it as finalised.
        if !self.imported.contains(&block_hash) {
            // The block has not reached this node: whatever the engine says
            // to this forkchoice, it runs again when the import lands.
            self.remember_commit_ahead(block_hash);
        }
        if self.commit_async || self.commit_in_flight.is_some() || self.commit_pending.is_some() {
            // Off the loop from here: the forkchoice goes on a task and its
            // outcome is applied in `finish_commit`. Everything above happens
            // at send time either way, because none of it depends on the
            // answer. The awaited path takes this road too while a spawned
            // forkchoice (a retry) is out, so the two can never cross on the
            // wire.
            self.queue_commit(block_hash, Vec::new());
            return (DriverAction::Ignored, false);
        }
        let state = self.commit_forkchoice(block_hash);
        let started = std::time::Instant::now();
        let ahead = self.commits_ahead.contains(&block_hash);
        let answer = self
            .el
            .fork_choice_updated_for(ExecutionPath::LIVE_SEQUENTIAL, state)
            .await;
        say_slow_commit(block_hash, started.elapsed(), ahead, &answer);
        let landed = matches!(&answer, Ok(updated) if matches!(updated.payload_status.status, PayloadStatusEnum::Valid));
        let action = self.apply_commit(block_hash, Vec::new(), answer).into_iter().next().unwrap_or(DriverAction::Ignored);
        (action, landed)
    }

    /// The commit order of `block_hash`: the position, in the order this
    /// driver first heard commits, that decides which of two commits waiting
    /// to be sent is the descendant. Stable per block, so the replay of a
    /// commit whose block was still importing keeps the order it was heard
    /// in rather than jumping ahead of a later one.
    fn commit_order_of(&mut self, block_hash: B256) -> u64 {
        if let Some(order) = self.commit_orders.get(&block_hash) {
            return *order;
        }
        self.commit_seq = self.commit_seq.saturating_add(1);
        let order = self.commit_seq;
        self.commit_orders.insert(block_hash, order);
        self.commit_order_seen.push_back(block_hash);
        while self.commit_order_seen.len() > 256 {
            if let Some(oldest) = self.commit_order_seen.pop_front() {
                self.commit_orders.remove(&oldest);
            }
        }
        order
    }

    /// Puts a commit in the pending slot and sends it if nothing is in
    /// flight. `skipped` are commits already folded into this one.
    ///
    /// Only one commit is ever pending: the one with the highest commit
    /// order, which is the descendant of every other (see
    /// [`PendingCommit::skipped`]). The rest are folded into it, so their
    /// bookkeeping still runs -- and so no forkchoice is ever sent to a block
    /// a later commit has already moved past, which reth reads as a reorg.
    fn queue_commit(&mut self, block_hash: B256, skipped: Vec<B256>) {
        let order = self.commit_order_of(block_hash);
        if order <= self.commit_landed && self.commit_pending.is_none() {
            // A commit re-asked for a block a later commit has already made
            // canonical: the pending-commit or commit-ahead replay, running
            // after the descendant's forkchoice landed. That forkchoice
            // finalised this block with it, and sending one to an ancestor
            // now would move the engine's head backwards -- which reth
            // unwinds as a reorg (the same hazard `prepare_build_on` guards
            // against for builds).
            debug!(target: "n42.h2.el", block = ?block_hash, order, landed = self.commit_landed, "a commit for a block a later one already finalised; nothing to send");
            return;
        }
        let heard_at = std::time::Instant::now();
        self.commit_pending = Some(match self.commit_pending.take() {
            None => PendingCommit { block_hash, order, heard_at, skipped },
            Some(mut pending) if pending.order >= order => {
                // The pending commit is for the descendant: this one rides
                // on its forkchoice.
                for hash in skipped.into_iter().chain(
                    (pending.block_hash != block_hash).then_some(block_hash),
                ) {
                    if !pending.skipped.contains(&hash) {
                        pending.skipped.push(hash);
                    }
                }
                pending
            }
            Some(pending) => {
                let mut folded = pending.skipped;
                folded.push(pending.block_hash);
                for hash in skipped {
                    if !folded.contains(&hash) {
                        folded.push(hash);
                    }
                }
                PendingCommit { block_hash, order, heard_at, skipped: folded }
            }
        });
        self.send_next_commit();
    }

    /// Sends the pending commit's forkchoice from a task, unless one is
    /// already in flight -- in which case its report sends this one.
    fn send_next_commit(&mut self) {
        if self.halted {
            self.commit_pending = None;
            return;
        }
        if self.commit_in_flight.is_some() {
            return;
        }
        let Some(pending) = self.commit_pending.take() else {
            return;
        };
        self.commit_in_flight = Some(pending.block_hash);
        let block_hash = pending.block_hash;
        let state = self.commit_forkchoice(block_hash);
        let el = std::sync::Arc::clone(&self.el);
        let guard = CommitGuard {
            report: Some(self.commit_reports.clone()),
            block_hash,
            order: pending.order,
            skipped: pending.skipped,
            ahead_of_import: self.commits_ahead.contains(&block_hash),
            queued: pending.heard_at.elapsed(),
            started: std::time::Instant::now(),
        };
        tokio::spawn(async move {
            let answer = el
                .fork_choice_updated_for(ExecutionPath::LIVE_SEQUENTIAL, state)
                .await;
            guard.answer(answer);
        });
    }

    /// A spawned commit forkchoice's report: the same state effects the
    /// awaited path applies when it returns, plus the ancestors this one
    /// finalised on its way.
    pub async fn finish_commit(&mut self, report: CommitReport) -> Vec<DriverAction> {
        let CommitReport { block_hash, order, skipped, ahead_of_import, answer, queued, in_flight } = report;
        // Exactly one report per forkchoice sent, guard included, so this is
        // always the one that was in flight.
        self.commit_in_flight = None;
        say_slow_commit(block_hash, queued + in_flight, ahead_of_import, &answer);
        // What the forkchoice now costs, where it now lies: off the loop, so
        // it no longer shows up as the loop's own time (loop189 X0a segment
        // D). Every sixteenth, because a full bench leg commits thousands of
        // blocks and one line each is not a better signal than one in
        // sixteen.
        self.commits_answered = self.commits_answered.wrapping_add(1);
        if self.commits_answered.is_multiple_of(16) {
            info!(
                target: "n42.h2.el",
                block = ?block_hash,
                elapsed_ms = (queued + in_flight).as_millis() as u64,
                in_flight_ms = in_flight.as_millis() as u64,
                queued_ms = queued.as_millis() as u64,
                safe = ?self.settlement.safe().map(|tag| tag.number),
                finalized = ?self.settlement.finalized().map(|tag| tag.number),
                "commit forkchoice answered"
            );
        }
        let landed = matches!(&answer, Ok(updated) if !matches!(updated.payload_status.status, PayloadStatusEnum::Invalid { .. } | PayloadStatusEnum::Syncing));
        let valid = matches!(&answer, Ok(updated) if matches!(updated.payload_status.status, PayloadStatusEnum::Valid));
        let actions = if landed {
            self.commit_landed = self.commit_landed.max(order);
            self.apply_commit(block_hash, skipped, answer)
        } else {
            let actions = self.apply_commit(block_hash, Vec::new(), answer);
            // The forkchoice did not land, so the ancestors it would have
            // finalised did not either: the newest of them goes on its own,
            // carrying the rest.
            if let Some((newest, rest)) = skipped.split_last() {
                self.queue_commit(*newest, rest.to_vec());
            }
            actions
        };
        // A held build ahead on this block starts now that its commit has
        // landed -- unless a later commit is waiting to go, which makes it
        // stale and would race it on the wire.
        if valid && self.commit_pending.is_none() {
            self.start_deferred_ahead(block_hash).await;
        }
        self.send_next_commit();
        actions
    }

    /// The outcome of one commit forkchoice, on either path. `skipped` are
    /// the ancestors a Valid answer finalises along with `block_hash`.
    fn apply_commit(
        &mut self,
        block_hash: B256,
        skipped: Vec<B256>,
        answer: Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError>,
    ) -> Vec<DriverAction> {
        match answer {
            Ok(updated) => match updated.payload_status.status {
                PayloadStatusEnum::Invalid { validation_error } => {
                    // A forkchoice the engine refused is not an execution
                    // verdict on the block (`Rejected` withdraws a block's
                    // import evidence), but it is a quorum-certified block
                    // the execution layer will not follow: consensus and the
                    // execution layer have diverged. Said at error level and
                    // counted, and the first one kept; what the node does
                    // about it (stop voting, `N42_HALT_ON_COMMIT_INVALID`) is
                    // the service's decision, not the driver's.
                    self.commits_refused = self.commits_refused.saturating_add(1);
                    let refusal = CommitRefusal {
                        block_hash,
                        number: self.payloads.get(&block_hash).map(|p| p.payload.block_number()),
                        validation_error: validation_error.to_string(),
                    };
                    self.first_commit_refusal.get_or_insert_with(|| refusal.clone());
                    self.last_commit_refusal = Some(refusal);
                    error!(
                        target: "n42.h2.el",
                        block = ?block_hash,
                        %validation_error,
                        refused = self.commits_refused,
                        "forkchoice to a committed block refused: the execution layer diverges from consensus"
                    );
                    Vec::new()
                }
                PayloadStatusEnum::Syncing => {
                    // The engine does not have the block: the Decide came
                    // before the body (a follower hears consensus before the
                    // body channel delivers). Taking this as done left the
                    // block imported but never canonical, so the next block's
                    // direct import could not find its parent, fell to the
                    // ordinary path, and the node dropped 3 s behind for the
                    // rest of the leg (loop149 A1, node4). The commit waits
                    // for the import that follows.
                    info!(target: "n42.h2.el", block = ?block_hash, "forkchoice to a committed block the engine does not have yet; the commit waits for its import");
                    self.pending_commits.insert(block_hash);
                    Vec::new()
                }
                status => {
                    if matches!(status, PayloadStatusEnum::Valid) {
                        self.finalized = block_hash;
                    }
                    // A commit that landed finalises its ancestors -- the
                    // commits heard before it -- so a failed one waiting to
                    // be sent again is moot only if it is one of those; a
                    // failed descendant still waits.
                    let order = self.commit_order_of(block_hash);
                    self.commit_landed = self.commit_landed.max(order);
                    if self.commit_retry.as_ref().is_some_and(|retry| {
                        retry.order <= order || retry.block_hash == block_hash || skipped.contains(&retry.block_hash)
                    }) {
                        self.commit_retry = None;
                    }
                    let mut actions = Vec::with_capacity(skipped.len() + 1);
                    // The ancestors this forkchoice finalised on its way: no
                    // head of their own (the descendant is the head), but the
                    // same payload removal and the same `Finalized` the
                    // awaited path produced for each.
                    for ancestor in skipped {
                        self.forget_committed(ancestor);
                        actions.push(DriverAction::Finalized { block_hash: ancestor });
                    }
                    self.head = block_hash;
                    // Read before `forget_committed` drops the payload.
                    let number = (matches!(status, PayloadStatusEnum::Valid) && self.commit_observer.is_some())
                        .then(|| self.number_of(&block_hash).or_else(|| self.settlement.number_of(&block_hash)))
                        .flatten();
                    self.forget_committed(block_hash);
                    actions.push(DriverAction::Finalized { block_hash });
                    // The commit is applied: the observer only hears of it
                    // (best effort, never awaited).
                    if let (Some(Observer(observer)), Some(number)) = (&self.commit_observer, number) {
                        observer(number, block_hash);
                    } else if self.commit_observer.is_some() && matches!(status, PayloadStatusEnum::Valid) {
                        debug!(target: "n42.h2.el", block = ?block_hash, "a landed commit of unknown number; the committed marker is not told");
                    }
                    actions
                }
            },
            Err(error) => {
                // Not a verdict: the call failed. The commit stays pending
                // and is sent again after a backoff (`retry_failed_commit`).
                let order = self.commit_order_of(block_hash);
                // One retry is kept, the newest commit's: it finalises every
                // older one when it lands.
                if self.commit_retry.as_ref().is_some_and(|retry| retry.order > order) {
                    return Vec::new();
                }
                let attempts = match &self.commit_retry {
                    Some(retry) if retry.block_hash == block_hash => retry.attempts.saturating_add(1),
                    _ => 1,
                };
                let delay = commit_retry_delay(attempts);
                if attempts >= COMMIT_RETRY_LOUD_AFTER {
                    error!(target: "n42.h2.el", block = ?block_hash, %error, attempts, retry_in_ms = delay.as_millis() as u64, "forkchoice to a committed block keeps failing");
                } else {
                    warn!(target: "n42.h2.el", block = ?block_hash, %error, attempts, retry_in_ms = delay.as_millis() as u64, "forkchoice to a committed block failed; it is sent again");
                }
                self.commit_retry = Some(CommitRetry {
                    block_hash,
                    order,
                    attempts,
                    due: std::time::Instant::now() + delay,
                    sent: false,
                });
                Vec::new()
            }
        }
    }

    /// Sends again the commit whose forkchoice failed, once its backoff has
    /// passed. Cheap when there is none or it is not due; the loop calls it
    /// on every drain. The forkchoice always goes on a task (the commit
    /// queue), on the awaited path too, so a failing execution layer never
    /// holds the consensus loop; its outcome comes back through
    /// `finish_commit`. Returns the actions to apply now (none so far: the
    /// answer arrives as a commit report).
    pub async fn retry_failed_commit(&mut self) -> Vec<DriverAction> {
        if self.halted {
            return Vec::new();
        }
        let Some(retry) = &self.commit_retry else {
            return Vec::new();
        };
        if retry.sent || std::time::Instant::now() < retry.due {
            return Vec::new();
        }
        let (block_hash, order, attempts) = (retry.block_hash, retry.order, retry.attempts);
        if order <= self.commit_landed {
            // A later commit already landed and finalised it.
            self.commit_retry = None;
            return Vec::new();
        }
        if let Some(retry) = self.commit_retry.as_mut() {
            retry.sent = true;
        }
        debug!(target: "n42.h2.el", block = ?block_hash, attempts, "sending a failed commit forkchoice again");
        self.queue_commit(block_hash, Vec::new());
        Vec::new()
    }

    /// The failed commit waiting to be sent again, if any.
    pub fn commit_retry_pending(&self) -> Option<B256> {
        self.commit_retry.as_ref().map(|retry| retry.block_hash)
    }

    /// Commits to an own block kept unsent since start because the block's
    /// import was still in flight; each runs when the import lands.
    pub const fn commits_held_for_own_import(&self) -> u64 {
        self.commits_held_for_own_import
    }

    /// Commit forkchoices the execution layer refused (Invalid) since start.
    pub const fn commits_refused(&self) -> u64 {
        self.commits_refused
    }

    /// The first commit forkchoice the execution layer refused (Invalid):
    /// where this node's execution layer diverged from consensus.
    pub const fn first_commit_refusal(&self) -> Option<&CommitRefusal> {
        self.first_commit_refusal.as_ref()
    }

    /// The last one.
    pub const fn last_commit_refusal(&self) -> Option<&CommitRefusal> {
        self.last_commit_refusal.as_ref()
    }

    /// Drops what a committed block no longer needs: it will never be
    /// re-executed.
    fn forget_committed(&mut self, block_hash: B256) {
        self.payloads.remove(&block_hash);
        self.bodies.remove(&block_hash);
        self.payload_order.retain(|h| h != &block_hash);
    }
}

/// A commit forkchoice the execution layer answered `Invalid`: a
/// quorum-certified block it will not follow. `Syncing` is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRefusal {
    /// The committed block.
    pub block_hash: B256,
    /// Its number, when the driver still holds its payload.
    pub number: Option<u64>,
    /// The execution layer's validation error.
    pub validation_error: String,
}

/// A commit whose forkchoice failed, waiting to be sent again.
#[derive(Debug, Clone, Copy)]
struct CommitRetry {
    block_hash: B256,
    /// Its commit order (see `commit_order_of`).
    order: u64,
    attempts: u32,
    due: std::time::Instant,
    /// Handed to the commit queue; its answer is awaited.
    sent: bool,
}

/// Failures after which a commit that keeps failing is logged at error.
const COMMIT_RETRY_LOUD_AFTER: u32 = 5;

/// The wait before sending a failed commit forkchoice again: 200 ms,
/// doubling per attempt, at most 5 s.
fn commit_retry_delay(attempts: u32) -> std::time::Duration {
    let shift = attempts.saturating_sub(1).min(5);
    std::time::Duration::from_millis((200u64 << shift).min(5_000))
}

/// A commit's forkchoice that is slow or not Valid is what leaves an
/// imported block short of canonical, and the next block's direct import then
/// waits out its parent (loop158 W: no forkchoice for block 188 reached the
/// engine for 6.5 s). Said when it happens, on both paths.
fn say_slow_commit(
    block_hash: B256,
    elapsed: std::time::Duration,
    ahead_of_import: bool,
    answer: &Result<alloy_rpc_types_engine::ForkchoiceUpdated, ElError>,
) {
    let elapsed_ms = elapsed.as_millis() as u64;
    let valid = matches!(answer, Ok(updated) if matches!(updated.payload_status.status, PayloadStatusEnum::Valid));
    if elapsed_ms >= 500 || !valid {
        let outcome = match answer {
            Ok(updated) => format!("{:?}", updated.payload_status.status),
            Err(error) => format!("error: {error}"),
        };
        info!(target: "n42.h2.el", block = ?block_hash, elapsed_ms, ahead_of_import, %outcome, "commit forkchoice");
    }
}

/// Audit 2026-10 round 2 (R2-I7): an import task that ends without a verdict
/// -- a panic, a dropped runtime -- is a local failure, not a verdict on the
/// block. Reported INVALID, it withdrew the evidence for a block that may be
/// valid; it is reported as not executed, and the block is asked for again.
#[cfg(test)]
mod report_guard_tests {
    use super::*;

    #[test]
    fn an_import_task_that_ends_without_a_verdict_reports_no_verdict() {
        let (report, mut reports) = tokio::sync::mpsc::unbounded_channel();
        drop(ReportGuard { block_hash: B256::repeat_byte(7), report: Some(report) });
        let Ok(ImportReport::Done(hash, verdict)) = reports.try_recv() else { panic!("a report") };
        assert_eq!(hash, B256::repeat_byte(7));
        assert!(matches!(verdict, ImportVerdict::NoVerdict(Some(_))), "{verdict:?}");
    }
}
