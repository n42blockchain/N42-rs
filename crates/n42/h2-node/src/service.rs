// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The loop that makes a Rust node a participating member of a gov5 fleet.
//!
//! Three pieces already existed and did not touch each other: the gossip
//! transport ([`n42_h2_net::H2V4Transport`]), the HotStuff-2 engine
//! ([`n42_h2_consensus::ConsensusEngine`]), and the execution driver
//! ([`n42_h2_execution::ExecutionDriver`]). This is the seam between them —
//! inbound envelopes become consensus events, engine outputs become published
//! envelopes and execution calls, and what the execution layer says comes back
//! as more consensus events.
//!
//! **Draining is not optional.** The engine emits into a bounded channel and
//! gives up after a fixed retry budget when nobody drains it, so an output can
//! be dropped if this loop is busy. Every branch below therefore drains the
//! engine's outputs to empty before returning to the select, rather than
//! treating the channel as one more thing to poll.
//!
//! **A leader has to be asked to build, before it waits.** The engine proposes
//! only when handed a `BlockReady`, which comes from the execution layer, which
//! needs payload attributes this layer has no business inventing. So block
//! production is opt-in: supply [`H2Service::with_payload_attributes`] and this
//! node proposes when it is leader; leave it out and it votes but never
//! proposes, which is what a member joining an existing fleet should do.
//!
//! The attempt happens at the top of each step, before blocking on anything.
//! HotStuff-2 is responsive — a leader that has just formed a QC proposes for
//! the next view straight away — and a leader that has just committed has no
//! other event coming, so an attempt made after the wait waits for a timeout it
//! should never have needed.
//!
//! **Durability comes before finality.** Committing tells the execution layer a
//! block is finalized, and the Engine API does not allow that to be taken back.
//! A node that announces finality and then dies before its own consensus state
//! reaches disk restarts believing less than its execution layer does, and every
//! forkchoice it sends afterwards is rejected as a reorg past the finalized
//! block. So a commit checkpoint, when one is configured, is written *before*
//! the commit reaches the execution layer, and a checkpoint that fails stops the
//! commit rather than proceeding undurable.
//!
//! **Startup is not a timeout.** A node that comes up before its mesh does
//! would otherwise spend its first views broadcasting timeouts to nobody and
//! arrive at the fleet already several views behind. The first view's clock
//! therefore does not start until there is at least one mesh peer to talk to.
//!
//! **Timeouts drive liveness.** A view that produces nothing advances only
//! because the pacemaker fires, so the sleep is armed from the pacemaker's own
//! deadline on every iteration. Dropping that arm is what turns a node that
//! looks connected into one that silently stops voting.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use n42_h2_consensus::N42Header as Header;
use alloy_primitives::{keccak256, Bytes, B256};
use n42_h2_consensus::wire_bridge::{self, BridgeError};
use n42_h2_consensus::{ConsensusEngine, ConsensusEvent, EngineOutput};
use n42_h2_execution::{DriverAction, ExecutionDriver, ExecutionLayer};
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_net::{
    compress_block_rlp, decode_tx_batch, decompress_block_gossip,
    encode_block_rlp, encode_tx_batch, BlockChunk, H2V4Transport, HeaderProfile, PeerId, RangeRequest,
    TransportEvent, MAX_RANGE_BLOCKS,
};
use n42_h2_consensus::withdrawals_to_rewards;
use n42_h2_primitives::consensus::{H2V4ChainIdentity, QcDomain, QuorumCertificate};
use n42_h2_wire::{H2Message, H2V4Envelope};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::safety_halt::{LINE_HALTED, LINE_NOT_PERSISTED, LINE_NO_RECORD, LINE_PERSISTED_NOW, LINE_STILL_NOT_PERSISTED, LINE_SYNC_HALTED};
use crate::sync_anchor::{AnchorBuffer, Buffered, SyncAnchorMode};

/// Decides what a leader proposes for a view, given the view number and the
/// current head. `None` declines the view — see
/// [`H2Service::with_payload_attributes`].
type PayloadAttributesBuilder =
    dyn Fn(ProposalContext) -> Option<PayloadAttributes> + Send + Sync;

/// Engine errors that were this node's own fault (see
/// [`n42_h2_consensus::ConsensusError::is_local`]) since start.
static LOCAL_ENGINE_ERRORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Counter: vote-log write/fsync failures since start.
pub const METRIC_VOTE_LOG_FAILURES_TOTAL: &str = "n42_h2_vote_log_failures_total";
/// Counter: commits whose consensus checkpoint could not be written; the
/// execution layer is not told of them, while voting goes on.
pub const METRIC_CHECKPOINT_FAILURES_TOTAL: &str = "n42_h2_checkpoint_failures_total";
/// Gauge, label `reason`: 1 once a fatal local fault stopped this validator.
pub const METRIC_FATAL: &str = "n42_h2_fatal";
/// Gauge, label `reason`: 1 once this node stopped voting and proposing
/// (it keeps following).
pub const METRIC_VOTING_HALTED: &str = "n42_h2_voting_halted";

/// `N42_VOTE_LOG_FATAL_AFTER`: consecutive vote-log failures that stop the
/// validator (default 3; `0` never does).
fn vote_log_fatal_after_from_env() -> u32 {
    parse_vote_log_fatal_after(std::env::var("N42_VOTE_LOG_FATAL_AFTER").ok().as_deref())
}

fn parse_vote_log_fatal_after(value: Option<&str>) -> u32 {
    value
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(n42_h2_consensus::DEFAULT_VOTE_LOG_FATAL_AFTER)
}

/// `N42_HALT_ON_COMMIT_INVALID`: stop voting and proposing when the
/// execution layer answers `Invalid` to a commit forkchoice (default on;
/// `0` keeps voting, for benches).
fn halt_on_commit_invalid_from_env() -> bool {
    n42_env::flag("N42_HALT_ON_COMMIT_INVALID", true)
}

/// Who sent what `event` brings, where it can bring a block or a certificate.
/// Every event is named, so that a new one has to say which it is.
const fn sender_of(event: &TransportEvent) -> Option<PeerId> {
    match event {
        TransportEvent::Block { from, .. } => *from,
        TransportEvent::BodyChecked { road, .. } => road.sender(),
        TransportEvent::BlockFetched { peer, .. }
        | TransportEvent::BlockPushed { peer, .. }
        | TransportEvent::CommitQcFetched { peer, .. }
        | TransportEvent::RangeFetched { peer, .. }
        | TransportEvent::ViewReportFetched { peer, .. }
        | TransportEvent::ViewCertFetched { peer, .. } => Some(*peer),
        // Named again where a message is looked at (`message_arrived`).
        TransportEvent::Held { .. }
        | TransportEvent::Envelope { .. }
        | TransportEvent::Native { .. }
        | TransportEvent::DirectVote { .. }
        | TransportEvent::ConsensusMsgRequest { .. }
        // Neither. A phone's packet has its own look (`PacketCache`).
        | TransportEvent::Rejected { .. }
        | TransportEvent::Transactions { .. }
        | TransportEvent::BlockRequest { .. }
        | TransportEvent::BlockFetchFailed { .. }
        | TransportEvent::CommitQcRequest { .. }
        | TransportEvent::RangeRequest { .. }
        | TransportEvent::RangeV2Request { .. }
        | TransportEvent::RangeNoRoom { .. }
        | TransportEvent::BlockTxnsRequested { .. }
        | TransportEvent::BlockTxnsFetched { .. }
        | TransportEvent::BodyDropped { .. }
        | TransportEvent::BodyRefused { .. }
        | TransportEvent::MobilePacket { .. }
        | TransportEvent::MobileRegistration { .. }
        | TransportEvent::Subscribed
        | TransportEvent::PeerConnected(_)
        | TransportEvent::PeerDisconnected(_)
        | TransportEvent::Listening(_)
        | TransportEvent::StatusExchanged { .. }
        | TransportEvent::VoteHello { .. }
        | TransportEvent::ViewReportRequest { .. }
        | TransportEvent::ViewCertRequest { .. }
        | TransportEvent::ConsensusMsgSent { .. }
        | TransportEvent::DialFailed { .. } => None,
    }
}

/// Logs an engine error by whose fault it is: a refused peer message stays
/// at debug, a local fault (vote-log fsync, lost output, the key leaving the
/// set) is logged at error and counted, because it means this node may have
/// stopped voting or committing. A fatal one ([`ConsensusError::Fatal`]) is
/// kept in `fatal`; the step that saw it ends the loop.
///
/// [`ConsensusError::Fatal`]: n42_h2_consensus::ConsensusError::Fatal
fn report_engine_error(
    err: &n42_h2_consensus::ConsensusError,
    what: &'static str,
    fatal: &mut Option<(&'static str, String)>,
) {
    if let n42_h2_consensus::ConsensusError::Fatal { reason, detail } = err {
        fatal.get_or_insert((*reason, detail.clone()));
    }
    if err.is_local() {
        let total = LOCAL_ENGINE_ERRORS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        error!(target: "n42.h2.node", %err, what, local_errors = total, "local consensus engine fault");
    } else {
        debug!(target: "n42.h2.node", %err, what, "engine rejected a peer input");
    }
}

/// How many views one step may propose for before going back to the network.
///
/// Bounded rather than "until the view stops moving": a fleet that commits
/// faster than the transport is polled would otherwise starve its own gossip,
/// and a node that stops reading the network stops being a fleet member.
const MAX_PROPOSALS_PER_STEP: usize = 4;

/// The fatal reason of a restored commit QC that fails its load check:
/// corrupt local consensus state, the node refuses to run (`h2_validator`
/// exit code 4; rebuild under R5).
pub const RESTORED_COMMIT_CORRUPT: &str = "restored_commit_corrupt";

/// The fatal reason of a safety-halt location found unwritable at start
/// (`h2_validator` exit code 5).
pub const SAFETY_HALT_UNWRITABLE: &str = "safety_halt_unwritable";

/// The fatal reason of a safety-halt file that could not be read at start:
/// whether this node is halted is not known (`h2_validator` exit code 5).
pub const SAFETY_HALT_NOT_READ: &str = "safety_halt_not_read";

/// How often a halt whose evidence could not be written is retried.
const HALT_PERSIST_RETRY: Duration = Duration::from_secs(5);

/// A safety halt whose evidence is not on disk yet.
#[derive(Debug)]
struct HaltUnpersisted {
    evidence: crate::safety_halt::SafetyEvidence,
    next_try: std::time::Instant,
    failures: u64,
    /// The record is not written yet.
    record: bool,
    /// The halt file is not written yet.
    halt: bool,
}

/// How far the view deadline is pushed out on each step taken before the mesh
/// exists. Small enough that a mesh forming mid-step costs almost nothing,
/// large enough that it does not have to fire on every event.
const MESH_WAIT_STEP: Duration = Duration::from_millis(200);

/// Why the service stopped.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The transport's swarm ended, which it does not do in normal operation.
    #[error("gossip transport ended")]
    TransportEnded,
    /// The engine's output channel closed while the engine was still alive.
    #[error("consensus engine output channel closed")]
    OutputChannelClosed,
    /// The consensus engine returned a fatal error.
    #[error("consensus engine: {0}")]
    Engine(#[from] n42_h2_consensus::ConsensusError),
    /// A local fault after which this validator must not go on (see
    /// `docs/OPERATOR_FAULTS.md`): the caller exits with a non-zero code.
    #[error("fatal local fault ({reason}): {detail}")]
    Fatal {
        /// Stable label, also the `reason` of [`METRIC_FATAL`].
        reason: &'static str,
        /// What happened.
        detail: String,
    },
}

/// What the service is doing, for a caller that wants to watch without owning
/// the loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEvent {
    /// A block was committed by consensus and finalised in the execution layer.
    Committed {
        /// The view it was committed in.
        view: u64,
        /// The block.
        block_hash: B256,
        /// The certificate that committed it.
        ///
        /// Carried, not dropped: it is what turns "this node says so" into a
        /// proof anyone can check, and the only thing that lets a consumer —
        /// a mobile-verification endpoint, an archive, a bridge — republish the
        /// commit as the `Decide` a fleet member would have verified. Boxed
        /// because it is far larger than the rest of the enum.
        commit_qc: Box<QuorumCertificate>,
    },
    /// TEST ONLY: the injector ([`crate::test_equivocate`]) sent a second
    /// signed message of `kind` for `view`.
    EquivocationInjected {
        /// The view both messages are for.
        view: u64,
        /// What was signed twice.
        kind: n42_h2_consensus::EquivocationKind,
        /// The block the engine's own message named.
        first: B256,
        /// The block the twin names.
        second: B256,
    },
    /// This node published a consensus message.
    Published {
        /// The view the message referred to.
        view: u64,
    },
    /// Consensus wants a block whose body this node has never seen. The caller
    /// is responsible for fetching it and calling
    /// [`H2Service::cache_payload`]; until then the node cannot vote on it.
    PayloadMissing {
        /// The block that could not be executed.
        block_hash: B256,
    },
    /// A block body arrived over the block topic and is now cached. If
    /// consensus was waiting on it, execution is retried in the same step.
    BodyReceived {
        /// The block the body belongs to.
        block_hash: B256,
    },
    /// A peer's status showed it ahead of this node's execution layer, and
    /// this node started pulling the gap by range.
    Syncing {
        /// This node's height when it started.
        from: u64,
        /// The peer's height.
        to: u64,
    },
    /// The pull finished — the execution layer is at the height the peer
    /// reported — or stopped short.
    Synced {
        /// The height reached.
        height: u64,
        /// Whether the target was reached.
        complete: bool,
    },
    /// The view advanced.
    ViewChanged {
        /// The view now current.
        new_view: u64,
    },
    /// This node is behind the fleet by more than the buffering window and
    /// needs to sync before it can contribute again.
    SyncRequired {
        /// The view this node is on.
        local_view: u64,
        /// The view the fleet is on.
        target_view: u64,
    },
}

/// Ties the gossip transport, the consensus engine, and the execution layer
/// together.
pub struct H2Service<E> {
    transport: H2V4Transport,
    /// Profile 1 (AM36 item 6): the transport's view of this node's latest
    /// commit QC, raised every step so a stale message is not forwarded.
    commit_view_hint: Option<n42_h2_net::CommitViewHint>,
    /// Profile 1: the view this node is in, for the block topic's window.
    current_view_hint: Option<n42_h2_net::CommitViewHint>,
    engine: ConsensusEngine,
    driver: ExecutionDriver<E>,
    /// Our own blocks as the execution layer takes them, from the driver's
    /// spawned import; each one is the parent of the next build ahead.
    own_imports: Option<tokio::sync::mpsc::UnboundedReceiver<B256>>,
    /// Our own blocks whose import ended without a Valid answer: a commit
    /// the driver held for one is sent then (`ExecutionDriver::own_import_ended`).
    own_import_ends: Option<tokio::sync::mpsc::UnboundedReceiver<n42_h2_execution::OwnImportEnd>>,
    /// Profile 1: the own blocks proposed whose execution layer has not
    /// answered yet. They are in `imported` from the proposal on, which is
    /// not evidence of an execution; `true` once the engine asked for the
    /// block's execution meanwhile (another leader proposed it again).
    own_unanswered: std::collections::HashMap<B256, bool>,
    /// Verdicts of follower imports the driver ran on a task (bench only,
    /// `N42_VOTE_BEFORE_IMPORT=1`).
    foreign_imports: Option<tokio::sync::mpsc::UnboundedReceiver<n42_h2_execution::ImportReport>>,
    /// Outcomes of commit forkchoices the driver ran on a task
    /// (`N42_COMMIT_FCU_ASYNC=1`). Awaiting one inside this loop was 37 ms of
    /// the 51 ms between a view opening and the leader's proposal preamble
    /// (loop189 X0a segment D), during which no proposal, vote or body was
    /// read.
    commit_reports: Option<tokio::sync::mpsc::UnboundedReceiver<n42_h2_execution::CommitReport>>,
    outputs: mpsc::Receiver<EngineOutput>,
    identity: H2V4ChainIdentity,
    /// The size the signer bitmaps on the wire are read against. A message
    /// whose certificates were signed by a differently-sized set is rejected
    /// rather than guessed at — see [`wire_bridge`].
    validator_count: usize,
    /// Messages the engine produced that the mesh would not accept yet. gossipsub
    /// refuses to publish before a mesh forms, which is the normal state of a
    /// node that started before its fleet, so these are retried rather than lost.
    outbox: Vec<n42_h2_primitives::consensus::ConsensusMessage>,
    /// Messages refused with every peer's send queue full.
    lost_publish: crate::lost_publish::LostMessages,
    /// Builds the payload attributes for a block this node proposes. `None`
    /// means this node never proposes — see the module docs.
    ///
    /// Shared rather than owned because the build chain calls the very same
    /// closure from the execution layer's client, off this loop: a chained
    /// build that used any other rule for the attributes would be a block
    /// the proposal could not use.
    payload_attributes: Option<Arc<PayloadAttributesBuilder>>,
    /// The key this node seals its headers with, when it runs gov5's header
    /// profile. Kept so the build chain can produce the header this node will
    /// propose -- the chained block's parent hash -- before the proposal
    /// path gets there. `None` on any other profile, and then nothing chains.
    chain_seal_key: Option<n42_h2_primitives::bls::BlsSecretKey>,
    /// The committed QC this node embeds in the headers it seals (section
    /// 6.9 of `docs/MATURITY_HARDENING_2026_10.md`), shared with the payload
    /// normalizer and the chain sealer, which run off this loop.
    header_qc: Arc<std::sync::Mutex<HeaderQc>>,
    /// Whether the chain sealer has been handed to the execution layer. Once
    /// per process; it captures the attributes builder and the seal key,
    /// which are both set before the first build ahead.
    chain_sealer_installed: bool,
    /// A17 / AM27: the slot each (parent, view) proposes in, chosen the first
    /// time it is asked for and kept, so a build started ahead of the
    /// boundary and the proposal at the boundary stamp the same slot (a
    /// fresh `ceil(now)` just past the boundary would name the slot after).
    proposal_slots: ProposalSlots,
    /// How long to wait before asking the builder again; see [`PROPOSE_RETRY`].
    propose_retry: Duration,
    /// The block pacing ([`Self::with_block_pacing`]): the attribute builder
    /// declines until this long after the head was seen, which puts the
    /// pacing tick at `block_seen[head] + pacing`. `None`: not known here.
    block_pacing: Option<Duration>,
    /// Whether a leader builds its block once more shortly before its tick
    /// ([`Self::with_late_rebuild`]).
    late_rebuild: bool,
    /// The last view a second build was asked for: at most one a view.
    late_asked: Option<u64>,
    /// The view the block prepared ahead is for.
    prepared_view: Option<u64>,
    /// The view the attribute builder last declined for: a proposal for it
    /// then waited for the pacing tick, and its line says how late the loop
    /// woke after the tick.
    declined_view: Option<u64>,
    /// How long a leader waits, after the previous view was decided, for the
    /// Round 1 votes of the validators outside the quorum before proposing
    /// the next block (see [`Self::with_straggler_grace`]). `None`: not at all.
    straggler_grace: Option<Duration>,
    /// Which voters the grace waits for (`N42_STRAGGLER_RULE`; see
    /// [`crate::straggler`]). `All` is the grace as it always was.
    straggler_rule: crate::straggler::StragglerRule,
    /// The quorum rule's state (given-up voters, the measured cycle).
    quorum_rule: crate::straggler::QuorumRule,
    /// The view the straggler rule last deferred, and when that view's
    /// predecessor was decided: what the "proposal sent" line's
    /// `straggler_wait_us` is measured from.
    straggler_wait: Option<(u64, std::time::Instant)>,
    /// Proposals the straggler rule deferred at least once (cumulative).
    straggler_waits: u64,
    /// Votes straight to the leader (`N42_VOTE_TRANSPORT`; see
    /// [`crate::direct_votes`]).
    direct_votes: crate::direct_votes::DirectVotes,
    /// The profile-1 vote rules ([`n42_h2_consensus::VoteRules`]); see
    /// [`Self::with_vote_rules`].
    vote_rules: n42_h2_consensus::VoteRules,
    /// This validator's hello, signed once.
    vote_hello: Option<[u8; 96]>,
    /// The leader's build throttle (see [`crate::build_throttle`] and
    /// [`Self::with_build_throttle`]). `None`: off, the default.
    build_throttle: Option<crate::build_throttle::BuildThrottle>,
    /// The last transport drain's split: poll ms, handle ms, slowest handle
    /// ms and its event kind (see `drain_transport`).
    last_drain: (u64, u64, u64, &'static str),
    /// The view this node last built a block for, so a leader does not rebuild
    /// on every event it handles while still in the same view.
    proposed_view: Option<u64>,
    /// The view this node last broadcast its own proposal in. Unlike
    /// `proposed_view`, which a view the engine refused to propose in or a
    /// leader that cannot build also sets, only a proposal that went out.
    broadcast_proposal_view: Option<u64>,
    /// The view whose own block the engine refused under AM38 item 6 and
    /// was rebuilt once (see `propose_if_leader`).
    item6_rebuilt_view: Option<u64>,
    /// The last two views a refused proposal or build ahead was logged for
    /// at info ([`Self::note_proposal_refused`]): once per view, not once
    /// per step.
    refusal_logged_views: [Option<u64>; 2],
    /// How many refusal lines were logged at info.
    refusal_logs: u64,
    /// The last view whose proposal was named as ahead of this node's clock
    /// ([`Self::note_vote_refused`]).
    clock_warned_view: Option<u64>,
    /// Runs on the engine right after a leader's build returns, before the
    /// block is looked at: a test moves the QC there.
    #[cfg(test)]
    after_build_hook: Option<AfterBuildHook>,
    /// Whether the gossip mesh has ever had a peer. Until it does, the view
    /// clock is held off — see the module docs.
    meshed: bool,
    /// Persists consensus state before a commit is announced as final.
    checkpoint: Option<Box<CheckpointWriter>>,
    /// The last commit in the checkpoint this process wrote: view and block.
    checkpointed: Option<(u64, B256)>,
    /// When `Self::secure_collected_floor` last tried.
    floor_tried: Option<std::time::Instant>,
    /// When the mark behind what had arrived was set, while the abstention
    /// waits for what is before it.
    floor_mark: Option<std::time::Instant>,
    /// The commit that this mark lies behind.
    floor_try: Option<(u64, B256)>,
    /// The lowest commits above the collected floor that checkpoints of this
    /// process hold, lowest first.
    floor_commits: VecDeque<(u64, B256)>,
    /// The builder declined to propose for the current view — the period had
    /// not elapsed — so the next step must not wait for the view to time out
    /// before asking again. See [`PROPOSE_RETRY`].
    proposal_deferred: bool,
    /// Hands gossiped transactions to the pool, off this loop. See
    /// [`crate::tx_source::forward_transactions`].
    inbound_forward: Option<mpsc::Sender<Vec<Bytes>>>,
    /// Hashes of gossiped transactions the pool refused, reported by the
    /// forwarder; each takes one occurrence back out of
    /// `gossiped_transactions`. See [`Self::take_refused_transactions`].
    refused_inbound: Option<mpsc::Receiver<Vec<B256>>>,
    /// When each body arrived, for the import timing log.
    body_arrived: std::collections::HashMap<B256, std::time::Instant>,
    /// Bodies arriving over the plain TCP channel. See [`crate::body_channel`].
    body_rx: Option<mpsc::Receiver<crate::body_channel::BodyBuf>>,
    /// The channel's senders, one per peer, for this node's own bodies.
    body_pushers: Option<crate::body_channel::BodyPushers>,
    /// Publish every body on the block topic even when the direct push
    /// reached every connected member. `N42_BLOCK_TOPIC_ALWAYS=1`; what a
    /// fleet with gov5 members needs, since they take bodies from the topic.
    always_publish_topic: bool,
    /// A block just imported, whose successor this node may be about to lead.
    /// Set where imports are observed, which is a sync path, and acted on in
    /// the step, which is not.
    prepare_on: Option<B256>,
    /// The highest block number known committed and held here, by a live
    /// commit, the restored one, or a commit QC over blocks held at start or
    /// pulled ([`Self::learn_held_commit`]): a build ahead on a parent below
    /// it is stale ([`stale_build_parent`]).
    committed_height: Option<u64>,
    /// Whether consensus has committed a block here since the start.
    live_commit: bool,
    /// The block of the commit restored at start (the engine's persisted
    /// `last_committed_qc`) and its number as the execution layer gave it:
    /// what is known committed before the first live commit. Read for range
    /// serving ([`Self::serve_ceiling`]) and the status height.
    restored_committed: Option<(B256, u64)>,
    /// The highest commit below the placed one that the execution layer's
    /// chain held at a start where it did not hold that one's block: served up
    /// to until it does, unless headers show it on another chain. Nothing else
    /// goes by it.
    held_below_placed: Option<(B256, u64)>,
    /// The restored `last_committed_qc` and the outcome of its full
    /// commit-domain check at load ([`Self::check_restored_commit`]). One
    /// that failed is neither a committed-head source nor recorded with
    /// sync safety; the engine stops trusting it as already verified.
    /// `Some(None)`: checked, nothing was restored (genesis).
    restored_commit_check: Option<Option<(QuorumCertificate, Result<(), String>)>>,
    /// Whether to start a build before this node is leader. Off by default:
    /// it is a change to when the execution layer is asked for a payload, and
    /// the first measurement of it was a fourfold regression rather than the
    /// saving its arithmetic promised. See [`Self::with_build_ahead`].
    prepare_ahead: bool,
    /// Why this node last declined to propose, for the timeout log to quote.
    ///
    /// A view that times out has exactly two shapes and they need opposite
    /// fixes: the leader never proposed, or it proposed and the votes did not
    /// arrive. Only the leader knows which, and only at the moment it decided,
    /// so the reason is recorded there and read when the view expires. Every
    /// previous attempt to attribute this fleet's timeouts worked by
    /// subtracting medians from the cycle, which was wrong twice.
    defer_reason: Option<&'static str>,
    /// Which header shapes this node puts on, and accepts from, the block
    /// topic. See [`HeaderProfile`].
    header_profile: HeaderProfile,
    /// The mixed production standard's profile-1 header rules
    /// ([`Self::with_header_rules`]); the default checks nothing more.
    header_rules: n42_h2_consensus::HeaderRules,
    /// The last header range catch-up took (profile 1): the parent of the
    /// next pulled block, whose header is not remembered until it imports,
    /// for the parent rules (B4, B13, B14) before execution.
    last_pulled_header: Option<Header>,
    /// Whether consensus messages go out on gov5's native topic in gov5's
    /// own encoding, as a Go fleet member sends them, rather than on the
    /// chain-bound v4 topic. Inbound traffic is accepted from both either
    /// way; Decide proofs are always also published on v4 for observers.
    native_wire: bool,
    /// Blocks consensus asked to execute before their bodies arrived. A body
    /// for one of these re-runs the execution instead of waiting for the next
    /// proposal to mention the block again, which it may never do.
    awaiting_bodies: HashSet<B256>,
    /// The first body nobody asked for (gossip, a push) at each recent
    /// height: the one imported at once (see [`Self::import_unsolicited`]).
    unsolicited_heights: std::collections::BTreeMap<u64, B256>,
    /// When each entry of `awaiting_bodies` was first awaited: the set is
    /// capped at [`MAX_AWAITING_BODIES`] (oldest out) and an entry is aged
    /// out after [`BODY_BOOKKEEPING_TTL`], so hashes that never arrive do not
    /// stay forever.
    awaiting_since: std::collections::HashMap<B256, std::time::Instant>,
    /// When `awaiting_bodies` and `held_bodies` were last aged out.
    last_body_age_out: Option<std::time::Instant>,
    /// Blocks this node took as a *compact* body (`N42_COMPACT_BODY`), with
    /// the frame they arrived in.
    ///
    /// They are not in `body_store`, because what is stored there is served
    /// to peers as a gov5 body and a compact one is not that. This is what
    /// keeps the same block from being imported twice when the gossip copy
    /// follows the push; it is cleared when the block turns out to need the
    /// whole body after all -- then the copy that arrives is the one that
    /// imports it -- and the frame itself is what a fill is appended to when
    /// a peer answers with the transactions this node did not hold.
    compact_bodies: std::collections::HashMap<B256, alloy_primitives::Bytes>,
    /// The order [`Self::compact_bodies`] was filled in, so the oldest is
    /// what the bound drops.
    compact_order: std::collections::VecDeque<B256>,
    /// The layout claims handed to the execution layer for a block taken as
    /// a compact body: (sender's claim source, digest of the claimed frame
    /// layout), the frame of record's first, [`CLAIMS_PER_BLOCK`] at most
    /// (audit 2026-10 round 2, R2-X4). Only made once a second, different
    /// frame description of the block arrives; bounded with
    /// [`Self::compact_bodies`], whose entries it shadows.
    compact_claims: std::collections::HashMap<B256, Vec<(Option<n42_h2_execution::raw_engine::ClaimSource>, B256)>>,
    /// Who pushed a block's body, when the sender named itself on the
    /// channel: the member that built it, and so the one member certain to
    /// hold every transaction of it. Asked first for a fill.
    body_from: std::collections::HashMap<B256, PeerId>,
    /// Peers not yet asked for a block's fill, newest request last. A fill
    /// is asked of one peer at a time -- loop196 asked one arbitrary peer
    /// and then every peer for the whole body, 229-331 times a leg.
    fill_peers: std::collections::HashMap<B256, Vec<PeerId>>,
    /// When this node asked for a block's missing transactions, for the
    /// `waited_ms` on the line that reports the answer (defect 17b).
    fill_asked: std::collections::HashMap<B256, std::time::Instant>,
    /// A block's fill rounds so far (defect 18): how many times this node
    /// asked, what it asked for first and last, and every position a peer
    /// has supplied. What bounds the rounds before the whole-body fetch and
    /// what the `fill converged` line reports once the block assembles.
    fill_rounds: std::collections::HashMap<B256, FillRounds>,
    /// Requests for named transactions this node holds only as an imported
    /// block: served from the execution layer on the next drain, the way a
    /// whole body is.
    pending_txns_requests: Vec<(PeerId, n42_h2_net::BlockTxnsRequest, n42_h2_net::BlockTxnsChannel)>,
    /// What this loop did between a commit and the next proposal. See
    /// [`LoopSpend`].
    loop_spend: LoopSpend,
    /// Fills prepared on a worker thread, waiting to be handed to the peer
    /// that asked. Only the swarm can answer, and only this loop drives the
    /// swarm, so the *work* goes off the loop and the answer comes back.
    served_txns: (ServedTxnsTx, ServedTxnsRx),
    /// Profile 1: the consensus messages between the network and the engine.
    checks: checks::Checks,
    /// Bodies a proposal named that this node has not seen, with when it
    /// first missed them: the request to peers goes out only after
    /// `body_grace`, because the leader's direct push is normally 30-40 ms
    /// behind its proposal and a request sent at once made every follower
    /// fetch and decode five or six 19 MB copies a view (round 39: 100-180
    /// ms of every step's transport phase, and the `PrepareQC` behind it).
    body_wait: std::collections::HashMap<B256, std::time::Instant>,
    body_grace: Duration,
    /// How often a body was hashed against its header.
    #[cfg(test)]
    bodies_hashed: std::cell::Cell<usize>,
    /// When each block's body was last asked of every peer, so a body that
    /// arrives and still does not let the block execute cannot start the
    /// request over immediately. Bounded; insertion order in
    /// `body_requested_order`.
    /// Whether a leader also hands its body straight to each member. Off by
    /// default: it is additive on the wire, but it is this node's own protocol
    /// and a fleet should be able to run without it.
    direct_push: bool,
    /// Whether a leader starts its next build the moment it seals a block,
    /// on that build's own post-state (`N42_BUILD_ON_SEAL`), instead of after
    /// its execution layer has imported the block and answered a forkchoice
    /// on it. Off by default until a round has read it.
    build_on_seal: bool,
    /// The view whose first build of a tenure was last asked for on the
    /// parent's published output (`N42_TENURE_FIRST_ON_OUTPUT`): asked once
    /// a view, so the retries of a leader whose build fell back do not send
    /// the request again every step.
    first_on_output_view: Option<u64>,
    /// When this leader's previous proposal went out: what the "proposal
    /// sent" line measures the next build's start from
    /// (`build_start_after_prev_send_us`).
    last_proposal_sent_at: Option<std::time::Instant>,
    /// Proposals sent since start by what started their build: seal, send,
    /// commit, other (`build_start_trigger`). A "send" start is a build the
    /// one-ahead rule held until the previous proposal went out
    /// (`docs/SHARED_EXECUTION_SCOPE.md` 18.4); the "proposal sent" line
    /// carries the running counts so a leg reads its share from the last
    /// line instead of a join.
    build_start_counts: [u64; 4],
    body_requested_at: std::collections::HashMap<B256, std::time::Instant>,
    body_requested_order: std::collections::VecDeque<B256>,
    /// Height of the last block the execution layer is known to have
    /// imported, once read; what "far ahead" is measured from.
    imported_height: Option<u64>,
    /// The lowest height of range-pulled blocks no certificate has proven
    /// since the last proof -- a verified header QC naming a block at or
    /// above it (which proves the chain up to that block, not the block
    /// carrying the QC: audit 2026-10 A-7), or a commit at or above it. Until
    /// then catch-up measures "behind" from the block below it, not from the
    /// execution layer's head: a range server feeding a node that is behind
    /// a chain it made up would otherwise leave every honest peer "not ahead"
    /// (audit 2026-10 B-1; gov5 measures from its committed height).
    unproven_from: Option<u64>,
    /// Whether the restart check of [`Self::unproven_from`] ran: an execution
    /// layer ahead of the restored commit is unproven past it.
    unproven_checked: bool,
    /// AM42 item 1: the view is to be announced once the node is meshed and
    /// out of catch-up -- set on start with a stored view and when a pull
    /// that reached its peers' heads ends.
    announce_due: bool,
    /// The pending announce is the one of a start with a stored view (AM46:
    /// its arm is the restart arm, anchored on the slot), not the return
    /// from a pull.
    announce_after_restart: bool,
    /// When the layer's height was last read for a held block; one forced
    /// read every [`HELD_TOO_LONG`] at most.
    last_forced_layer_read: Option<std::time::Instant>,
    /// Keys that stopped voting, as this node sees them when it leads.
    silent_keys: SilentKeys,
    /// The view whose votes `silent_keys` last looked at.
    silent_checked_view: Option<u64>,
    /// Peers' timeouts, as `(view, sender)`, that reached this node on a
    /// gossip topic: the engine's relay of one to the next leader is not
    /// published again, since gossip already carries it there (gov5 relays
    /// none and leaves timeouts to gossip; re-publishing made gossipsub refuse
    /// a duplicate, with a WARN, at every node for every timeout).
    gossiped_timeouts: GossipedTimeouts,
    /// Set while a message that came over the direct vote protocol is
    /// handled, so it is not taken for a gossiped one.
    arriving_direct: bool,
    /// Bodies held back because they run far ahead of the execution layer:
    /// on a block more than 32 past its tip reth starts a backfill it has
    /// no peers for and answers every forkchoice with SYNCING from then on.
    /// Re-examined as the pull moves the tip. Bounded.
    held_bodies: Vec<B256>,
    /// The last [`RECENT_COMMIT_QCS`] live commits, applied as anchors to
    /// each pull as it starts.
    recent_commit_qcs: std::collections::VecDeque<QuorumCertificate>,
    /// `N42_CHECK_AHEAD_UNHELD` ([`check_ahead_unheld`]).
    check_ahead_unheld: bool,
    /// The highest height each peer is known to be at, from its status and
    /// from the blocks it gossips or serves; what a catch-up consults.
    peer_heights: std::collections::HashMap<PeerId, u64>,
    /// No new catch-up before this; set when one ends.
    catch_up_retry_after: Option<std::time::Instant>,
    /// The height the last pull could not execute here, and how often the
    /// pause after it has doubled.
    unexecuted: Option<(u64, u32)>,
    /// The peer whose catch-up failed last; another is preferred.
    failed_peer: Option<PeerId>,
    /// Peers that served a pulled block whose certificate or parent link did
    /// not verify, with that block's height: never asked again for the gap,
    /// not even when no other peer is known. An entry goes once this node's
    /// execution layer is known past that height (someone else closed the
    /// gap), so a peer is not shut out of every later catch-up.
    refused_range_peers: std::collections::HashMap<PeerId, u64>,
    /// Provable pull faults per peer (a forged certificate, a broken parent
    /// link, a block profile 1 refuses, an unreadable or misordered one), for
    /// the life of the node. Each one also drops the peer's connection
    /// ([`Self::pull_fault`]), so a forger has to dial back in to be asked
    /// again, and is not asked for the gap it failed.
    sync_faults: std::collections::HashMap<PeerId, u32>,
    /// Blocks the execution layer has imported through this service — voted
    /// on, pulled or built. A commit for any other block is not handed to
    /// the execution layer: a forkchoice to a head reth does not have starts
    /// the same peerless backfill as a far-ahead payload. Bounded; insertion
    /// order in `imported_order`.
    imported: HashSet<B256>,
    imported_order: std::collections::VecDeque<B256>,
    /// Bodies that arrived for awaited blocks, to execute on the next drain.
    /// Kept separate because the transport handler cannot await.
    ready_bodies: Vec<B256>,
    /// Set where an `ExecuteBlock` is answered from an earlier import.
    answered_imported: bool,
    /// Blocks no message has named yet (`service_unnamed.rs`, Profile 1).
    unnamed: crate::unnamed_gate::UnnamedGate,
    /// The standing proposal's last re-driven import, for its pause.
    standing_redrive: Option<StandingRedrive>,
    /// Every body that arrived since the last drain, for reporting.
    received_bodies: Vec<B256>,
    /// When each held block was first held, for the lines `say_held` writes.
    held_since: std::collections::HashMap<B256, std::time::Instant>,
    /// Blocks the WARN has already been written for, so it is written once.
    held_warned: HashSet<B256>,
    /// When the last held-block line was written, to rate-limit them.
    last_held_log: Option<std::time::Instant>,
    /// The same for the WARN, which is louder and rarer.
    last_held_warn: Option<std::time::Instant>,
    /// Block bodies the mesh would not accept yet; retried like `outbox`.
    body_outbox: Vec<Vec<u8>>,
    /// Peers whose status arrived since the last drain, with the height
    /// they reported, to compare against the execution layer there.
    pending_status: Vec<(PeerId, u64)>,
    /// A catch-up in progress, if any.
    catch_up: Option<CatchUp>,
    /// The timing of the last catch-up that ended (for tests and reports).
    last_catch_up_times: Option<crate::sync_pipeline::CatchUpTimes>,
    /// Range replies to import on the next drain.
    pending_imports: Vec<(PeerId, RangeRequest, Vec<BlockChunk>)>,
    /// Block requests the store could not answer, for the execution layer
    /// on the next drain.
    pending_block_requests: Vec<(PeerId, B256, n42_h2_net::BlockRequestChannel)>,
    /// Range requests being served off the loop; see [`ServeSlots`].
    serve_slots: SharedServeSlots,
    /// Requests that read many headers: a commit QC above a block, a range of
    /// headers. One a peer.
    header_slots: SharedServeSlots,
    /// The bytes range replies may hold at once, in KiB, for every peer
    /// together ([`MAX_SERVE_BYTES`]).
    serve_bytes: Arc<tokio::sync::Semaphore>,
    /// The places kept for listed members, and who waits for one.
    range_room: range_room::RangeRoom,
    /// Fills and block-by-hash requests being served off the loop: their
    /// own share, so range pulls never refuse a vote-path fill.
    fill_slots: SharedServeSlots,
    /// The bytes fill and block-by-hash replies may hold at once
    /// ([`MAX_FILL_SERVE_BYTES`]), and each peer's share of them; their own
    /// budget, as `fill_slots` are.
    fill_bytes: FillBudget,
    /// Header QCs that verified, so the vote path checks each once.
    verified_header_qcs: std::cell::RefCell<VerifiedHeaderQcs>,
    /// Header QCs that verified as sync anchors (commit domain, the set of
    /// their exact view), so the catch-up checks each once.
    sync_anchor_qcs: std::cell::RefCell<VerifiedHeaderQcs>,
    /// Eager screening's BLS checks done ahead for one range reply, in
    /// parallel ([`Self::prescreen_reply`]): the header QCs that verified as
    /// anchors, by the hash of their bytes, and the blocks whose profile-1
    /// seal verified. Taken by the per-block screening; cleared per reply.
    prescreened_qcs: std::cell::RefCell<std::collections::HashMap<B256, QuorumCertificate>>,
    prescreened_seals: std::cell::RefCell<std::collections::HashSet<B256>>,
    /// How the catch-up treats blocks no verified anchor covers
    /// (`N42_SYNC_ANCHOR`, see [`crate::sync_anchor`]).
    sync_anchor_mode: SyncAnchorMode,
    /// `N42_SYNC_PIPELINE`: pulls run as a pipeline (ranges in flight across
    /// peers, execution on [`crate::sync_pipeline::PulledImporter`]). Turned
    /// off for the rest of the run by the stall watchdog.
    sync_pipeline: bool,
    /// `N42_SYNC_LAZY_VERIFY`: an anchored pull verifies the certificates of
    /// a reply's last block (and every [`LAZY_VERIFY_TAIL`]-th unanchored
    /// one) only; see [`crate::sync_pipeline::lazy_verify_from_env`].
    sync_lazy_verify: bool,
    /// `N42_SYNC_BATCH_IMPORT`: pulled blocks go to the execution layer in
    /// runs (`n42Engine_importRange`). Only ever under
    /// `N42_SYNC_ANCHOR=enforce`, where every block the importer gets is
    /// covered by a verified commit QC at or above it and parent-linked to
    /// it and to the executed head (`docs/P1_CATCHUP_PERF.md` step 6).
    sync_batch_import: bool,
    /// `N42_SYNC_STALL_SECS`: how long the executed head may stand still
    /// while pulled blocks wait for execution before the pipeline is given up.
    sync_stall: Duration,
    /// The importer of pulled blocks, spawned with the first pipelined pull.
    pulled_importer: Option<crate::sync_pipeline::PulledImporter>,
    /// Where the importer reports.
    pulled_reports: Option<tokio::sync::mpsc::UnboundedReceiver<crate::sync_pipeline::ImportBatch>>,
    /// Pulled blocks sent to the importer and not yet reported, in order.
    in_import: std::collections::VecDeque<InImport>,
    /// The importer generation: bumped when a pull's imports are abandoned,
    /// so their late reports are ignored.
    import_generation: u64,
    /// When the executed head last moved while a pipelined pull ran.
    pull_progress_at: Option<std::time::Instant>,
    /// Live/Range mode (sync standard §3.4.7): `Some` while in Range mode,
    /// counting consecutive commits seen with the gap at most 2.
    range_mode: Option<u8>,
    /// Under `observe`: pulled blocks executed that `enforce` would have held
    /// unexecuted, and pulls it would have ended.
    sync_anchor_would_refuse: u64,
    /// What this node and its peers' verified anchors certified, by height
    /// and view, and the conflict or equivocation that halted the sync
    /// importer ([`crate::sync_safety`]).
    sync_safety: crate::sync_safety::SyncSafety,
    /// The safety halt ([`crate::safety_halt`]): set on proof of a
    /// conflicting commit, or read back from the evidence file at start.
    /// While set, this node neither votes, proposes, imports nor commits.
    safety_halt: Option<crate::safety_halt::SafetyHalt>,
    /// Where the halt's evidence is kept (`<datadir>/safety-halt.json`);
    /// without one the halt lasts as long as the process.
    safety_halt_file: Option<std::path::PathBuf>,
    /// How the halt's evidence is written ([`crate::safety_halt::persist`];
    /// a test swaps in one that fails).
    safety_halt_persist: fn(&std::path::Path, &crate::safety_halt::SafetyEvidence) -> std::io::Result<()>,
    /// How its record is written ([`crate::safety_halt::persist_record`]; a test
    /// swaps in one that fails).
    fork_record_persist: fn(&std::path::Path, &crate::safety_halt::ForkRecord) -> std::io::Result<()>,
    /// A halt whose evidence could not be persisted yet: the node stays
    /// halted in memory and retries the write ([`Self::retry_halt_persist`]).
    halt_unpersisted: Option<HaltUnpersisted>,
    /// How often an unpersisted halt's write is retried.
    halt_persist_retry: Duration,
    /// When the halt's `error!` line was last written.
    safety_halt_logged: Option<std::time::Instant>,
    /// When the line of a halt on messages of the own key was last written.
    own_key_halt_logged: Option<std::time::Instant>,
    /// The halt on a committed block that the execution layer refused, and how
    /// it is written.
    execution_halt: Option<execution_halt::Halted>,
    execution_halt_persist: execution_halt::Persist,
    /// The halt that came with a handover file, until it is over.
    taken_halt: taken_halt::TakenHalt,
    /// AM35: the block journal a profile-1 commit vote waits on
    /// ([`crate::block_journal`]); `None` for a node without a datadir.
    block_journal: Option<crate::block_journal::BlockJournal>,
    /// AM35: blocks the engine wants durable that could not be journalled
    /// yet (a body or an ancestor not here); tried again on every drain, and
    /// on a timer when nothing else wakes the loop ([`Self::durability_wake`]).
    /// With the height, kept here once known: the block may be forgotten
    /// elsewhere before its height is committed.
    durability_pending: Vec<(B256, Option<u64>)>,
    /// The timer's next wake and its pause, while it is armed.
    durability_retry: Option<(std::time::Instant, Duration)>,
    /// Whether the "no journal" warning was written.
    durability_warned: bool,
    /// The work on a held-back entry certificate's block
    /// (`Self::recheck_withheld_entry`).
    withheld_entry: entry_lock::WithheldEntry,
    /// The work on a handed lock's block (`Self::feed_handed_lock`).
    handed: handover::Handed,
    /// Commits decided before this node held their block's header: checked
    /// against the committed chain once the header arrives (bounded).
    unchecked_commits: std::collections::HashMap<B256, QuorumCertificate>,
    /// The committed-head marker (`<datadir>/committed-head.bin`), written
    /// at every commit before the checkpoint (Profile 1).
    committed_head_file: Option<std::path::PathBuf>,
    /// Whether the committed head was seeded at start (first step).
    committed_head_started: bool,
    /// The last link the committed-head rule lacked that the execution
    /// layer did not serve, and when it was asked (asked again after a
    /// second).
    committed_head_link_miss: Option<(B256, std::time::Instant)>,
    /// The links missed so far that are still wanted, each with the number of
    /// its last miss: the lowest is asked for next.
    committed_head_missed: std::collections::HashMap<B256, u64>,
    committed_head_misses: u64,
    /// What `keep_first_commit` last wrote.
    first_commit_kept: Option<n42_h2_consensus::first_commit_file::FirstCommitRecord>,
    /// A start could not read `first-commit.bin`: moved aside before another
    /// is written.
    first_commit_damaged: bool,
    /// The commit last reported by `say_unmet_commit`.
    committed_head_unmet: Option<(B256, u64)>,
    /// A start without a marker could not write one yet.
    committed_head_marker_owed: bool,
    /// The execution layer's chain holds the anchor and the checkpoint's commit
    /// of the start apart: no marker until the headers decide.
    start_commits_apart: bool,
    /// Whether the next turn is that of a commit set aside.
    committed_head_aside_next: bool,
    /// The commit [`Self::halt_on_found_conflict`] judged last.
    judged_commit: Option<(u64, B256)>,
    /// When the execution layer was last asked about commits that links do
    /// not join, and when the peers were last asked for their highest commit
    /// (a member that started without one).
    committed_head_looked: Option<std::time::Instant>,
    /// The block to sign for and the commits that held it back when the
    /// execution layer was last asked ([`Self::look_below_held`]).
    committed_head_held: Option<n42_h2_consensus::HeldBack>,
    /// The question to the execution layer that is open, and when the last one
    /// went without an answer.
    layer_asked: Option<committed_head::LayerAsked>,
    layer_unanswered: Option<std::time::Instant>,
    /// When a round of headers read one by one took too long: none is read for
    /// the rule until a second later.
    headers_read: Option<std::time::Instant>,
    /// How many questions in a row were cut off, and the block the last one
    /// had found on the layer's chain.
    layer_cut: Option<(u32, Option<(B256, u64)>)>,
    /// Whether a read of the layer's chain is waited for as long as it takes:
    /// until the start is done.
    layer_patient: bool,
    layer_pace: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    committed_head_asked: Option<std::time::Instant>,
    /// The walk from the lock's block down that the start still owes.
    committed_head_lock: Option<committed_head::HeadWalk>,
    /// The same from the block of a certificate withheld at the start.
    committed_head_withheld: Option<committed_head::HeadWalk>,
    /// The look at the execution layer's chain the start still owes.
    committed_head_layer: Option<committed_head::LayerLook>,
    /// The start's committed head was logged as settled.
    committed_head_said: bool,
    /// The committed head the wait being timed began on.
    committed_head_wait_on: n42_h2_consensus::CommittedHead,
    /// The block the committed-head marker last named (written this run) and the
    /// view of its certificate there.
    committed_head_marker_written: Option<(B256, u64)>,
    /// Verified commits not carried out yet: their blocks are not shown to
    /// stand on the placed commit ([`Self::hold_commit`]).
    held_commits: Vec<QuorumCertificate>,
    /// When `Self::placed_held_commit` last looked, and at which of the
    /// engine's counts of changes.
    held_looked: Option<(u64, std::time::Instant)>,
    /// How many commits were given up of too many that wait, and when that
    /// was last said.
    held_lost: (u64, Option<std::time::Instant>),
    /// The lowest and the highest height the last pull gave to the execution
    /// layer.
    pull_released: Option<(u64, u64)>,
    /// When `Self::return_head_to_placed` last looked.
    head_looked: Option<std::time::Instant>,
    /// The checkpoint names a later commit than the marker: the run before
    /// had not carried it out.
    restored_waiting: bool,
    /// Since when every endorsement has waited on the committed-head rule
    /// (C unavailable or a commit pending), and when that was last reported.
    committed_head_wait: Option<(std::time::Instant, Option<std::time::Instant>)>,
    /// The CP1 anchor this node was seeded from at start: verified and bound
    /// to the snapshot; its QC and headers, a committed-head source.
    start_anchor: Option<(QuorumCertificate, Vec<(B256, Header)>)>,
    /// The locks on disk at the start, not verified yet
    /// ([`Self::with_recorded_locks`]).
    recorded_locks: Vec<QuorumCertificate>,
    /// What the consensus directory held at start.
    start_record: committed_head::StartRecord,
    /// The restored lock's block while it is not held here (see
    /// `service_lock_fetch.rs`).
    restored_lock_block: Option<lock_fetch::LockBlockWish>,
    /// The highest pulled block the anchored import released for execution:
    /// with the committed head, where the next pull starts.
    sync_head: Option<(u64, B256)>,
    /// Each peer's range-serving byte bucket (sync standard §6.3).
    range_buckets: std::collections::HashMap<PeerId, SharedBucket>,
    /// The buckets' refill rate and burst, in bytes ([`RANGE_RATE_BYTES`],
    /// [`RANGE_BURST_BYTES`]).
    range_rate: (f64, f64),
    /// Range requests refused because the peer's bucket was empty.
    range_rate_limited: u64,
    /// Pulled tails a `commit_qc/1` answer anchored (sync v1.1).
    sync_v11_anchors: u64,
    /// Every body this node built or received, as gov5 block RLP, to answer
    /// `block_by_hash` — gov5's fetch-on-miss, and this node's own. Bounded;
    /// insertion order in `body_store_order`.
    body_store: std::collections::HashMap<B256, crate::body_channel::BodyBuf>,
    body_store_order: Vec<B256>,
    /// Blocks this node built and took from its execution layer without
    /// their transactions (`N42_TAKE_COMPACT`): the sealed header and the
    /// access list, which with the body fetched on demand
    /// ([`ExecutionLayer::own_block_body`]) make the gov5 body a peer asking
    /// by hash is served. Such a block is not in `body_store` until a peer
    /// asks. Bounded like the store; insertion order in `elided_order`.
    elided_own: std::collections::HashMap<B256, (Header, Option<alloy_primitives::Bytes>)>,
    elided_order: std::collections::VecDeque<B256>,
    /// Timestamps of blocks this node has seen the body of, for
    /// [`ProposalContext::head_timestamp`]. Bounded; insertion order in
    /// `timestamp_order`.
    block_timestamps: std::collections::HashMap<B256, u64>,
    /// Transactions heard on the fleet's transaction topic, waiting to be
    /// handed to the execution layer's pool.
    inbound_transactions: crate::tx_shares::TxShares,
    /// Transactions this node's own pool admitted, from the source installed
    /// with [`Self::with_transaction_source`], waiting to go out.
    outbound_transactions: Option<mpsc::Receiver<Vec<Bytes>>>,
    /// Hashes of transactions heard from the fleet, so the pool's echo of
    /// them is not gossiped back. Bounded.
    ///
    /// Searched by scanning, and measured: an index beside it was built and
    /// tried, on the argument that `contains` over 4,096 hashes once per
    /// published transaction is ~90 million comparisons a second on the
    /// consensus loop. Three rounds each say it is not -- a median round of
    /// 1,372,147 transactions against 1,411,294, ranges overlapping heavily --
    /// so the argument was arithmetic on a publish rate that was never
    /// measured. The scan stays, and the index is not carried for a benefit
    /// that does not exist.
    gossiped_transactions: crate::tx_shares::Heard,
    /// The headers of the same blocks.
    block_headers: std::collections::HashMap<B256, Header>,
    /// gov5's mobile-verification topics: what arrives goes to the relay
    /// task (never awaited on this loop), what it hands back is published.
    mobile_inbound: Option<mpsc::Sender<(n42_h2_net::MobileTopic, Vec<u8>)>>,
    mobile_outbound: Option<mpsc::Receiver<(n42_h2_net::MobileTopic, Vec<u8>)>>,
    /// Block numbers, same bookkeeping, for the height this node advertises
    /// in the status handshake once a block commits.
    block_numbers: std::collections::HashMap<B256, u64>,
    /// When each block was first seen here, for [`ProposalContext::head_seen`].
    block_seen: std::collections::HashMap<B256, std::time::Instant>,
    timestamp_order: Vec<B256>,
    /// A fatal engine fault seen this step, `(reason, detail)`.
    fatal: Option<(&'static str, String)>,
    /// `--consensus.void-views`; `None` without it.
    void: Option<void_views::VoidRoads>,
    /// Whether a commit forkchoice answered `Invalid` stops this node's
    /// voting (`N42_HALT_ON_COMMIT_INVALID`).
    halt_on_commit_invalid: bool,
    /// Blocks this node proposed that its execution layer called INVALID, in
    /// this process, and what became of that (a restart executes a committed one again).
    refused_own: std::collections::VecDeque<RefusedOwnBlock>,
    /// Vote-log failures already added to [`METRIC_VOTE_LOG_FAILURES_TOTAL`].
    vote_log_failures_exported: u64,
    /// Timeout certificates already added to `n42_tc_formed_total` (J2).
    tcs_formed_exported: u64,
    /// Observed equivocations (E15): the signed pairs, in the datadir when
    /// one is given ([`Self::with_equivocation_log`]).
    equivocations: crate::equivocations::EquivocationLog,
    /// TEST ONLY: the deliberate equivocation this node commits
    /// ([`crate::test_equivocate`]); `None` on every real node, absent from
    /// a build without the `test-hooks` feature.
    #[cfg(feature = "test-hooks")]
    test_equivocation: Option<crate::test_equivocate::TestEquivocation>,
    /// Blocks already counted in `n42_blocks_refused_total`, so one block
    /// refused on several paths counts once (cleared when large).
    refused_blocks: std::collections::HashSet<B256>,
    /// The wrong bodies this node was sent.
    wrong_bodies: bodies::WrongBodies,
    /// Transactions roots of pulled bodies, computed off the loop.
    pulled_roots: bodies::PulledRoots,
    /// Peers that answered a range with a wrong body: asked last until then.
    asked_last: std::collections::HashMap<PeerId, std::time::Instant>,
    /// Commits whose consensus checkpoint could not be written, so were not
    /// finalised (also [`METRIC_CHECKPOINT_FAILURES_TOTAL`]).
    checkpoint_failures: u64,
    /// Whether the engine's voting halt has been reported (gauge, and the
    /// fatal fault for a vote-log halt).
    halt_reported: bool,
    /// v1.4 V14-1: serving signed view reports, and collecting W0 on a
    /// Profile-1 start without journal or floor.
    view_reports: crate::view_reports::ViewReports,
    /// `/rpc/view_cert/1` (the TC-gap rule): serving and asking.
    view_certs: crate::view_certs::ViewCerts,
    /// AM42 transport (`/rpc/consensus_msg/1`): rate limit, the seen-cache
    /// shared with gossip, and which peers speak it.
    consensus_msgs: crate::consensus_msgs::ConsensusMsgs,
    /// Whether this node speaks the AM42 transport: on a profile-1 chain
    /// only, as gov5 gates it (the transport's
    /// [`n42_h2_net::H2V4Transport::speaks_consensus_msg`], which is on
    /// exactly when it validates under profile 1). Off, the node sends
    /// nothing on it, serves nothing of it, and a gossip Timeout is handed
    /// to the engine as before AM42.
    consensus_msg_on: bool,
    /// The view of this node's last own Timeout published to every peer:
    /// another one for the same view is an AM42 item-2 re-send.
    last_own_timeout_view: Option<u64>,
    /// The view of an AM42 item-1 entry announce whose Timeout has not gone
    /// out yet.
    announce_timeout_view: Option<u64>,
}

/// How long a leader whose builder declined waits before asking it again.
///
/// A declined proposal is a pacing decision — the chain's period has not
/// elapsed since the parent — and nothing else is due to happen in a view
/// where the leader has not proposed. Without this the next ask comes at the
/// view timeout, and every other view is lost to it. gov5 paces its own
/// re-asks at `minProposeDelayMs`, 200ms on the devnet.
///
/// It is a *default*, not a constant, because it quantises the block interval:
/// a leader whose pacing deadline falls just after a re-ask waits the whole
/// retry again, so the achieved interval is the pacing rounded up to a multiple
/// of this. At gov5's three-second pacing that is invisible. At a 250 ms
/// benchmark pacing it is up to 200 ms on a 250 ms target, and it showed up as
/// a leader taking 872 ms between committing and publishing when the pacing,
/// the build and the encode together account for about 400.
const PROPOSE_RETRY: Duration = Duration::from_millis(200);

/// The re-ask interval as a fraction of the pacing, and the floor under it.
/// An eighth of a three-second period clamps back to the 200 ms default; an
/// eighth of 250 ms is 31 ms, which is small against the interval it is
/// quantising and still far more than the cost of asking (an in-memory head
/// lookup and a closure that returns `None`).
const PROPOSE_RETRY_FRACTION: u32 = 32;
const PROPOSE_RETRY_FLOOR: Duration = Duration::from_millis(10);

/// A pull of the blocks this node is missing, from one peer, by range.
///
/// Started when a peer's status shows it ahead of this node's execution
/// layer — a member restarting after an absence, or joining a chain that
/// has been running — and driven one range at a time: the reply is
/// checked (parent link, the certificate its header carries; see
/// `check_pulled_block`) and imported through `newPayload` in order, each
/// block becoming the head but never safe or finalized, and the next range
/// asked for until the peer's height is
/// reached. Only the execution layer catches up here; the consensus engine
/// finds the current view from the messages it hears.
#[derive(Debug)]
struct CatchUp {
    peer: PeerId,
    next: u64,
    target: u64,
    started_at: u64,
    /// The target from the peer's status is reached; the pull now probes
    /// past it, a window at a time, for what the fleet produced meanwhile.
    /// It ends on an empty reply, or on a short one that reaches
    /// `probe_height`.
    probing: bool,
    /// The height the peer was known at when the probe started: a short
    /// reply that reaches it is the end of the probe, so a chain that grows
    /// within one round trip cannot keep a probe going for ever. Zero until
    /// probing.
    probe_height: u64,
    /// The hash of the last block this pull imported or skipped as already
    /// imported: the next pulled block must name it as its parent. `None`
    /// before the first, whose parent the execution layer checks.
    prev_hash: Option<B256>,
    /// Under `N42_SYNC_ANCHOR=enforce`: the pulled blocks not yet executed,
    /// waiting for an anchor (see [`crate::sync_anchor`]).
    anchored: AnchorBuffer<(n42_h2_net::RawGossipBlock, Bytes)>,
    /// Under `observe`: the same bookkeeping without the blocks, to log what
    /// `enforce` would have held.
    shadow: AnchorBuffer<()>,
    /// The highest height this pull executed (or found already imported).
    executed: u64,
    /// Where the pull's time went (logged when it ends).
    times: crate::sync_pipeline::CatchUpTimes,
    /// When each range request in flight was sent, by peer and start.
    sent: std::collections::HashMap<(PeerId, u64), std::time::Instant>,
    /// A pipelined pull's scheduler (`N42_SYNC_PIPELINE`); `None` for the
    /// serial pull, one range of one peer at a time.
    sched: Option<crate::sync_pipeline::RangeScheduler>,
    /// A pipelined pull whose ranges are all served, waiting for its last
    /// imports to be reported before it ends: whether it is complete.
    end: Option<bool>,
    /// The commit QC of the highest anchor applied to the buffer: what an
    /// authenticated block is certified by.
    top_anchor: Option<QuorumCertificate>,
    /// The QCs of anchors naming blocks not buffered yet, by the hash named.
    pending_qcs: std::collections::HashMap<B256, QuorumCertificate>,
    /// The peer that served the block `prev_hash` names.
    prev_peer: Option<PeerId>,
    /// Sync v1.1: the `commit_qc/1` question a complete pull asks for its
    /// unanchored tail before it ends.
    commit_qc: CommitQcAsk,
    /// A serial pull that waits before it asks for the same range again.
    again_at: Option<std::time::Instant>,
    /// How often in a row its peer said it was busy.
    busy: u32,
}

/// Where a pull stands with the `commit_qc/1` question for its unanchored
/// tail (sync v1.1 §5.2): asked once, at the end of a complete pull under
/// `N42_SYNC_ANCHOR=enforce`, of the peer that served the tail's top.
#[derive(Debug, Default)]
enum CommitQcAsk {
    /// Not asked (yet).
    #[default]
    NotAsked,
    /// Asked; the pull waits for the answer before it ends.
    Waiting(PeerId, n42_h2_net::sync_v11::commit_qc::CommitQcRequest),
    /// Answered with a verified commit QC whose headers reach the asked
    /// block: `hash` is anchored by `qc`, which names the block at `number`.
    Verified { hash: B256, number: u64, qc: QuorumCertificate },
    /// Answered, applied or not usable: the pull ends.
    Answered,
}

/// The range bytes one peer is served per second, on average (sync
/// standard §6.3: a token bucket of 64 MiB/s).
const RANGE_RATE_BYTES: f64 = (64u64 << 20) as f64;

/// The range bytes one peer may be served in a burst (§6.3: 256 MiB).
const RANGE_BURST_BYTES: f64 = (256u64 << 20) as f64;

/// A [`ByteBucket`] the loop and a serving task share.
type SharedBucket = Arc<std::sync::Mutex<ByteBucket>>;

/// Byte buckets kept before the full ones are forgotten.
const MAX_RANGE_BUCKETS: usize = 1024;

/// A per-peer token bucket of range bytes. A request is served while the
/// bucket holds anything; the reply's bytes are taken afterwards and may
/// leave it in debt, which the refill pays back before the next.
#[derive(Debug, Clone, Copy)]
struct ByteBucket {
    tokens: f64,
    at: std::time::Instant,
}

impl ByteBucket {
    /// The bucket refilled at `rate` bytes/s up to `burst`, as of `now`.
    fn refill(&mut self, (rate, burst): (f64, f64), now: std::time::Instant) {
        let secs = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = rate.mul_add(secs, self.tokens).min(burst);
        self.at = now;
    }

    /// Whether `bucket` holds anything (refilled first).
    fn allows(bucket: &SharedBucket, rate: (f64, f64)) -> bool {
        let mut bucket = bucket.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.refill(rate, std::time::Instant::now());
        bucket.tokens > 0.0
    }

    /// Takes `bytes` from `bucket`: whether it still holds anything.
    fn spend(bucket: &SharedBucket, rate: (f64, f64), bytes: usize) -> bool {
        let mut bucket = bucket.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.refill(rate, std::time::Instant::now());
        bucket.tokens -= bytes as f64;
        bucket.tokens > 0.0
    }
}

/// Anchor QCs a pull keeps for blocks it has not buffered yet.
const MAX_PENDING_ANCHOR_QCS: usize = 256;

/// The domain a sync anchor verifies in (sync standard §3.3): the commit
/// domain over the zero changes hash, on every profile.
const SYNC_ANCHOR_DOMAIN: QcDomain = QcDomain::Commit(B256::ZERO);

/// Live commits remembered for the next pull: a commit heard between two
/// pulls anchors the next one's tail.
const RECENT_COMMIT_QCS: usize = 64;

/// A live (engine-verified) commit as an anchor for a pull's buffer: the
/// block it names, buffered or buffered later, and those below it are
/// authenticated (sync standard §3.3).
fn anchor_catch_up_by_commit(catch_up: &mut CatchUp, commit_qc: &QuorumCertificate) {
    let mark = catch_up.anchored.authenticated_to();
    match catch_up.anchored.anchor(commit_qc.block_hash) {
        Some(named) => {
            if mark.is_none_or(|mark| named >= mark) {
                catch_up.top_anchor = Some(commit_qc.clone());
            }
        }
        None => {
            if catch_up.pending_qcs.len() >= MAX_PENDING_ANCHOR_QCS {
                catch_up.pending_qcs.clear();
            }
            catch_up.pending_qcs.insert(commit_qc.block_hash, commit_qc.clone());
        }
    }
    catch_up.shadow.anchor(commit_qc.block_hash);
}

/// Refused own blocks remembered; far more than are in flight.
const MAX_REFUSED_OWN: usize = 64;

/// How long the execution layer is asked whether it executed an own block
/// again, once it answers VALID for one it had called INVALID.
const EXECUTED_AGO_DEADLINE: Duration = Duration::from_millis(500);

/// How often that is asked while it fails or gets no answer in time, and the
/// least time between two questions before a commit makes the answer urgent.
const EXECUTED_AGO_TRIES: u8 = 3;
const EXECUTED_AGO_PAUSE: Duration = Duration::from_millis(500);

/// The first and the longest pause before a block that could not be journalled
/// yet is tried again without any other event ([`H2Service::durability_wake`]).
const DURABILITY_RETRY_MIN: Duration = Duration::from_millis(20);
const DURABILITY_RETRY_MAX: Duration = Duration::from_millis(500);

/// A block this node proposed that its execution layer called INVALID.
#[derive(Debug)]
struct RefusedOwnBlock {
    block_hash: B256,
    /// Its height, when the header is known here.
    number: Option<u64>,
    /// The reason of the first INVALID.
    reason: String,
    /// A verified commit certificate covers it.
    certified: bool,
    /// When the last INVALID was heard.
    at: std::time::Instant,
    now: OwnRefusal,
}

/// Where an own block's INVALID stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnRefusal {
    /// It stands: a commit of the block halts voting.
    Stands,
    /// The layer has answered VALID since; whether it executed the block for
    /// that is asked before the next commit is judged
    /// ([`H2Service::settle_own_valids`]). `committed`: the block's commit came
    /// before that VALID, which then lifts nothing. `failed`: the questions
    /// that got no answer, and when the last one ended.
    ValidHeard { committed: bool, failed: Option<(u8, std::time::Instant)> },
    /// Lifted by a new execution that accepted the block.
    Lifted,
}

/// A pulled block sent to the importer, kept on the loop for the
/// bookkeeping its report completes.
#[derive(Debug)]
struct InImport {
    number: u64,
    hash: B256,
    header: Header,
    rlp: Bytes,
    /// Off/observe: what the header's certificate proved (the unproven
    /// bookkeeping); `None` under the anchor rule.
    proven: Option<Option<u64>>,
}

impl CatchUp {
    /// A pull from `peer` of the blocks above `started_at` up to `target`.
    fn new(peer: PeerId, started_at: u64, target: u64) -> Self {
        Self {
            peer,
            next: started_at + 1,
            target,
            started_at,
            probing: false,
            probe_height: 0,
            prev_hash: None,
            anchored: AnchorBuffer::default(),
            shadow: AnchorBuffer::default(),
            executed: started_at,
            times: crate::sync_pipeline::CatchUpTimes::start(),
            sent: std::collections::HashMap::new(),
            sched: None,
            end: None,
            top_anchor: None,
            pending_qcs: std::collections::HashMap::new(),
            prev_peer: None,
            commit_qc: CommitQcAsk::NotAsked,
            again_at: None,
            busy: 0,
        }
    }
}

/// How many block requests may wait for the execution layer at once, and
/// how many range requests: past these a request is answered empty rather
/// than queued, so one peer cannot hold every other's answers behind a
/// thousand lookups.
const MAX_PENDING_SERVES: usize = 256;

/// Range requests one peer may have being served off the loop at once;
/// past it the request is refused with the protocol's server-error code.
const MAX_SERVES_PER_PEER: usize = 4;

/// The same for all peers together.
const MAX_SERVES_IN_FLIGHT: usize = 32;

/// The bytes all range replies may hold at once, from the first block read
/// until libp2p has sent the reply. The slots alone bound requests, not
/// bytes: 32 replies of up to 128 MB each, and a slow reader kept a reply's
/// bytes queued after its slot was given back (audit 2026-10 B-4).
const MAX_SERVE_BYTES: usize = 512 << 20;

/// Fills and block-by-hash requests one peer may have being served at once.
/// Their own share, larger than the ranges': a follower asks for them on
/// its vote path (fills for pipelined blocks, their retry rounds, the
/// whole-body fallback). A block read from the execution layer for one draws
/// on the peer's byte bucket, as its ranges do, and is refused as "server
/// busy" while that is empty; one from the body store never is.
const MAX_FILL_SERVES_PER_PEER: usize = 16;

/// The same for all peers together.
const MAX_FILL_SERVES_IN_FLIGHT: usize = 64;

/// The bytes fill and block-by-hash replies may hold at once, from the reply
/// until libp2p has sent it. A store hit took no slot and counted no bytes,
/// so a peer asking for a 26 MB body over and over queued copies nothing
/// bounded (audit 2026-10 R2-I6). Their own budget, apart from the ranges'.
const MAX_FILL_SERVE_BYTES: usize = 512 << 20;

/// The most blocks one range reply carries: gov5's 1,024, so a gov5 member
/// catching up from this node on a small-block chain is not slowed. The
/// reply is capped by bytes first ([`n42_h2_net::MAX_RANGE_REPLY_BYTES`]);
/// the asker reads a shorter reply as a shorter window and asks again from
/// where it got to.
const MAX_SERVED_RANGE_BLOCKS: u64 = MAX_RANGE_BLOCKS;

/// Requests being served off the loop, counted per peer and in total
/// against a per-peer and a total cap. Shared with the serving tasks: a
/// slot is held by a [`ServeSlot`] that the task drops when its work is
/// done, so only work in flight counts, not answers waiting for the loop
/// to hand them over.
#[derive(Debug)]
struct ServeSlots {
    per_peer: std::collections::HashMap<PeerId, usize>,
    total: usize,
    per_peer_cap: usize,
    total_cap: usize,
}

/// [`ServeSlots`] as the service and its tasks share them.
type SharedServeSlots = Arc<std::sync::Mutex<ServeSlots>>;

impl ServeSlots {
    fn shared(per_peer_cap: usize, total_cap: usize) -> SharedServeSlots {
        Arc::new(std::sync::Mutex::new(Self {
            per_peer: std::collections::HashMap::new(),
            total: 0,
            per_peer_cap,
            total_cap,
        }))
    }

    /// Takes a slot for `peer`, or says it is over its share or the total.
    fn try_take(&mut self, peer: PeerId) -> bool {
        let mine = self.per_peer.get(&peer).copied().unwrap_or(0);
        if self.total >= self.total_cap || mine >= self.per_peer_cap {
            return false;
        }
        self.per_peer.insert(peer, mine + 1);
        self.total += 1;
        true
    }

    /// Returns a slot taken for `peer`.
    fn give_back(&mut self, peer: &PeerId) {
        if let Some(mine) = self.per_peer.get_mut(peer) {
            *mine = mine.saturating_sub(1);
            if *mine == 0 {
                self.per_peer.remove(peer);
            }
            self.total = self.total.saturating_sub(1);
        }
    }
}

/// One slot taken from [`ServeSlots`]; dropping it gives it back.
#[derive(Debug)]
struct ServeSlot {
    slots: SharedServeSlots,
    peer: PeerId,
}

impl ServeSlot {
    /// Takes a slot for `peer` from `slots`, if it is within its share.
    fn take(slots: &SharedServeSlots, peer: PeerId) -> Option<Self> {
        let taken = slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner).try_take(peer);
        taken.then(|| Self { slots: Arc::clone(slots), peer })
    }
}

impl Drop for ServeSlot {
    fn drop(&mut self) {
        self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner).give_back(&self.peer);
    }
}

/// How many slots of `slots` are taken.
#[allow(dead_code)] // helper kept for serve-slot accounting; not used today
fn slots_taken(slots: &SharedServeSlots) -> usize {
    slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner).total
}
/// A block this far past the execution layer's tip is not handed to it.
///
/// It was 32 — reth's `MIN_BLOCKS_FOR_PIPELINE_RUN`, past which a payload with
/// an unknown parent starts a backfill this node's execution layer has no
/// devp2p peers to complete. One is the distance that actually happens, and it
/// costs the same: reth parks an orphan payload whatever the gap, and with no
/// peers to reach the parent it stays parked with every later `newPayload`
/// behind it. Measured on a node that missed a single body: **43 seconds** of
/// stall, `latest_block` two behind the fleet, and every view that node led
/// timing out at six seconds — while the seven-node cycle's median phases add
/// to 438 ms. Missing one body should cost one block.
///
/// Judged by block number rather than by whether the parent's hash is known.
/// A hash-based test needs this node's bookkeeping to agree with the execution
/// layer's about what has been imported, and when it does not — a fresh driver
/// whose head is a genesis constant the blocks do not descend from, which is
/// exactly the four-node fleet test — it holds every block forever. Failing
/// closed is worse than the stall; `imported_height` is `None` until the first
/// import, so this is simply inert until it can be right.
const FAR_AHEAD_BLOCKS: u64 = 1;

/// How far past the tip, in multiples of the far-ahead limit, the first
/// window of a catch-up may reach on an advertised height alone.
const CATCH_UP_FIRST_WINDOW_FACTOR: u64 = 8;

/// The target a catch-up starts with: the advertised height, but no
/// further than `latest + far_ahead * CATCH_UP_FIRST_WINDOW_FACTOR`.
fn capped_catch_up_target(advertised: u64, latest: u64, far_ahead: u64) -> u64 {
    advertised.min(latest.saturating_add(far_ahead.saturating_mul(CATCH_UP_FIRST_WINDOW_FACTOR)))
}

/// Parses `N42_FAR_AHEAD_BLOCKS`: an integer in `1..=8`, else the default
/// [`FAR_AHEAD_BLOCKS`] (an invalid value is logged).
fn far_ahead_blocks_from(value: Option<&str>) -> u64 {
    let Some(text) = value else { return FAR_AHEAD_BLOCKS };
    match text.trim().parse::<u64>() {
        Ok(n) if (1..=8).contains(&n) => n,
        _ => {
            warn!(target: "n42.h2.node", value = text, "invalid N42_FAR_AHEAD_BLOCKS (want 1..=8); keeping the default");
            FAR_AHEAD_BLOCKS
        }
    }
}

/// How far a block may run ahead of the execution layer's tip before it is
/// held, read once from `N42_FAR_AHEAD_BLOCKS` (default [`FAR_AHEAD_BLOCKS`]).
///
/// At depth-2 deferred execution (header N carries the execution of N-2) a
/// voted block is legitimately two ahead of the tip once votes no longer wait
/// for imports (`N42_CHECK_BEFORE_SLOT=1`), so the default of one holds it and
/// defeats the check-ahead. See `docs/SHARED_EXECUTION_SCOPE.md` section 20 and
/// `docs/BREAKTHROUGH_DESIGN.md` 10.98.
static FAR_AHEAD_LIMIT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// The effective far-ahead limit.
fn far_ahead_limit() -> u64 {
    *FAR_AHEAD_LIMIT
        .get_or_init(|| far_ahead_blocks_from(std::env::var("N42_FAR_AHEAD_BLOCKS").ok().as_deref()))
}
/// `N42_CHECK_AHEAD_UNHELD`, read once (off by default): a block that runs
/// far ahead of the execution layer's tip but which the driver can queue and
/// check ahead at once ([`ExecutionDriver::check_ahead_admits`]: under
/// `N42_CHECK_BEFORE_SLOT`, with its body, its parent already in the driver's
/// pipeline, and the pipeline under the in-flight cap plus
/// `N42_CHECK_AHEAD_QUEUE`) is handed to the driver instead of being held,
/// so its vote goes out on the check rather than after its grandparent lands
/// (loop351: 67% of views held with lead 2, voted 30 ms after the proposal
/// instead of 2.4 ms). A block the driver refuses is held as before.
fn check_ahead_unheld() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_CHECK_AHEAD_UNHELD").is_ok_and(|v| v == "1"))
}

/// Bodies held back at most; the oldest go first.
/// How many gossiped transactions go to the forwarder in one handoff.
const TX_FORWARD_MAX: usize = 1000;

/// How many handoffs may be in flight to the forwarder before the loop drops.
///
/// Small deliberately. The arrival rate is set by the fleet and the drain rate
/// by this node's pool, so under sustained oversupply this queue is always
/// full and the question is only what happens then. Dropping is right: a
/// gossiped transaction that has waited behind four full batches has either
/// reached the pool by another route or been mined, and buffering it costs
/// memory to deliver something stale.
const TX_FORWARD_QUEUE: usize = 4;

/// How many gossiped transactions may wait in the loop for the next handoff.
const INBOUND_TX_CAP: usize = 8000;

/// How many bytes they may have.
const INBOUND_TX_BYTES: usize = 64 << 20;

/// Reports of refused gossiped transactions waiting for the loop, each one
/// forwarded chunk's worth. The loop drains them every step; a full queue
/// loses only the unmarking.
const TX_REFUSED_QUEUE: usize = 64;

const MAX_HELD_BODIES: usize = 4096;

/// Blocks awaited for a body at most; the oldest go first.
const MAX_AWAITING_BODIES: usize = 4096;

/// How long a block may stay awaited or held before it is forgotten. Far
/// beyond any healthy wait ([`HELD_TOO_LONG`] already warns at 2 s): what is
/// still there after this is a hash that never arrives or a far-ahead body
/// that will never be executable here. A real block that comes back later
/// is caught up by range like any other.
const BODY_BOOKKEEPING_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// At most one age-out pass this often.
const BODY_AGE_OUT_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// At most one held-block line this often, however many are held.
const HELD_LOG_EVERY: std::time::Duration = std::time::Duration::from_millis(500);

/// A block held this long is not waiting for a pull, it is a node that has
/// stopped importing. One WARN per block, with what decides the hold.
const HELD_TOO_LONG: std::time::Duration = std::time::Duration::from_secs(2);
/// Imported hashes remembered; older commits never arrive.
const MAX_IMPORTED: usize = 8192;
/// Between the end of one catch-up and the start of the next.
const CATCH_UP_RETRY: Duration = Duration::from_secs(3);
/// How often that pause doubles while the same height cannot be executed here.
const CATCH_UP_RETRY_DOUBLINGS: u32 = 3;

/// How often a serial pull asks a peer again that says it is busy, after 1, 2
/// and 4 s, before it ends.
const MAX_BUSY_ASKS: u32 = 3;

/// The pause between pulls in Range mode (sync standard §3.4.7): the gap is
/// known to be open, so the next pull starts almost at once.
const CATCH_UP_RETRY_IN_RANGE: Duration = Duration::from_millis(250);

/// How often an idle loop looks at a pipelined pull's deadlines and stall
/// watchdog.
const PULL_TICK: Duration = Duration::from_millis(250);
/// The committed QC this node embeds in the headers it seals, in gov5's
/// encoding (empty: none yet).
///
/// One block is sealed twice on the build chain -- by the chain sealer in
/// the execution layer's client, then by the payload normalizer -- and the
/// two must produce the same header, or the chained build's parent is not
/// the block proposed. A commit can land between the two, so the bytes a
/// block's first seal used are pinned to its `(number, view)` and handed to
/// the second. An older committed QC is still a committed QC.
#[derive(Debug, Default)]
struct HeaderQc {
    /// The view of the certificate in `current`; 0 for none.
    view: u64,
    /// What a block sealed now embeds.
    current: Vec<u8>,
    /// The bytes recently sealed blocks embedded, by `(number, view)`.
    pinned: std::collections::VecDeque<((u64, u64), Vec<u8>)>,
}

impl HeaderQc {
    /// Blocks whose embedded QC is remembered; a block is sealed twice
    /// within one build, so a few suffice.
    const PINNED: usize = 16;

    /// The bytes to embed in block `number` sealed for `view`.
    fn for_block(shared: &std::sync::Mutex<Self>, number: u64, view: u64) -> Vec<u8> {
        let mut held = shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, bytes)) = held.pinned.iter().find(|(key, _)| *key == (number, view)) {
            return bytes.clone();
        }
        let bytes = held.current.clone();
        if held.pinned.len() >= Self::PINNED {
            held.pinned.pop_front();
        }
        held.pinned.push_back(((number, view), bytes.clone()));
        bytes
    }
}

/// The body of a block this node built and sealed, in gov5's block RLP.
///
/// A node that built this block does not have to take it apart to send it:
/// the payload already carries every transaction as the EIP-2718 bytes this
/// encoding wants, and the header came out of sealing.
fn encode_own_body(
    execution: &alloy_rpc_types_engine::ExecutionData,
    header: &Header,
    profile1: bool,
) -> Vec<u8> {
    let rewards = n42_h2_consensus::withdrawals_to_rewards(
        execution.payload.as_v2().map_or(&[][..], |v2| v2.withdrawals.as_slice()),
    );
    // The access list travels with the block or the fleet cannot import it:
    // on an Amsterdam chain a payload without one is refused, and on any
    // chain a block without one is executed serially.
    // Never on profile 1, whose wire list has four items (`body_zkproof`).
    let bal = match &execution.payload {
        alloy_rpc_types_engine::ExecutionPayload::V4(v4) if !profile1 => {
            Some(v4.block_access_list.clone())
        }
        _ => None,
    };
    n42_h2_net::encode_block_rlp_raw(header, &execution.payload.as_v1().transactions, &rewards, bal.as_ref())
}

/// The compact body of a block this node built, made without its
/// transactions: the gov5 body with an empty transaction list carries the
/// same header, verifiers, rewards and access list as the whole one, and the
/// compact encoders step over the transaction list without reading it -- so
/// this is byte for byte what `publish_body` makes of the whole block.
fn elided_compact_body(
    execution: &alloy_rpc_types_engine::ExecutionData,
    header: &Header,
    tx_count: usize,
    tx_hashes: &[B256],
    frame_layout: &[(B256, u32)],
    profile: HeaderProfile,
) -> Result<Vec<u8>, n42_h2_consensus::BlockBodyError> {
    elided_compact_body_with(
        n42_tx_types::frame_blocks_requested(),
        execution,
        header,
        tx_count,
        tx_hashes,
        frame_layout,
        profile,
    )
}

/// [`elided_compact_body`] with the frame-blocks switch given. Under frame
/// blocks only the layout is read: the hash list may be empty
/// (`N42_ANSWER_LAYOUT_ONLY`) and the bytes are the same as with it full.
/// Without them the hashes are the body, and a list that does not number the
/// block's transactions is refused rather than published as a block of none.
fn elided_compact_body_with(
    frame_blocks: bool,
    execution: &alloy_rpc_types_engine::ExecutionData,
    header: &Header,
    tx_count: usize,
    tx_hashes: &[B256],
    frame_layout: &[(B256, u32)],
    profile: HeaderProfile,
) -> Result<Vec<u8>, n42_h2_consensus::BlockBodyError> {
    // A compact body never exists on profile 1 (`Profile1Compact`).
    let skeleton = encode_own_body(execution, header, n42_h2_consensus::profile1_body_rules());
    if frame_blocks && !frame_layout.is_empty() {
        n42_h2_consensus::encode_compact_frame_body(&skeleton, frame_layout, profile)
    } else if tx_hashes.len() != tx_count {
        Err(n42_h2_consensus::BlockBodyError::InvalidRlp)
    } else {
        n42_h2_consensus::encode_compact_body(&skeleton, tx_hashes, profile)
    }
}

/// Between one broadcast request for a block's body and the next.
///
/// Without this the two halves of the body path chase each other: consensus
/// asks for a block it cannot execute, the request goes to every connected
/// peer, a body comes back, executing it still fails — because what is missing
/// is the block's parent, not the block — and the hash leaves the awaiting set,
/// so the very next pass asks all of them again. Measured on a seven-node fleet
/// where one member missed a proposal's body while the mesh was still forming:
/// the node re-imported one block 2,531 times, wrote a gigabyte of log in six
/// minutes, and filled every peer's inbound streams to capacity
/// (`libp2p_request_response: Dropping inbound stream`). The fleet still made
/// blocks throughout, which is what made it worth finding rather than obvious.
const BODY_REQUEST_INTERVAL: Duration = Duration::from_millis(750);

/// The longest pause between two re-drives of one standing proposal's import
/// (see [`StandingRedrive`]); the first pause is [`BODY_REQUEST_INTERVAL`].
const MAX_REDRIVE_PAUSE: Duration = Duration::from_secs(6);

/// What one drain has done about blocks to execute.
struct DrainRan {
    /// Those that ran, or were answered from an earlier import.
    blocks: HashSet<B256>,
    /// [`ExecutionDriver::imports_awaited`] when the drain began.
    awaited_before: u64,
}

impl DrainRan {
    fn new(awaited_before: u64) -> Self {
        Self { blocks: HashSet::new(), awaited_before }
    }
}

/// The import of the standing proposal's block that
/// `H2Service::redrive_standing_proposal` last started, and when it may start
/// it again. Without the pause a block the execution layer keeps answering
/// SYNCING for (its parent is not there) was sent again on every pass, and
/// each answer woke the loop for the next one: thousands a second.
///
/// What ends a pause: the parent's import (`end_redrive_pause`), or its time
/// passing. For the latter the loop needs a wake of its own, armed in `step`
/// from `H2Service::retry_wake`: [`PULL_TICK`] runs only during a pull, and
/// without a message the next wake would be the view timer, after which this
/// node may not vote in the view. The driver's own retries
/// (`ExecutionDriver::next_import_retry`) need it as much and share it.
#[derive(Debug)]
struct StandingRedrive {
    block: B256,
    parent: Option<B256>,
    at: std::time::Instant,
    pause: Duration,
}

impl StandingRedrive {
    /// Whether `block`'s import may be started now, recording the start. The
    /// first one for a block always may; each later one waits out a pause
    /// that doubles up to [`MAX_REDRIVE_PAUSE`].
    fn due(slot: &mut Option<Self>, block: B256, parent: Option<B256>, now: std::time::Instant) -> bool {
        let pause = match slot {
            Some(last) if last.block == block => {
                if now.duration_since(last.at) < last.pause {
                    return false;
                }
                (last.pause * 2).min(MAX_REDRIVE_PAUSE)
            }
            _ => BODY_REQUEST_INTERVAL,
        };
        *slot = Some(Self { block, parent, at: now, pause });
        true
    }
}
/// Hashes remembered for that interval. One per block in flight is enough; the
/// bound is here so a long run cannot grow the map.
const MAX_BODY_REQUEST_TIMES: usize = 1024;
/// Transport events handled per step beyond the one the select takes.
const MAX_TRANSPORT_DRAIN: usize = 256;
/// Transport events handled between two looks at the node's own reports.
const OWN_REPORTS_EVERY: usize = 32;
/// Pulled blocks imported per step. Importing a whole window of 1024 in one
/// go kept the swarm unpolled for the fifty seconds it took; gov5's streams
/// to this node timed out meanwhile and it dropped the connection. Between
/// batches the loop polls the transport and reads consensus, which the
/// guards on far-ahead blocks and unimported commits make safe.
const PULLED_BLOCKS_PER_STEP: usize = 32;

/// Under lazy screening (`N42_SYNC_LAZY_VERIFY`), a block's certificates are
/// verified when this many pulled blocks wait unanchored with it, whether or
/// not it ends its reply: half the unanchored-tail bound
/// ([`crate::sync_anchor::MAX_TAIL_BLOCKS`]), which a pull therefore never
/// reaches for want of a verification.
const LAZY_VERIFY_TAIL: usize = crate::sync_anchor::MAX_TAIL_BLOCKS / 2;

/// Entries [`H2Service::prescreen_reply`]'s memos hold before they are
/// cleared: a few replies' worth.
const PRESCREEN_MEMO: usize = 2048;

/// How far past the committed height a pull may import blocks nothing proves
/// (no header QC this node can verify): past it the pull ends at the first
/// such block and its peer is refused for the gap (audit 2026-10 round 2,
/// R2-I2). Honest blocks that far up carry a verifiable QC; a cold node with
/// nothing committed yet is not bounded.
const MAX_UNPROVEN_PAST_COMMITTED: u64 = 64;

/// How many block bodies to keep for peers that ask. gov5 asks for the
/// parent of a block it cannot place and for the block a proposal names —
/// recent blocks, both — but a member restarting after a long absence walks
/// back further, and a body is a few hundred bytes when empty.
// Was 4,096: at 13-15 MB a full block, a validator held several gigabytes
// of bodies by the end of a bench round, on every node. Anything older than
// this is rebuilt from the execution layer, as the comment at the store says.
const REMEMBERED_BODIES: usize = 16;

/// How many bodies the store keeps: `N42_H2_REMEMBERED_BODIES`, else
/// [`REMEMBERED_BODIES`]. An environment knob so a round can bookend the
/// old 4,096 against the new default.
fn remembered_bodies() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("N42_H2_REMEMBERED_BODIES").ok().and_then(|v| v.parse().ok()).filter(|n: &usize| *n > 0).unwrap_or(REMEMBERED_BODIES)
    })
}

/// How many block timestamps to remember. Far more than any head-selection
/// needs; the bound is against a peer flooding bodies, not a working set.
/// Where the leader's service loop goes between committing one view and
/// opening its proposal for the next.
///
/// Segment D of the cycle, and the only one with nothing in the logs: with
/// the vote road 60-80 ms shorter (loop196) it grew from 47-61 to 86-116 ms
/// and no line says why. This accumulates, per kind, what the loop handled
/// in that window, and prints one line per view when the window is wide
/// enough to matter.
#[derive(Debug, Default)]
struct LoopSpend {
    /// The view whose commit opened the window, and when it opened.
    since: Option<(u64, std::time::Instant)>,
    /// What was handled: kind, how many, how long in microseconds.
    spent: Vec<(&'static str, u32, u64)>,
}

impl LoopSpend {
    /// A commit for `view` was applied: everything until the proposal for
    /// `view + 1` belongs to this window.
    fn open(&mut self, view: u64) {
        self.since = Some((view, std::time::Instant::now()));
        self.spent.clear();
    }

    /// Records one thing the loop did, if a window is open.
    fn note(&mut self, kind: &'static str, at: std::time::Instant) {
        if self.since.is_none() {
            return;
        }
        let us = at.elapsed().as_micros() as u64;
        match self.spent.iter_mut().find(|(name, _, _)| *name == kind) {
            Some(entry) => {
                entry.1 += 1;
                entry.2 += us;
            }
            None => self.spent.push((kind, 1, us)),
        }
    }

    /// The proposal for `view` is being made: closes the window the commit
    /// for `view - 1` opened and hands back what it cost, when that is worth
    /// a line.
    #[allow(clippy::type_complexity)] // hot-path return type kept as is
    fn close(&mut self, view: u64) -> Option<(u64, Vec<(&'static str, u32, u64)>)> {
        let (opened, at) = self.since.take()?;
        if opened + 1 != view {
            return None;
        }
        let gap = at.elapsed().as_micros() as u64;
        // Only the views that are actually slow: a leader proposes several
        // times a second and a line per view would bury the ones that matter.
        (gap >= 40_000).then(|| (gap, std::mem::take(&mut self.spent)))
    }
}

/// A reply to a peer prepared off the loop, with the channel it goes back
/// on. Only the swarm can answer, and only this loop drives the swarm.
enum Served {
    /// Named transactions of a block.
    Txns(ServedTxns),
    /// A block by hash, from the execution layer.
    Block {
        peer: PeerId,
        hash: B256,
        channel: n42_h2_net::BlockRequestChannel,
        body: Option<alloy_primitives::Bytes>,
    },
    /// A range of blocks, from the execution layer, with what it holds (its
    /// serve slot, its bytes) until the transport has sent it.
    Range {
        peer: PeerId,
        request: n42_h2_net::RangeRequest,
        channel: n42_h2_net::RangeRequestChannel,
        range: ServedRange,
        slot: ServeSlot,
    },
    /// A `bodies_by_range/2` reply (sync v1.1 §5.1), with what it holds as
    /// [`Self::Range`] does (`range.rlps` is empty: the reply carries them).
    RangeV2 {
        peer: PeerId,
        channel: n42_h2_net::sync_v11::peers::RangeV2Channel,
        reply: n42_h2_net::sync_v11::bodies::RangeV2Reply,
        range: ServedRange,
        slot: ServeSlot,
    },
    /// A `commit_qc/1` answer (sync v1.1 §5.2).
    CommitQc {
        peer: PeerId,
        channel: n42_h2_net::sync_v11::peers::CommitQcChannel,
        reply: n42_h2_net::sync_v11::commit_qc::CommitQcReply,
        restored: Option<(B256, u64)>,
        slot: ServeSlot,
    },
    /// A request about ranges that waited for a place and got none.
    Refused { peer: PeerId, to: Unserved, rated: bool },
    /// A range this node asked for, with the bodies whose transactions root was
    /// computed.
    Pulled {
        peer: PeerId,
        request: n42_h2_net::RangeRequest,
        chunks: Vec<BlockChunk>,
        judged: Vec<(alloy_primitives::Bytes, bool)>,
    },
}

/// A fill prepared on a worker, with the channel it goes back on.
struct ServedTxns {
    /// Who asked; its serve slot is returned when the answer is handed over.
    peer: PeerId,
    channel: n42_h2_net::BlockTxnsChannel,
    reply: n42_h2_net::BlockTxnsReply,
    hash: B256,
    wanted: usize,
    /// When the request reached this loop.
    asked_at: std::time::Instant,
    /// When the worker had the answer ready.
    ready_at: std::time::Instant,
}

/// Whether a fill prepared on a worker waits for the loop's next drain
/// instead of waking the loop (`N42_FILL_REPLY_ON_DRAIN=1`, the behaviour
/// before defect 17b). The drain runs only after some other event wakes the
/// loop, and a leader that has proposed and is waiting for the votes has
/// none coming: loop247 held every such answer until the view timed out,
/// 5.5-5.9 s, and the follower that needed it could not vote in time.
fn fill_reply_on_drain() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_FILL_REPLY_ON_DRAIN").is_ok_and(|v| v == "1"))
}
/// Where a worker puts one.
type ServedTxnsTx = tokio::sync::mpsc::Sender<Served>;
/// Where the loop takes it.
type ServedTxnsRx = tokio::sync::mpsc::Receiver<Served>;

/// Answers prepared off the loop that may wait for it at once. A serving
/// task awaits room before it lets go of its slot, so a loop that is not
/// draining holds the serving tasks back (and, through their slots, new
/// requests) instead of collecting 128 MiB range replies without bound.
const SERVED_REPLY_CAPACITY: usize = 8;

/// One block's fill rounds; see `fill_rounds` on the service.
#[derive(Debug, Default)]
struct FillRounds {
    /// Requests made for this block, one per miss report.
    rounds: u32,
    /// The first report's count.
    wanted_first: usize,
    /// The latest report's count.
    wanted_last: usize,
    /// Every position a peer has supplied and the frame of record carries.
    supplied: std::collections::HashSet<u32>,
}

/// What to do with a block's latest miss report.
#[derive(Debug, PartialEq, Eq)]
enum FillStep {
    /// Ask a peer for these positions: round `round` of at most the bound.
    Ask { round: u32 },
    /// Stop filling and fetch the whole body: the bound is reached, or the
    /// report names positions already supplied (the fill is not reaching
    /// the assembly, as in defect 18).
    WholeBody { resupplied: usize },
}

impl FillRounds {
    /// Records a miss report and says whether to ask for it.
    fn next(&mut self, indices: &[u32], max_rounds: u32) -> FillStep {
        let resupplied = indices.iter().filter(|i| self.supplied.contains(i)).count();
        if self.rounds == 0 {
            self.wanted_first = indices.len();
        }
        self.wanted_last = indices.len();
        if resupplied > 0 || self.rounds >= max_rounds {
            return FillStep::WholeBody { resupplied };
        }
        self.rounds += 1;
        FillStep::Ask { round: self.rounds }
    }
}

/// `N42_FILL_ROUNDS_MAX`: how many times a follower asks peers for a block's
/// missing transactions before it fetches the whole body instead (defect
/// 18: loop249 asked 340-360 times over the 6.9 s to the view timeout).
/// Default 3; at least 1.
fn fill_rounds_max() -> u32 {
    static MAX: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        n42_env::parse::<u32>("N42_FILL_ROUNDS_MAX", 3).max(1)
    })
}

/// The transactions a `block_txns` request names, out of a gov5 body.
fn fill_from_body(
    body: &[u8],
    profile: HeaderProfile,
    profile1: bool,
    request: &n42_h2_net::BlockTxnsRequest,
) -> n42_h2_net::BlockTxnsReply {
    let decoded = n42_h2_consensus::decode_raw_block_body_ref_with(body, profile, profile1)
        .map_err(|err| err.to_string())?;
    named_txns(&decoded.transactions, request)
}

/// The transactions at `request`'s positions of a block's `txs`. The
/// positions must be in block order with none repeated, as this node asks
/// for them, and the reply is refused before anything is copied once it
/// would pass [`n42_h2_net::MAX_BLOCK_TXNS_BYTES`], the reader's own limit:
/// a peer that named one large transaction a million times was answered
/// with all of it (audit 2026-10 round 3, R3-N2).
fn named_txns<T: AsRef<[u8]>>(txs: &[T], request: &n42_h2_net::BlockTxnsRequest) -> n42_h2_net::BlockTxnsReply {
    let mut previous = None;
    let mut bytes = 0u64;
    for &i in &request.indices {
        if previous.is_some_and(|previous| previous >= i) {
            return Err(format!("positions asked of block {} are not strictly ascending", request.hash));
        }
        previous = Some(i);
        let tx = txs.get(i as usize).ok_or_else(|| format!("block {} has no index {i}", request.hash))?;
        bytes += 4 + tx.as_ref().len() as u64;
        if bytes > n42_h2_net::MAX_BLOCK_TXNS_BYTES {
            return Err(format!(
                "the transactions asked of block {} exceed {} bytes",
                request.hash,
                n42_h2_net::MAX_BLOCK_TXNS_BYTES
            ));
        }
    }
    Ok(request.indices.iter().map(|&i| alloy_primitives::Bytes::copy_from_slice(txs[i as usize].as_ref())).collect())
}

/// How many compact frames are kept. Fewer than the other per-block maps,
/// because each is ~5 MB: enough for a fill's round trip and for the gossip
/// copy of a block already imported, not a history.
const REMEMBERED_COMPACT_BODIES: usize = 8;

/// Distinct frame layouts handed to the execution layer per block hash, one
/// per peer: the first compact body's and up to three other peers' (audit
/// 2026-10 round 2, R2-X4). The execution layer keeps as many per root, one
/// per source (`n42_engine_types::frame_blocks::CLAIMS_PER_ROOT`), so a peer
/// sending wrong layouts after the right one cannot push it out there.
pub(crate) const CLAIMS_PER_BLOCK: usize = 4;

const REMEMBERED_TIMESTAMPS: usize = 256;

/// Commits decided before their block's header was held, kept to be checked
/// when it arrives ([`H2Service::commit_conflicts`]).
const MAX_UNCHECKED_COMMITS: usize = 256;

/// What a leader knows when deciding whether, and how, to propose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalContext {
    /// The view being proposed for.
    pub view: u64,
    /// Whether this is a build being *started* rather than a proposal being
    /// made.
    ///
    /// A builder paces its proposals; it must not pace its builds. Starting a
    /// build early is the whole point of preparing one — the execution layer
    /// needs ~90 ms to fill a block, and that time is only on the critical
    /// path because the build starts when the node becomes leader. Asked to
    /// prepare, a builder should answer with the attributes it *would* use and
    /// leave the timing to the proposal.
    ///
    /// Missing this was measured: the first version of the prepared build ran
    /// the pacing gate too, and since a build is prepared the moment a block is
    /// imported, `head_seen.elapsed()` was always ~0 and the gate always said
    /// "not yet". Fifty-nine proposals in a round, `ahead=false` on every one.
    pub preparing: bool,
    /// The block the proposal would build on.
    pub head: B256,
    /// The head's timestamp, when this node has seen the block — its own
    /// builds and every body received over the block topic. `None` after a
    /// restart, or for a head whose body never came this way. A builder paces
    /// against this: an Engine API timestamp is a whole second and must be
    /// strictly greater than the parent's, and only the parent's timestamp
    /// says what that means.
    pub head_timestamp: Option<u64>,
    /// The head's header, when this node holds it — its own builds, bodies
    /// received, or the execution layer's copy. What a builder derives the
    /// parent beacon root from on a chain with a committee pool.
    pub head_header: Option<Header>,
    /// When this node first had the head — built it, or received its body —
    /// by this node's own clock. What a builder paces against: the head's
    /// timestamp is another leader's claim about time (gov5 stamps
    /// `parent + period` however early it proposes), while this is when the
    /// block actually happened here.
    pub head_seen: Option<std::time::Instant>,
    /// A17 / AM27, profile 1 on a slot grid: the header timestamp of the
    /// slot this proposal is in, `floor(slot start / 1000)` unix seconds.
    /// Known before the wait, so a build prepared ahead stamps it too.
    /// `None` on a chain without a grid or when the head's timestamp is not
    /// known.
    pub slot_time: Option<u64>,
    /// A17 / `AM27a`: the start of that slot in unix milliseconds, the instant
    /// before which the leader must not publish (`slot_time * 1000` on a
    /// whole-second grid).
    pub slot_start_ms: Option<u64>,
}

/// How far a remembered slot's start may lie behind this node's clock before
/// the slot is chosen again.
const SLOT_KEPT_MS: u64 = 60_000;

/// The slot chosen per (parent, view) (A17 / AM27), shared with the chain
/// sealer. Kept as the slot's start in unix milliseconds (`AM27a`).
#[derive(Debug, Clone, Default)]
pub struct ProposalSlots(Arc<std::sync::Mutex<std::collections::HashMap<(B256, u64), u64>>>);

impl ProposalSlots {
    /// The start (unix ms) of the slot a leader holding `head` (stamped
    /// `parent_time`, whose own parent is `head_parent`) proposes in for
    /// `view` on `grid`: the remembered one, else the slot chosen now and
    /// remembered.
    ///
    /// On a whole-second grid the head's slot is read from its timestamp,
    /// exactly as AM27. On any other grid the timestamp only bounds it from
    /// below, so when this node chose the head's slot itself (a block it
    /// built: an entry under `head_parent` whose seconds are the head's
    /// stamp) that slot is used (`AM27a`: the parent's slot tracked locally).
    pub fn slot_start_ms(
        &self,
        grid: Option<n42_h2_consensus::SlotGrid>,
        head: B256,
        view: u64,
        parent_time: Option<u64>,
        head_parent: Option<B256>,
    ) -> Option<u64> {
        let grid = grid?;
        let parent_time = parent_time?;
        let mut slots = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(start) = slots.get(&(head, view)) {
            return Some(*start);
        }
        let now_ms = unix_ms();
        let mut parent_slot = grid.parent_slot(parent_time);
        if grid.interval_secs().is_none()
            && let Some(grandparent) = head_parent
        {
            let genesis_ms = grid.genesis_time.saturating_mul(1000);
            let chosen = slots
                .iter()
                .filter(|((parent, _), start)| *parent == grandparent && **start / 1000 == parent_time)
                .map(|(_, start)| start.saturating_sub(genesis_ms) / grid.interval_ms)
                .max();
            parent_slot = parent_slot.max(chosen.unwrap_or_default());
        }
        let start = grid.slot_start_ms(grid.proposal_slot_after(parent_slot, now_ms));
        if slots.len() >= 1024 {
            slots.retain(|(_, kept), _| kept.saturating_add(64) >= view);
        }
        slots.insert((head, view), start);
        Some(start)
    }

    /// Forgets the slot remembered for (`head`, `view`) if it started more
    /// than [`SLOT_KEPT_MS`] ago, so that the next ask chooses one of now.
    fn forget_old(&self, head: B256, view: u64) {
        let now_ms = unix_ms();
        let mut slots = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let std::collections::hash_map::Entry::Occupied(slot) = slots.entry((head, view))
            && now_ms.saturating_sub(*slot.get()) > SLOT_KEPT_MS
        {
            info!(target: "n42.h2.node", view, parent = ?head, age_ms = now_ms.saturating_sub(*slot.get()), "the slot remembered for this view is old; choosing it again");
            slot.remove();
        }
    }

    /// The slot start (unix ms) remembered for (`head`, `view`), if one was
    /// chosen.
    pub fn remembered(&self, head: &B256, view: u64) -> Option<u64> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&(*head, view)).copied()
    }
}

/// Why a block gets no vote of this node ([`H2Service::vote_refusal`]).
#[derive(Debug, PartialEq, Eq)]
enum VoteRefusal {
    /// Its time is further ahead of this node's clock than B4 allows.
    AheadOfClock { ahead_ms: u64, reason: String },
    /// Any other rule.
    Other(String),
}

/// This node's clock in unix milliseconds.
fn unix_ms() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map(|d| d.as_millis() as u64).unwrap_or_default()
}

/// The `Instant` at which the unix millisecond `target_ms` falls on this
/// node's clock.
fn instant_of_unix_ms(target_ms: u64) -> std::time::Instant {
    let now = std::time::Instant::now();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default();
    if target_ms >= now_ms {
        now + Duration::from_millis(target_ms - now_ms)
    } else {
        now.checked_sub(Duration::from_millis(now_ms - target_ms)).unwrap_or(now)
    }
}

/// Persists the engine's state. Called before a commit reaches the execution
/// layer; an `Err` aborts the commit rather than finalising something this node
/// could not record.
/// A test's hook on the engine after a leader's build (`after_build_hook`).
/// Where a Timeout the gossip layer refuses as a duplicate goes directly
/// over the vote protocol ([`ConsensusService::publish_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DuplicateTimeout {
    /// Nowhere: a relay of a peer's timeout, which gossip carries already.
    Drop,
    /// Every connected peer: this node's own timeout, re-sent while its view
    /// stays timed out.
    AllPeers,
    /// One member: this node's own Timeout addressed to it (the AM42 item-6
    /// answer to that member's stale Timeout).
    Validator(u32),
}

/// The duplicate fallback for a message [`ConsensusService::send_to_validator`]
/// publishes: this node's own Timeout addressed to `target` goes to `target`;
/// anything else (a relay, a vote) is left to gossip.
const fn addressed_duplicate_timeout(
    message: &n42_h2_primitives::consensus::ConsensusMessage,
    my_index: u32,
    target: u32,
) -> DuplicateTimeout {
    match message {
        n42_h2_primitives::consensus::ConsensusMessage::Timeout(timeout) if timeout.sender == my_index => {
            DuplicateTimeout::Validator(target)
        }
        _ => DuplicateTimeout::Drop,
    }
}

/// The peers a duplicate Timeout goes to: every connected peer, or the
/// member's peer when this node knows it (from its vote hello) and every
/// connected peer otherwise -- on Profile 1 no member announces itself, and
/// an answer that reaches the asking member through any peer is the point.
fn duplicate_timeout_peers(
    fallback: DuplicateTimeout,
    peer_of: impl Fn(u32) -> Option<PeerId>,
    connected: Vec<PeerId>,
) -> Vec<PeerId> {
    match fallback {
        DuplicateTimeout::Drop => Vec::new(),
        DuplicateTimeout::AllPeers => connected,
        DuplicateTimeout::Validator(index) => peer_of(index).map_or(connected, |peer| vec![peer]),
    }
}

#[cfg(test)]
type AfterBuildHook = Box<dyn FnMut(&mut ConsensusEngine) + Send>;

type CheckpointWriter = dyn Fn(&ConsensusEngine) -> Result<(), String> + Send + Sync;

/// The head's timestamp for a proposal: what this node remembers of the block,
/// and the header's own stamp when it remembers nothing.
///
/// It remembers nothing after a restart -- the maps of blocks seen are built
/// as blocks arrive -- while the header is still there, because the proposal
/// path asks the execution layer for it. The chain's timestamps are a grid of
/// `genesis + N * period`, and at this fleet's pacing that grid runs ahead of
/// the wall clock: a leader that fell back to the clock stamped its block at
/// or below its parent, and the execution layer refused every one of them for
/// as long as it took another member to produce a block this node could see.
/// N42-26 met the same failure from the other side and fixed it the same way
/// (its devlog-144: a restart whose leader never resumed).
/// Whether a pulled head at `number` is proven committed: below the lowest
/// height no certificate has proven yet (`unproven_from`), or no such height.
pub(crate) fn pulled_head_proven(unproven_from: Option<u64>, number: u64) -> bool {
    unproven_from.is_none_or(|from| number < from)
}

/// `N42_BUILD_CHAIN=1`: the execution layer hands a block's header back the
/// moment it seals it early, and the build after that block starts on it --
/// the chain -- instead of waiting for the block to be encoded, to travel,
/// for the proposal to go out and for the request that follows. Measured at
/// loop190/191 as 68-84 ms of a 360 ms cycle with the builder idle, plus
/// 33-42 ms of request overhead after it.
///
/// Off by default, read once: with the flag off the request carries no hint,
/// the execution layer sends no header, and every byte on the channel is what
/// it was.
/// Whether a block may be sealed for a view this node has not entered yet:
/// the build ahead's early seal (`N42_BUILD_ON_SEAL`) and the build chain's
/// sealer (`N42_BUILD_CHAIN`). It may not. A seal is this key's signature at
/// its view, and a signature follows a journalled entry into that view and
/// a durable record of the vote (E >= S); a view not yet entered has
/// neither. The builds ahead still run; the block is sealed when it is
/// taken, in its view, after `ConsensusEngine::reserve_proposal`.
const SEAL_AHEAD: bool = false;

fn build_chain() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BUILD_CHAIN", false))
}

/// The longest before its tick a leader starts the second build of its block
/// ([`H2Service::with_late_rebuild`]).
const LATE_REBUILD_MAX: Duration = Duration::from_millis(500);

/// The shortest block interval with a second build.
const LATE_REBUILD_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// The "view timed out" line's reason. `proposed`: this node broadcast its
/// own proposal in the view; `builds`: it is configured to propose at all;
/// `may_propose`: the engine would sign a proposal in the view (no vote
/// floor at or above it, no halt, no vote already cast). A proposal that
/// went out explains the timeout by the votes; otherwise the leader's reason
/// for sending none.
const fn view_timeout_reason(
    leader: bool,
    proposed: bool,
    deferred: Option<&'static str>,
    builds: bool,
    may_propose: bool,
) -> &'static str {
    if proposed {
        return "proposed; the votes did not arrive";
    }
    if !leader {
        return "not this node's view to lead";
    }
    if let Some(reason) = deferred {
        return reason;
    }
    if !builds {
        "led this view; this node does not propose (no payload builder)"
    } else if !may_propose {
        "led this view; the engine would not propose (vote floor, halt or a vote already cast)"
    } else {
        "led this view; no proposal was sent"
    }
}

/// The "proposal sent" line's build start: how long after this leader's
/// previous proposal the build of this block started (negative: before it,
/// the chain's start at the parent's seal), and what started it. Zero when
/// either instant is unknown (the first proposal of a run).
fn build_start_fields(
    start: Option<n42_h2_execution::BuildStart>,
    previous_send: Option<std::time::Instant>,
) -> (i64, &'static str) {
    let trigger = start.map_or("other", |start| start.trigger.as_str());
    let after = match (start, previous_send) {
        (Some(start), Some(sent)) if start.at >= sent => {
            i64::try_from(start.at.duration_since(sent).as_micros()).unwrap_or(i64::MAX)
        }
        (Some(start), Some(sent)) => {
            -i64::try_from(sent.duration_since(start.at).as_micros()).unwrap_or(i64::MAX)
        }
        _ => 0,
    };
    (after, trigger)
}

/// `N42_TENURE_FIRST_ON_OUTPUT=1` (defect 18b, `docs/FLEET7_PLAN_V4.md`
/// 7.13): the first build of a tenure is asked for on the parent's published
/// output -- the execution layer's follower execution of the previous
/// leader's last block -- through the same build-on-sealed request the
/// chained path uses, instead of through a forkchoice that is answered
/// SYNCING until the engine's tree has the parent and then waits on a payload
/// job (loop251: 5.3-9.1 s at every handover). A refused request falls back
/// to the forkchoice build. Needs `N42_BUILD_ON_SEAL`, and the same variable
/// set on the execution layer, which serves the request. Off by default.
fn tenure_first_on_output() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_TENURE_FIRST_ON_OUTPUT", false))
}

const fn head_stamp(remembered: Option<u64>, header: Option<&Header>) -> Option<u64> {
    match (remembered, header) {
        (Some(stamp), _) => Some(stamp),
        (None, Some(header)) => Some(header.inner.timestamp),
        (None, None) => None,
    }
}

/// Whether a block runs more than [`FAR_AHEAD_BLOCKS`] past the execution
/// layer's tip, and is therefore held rather than sent to it.
///
/// One block of slack, not none: under deferred execution the next block
/// arrives while its parent is still executing. Two is a block whose parent
/// this node has not even started, and sending it would make the engine
/// backfill from peers it does not have.
fn runs_far_ahead(number: u64, tip: u64) -> bool {
    number > tip + far_ahead_limit()
}

/// The execution layer's height from the three things that know it: the head
/// the driver has moved to, the highest block whose import is in flight, and
/// the height last read from the layer itself.
///
/// The layer read counts because with many keys sharing one layer (E=1) the
/// layer is ahead of this key's own driver, and a key that missed the first
/// blocks would otherwise hold every later block as "far ahead" forever.
const fn tip_of(head: Option<u64>, in_flight: Option<u64>, layer: Option<u64>) -> Option<u64> {
    const fn higher(a: Option<u64>, b: Option<u64>) -> Option<u64> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if a > b { a } else { b }),
            (Some(a), None) => Some(a),
            (None, b) => b,
        }
    }
    higher(higher(head, in_flight), layer)
}

/// The journalled blocks on the committed chain: `committed` and every
/// journalled ancestor reached from it by parent hash. Empty when `committed`
/// is not journalled (its block is already persisted in the layer).
fn journal_committed_chain(entries: &[crate::block_journal::JournalEntry], committed: B256) -> HashSet<B256> {
    let parents: std::collections::HashMap<B256, B256> = entries.iter().map(|entry| (entry.hash, entry.parent)).collect();
    let mut chain = HashSet::new();
    let mut cursor = committed;
    while let Some(parent) = parents.get(&cursor) {
        if !chain.insert(cursor) {
            break;
        }
        cursor = *parent;
    }
    chain
}

/// How many views back [`GossipedTimeouts`] remembers a timeout.
const GOSSIPED_TIMEOUT_VIEWS: u64 = 64;

/// Peers' timeouts that arrived on a gossip topic, as `(view, sender)`,
/// bounded to the last [`GOSSIPED_TIMEOUT_VIEWS`] views seen.
#[derive(Debug, Default)]
struct GossipedTimeouts {
    seen: HashSet<(u64, u32)>,
    highest: u64,
}

impl GossipedTimeouts {
    /// Records `message` if it is a timeout. Only one whose signatures hold
    /// and whose view is near (Profile 1), or a forged view would keep the
    /// real ones from being kept.
    fn note(&mut self, message: &H2Message) {
        let H2Message::Timeout(timeout) = message else { return };
        if timeout.view < self.highest.saturating_sub(GOSSIPED_TIMEOUT_VIEWS) {
            return;
        }
        self.seen.insert((timeout.view, timeout.sender));
        if timeout.view > self.highest {
            self.highest = timeout.view;
            let oldest = self.highest.saturating_sub(GOSSIPED_TIMEOUT_VIEWS);
            self.seen.retain(|(view, _)| *view >= oldest);
        }
    }

    fn contains(&self, view: u64, sender: u32) -> bool {
        self.seen.contains(&(view, sender))
    }
}

/// The later of a key's last verified vote and its last verified certificate
/// signature: either means the key took part in that view.
fn last_participation(vote: Option<u64>, certificate: Option<u64>) -> Option<u64> {
    vote.max(certificate)
}

/// How many consecutive views a key may go without a verified vote before the
/// leader names it.
const SILENT_KEY_VIEWS: u64 = 16;

/// The leader's record of when each validator key last voted, to name a key
/// that has been silent for [`SILENT_KEY_VIEWS`] views: once per episode.
#[derive(Debug, Default)]
struct SilentKeys {
    /// The first view observed; a key never seen is silent from here.
    since: Option<u64>,
    last_voted: std::collections::HashMap<u32, u64>,
    warned: HashSet<u32>,
}

impl SilentKeys {
    /// Looks at `view` (whose votes have had time to arrive) and returns the
    /// keys that have just become silent, with their silent view count.
    fn observe(
        &mut self,
        view: u64,
        validators: u32,
        me: u32,
        last_seen: impl Fn(u32) -> Option<u64>,
    ) -> Vec<(u32, u64)> {
        let since = *self.since.get_or_insert(view);
        let mut silent = Vec::new();
        for voter in (0..validators).filter(|v| *v != me) {
            if let Some(seen) = last_seen(voter) {
                let known = self.last_voted.entry(voter).or_insert(seen);
                *known = (*known).max(seen);
            }
            let last = self.last_voted.get(&voter).copied().unwrap_or(since);
            let gap = view.saturating_sub(last);
            if gap >= SILENT_KEY_VIEWS {
                if self.warned.insert(voter) {
                    silent.push((voter, gap));
                }
            } else {
                self.warned.remove(&voter);
            }
        }
        silent
    }
}

impl<E> std::fmt::Debug for H2Service<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2Service")
            .field("transport", &self.transport)
            .field("validator_count", &self.validator_count)
            .field("view", &self.engine.current_view())
            .field("proposes", &self.payload_attributes.is_some())
            .field("queued_messages", &self.outbox.len())
            .finish_non_exhaustive()
    }
}

impl<E: ExecutionLayer> H2Service<E> {
    /// Assembles a service from its three parts.
    ///
    /// `outputs` must be the receiver whose sender was handed to `engine`;
    /// without it the loop sees nothing the engine produces.
    pub fn new(
        mut transport: H2V4Transport,
        mut engine: ConsensusEngine,
        mut driver: ExecutionDriver<E>,
        outputs: mpsc::Receiver<EngineOutput>,
        validator_count: usize,
    ) -> Self {
        let identity = transport.identity();
        // The genesis QC certifies the genesis block: what a leader builds on
        // and a voter checks the parent against while no QC has formed.
        engine.set_genesis_block(identity.genesis_hash);
        engine.set_vote_aggregate(vote_aggregate_from_env());
        engine.set_vote_log_fatal_after(vote_log_fatal_after_from_env());
        // A fresh engine starts at view 1; a later one is a stored view.
        let restored_view = engine.current_view() > 1;
        // How a body this node kept as bytes becomes a payload, for the
        // fallback when the execution layer will not take the bytes. The
        // transactions are slices of the body rather than copies: the body
        // outlives the payload here (the driver holds it until the block
        // commits), so nothing is kept alive that was not already.
        driver.set_body_decoder(n42_h2_execution::BodyDecoder::new(|body: &n42_h2_execution::ForeignBody| {
            if body.compact {
                // A compact body names its transactions instead of carrying
                // them; there is no payload in it. The driver asks for the
                // whole body instead, and this says so if it ever gets here.
                return Err("a compact body cannot be sent as a payload".to_owned());
            }
            n42_h2_consensus::decode_raw_block_body(&body.rlp, Some(&body.rlp), body.profile)
                .map(|decoded| decoded.execution_data())
                .map_err(|err| err.to_string())
        }));
        let max_connected_peers = transport.max_connected_peers();
        let largest_block = transport.largest_block();
        let consensus_msg_on = transport.speaks_consensus_msg();
        let mut checks = checks::Checks::new();
        checks.queue.configure(transport.fleet_peer_ids().iter().copied());
        // Every message is then answered in `message_arrived`.
        if consensus_msg_on {
            transport.hold_consensus_gossip();
        }
        let commit_view_hint = transport.commit_view_hint();
        let current_view_hint = transport.current_view_hint();
        Self {
            commit_view_hint,
            current_view_hint,
            transport,
            engine,
            own_imports: driver.take_own_imports(),
            own_import_ends: driver.take_own_import_ends(),
            own_unanswered: Default::default(),
            foreign_imports: driver.take_foreign_imports(),
            commit_reports: driver.take_commit_reports(),
            driver,
            outputs,
            identity,
            validator_count,
            outbox: Vec::new(),
            lost_publish: crate::lost_publish::LostMessages::default(),
            payload_attributes: None,
            chain_seal_key: None,
            header_qc: Arc::default(),
            chain_sealer_installed: false,
            proposal_slots: ProposalSlots::default(),
            propose_retry: PROPOSE_RETRY,
            block_pacing: None,
            late_rebuild: false,
            late_asked: None,
            prepared_view: None,
            declined_view: None,
            straggler_grace: None,
            straggler_rule: crate::straggler::StragglerRule::from_env(),
            quorum_rule: crate::straggler::QuorumRule::default(),
            straggler_wait: None,
            straggler_waits: 0,
            direct_votes: crate::direct_votes::DirectVotes::new(crate::direct_votes::VoteTransport::from_env()),
            vote_rules: n42_h2_consensus::VoteRules::TODAY,
            vote_hello: None,
            build_throttle: None,
            last_drain: (0, 0, 0, ""),
            proposed_view: None,
            broadcast_proposal_view: None,
            item6_rebuilt_view: None,
            refusal_logged_views: [None; 2],
            clock_warned_view: None,
            refusal_logs: 0,
            #[cfg(test)]
            after_build_hook: None,
            meshed: false,
            checkpoint: None,
            checkpointed: None,
            floor_tried: None,
            floor_mark: None,
            floor_try: None,
            floor_commits: VecDeque::new(),
            proposal_deferred: false,
            inbound_forward: None,
            refused_inbound: None,
            body_arrived: std::collections::HashMap::new(),
            body_rx: None,
            body_pushers: None,
            always_publish_topic: n42_env::flag("N42_BLOCK_TOPIC_ALWAYS", false),
            prepare_on: None,
            committed_height: None,
            restored_committed: None,
            held_below_placed: None,
            restored_commit_check: None,
            prepare_ahead: false,
            defer_reason: None,
            header_profile: HeaderProfile::Ethereum,
            header_rules: n42_h2_consensus::HeaderRules::default(),
            last_pulled_header: None,
            native_wire: false,
            awaiting_bodies: HashSet::new(),
            unsolicited_heights: std::collections::BTreeMap::new(),
            awaiting_since: std::collections::HashMap::new(),
            last_body_age_out: None,
            compact_bodies: std::collections::HashMap::new(),
            compact_order: std::collections::VecDeque::new(),
            compact_claims: std::collections::HashMap::new(),
            body_from: std::collections::HashMap::new(),
            fill_peers: std::collections::HashMap::new(),
            fill_asked: std::collections::HashMap::new(),
            fill_rounds: std::collections::HashMap::new(),
            pending_txns_requests: Vec::new(),
            loop_spend: LoopSpend::default(),
            served_txns: tokio::sync::mpsc::channel(SERVED_REPLY_CAPACITY),
            checks,
            body_wait: std::collections::HashMap::new(),
            body_grace: body_request_grace(),
            #[cfg(test)]
            bodies_hashed: std::cell::Cell::new(0),
            direct_push: false,
            build_on_seal: n42_env::flag("N42_BUILD_ON_SEAL", false),
            view_reports: crate::view_reports::ViewReports::default(),
            view_certs: crate::view_certs::ViewCerts::default(),
            consensus_msgs: crate::consensus_msgs::ConsensusMsgs::sized(max_connected_peers, validator_count),
            consensus_msg_on,
            last_own_timeout_view: None,
            announce_timeout_view: None,
            first_on_output_view: None,
            last_proposal_sent_at: None,
            build_start_counts: [0; 4],
            body_requested_at: std::collections::HashMap::new(),
            body_requested_order: std::collections::VecDeque::new(),
            imported_height: None,
            unproven_from: None,
            live_commit: false,
            unproven_checked: false,
            announce_due: restored_view,
            announce_after_restart: restored_view,
            last_forced_layer_read: None,
            silent_keys: SilentKeys::default(),
            silent_checked_view: None,
            gossiped_timeouts: GossipedTimeouts::default(),
            arriving_direct: false,
            held_bodies: Vec::new(),
            recent_commit_qcs: std::collections::VecDeque::new(),
            check_ahead_unheld: check_ahead_unheld(),
            held_since: std::collections::HashMap::new(),
            held_warned: HashSet::new(),
            last_held_log: None,
            last_held_warn: None,
            peer_heights: std::collections::HashMap::new(),
            catch_up_retry_after: None,
            unexecuted: None,
            failed_peer: None,
            refused_range_peers: std::collections::HashMap::new(),
            sync_faults: std::collections::HashMap::new(),
            imported: HashSet::new(),
            imported_order: std::collections::VecDeque::new(),
            ready_bodies: Vec::new(),
            answered_imported: false,
            unnamed: Default::default(),
            standing_redrive: None,
            received_bodies: Vec::new(),
            body_outbox: Vec::new(),
            pending_status: Vec::new(),
            catch_up: None,
            last_catch_up_times: None,
            pending_imports: Vec::new(),
            pending_block_requests: Vec::new(),
            serve_slots: ServeSlots::shared(MAX_SERVES_PER_PEER, MAX_SERVES_IN_FLIGHT),
            header_slots: ServeSlots::shared(1, MAX_SERVES_IN_FLIGHT),
            serve_bytes: Arc::new(tokio::sync::Semaphore::new(MAX_SERVE_BYTES >> 10)),
            range_room: range_room::RangeRoom::new(largest_block),
            fill_slots: ServeSlots::shared(MAX_FILL_SERVES_PER_PEER, MAX_FILL_SERVES_IN_FLIGHT),
            fill_bytes: FillBudget::new(MAX_FILL_SERVE_BYTES >> 10),
            verified_header_qcs: std::cell::RefCell::default(),
            sync_anchor_qcs: std::cell::RefCell::default(),
            prescreened_qcs: std::cell::RefCell::default(),
            prescreened_seals: std::cell::RefCell::default(),
            sync_anchor_mode: SyncAnchorMode::from_env(),
            sync_pipeline: crate::sync_pipeline::pipeline_from_env(),
            sync_lazy_verify: crate::sync_pipeline::lazy_verify_from_env(),
            sync_batch_import: crate::sync_pipeline::batch_import_from_env(),
            sync_stall: crate::sync_pipeline::stall_from_env(),
            pulled_importer: None,
            pulled_reports: None,
            in_import: std::collections::VecDeque::new(),
            import_generation: 0,
            pull_progress_at: None,
            range_mode: None,
            sync_anchor_would_refuse: 0,
            sync_safety: crate::sync_safety::SyncSafety::default(),
            safety_halt: None,
            safety_halt_file: None,
            safety_halt_persist: crate::safety_halt::persist,
            fork_record_persist: crate::safety_halt::persist_record,
            halt_unpersisted: None,
            halt_persist_retry: HALT_PERSIST_RETRY,
            safety_halt_logged: None,
            own_key_halt_logged: None,
            execution_halt: None,
            execution_halt_persist: crate::execution_halt::persist,
            taken_halt: taken_halt::TakenHalt::default(),
            block_journal: None,
            durability_pending: Vec::new(),
            durability_retry: None,
            durability_warned: false,
            withheld_entry: Default::default(),
            handed: Default::default(),
            unchecked_commits: std::collections::HashMap::new(),
            committed_head_file: None,
            committed_head_started: false,
            committed_head_link_miss: None,
            committed_head_missed: std::collections::HashMap::new(),
            committed_head_misses: 0,
            first_commit_kept: None,
            first_commit_damaged: false,
            committed_head_unmet: None,
            committed_head_marker_owed: false,
            start_commits_apart: false,
            committed_head_aside_next: false,
            judged_commit: None,
            committed_head_looked: None,
            committed_head_held: None,
            layer_asked: None,
            layer_unanswered: None,
            layer_cut: None,
            headers_read: None,
            layer_patient: true,
            layer_pace: std::sync::Arc::default(),
            committed_head_asked: None,
            committed_head_lock: None,
            committed_head_withheld: None,
            committed_head_layer: None,
            committed_head_said: false,
            committed_head_wait_on: n42_h2_consensus::CommittedHead::Unavailable,
            committed_head_marker_written: None,
            held_commits: Vec::new(),
            held_looked: None,
            held_lost: (0, None),
            pull_released: None,
            head_looked: None,
            restored_waiting: false,
            committed_head_wait: None,
            start_anchor: None,
            recorded_locks: Vec::new(),
            start_record: committed_head::StartRecord::default(),
            restored_lock_block: None,
            sync_head: None,
            range_buckets: std::collections::HashMap::new(),
            range_rate: (RANGE_RATE_BYTES, RANGE_BURST_BYTES),
            range_rate_limited: 0,
            sync_v11_anchors: 0,
            body_store: std::collections::HashMap::new(),
            body_store_order: Vec::new(),
            elided_own: std::collections::HashMap::new(),
            elided_order: std::collections::VecDeque::new(),
            block_timestamps: std::collections::HashMap::new(),
            inbound_transactions: crate::tx_shares::TxShares::new(INBOUND_TX_CAP, INBOUND_TX_BYTES),
            outbound_transactions: None,
            gossiped_transactions: crate::tx_shares::Heard::new(REMEMBERED_TIMESTAMPS * 16),
            block_headers: std::collections::HashMap::new(),
            mobile_inbound: None,
            mobile_outbound: None,
            block_numbers: std::collections::HashMap::new(),
            block_seen: std::collections::HashMap::new(),
            timestamp_order: Vec::new(),
            fatal: None,
            void: None,
            halt_on_commit_invalid: halt_on_commit_invalid_from_env(),
            refused_own: std::collections::VecDeque::new(),
            vote_log_failures_exported: 0,
            tcs_formed_exported: 0,
            equivocations: crate::equivocations::EquivocationLog::in_memory(),
            #[cfg(feature = "test-hooks")]
            test_equivocation: None,
            refused_blocks: std::collections::HashSet::new(),
            wrong_bodies: bodies::WrongBodies::default(),
            pulled_roots: bodies::PulledRoots::default(),
            asked_last: std::collections::HashMap::new(),
            checkpoint_failures: 0,
            halt_reported: false,
        }
    }

    /// Whether a commit forkchoice the execution layer answers `Invalid`
    /// stops this node's voting and proposing (default from
    /// `N42_HALT_ON_COMMIT_INVALID`, on).
    #[must_use]
    pub const fn with_halt_on_commit_invalid(mut self, on: bool) -> Self {
        self.halt_on_commit_invalid = on;
        self
    }

    /// Records observed equivocations in `log` (`h2_validator`:
    /// `<datadir>/equivocations.jsonl`, [`crate::equivocations`]) instead of
    /// memory only; `n42_equivocations_total` starts at what it holds.
    #[must_use]
    pub fn with_equivocation_log(mut self, log: crate::equivocations::EquivocationLog) -> Self {
        metrics::counter!(crate::ops::METRIC_EQUIVOCATIONS_TOTAL).absolute(log.len() as u64);
        self.equivocations = log;
        self
    }

    /// TEST ONLY: makes this node equivocate as `config` says
    /// ([`crate::test_equivocate`], `docs/P1_EQUIVOCATION_INJECTOR.md`).
    /// Refused on a chain outside [`crate::test_equivocate::TEST_CHAIN_IDS`].
    #[cfg(feature = "test-hooks")]
    pub fn with_test_equivocation(
        mut self,
        config: crate::test_equivocate::TestEquivocation,
    ) -> Result<Self, String> {
        let chain_id = self.identity.chain_id;
        if !crate::test_equivocate::TEST_CHAIN_IDS.contains(&chain_id) {
            return Err(format!("refusing to equivocate on chain {chain_id}"));
        }
        error!(target: "n42.h2.node", injector = %config.describe(), chain_id,
               "TEST EQUIVOCATION INJECTOR ON: this validator will sign conflicting messages");
        self.test_equivocation = Some(config);
        Ok(self)
    }

    /// TEST ONLY: after `message` went out, its twin, when the injector is on
    /// and `message` is one it equivocates on: the same message for
    /// [`n42_h2_consensus::twin_block_hash`], signed by this validator, sent
    /// the same way (`target` for a vote to the leader, else to everyone).
    /// gov5's standard transport has no per-peer consensus send, so a twin
    /// proposal reaches every peer, after the real one.
    #[cfg(feature = "test-hooks")]
    fn inject_equivocation(
        &mut self,
        target: Option<u32>,
        message: &n42_h2_primitives::consensus::ConsensusMessage,
        events: &mut Vec<ServiceEvent>,
    ) {
        let Some(config) = self.test_equivocation else { return };
        if self.safety_halt.is_some() || !config.applies(message) {
            return;
        }
        let Some(twin) = self.engine.sign_equivocating_twin(message) else { return };
        let view = message.view();
        let kind = config.kind.label();
        use n42_h2_primitives::consensus::ConsensusMessage as M;
        let (first, second) = match (message, &twin) {
            (M::Vote(a), M::Vote(b)) => (a.block_hash, b.block_hash),
            (M::CommitVote(a), M::CommitVote(b)) => (a.block_hash, b.block_hash),
            (M::Proposal(a), M::Proposal(b)) => (a.block_hash, b.block_hash),
            _ => return,
        };
        error!(target: "n42.h2.node", kind, view, ?first, ?second, ?target,
               "TEST EQUIVOCATION: sending a second signed message for this view");
        metrics::counter!(crate::test_equivocate::METRIC_INJECTED_TOTAL, "kind" => kind).increment(1);
        match target {
            Some(target) => self.send_to_validator(target, twin, events),
            None => self.publish(twin, events),
        }
        events.push(ServiceEvent::EquivocationInjected { view, kind: config.kind, first, second });
    }

    /// The observed equivocations (E15), for the `n42_equivocations` RPC.
    pub fn equivocation_log(&self) -> crate::equivocations::EquivocationLog {
        self.equivocations.clone()
    }

    /// Persists one observed equivocation and counts it (E15, J2).
    fn record_equivocation(
        &self,
        evidence: n42_h2_consensus::EquivocationEvidence,
        hash1: B256,
        hash2: B256,
    ) {
        let record = crate::equivocations::EquivocationRecord::new(evidence, hash1, hash2);
        let (kind, view, validator) = (record.kind.label(), record.view, record.validator_index);
        match self.equivocations.record(record) {
            Ok(true) => {
                metrics::counter!(crate::ops::METRIC_EQUIVOCATIONS_TOTAL).increment(1);
                warn!(target: "n42.h2.node", kind, view, validator, ?hash1, ?hash2, "equivocation recorded");
            }
            Ok(false) => {}
            Err(err) => {
                error!(target: "n42.h2.node", kind, view, validator, %err, "equivocation evidence could not be written");
            }
        }
    }

    /// Counts a refused block once in `n42_blocks_refused_total` (J2).
    fn note_block_refused(&mut self, block_hash: B256, reason: &str) {
        // A halted node refuses every block for itself, not for the block.
        if self.safety_halt.is_some() {
            return;
        }
        if self.refused_blocks.len() >= 4096 {
            self.refused_blocks.clear();
        }
        if self.refused_blocks.insert(block_hash) {
            crate::ops::note_block_refused(reason);
        }
    }

    /// Puts `--consensus.void-views` in force on the node's own roads; the
    /// engine has it already ([`ConsensusEngine::set_void_views`]).
    /// `look`: what the start found of the block before the range. Another block
    /// at its height that nothing certifies is replaced: a pull starts there.
    pub fn with_void_views(mut self, look: Option<crate::void_views::HeadLook>) -> Self {
        use crate::void_views::HeadLook;
        let head_checked = look == Some(HeadLook::Holds);
        let left_proposal = matches!(look, Some(HeadLook::LeftProposal(_)));
        self.void = self.engine.void_gate().cloned().map(|gate| void_views::VoidRoads::new(gate, head_checked, left_proposal));
        self
    }

    /// Sets the chain gauges and the TC counter of J2.
    fn export_chain_metrics(&mut self) {
        if let Some(number) = self.block_numbers.get(&self.driver.head()) {
            metrics::gauge!(crate::ops::METRIC_HEAD_NUMBER).set(*number as f64);
        }
        let formed = self.engine.tcs_formed_total();
        if formed > self.tcs_formed_exported {
            metrics::counter!(crate::ops::METRIC_TC_FORMED_TOTAL).increment(formed - self.tcs_formed_exported);
            self.tcs_formed_exported = formed;
        }
    }

    /// Keeps the safety halt's evidence in `path` (`h2_validator`:
    /// `<datadir>/safety-halt.json`, [`crate::safety_halt::evidence_path`]).
    /// A file already there, or its record beside it -- or one that cannot be
    /// read -- means this node halted on a conflicting commit before: it starts
    /// halted, and writes the one of the two that is missing
    /// ([`crate::safety_halt`]).
    ///
    /// With no file there, the place must be able to keep one: a halt that
    /// could not be persisted would be forgotten by a restart, so a node
    /// that cannot write it refuses to run -- the first [`Self::step`]
    /// returns [`ServiceError::Fatal`] before anything else
    /// ([`crate::safety_halt::check_writable`]; `h2_validator` checks it
    /// before it writes anything in the directory).
    #[must_use]
    pub fn with_safety_halt_file(mut self, path: std::path::PathBuf) -> Self {
        use crate::safety_halt::{SafetyHalt, is_missing, load, load_record, record_path};
        let record_file = record_path(&path);
        let (halt, record) = (load(&path), load_record(&record_file, &self.halt_holder()));
        if let Some(SafetyHalt::NotRead { path, error }) = [&halt, &record].into_iter().flatten().find(|halt| matches!(halt, SafetyHalt::NotRead { .. })) {
            error!(target: "n42.h2.node", path = %path.display(), %error,
                "whether this node is halted cannot be read; it refuses to run, signs nothing and writes neither file. Operator: move nothing, repair the disk or the permissions, start again (docs/OPERATOR_FAULTS.md, section 11)");
            self.engine.halt_voting(SAFETY_HALT_NOT_READ);
            self.fatal.get_or_insert_with(|| (SAFETY_HALT_NOT_READ, format!("cannot read {}: {error}", path.display())));
            return self;
        }
        if let (Some(SafetyHalt::Proven(_)), Some(SafetyHalt::Unreadable { path, error } | SafetyHalt::Foreign { path, error })) = (&halt, &record) {
            error!(target: "n42.h2.node", path = %path.display(), %error,
                "the fork evidence cannot be read or is not this validator's; this node is halted. Operator: leave the file where it is and report it");
        }
        if let (Some(SafetyHalt::Unreadable { path, error }), None) = (&halt, &record)
            && let Err(err) = crate::safety_halt::persist_unreadable(&record_file, &self.halt_holder(), path, error)
        {
            error!(target: "n42.h2.node", path = %record_file.display(), %err, "{LINE_NO_RECORD}; this node is halted. Operator: move nothing in its datadir and report (R10)");
        }
        let found = match (halt, record) {
            (Some(halt @ SafetyHalt::Proven(_)), _) => Some(halt),
            (halt, record) => record.or(halt),
        };
        if found.is_none()
            && let Err(err) = crate::safety_halt::check_writable(&path)
        {
            error!(target: "n42.h2.node", path = %path.display(), %err,
                "the safety halt cannot be persisted here; this node refuses to run");
            self.fatal.get_or_insert_with(|| (
                SAFETY_HALT_UNWRITABLE,
                format!("cannot persist a safety halt at {}: {err}", path.display()),
            ));
        }
        if let Some(evidence) = found.as_ref().and_then(SafetyHalt::evidence) {
            self.halt_unpersisted = Some(HaltUnpersisted {
                evidence: evidence.clone(),
                next_try: std::time::Instant::now(),
                failures: 0,
                record: is_missing(&record_file),
                halt: is_missing(&path),
            });
        }
        self.safety_halt_file = Some(path);
        if let Some(halt) = found {
            self.persist_halt();
            self.apply_safety_halt(halt);
        }
        self.read_execution_halt();
        self.read_taken_halt();
        self
    }

    /// The fault for which this node refuses to run, when one was found by now:
    /// after [`Self::with_safety_halt_file`] that the halt's files cannot be
    /// read or written. A caller ends here, before it reads the block journal or
    /// tells the execution layer anything; [`Self::restore_block_journal`] and
    /// [`Self::step`] return the same fault.
    pub fn refusal_to_run(&self) -> Result<(), ServiceError> {
        match &self.fatal {
            Some((reason, detail)) => Err(ServiceError::Fatal { reason, detail: detail.clone() }),
            None => Ok(()),
        }
    }

    /// The chain and the validator a halt of this node belongs to.
    fn halt_holder(&self) -> crate::safety_halt::Holder {
        crate::safety_halt::Holder {
            chain_id: self.identity.chain_id,
            genesis_hash: self.identity.genesis_hash,
            validator: alloy_primitives::hex::encode(self.engine.local_public_key().to_bytes()),
        }
    }

    /// Test hook: how the halt's record is written.
    #[cfg(test)]
    pub(crate) fn with_fork_record_persist_for_tests(
        mut self,
        persist: fn(&std::path::Path, &crate::safety_halt::ForkRecord) -> std::io::Result<()>,
    ) -> Self {
        self.fork_record_persist = persist;
        self
    }

    /// Test hook: how the halt's evidence is written.
    #[cfg(test)]
    pub(crate) fn with_safety_halt_persist_for_tests(
        mut self,
        persist: fn(&std::path::Path, &crate::safety_halt::SafetyEvidence) -> std::io::Result<()>,
    ) -> Self {
        self.safety_halt_persist = persist;
        self
    }

    /// AM35: the journal a profile-1 commit vote waits on (see
    /// [`crate::block_journal`]). Without one a node answers the engine's
    /// durability requests at once: it keeps nothing across a restart
    /// anyway (no datadir, no vote log).
    #[must_use]
    pub fn with_block_journal(mut self, journal: crate::block_journal::BlockJournal) -> Self {
        self.block_journal = Some(journal);
        self
    }

    /// The block journal, if the node keeps one.
    pub const fn block_journal(&self) -> Option<&crate::block_journal::BlockJournal> {
        self.block_journal.as_ref()
    }

    /// Why this node is halted on proof of a conflicting commit, if it is.
    pub const fn safety_halt(&self) -> Option<&crate::safety_halt::SafetyHalt> {
        self.safety_halt.as_ref()
    }

    /// Enters the safety halt on `halt`, found on `source` (sync standard
    /// 3.3): the evidence is written first, then this node stops voting,
    /// proposing, importing and committing for good. A second violation
    /// after the first changes nothing (the first is the evidence kept).
    fn enter_safety_halt(&mut self, halt: &crate::sync_safety::SyncHalt, source: &str, height: Option<u64>) {
        if self.safety_halt.is_some() {
            return;
        }
        let evidence =
            crate::safety_halt::SafetyEvidence::new(halt, source, height, |hash| self.block_headers.get(hash).cloned());
        if self.safety_halt_file.is_some() {
            self.halt_unpersisted = Some(HaltUnpersisted {
                evidence: evidence.clone(),
                next_try: std::time::Instant::now(),
                failures: 0,
                record: true,
                halt: true,
            });
            self.persist_halt();
        }
        self.apply_safety_halt(crate::safety_halt::SafetyHalt::Proven(Box::new(evidence)));
    }

    /// Retries the write of a halt whose evidence is not on disk yet, when
    /// due: the node stays halted either way; an ERROR at each try until the
    /// write lands.
    pub(crate) fn retry_halt_persist(&mut self) {
        if self.halt_unpersisted.as_ref().is_some_and(|pending| std::time::Instant::now() >= pending.next_try) {
            self.persist_halt();
        }
        self.retry_execution_halt_persist();
    }

    /// Writes what of the halt is not on disk yet: the record first, then the
    /// halt file, also when the record's write failed.
    ///
    /// A failure leaves the node halted in memory and the process up: an exit
    /// would let a supervisor restart a node whose halt is not on disk,
    /// unhalted. The write is retried until it lands.
    fn persist_halt(&mut self) {
        let Some(mut pending) = self.halt_unpersisted.take() else { return };
        let Some(path) = self.safety_halt_file.clone() else { return };
        let failures = pending.failures;
        if pending.record {
            let file = crate::safety_halt::record_path(&path);
            let record = crate::safety_halt::ForkRecord { holder: self.halt_holder(), evidence: pending.evidence.clone() };
            match (self.fork_record_persist)(&file, &record) {
                Ok(()) => {
                    pending.record = false;
                    info!(target: "n42.h2.node", path = %file.display(), failures, "the fork evidence is written");
                }
                Err(err) => error!(target: "n42.h2.node", path = %file.display(), %err, failures = failures + 1,
                    "{LINE_NO_RECORD}; this node is halted and signs nothing, the halt file is written all the same and this write tried again. Operator: do not restart this validator, move nothing in its datadir, copy the log and report (R10)"),
            }
        }
        if pending.halt {
            match (self.safety_halt_persist)(&path, &pending.evidence) {
                Ok(()) => {
                    pending.halt = false;
                    if failures > 0 {
                        info!(target: "n42.h2.node", path = %path.display(), failures,
                            "{LINE_PERSISTED_NOW}; the node stays halted");
                    }
                }
                Err(err) if failures == 0 => error!(target: "n42.h2.node", path = %path.display(), %err,
                    "{LINE_NOT_PERSISTED}; halted in memory, never signing, retrying the write. Operator: do not restart this validator; fix the datadir's disk, copy the log and report (R10)"),
                Err(err) => error!(target: "n42.h2.node", path = %path.display(), %err, failures = failures + 1,
                    "{LINE_STILL_NOT_PERSISTED}; halted in memory, never signing. Operator: do not restart this validator; copy the log and report (R10)"),
            }
        }
        if pending.record || pending.halt {
            pending.failures += 1;
            pending.next_try = std::time::Instant::now() + self.halt_persist_retry;
            self.halt_unpersisted = Some(pending);
        }
    }

    /// Whether a halt's evidence is still waiting to be persisted.
    pub const fn safety_halt_unpersisted(&self) -> bool {
        self.halt_unpersisted.is_some()
    }

    /// Test hook: how often an unpersisted halt's write is retried.
    #[cfg(test)]
    pub(crate) const fn with_halt_persist_retry_for_tests(mut self, every: Duration) -> Self {
        self.halt_persist_retry = every;
        self
    }

    /// Stops everything a halted node must not do (see
    /// [`crate::safety_halt`]): the engine's votes, timeouts and proposals,
    /// the driver's imports and forkchoices, every consensus message and own
    /// body queued, the sync importer.
    fn apply_safety_halt(&mut self, halt: crate::safety_halt::SafetyHalt) {
        metrics::gauge!(crate::safety_halt::METRIC_SAFETY_HALTED, "reason" => halt.reason()).set(1.0);
        self.safety_halt = Some(halt);
        self.engine.halt_voting("commit_conflict");
        self.driver.halt();
        self.outbox.clear();
        self.lost_publish.clear();
        self.body_outbox.clear();
        self.ready_bodies.clear();
        self.held_bodies.clear();
        self.unnamed.halt();
        self.unchecked_commits.clear();
        self.say_held_commits();
        self.say_pull_released();
        self.proposal_deferred = false;
        if self.catch_up.take().is_some() {
            self.pending_imports.clear();
        }
        self.pulled_roots.forget();
        self.abandon_pulled_imports();
        self.log_safety_halt();
    }

    /// Once a minute while the member is halted on messages of its own key.
    fn log_own_key_halt(&mut self) {
        let Some(record) = self.engine.own_key_record().filter(|record| record.state.is_halt()) else { return };
        if self.own_key_halt_logged.is_some_and(|at| at.elapsed() < crate::safety_halt::HALT_LOG_EVERY) {
            return;
        }
        self.own_key_halt_logged = Some(std::time::Instant::now());
        error!(target: "n42.h2.node", view = record.view, state = ?record.state,
            "{}: this member signs nothing. Keep everything as it is and report it (docs/OPERATOR_FAULTS.md, section 10)",
            n42_h2_consensus::LINE_OWN_KEY_HALT);
    }

    /// The halt's `error!` line: both blocks, their heights and their QCs'
    /// views, and what the operator does.
    fn log_safety_halt(&mut self) {
        self.safety_halt_logged = Some(std::time::Instant::now());
        let file = self.safety_halt_file.as_ref().map(|p| p.display().to_string());
        let record = self.safety_halt_file.as_ref().map(|p| crate::safety_halt::record_path(p).display().to_string());
        match &self.safety_halt {
            Some(crate::safety_halt::SafetyHalt::Proven(e)) => error!(
                target: "n42.h2.node",
                reason = %e.reason,
                source = %e.source,
                height = ?e.height,
                first = %e.first.hash,
                first_number = ?e.first.number,
                first_qc_view = e.first.qc.view,
                first_qc_names = %e.first.qc.block_hash,
                first_origin = %e.first.origin,
                second = %e.second.hash,
                second_number = ?e.second.number,
                second_qc_view = e.second.qc.view,
                second_qc_names = %e.second.qc.block_hash,
                second_origin = %e.second.origin,
                evidence = ?file,
                ?record,
                "{LINE_HALTED} verified commit certificates contradict this node's committed chain (sync standard 3.3). \
                 This node no longer votes, proposes, imports or commits; it serves what it committed. Operator: stop \
                 every member, seal the directories as they are (delete and move nothing, put no older copy back, start \
                 this key on no other directory) and report. Moving the halt file does not free this member: \
                 fork-evidence.json beside it holds the same two certificates and halts the next start; what happens to it \
                 is decided once it is decided which chain goes on (docs/OPERATOR_FAULTS.md, section 11)"
            ),
            Some(crate::safety_halt::SafetyHalt::Unreadable { path, error } | crate::safety_halt::SafetyHalt::NotRead { path, error }) => error!(
                target: "n42.h2.node",
                path = %path.display(),
                %error,
                "{LINE_HALTED} a safety-halt evidence file is present but cannot be read; this node stays halted \
                 (fail closed). Operator: treat it as the halt it stands for (docs/OPERATOR_FAULTS.md, section 11)"
            ),
            Some(crate::safety_halt::SafetyHalt::Foreign { path, error }) => error!(
                target: "n42.h2.node",
                path = %path.display(),
                %error,
                "{LINE_HALTED} the fork evidence in this directory is of another chain or validator; this node stays \
                 halted (fail closed). Operator: seal the directory as it is and report how the file came here \
                 (docs/OPERATOR_FAULTS.md, section 11)"
            ),
            None => {}
        }
    }

    /// The block at height `at` below `from` (at `from_number`), by the
    /// parent links of headers held here; `None` past what is held or
    /// further than gov5's walk bound.
    fn header_ancestor(&self, from: B256, from_number: u64, at: u64) -> Option<B256> {
        const MAX_WALK: u64 = 4096;
        if at > from_number || from_number - at > MAX_WALK {
            return None;
        }
        let mut cursor = from;
        for number in (at + 1..=from_number).rev() {
            let header = self.block_headers.get(&cursor)?;
            if header.number != number {
                return None;
            }
            cursor = header.parent_hash;
        }
        Some(cursor)
    }

    /// A commit the engine decided, checked against this node's committed
    /// chain before anything of it is written or sent (gov5's
    /// `commitConflictsWithFloor`): `true` when it conflicts and the node
    /// is now halted. A commit whose block's height is not known here is
    /// checked again when its header arrives.
    fn commit_conflicts(&mut self, block_hash: B256, commit_qc: &QuorumCertificate) -> bool {
        let number = self.block_numbers.get(&block_hash).copied();
        let found = self
            .sync_safety
            .live_commit_conflict(number, block_hash, commit_qc, |from, n, at| self.header_ancestor(from, n, at));
        if let Some((halt, height)) = found {
            self.enter_safety_halt(&halt, "live-commit", Some(height));
            return true;
        }
        if number.is_none() && commit_qc.view != 0 {
            if self.unchecked_commits.len() >= MAX_UNCHECKED_COMMITS {
                self.unchecked_commits.clear();
            }
            self.unchecked_commits.insert(block_hash, commit_qc.clone());
        }
        false
    }

    /// Why this node no longer votes, if it does not.
    pub const fn voting_halted(&self) -> Option<&'static str> {
        self.engine.voting_halted()
    }

    /// Remembers that the execution layer called an own block INVALID, and
    /// halts voting if a quorum committed it (`certified`: the caller knows
    /// it did). Profile 1 only, as the rest of the own verdict.
    fn note_own_refusal(&mut self, block_hash: B256, reason: &str, certified: bool) {
        if !self.engine.vote_rules().leader_commit_needs_own_verdict() {
            return;
        }
        let number = self.known_height(&block_hash);
        match self.refused_own.iter_mut().find(|refused| refused.block_hash == block_hash) {
            Some(refused) => {
                refused.number = refused.number.or(number);
                refused.certified |= certified;
                refused.at = std::time::Instant::now();
                refused.now = OwnRefusal::Stands;
            }
            None => {
                if self.refused_own.len() >= MAX_REFUSED_OWN {
                    self.refused_own.pop_front();
                }
                self.refused_own.push_back(RefusedOwnBlock {
                    block_hash,
                    number,
                    reason: reason.to_owned(),
                    certified,
                    at: std::time::Instant::now(),
                    now: OwnRefusal::Stands,
                });
            }
        }
        self.tell_own_verdict(block_hash, false);
        self.halt_on_commit_refusal();
    }

    /// The execution layer answered VALID for `block_hash`, or holds it: of
    /// interest for an own block it had called INVALID.
    fn note_own_valid(&mut self, block_hash: B256) {
        let Some(at) = self.refused_own.iter().position(|r| r.block_hash == block_hash && r.now == OwnRefusal::Stands) else {
            return;
        };
        let committed = self.committed_own_refusals().any(|refused| refused.block_hash == block_hash);
        self.refused_own[at].now = OwnRefusal::ValidHeard { committed, failed: None };
    }

    /// Lifts the INVALID of an own block the execution layer has executed
    /// again and accepted: its commit then does not halt, and this node may
    /// propose it and build on it. It still casts no vote on the block, and a
    /// halt that came first stays. An answer for a block the layer holds, or
    /// one it cannot date, lifts nothing: the layer is asked for its last full
    /// execution of the block, which has to have ended after the INVALID was
    /// heard here. Each change of the answer is logged once, as an error.
    ///
    /// The question is awaited on the loop, because a commit of the block has
    /// to be judged before the next signature: at most
    /// [`EXECUTED_AGO_DEADLINE`] a question, [`EXECUTED_AGO_TRIES`] of them,
    /// and only after an INVALID on an own block. One that fails is repeated
    /// after a pause, or at once when the block is committed; the INVALID
    /// stands meanwhile, and for good after the last.
    async fn settle_own_valids(&mut self) {
        let mut at = 0;
        while let Some(refused) = self.refused_own.get(at) {
            let OwnRefusal::ValidHeard { committed, failed } = refused.now else {
                at += 1;
                continue;
            };
            let (block, refused_at) = (refused.block_hash, refused.at);
            if failed.is_some_and(|(_, ended)| ended.elapsed() < EXECUTED_AGO_PAUSE) && !self.own_block_committed(&block) {
                at += 1;
                continue;
            }
            let el = self.driver.execution_layer_arc();
            // The age is counted from before the question, so the execution is
            // never dated later than it was.
            let asked = std::time::Instant::now();
            let answer = match tokio::time::timeout(EXECUTED_AGO_DEADLINE, el.executed_ago(block)).await {
                Ok(answer) => answer.map_err(|err| err.to_string()),
                Err(_) => Err("no answer in time".to_owned()),
            };
            let ago = match answer {
                Ok(ago) => ago,
                Err(err) => {
                    let failures = failed.map_or(0, |(failures, _)| failures) + 1;
                    warn!(target: "n42.h2.node", ?block, %err, failures, "the execution layer did not say when it executed the block");
                    if failures < EXECUTED_AGO_TRIES {
                        // Judged again above: at once if it is committed.
                        self.refused_own[at].now =
                            OwnRefusal::ValidHeard { committed, failed: Some((failures, std::time::Instant::now())) };
                        continue;
                    }
                    None
                }
            };
            let executed = ago.and_then(|ago| asked.checked_sub(ago)).is_some_and(|ended| ended > refused_at);
            let halted = self.engine.voting_halted();
            let lifted = executed && !committed && halted.is_none();
            let refused = &mut self.refused_own[at];
            refused.now = if lifted { OwnRefusal::Lifted } else { OwnRefusal::Stands };
            error!(
                target: "n42.h2.node",
                ?block,
                number = ?self.block_numbers.get(&block),
                first_answer = "INVALID",
                second_answer = if executed { "VALID, executed again" } else { "VALID, no new execution on record" },
                validation_error = %refused.reason,
                lifted,
                committed_first = committed,
                halted = ?halted,
                "the execution layer's answer for this node's own block changed from INVALID to VALID; this node still \
                 casts no vote on it, and may propose it and on it only if the INVALID is lifted"
            );
            if lifted {
                // Votes on its descendants resume: a held one goes now.
                if let Err(err) = self.engine.own_block_revalidated(&block) {
                    report_engine_error(&err, "lifted own block", &mut self.fatal);
                }
            }
        }
    }

    /// Judges what the execution layer answered for own blocks, then halts
    /// voting if a commit calls for it: the two always go together, so that
    /// nothing is signed between an INVALID that stands after all and its halt.
    async fn judge_own_blocks(&mut self) {
        self.settle_own_valids().await;
        self.find_refused_heights();
        self.halt_on_commit_refusal();
        self.forget_uncommitted_refusals();
    }

    /// Looks again for the heights of the refused own blocks without one: the
    /// header may have come after the INVALID.
    fn find_refused_heights(&mut self) {
        if self.refused_own.iter().all(|refused| refused.number.is_some()) {
            return;
        }
        let mut refused_own = std::mem::take(&mut self.refused_own);
        for refused in refused_own.iter_mut().filter(|refused| refused.number.is_none()) {
            refused.number = self.known_height(&refused.block_hash);
        }
        self.refused_own = refused_own;
    }

    /// Forgets the refused own blocks the chain left behind: the committed
    /// head is at or above their height and the committed block there is
    /// another one, so they are never committed. One the held headers do not
    /// decide stays, and so does everything after a halt.
    fn forget_uncommitted_refusals(&mut self) {
        if self.refused_own.is_empty() || self.engine.voting_halted().is_some() {
            return;
        }
        let n42_h2_consensus::CommittedHead::Known { hash: head, height } = self.engine.committed_head() else { return };
        let below = |refused: &RefusedOwnBlock| !refused.certified && refused.number.is_some_and(|number| number <= height);
        let Some(lowest) = self.refused_own.iter().filter(|refused| below(refused)).filter_map(|refused| refused.number).min() else {
            return;
        };
        let mut committed = std::collections::HashMap::new();
        self.walk_down(head, lowest, |block, number| number.is_some_and(|number| committed.insert(number, block).is_none()));
        self.refused_own.retain(|refused| {
            let other = refused.number.and_then(|number| committed.get(&number)).is_some_and(|block| *block != refused.block_hash);
            let forget = below(refused) && other;
            if forget {
                info!(target: "n42.h2.node", block = ?refused.block_hash, number = ?refused.number, "an own block the execution layer called INVALID was not committed; forgotten");
            }
            !forget
        });
    }

    /// The execution layer answered INVALID for a block that arrived as a
    /// body: a block of this node's own from before a restart counts as in
    /// [`Self::note_own_refusal`]. Only on the header's own transactions: the
    /// hash names the header alone, and a forged body under it must not halt
    /// this node (the rewards were checked when the body was decoded).
    fn note_refused_body(&mut self, block: &n42_h2_net::RawGossipBlock, reason: &str, certified: bool) {
        self.lock_wish_refused(block, reason);
        let own = n42_h2_consensus::header_view(&block.header)
            .is_ok_and(|view| self.engine.leader_of_view(view) == self.engine.my_index());
        if own
            && alloy_consensus::proofs::ordered_trie_root_encoded(&block.transactions) == block.header.transactions_root
        {
            self.remember_block(block.block_hash, &block.header);
            self.note_own_refusal(block.block_hash, reason, certified);
        }
    }

    /// The own blocks the execution layer called INVALID that a quorum
    /// committed, itself or by a descendant's commit. Not one whose INVALID
    /// was lifted, or whose VALID came before its commit and is about to be
    /// judged ([`Self::settle_own_valids`]).
    fn committed_own_refusals(&self) -> impl Iterator<Item = &RefusedOwnBlock> {
        self.committed_own(|now| matches!(now, OwnRefusal::Stands | OwnRefusal::ValidHeard { committed: true, .. }))
    }

    /// Whether a quorum is known here to have committed `block_hash`, an own
    /// block the execution layer called INVALID.
    fn own_block_committed(&self, block_hash: &B256) -> bool {
        self.committed_own(|_| true).any(|refused| refused.block_hash == *block_hash)
    }

    /// Visits `from` and its ancestors with their heights, by the headers and
    /// header links held here (both bounded), down to height `floor` and while
    /// `visit` says to go on. The parent of the last held header is visited
    /// too; the height is `None` for a `from` without a header here.
    fn walk_down(&self, from: B256, floor: u64, mut visit: impl FnMut(B256, Option<u64>) -> bool) {
        let (mut cursor, mut height) = (from, None);
        loop {
            let held = self.block_headers.get(&cursor).map(|header| (header.number, header.parent_hash));
            let link = held.or_else(|| self.engine.header_link(&cursor));
            height = link.map(|(number, _)| number).or(height);
            if height.is_some_and(|height| height < floor) || !visit(cursor, height) {
                return;
            }
            let Some((number, parent)) = link.filter(|(number, _)| *number > floor) else { return };
            (cursor, height) = (parent, Some(number - 1));
        }
    }

    /// The lowest height among the refused own blocks whose state is `which`:
    /// no walk that looks for them has to go below it.
    fn lowest_refused(&self, which: impl Fn(OwnRefusal) -> bool) -> u64 {
        self.refused_own.iter().filter(|refused| which(refused.now)).map(|refused| refused.number.unwrap_or(0)).min().unwrap_or(0)
    }

    /// A pull authenticated `block_hash` as committed: marks the refused own
    /// blocks among it and its ancestors, and halts on one that stands. Called
    /// before the engine hears of the commit, which may release a held vote.
    fn note_pulled_commit(&mut self, block_hash: B256, parent: B256) {
        if self.refused_own.is_empty() {
            return;
        }
        let mut committed = vec![block_hash];
        self.walk_down(parent, self.lowest_refused(|_| true), |block, _| {
            committed.push(block);
            true
        });
        for refused in self.refused_own.iter_mut().filter(|refused| committed.contains(&refused.block_hash)) {
            refused.certified = true;
        }
        self.halt_on_commit_refusal();
    }

    /// The committed ones among the refused own blocks whose state is `which`:
    /// named by a commit certificate held here, or an ancestor of a block that
    /// is. Every road a commit is learnt by counts (a Decide, a pull, a sync
    /// answer's or a header's certificate, the start's sources).
    fn committed_own(&self, which: impl Fn(OwnRefusal) -> bool) -> impl Iterator<Item = &RefusedOwnBlock> {
        let mut committed = std::collections::HashSet::new();
        if self.refused_own.iter().any(|refused| which(refused.now)) {
            let lowest = self.lowest_refused(&which);
            for commit in self.engine.known_commits() {
                // One set for all walks: each goes down as far as any needs
                // to, so what lies below a block already seen is seen too.
                self.walk_down(commit, lowest, |block, _| committed.insert(block));
            }
        }
        self.refused_own.iter().filter(move |refused| which(refused.now)).filter(move |refused| {
            refused.certified
                || committed.contains(&refused.block_hash)
                || self.recent_commit_qcs.iter().any(|qc| qc.block_hash == refused.block_hash)
        })
    }

    /// Stops voting when consensus certified a block this node's execution
    /// layer will not follow, so its votes would no longer say anything about
    /// execution: the layer refused a commit forkchoice as `Invalid`, or it
    /// called an own block INVALID that a quorum committed, whichever of the
    /// two came first, unless a new execution accepted the block before the
    /// commit ([`Self::settle_own_valids`]). An INVALID alone does not halt,
    /// nor does `Syncing`. A later VALID does not end the halt, nor does a
    /// restart: it is kept on the disk ([`crate::execution_halt`]). The node
    /// keeps importing and following, so an operator can see where it diverged.
    ///
    /// Nothing is signed after the halt -- no vote, commit vote, Timeout,
    /// `NewView`, progress vote, proposal or view report.
    fn halt_on_commit_refusal(&mut self) {
        if self.safety_halt.is_none() {
            self.renew_execution_halt();
        }
        if !self.halt_on_commit_invalid || self.execution_halt.is_some() || self.safety_halt.is_some() {
            return;
        }
        let refused = self.committed_own_refusals().next().map(|refused| (refused.block_hash, refused.reason.clone()));
        if let Some((block, reason)) = refused {
            error!(
                target: "n42.h2.node",
                ?block,
                number = ?self.block_numbers.get(&block),
                validation_error = %reason,
                "a quorum committed a block of this node's own that its execution layer calls INVALID: execution \
                 diverges from consensus. This node stops voting and proposing and keeps following; the halt stays, \
                 also if a later execution says VALID. Operator: keep everything as it is and report the block \
                 (docs/OPERATOR_FAULTS.md, section 2); N42_HALT_ON_COMMIT_INVALID=0 disables the halt"
            );
            let number = self.block_numbers.get(&block).copied();
            self.halt_commit_invalid(block, number, reason, true);
            return;
        }
        let Some(refusal) = self.driver.first_commit_refusal().cloned() else { return };
        let number = refusal.number.or_else(|| self.block_numbers.get(&refusal.block_hash).copied());
        error!(
            target: "n42.h2.node",
            block = ?refusal.block_hash,
            number = ?number,
            validation_error = %refusal.validation_error,
            "the execution layer refused the forkchoice that commits a block: execution diverges from \
             consensus. This node stops voting and proposing and keeps following. Operator: do what \
             docs/OPERATOR_FAULTS.md, section 2, says for this node; N42_HALT_ON_COMMIT_INVALID=0 disables the halt"
        );
        self.halt_commit_invalid(refusal.block_hash, number, refusal.validation_error, false);
    }

    fn halt_commit_invalid(&mut self, block: B256, number: Option<u64>, reason: String, own_block: bool) {
        let refused = self.refused_commit(block, number, reason, own_block);
        self.enter_execution_halt(refused);
    }

    /// The record of a refused commit, as it is known now.
    fn refused_commit(&self, block: B256, number: Option<u64>, reason: String, own_block: bool) -> crate::execution_halt::RefusedCommit {
        crate::execution_halt::RefusedCommit {
            holder: self.halt_holder(),
            block,
            number,
            reason,
            own_block,
            commit_qc: self.commit_certificate_of(block),
            halted_at_ms: crate::safety_halt::now_ms(),
            executed_at_ms: None,
        }
    }

    /// Exports the vote-log failure count, applies the commit-refusal halt,
    /// and ends the loop on a fatal engine fault.
    fn check_local_faults(&mut self) -> Result<(), ServiceError> {
        let failures = self.engine.vote_log_failures_total();
        if failures > self.vote_log_failures_exported {
            metrics::counter!(METRIC_VOTE_LOG_FAILURES_TOTAL).increment(failures - self.vote_log_failures_exported);
            self.vote_log_failures_exported = failures;
        }
        self.export_chain_metrics();
        self.report_void_views();
        self.halt_on_commit_refusal();
        if self.safety_halt.is_some()
            && self.safety_halt_logged.is_none_or(|at| at.elapsed() >= crate::safety_halt::HALT_LOG_EVERY)
        {
            self.log_safety_halt();
        }
        self.log_own_key_halt();
        self.log_execution_halt();
        // However the engine came to halt -- the batch vote paths drop its
        // `Fatal` for a vote log that keeps failing, at debug -- the halt is
        // reported here, once: the gauge, and for the vote log the same
        // fatal stop the direct path gives (audit 2026-10 A-1).
        if !self.halt_reported
            && let Some(reason) = self.engine.voting_halted()
        {
            self.halt_reported = true;
            metrics::gauge!(METRIC_VOTING_HALTED, "reason" => reason).set(1.0);
            if reason == "vote_log" && self.fatal.is_none() {
                self.fatal = Some((reason, "voting halted: the vote log kept failing".to_owned()));
            }
        }
        if let Some((reason, detail)) = self.fatal.take() {
            metrics::gauge!(METRIC_FATAL, "reason" => reason).set(1.0);
            error!(
                target: "n42.h2.node",
                reason,
                %detail,
                vote_log_failures = failures,
                "fatal local fault: this validator stops. Operator: do not restart it; copy the log \
                 and report (R10, docs/OPERATOR_FAULTS.md)"
            );
            return Err(ServiceError::Fatal { reason, detail });
        }
        Ok(())
    }

    /// Runs the chain under the profile-1 header rules `rules` (the mixed
    /// production standard, B1-B15): every header that arrives -- gossip,
    /// push, by-hash, compact, range -- is checked, seal included, before it
    /// is remembered or imported, and again with the clock bound (B4) and
    /// the commit domain of its QC (B1) before a vote. On profile 1 the
    /// chain's `maxBlockBytes` becomes every carrier's block bound (B15,
    /// [`n42_h2_net::set_max_block_bytes`]). The default rules change
    /// nothing.
    pub fn with_header_rules(mut self, rules: n42_h2_consensus::HeaderRules) -> Self {
        if rules.is_profile1()
            && let Err(existing) = n42_h2_net::set_max_block_bytes(rules.max_block_bytes)
        {
            warn!(target: "n42.h2.node", existing, wanted = rules.max_block_bytes, "the block size bound was already set; it stays");
        }
        // AM46: a Profile-1 chain anchors its view timers on the slot grid
        // (none when `blockIntervalMs` is 0: the timer is then armed at
        // entry, which is the rule's `anchor = entry`).
        self.engine.pacemaker_mut().set_slot_grid(if rules.is_profile1() { rules.slot_grid } else { None });
        // A pull's answer names its blocks only as far as a certificate
        // covers them: on Profile 1 no other block of it is executed.
        if rules.is_profile1() && self.sync_anchor_mode != SyncAnchorMode::Enforce {
            warn!(target: "n42.h2.node", mode = ?self.sync_anchor_mode, "N42_SYNC_ANCHOR is enforced on a profile-1 chain");
            self.sync_anchor_mode = SyncAnchorMode::Enforce;
        }
        self.header_rules = rules;
        self
    }

    /// Runs this node under gov5's `HotStuff` header profile.
    ///
    /// Blocks it builds are finished before they are proposed — the view
    /// stamped into the extra data, the seal signed with `key`, the ommers
    /// hash and difficulty set to what gov5's producer writes — and blocks it
    /// receives are decoded under the same profile. What a Go fleet member
    /// does, so the two can share a chain.
    pub fn with_gov5_h2_profile(mut self, key: n42_h2_primitives::bls::BlsSecretKey) -> Self {
        self.header_profile = HeaderProfile::Gov5H2;
        self.native_wire = true;
        // The build chain seals a header with this key before the proposal
        // path does, and must produce the identical header; it is kept only
        // for the profile whose sealing rule is known here.
        self.chain_seal_key = Some(key.clone());
        self.refresh_header_qc();
        let header_qc = Arc::clone(&self.header_qc);
        self.driver.set_payload_normalizer(move |payload, header, view| {
            let number = header.map_or(payload.payload.as_v1().block_number, |h| h.number);
            let qc = HeaderQc::for_block(&header_qc, number, view);
            match header {
                Some(header) => n42_h2_consensus::normalize_to_gov5_h2_from_header_with_qc(
                    header.clone(),
                    payload,
                    view,
                    &qc,
                    Some(&key),
                ),
                None => {
                    envelope_seal_allowed(n42_h2_consensus::profile1_body_rules())?;
                    n42_h2_consensus::normalize_to_gov5_h2_with_header_with_qc(payload, view, &qc, Some(&key))
                }
            }
            .map(|(data, header)| {
                // Sealed only in its view, whose vote is on record
                // (`SEAL_AHEAD`, `ConsensusEngine::reserve_proposal`).
                n42_h2_consensus::log_own_signature("seal", view, Some(header.hash_slow()));
                (data, Some(header))
            })
            .map_err(|e| e.to_string())
        });
        // The body of a block sealed ahead is encoded ahead too, with the
        // very function `publish_body` uses for an own block.
        self.driver.set_own_body_encoder(|execution, header| {
            // The process's rules: h2_validator refuses to start where they
            // differ from the header rules (set after this).
            Some(alloy_primitives::Bytes::from(encode_own_body(execution, header, n42_h2_consensus::profile1_body_rules())))
        });
        self
    }

    /// Re-reads the engine's last committed QC into the bytes this node
    /// embeds in the headers it seals, when it has moved.
    ///
    /// The higher of the placed commit's own, verified certificate and the
    /// engine's last one ([`Self::carried_commit`]).
    ///
    /// The engine's `last_committed_qc` is only ever set from a commit-domain
    /// certificate: the `CommitQC` this node formed from round-two commit votes
    /// (`try_form_commit_qc`, signed over `commit_message`) or the one a
    /// Decide carried and that verified under the commit domain
    /// (`verify_commit_qc_with_profile`), or the same restored from the
    /// checkpoint. gov5's `maybeCommitFromHeaderQC` requires exactly that
    /// domain to canonicalize a catching-up node from a header. The view-0
    /// genesis sentinel embeds nothing, as gov5's `buildHeaderExtra(view,
    /// nil)`. A certificate that does not encode keeps the previous bytes.
    #[allow(clippy::needless_pass_by_ref_mut)] // hot-path method; the receiver is kept
    fn refresh_header_qc(&mut self) {
        // A pull or a `commit_qc/1` answer moves the placed commit, not the engine's last one.
        let view = self.engine.current_view();
        let placed = self.engine.placed_commit().filter(|(hash, _, qc)| qc.block_hash == *hash && qc.view < view);
        let placed = placed.map(|(_, _, qc)| qc.clone());
        let carried = self.carried_commit().into_iter().chain(placed).max_by_key(|qc| qc.view);
        let mut held = self.header_qc.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // A restored QC that failed its check embeds nothing, as genesis.
        let Some(qc) = carried else {
            held.view = 0;
            held.current = Vec::new();
            return;
        };
        if held.view == qc.view {
            return;
        }
        match wire_bridge::qc_to_wire(&qc)
            .map_err(|err| err.to_string())
            .and_then(|wire| n42_h2_wire::h2_wire::encode_h2_qc(&wire).map_err(|err| err.to_string()))
        {
            Ok(bytes) => {
                held.view = qc.view;
                held.current = bytes;
            }
            Err(err) => {
                warn!(target: "n42.h2.node", view = qc.view, %err, "the committed QC does not encode; headers keep the previous one");
            }
        }
    }

    /// Turns the pipelined catch-up on or off, in place of
    /// `N42_SYNC_PIPELINE` (see [`crate::sync_pipeline`]).
    pub const fn with_sync_pipeline(mut self, on: bool) -> Self {
        self.sync_pipeline = on;
        self
    }

    /// Sets how the range catch-up treats pulled blocks no verified anchor
    /// covers, in place of `N42_SYNC_ANCHOR` (see [`crate::sync_anchor`]).
    pub const fn with_sync_anchor_mode(mut self, mode: SyncAnchorMode) -> Self {
        self.sync_anchor_mode = mode;
        self
    }

    /// Sets the header shape used on the block topic.
    ///
    /// [`HeaderProfile::Ethereum`] is what this node's own builder produces
    /// and is the default; a fleet shared with gov5 nodes needs
    /// [`HeaderProfile::Gov5H2`] at both ends, which the builder does not emit
    /// yet.
    pub const fn with_header_profile(mut self, profile: HeaderProfile) -> Self {
        self.header_profile = profile;
        self
    }

    /// Persists consensus state at every commit.
    ///
    /// Called *before* the commit is handed to the execution layer, because
    /// finality announced over the Engine API cannot be withdrawn: a node that
    /// finalises a block and then restarts without a record of it points its
    /// forkchoice at an earlier block and is refused. If the writer returns an
    /// error the commit does not reach the execution layer at all — better a
    /// stalled node than one whose execution layer has finalised more than its
    /// consensus can prove.
    pub fn with_checkpoint(
        mut self,
        writer: impl Fn(&ConsensusEngine) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.checkpoint = Some(Box::new(writer));
        self
    }

    /// Makes this node produce blocks when it is leader.
    ///
    /// The closure is called with a [`ProposalContext`] — the view, the head,
    /// and the head's timestamp when known — and returns the attributes to
    /// build under. Without it the node votes on other members'
    /// proposals but never makes one — a valid way to run, and the safe default,
    /// since a node that proposes garbage is worse than one that proposes
    /// nothing.
    ///
    /// Returning `None` declines to propose for this view, and the node asks
    /// again on the next step. That is the answer to the constraint below: an
    /// Engine API timestamp is a whole second, and HotStuff-2 commits in tens of
    /// milliseconds, so a leader that always proposes runs the chain's clock
    /// into the future until the execution layer refuses the blocks.
    ///
    /// **The timestamp must be strictly greater than the parent block's, and
    /// must not be ahead of wall clock.** Returning `now()` unconditionally
    /// gives two consecutive blocks the same second: the execution layer accepts
    /// the forkchoiceUpdated, never finishes the build, and `getPayload` blocks
    /// until the view times out, with nothing in the logs but a slow call.
    /// Forcing the timestamp forward instead runs it past the local clock, and
    /// the execution layer rejects the block outright. Between those two, a
    /// leader proposes about once a second and declines in between.
    pub fn with_payload_attributes(
        mut self,
        attributes: impl Fn(ProposalContext) -> Option<PayloadAttributes> + Send + Sync + 'static,
    ) -> Self {
        self.payload_attributes = Some(Arc::new(attributes));
        self
    }

    /// Also hands each block body straight to every connected member, rather
    /// than only publishing it to the mesh.
    ///
    /// Measured on a seven-node fleet: a body reaches a follower in 30 ms at
    /// the median and 1.1 s at the p90, and the p90 is the mesh queueing rather
    /// than the bytes — encoding and compressing a whole 480M-gas block is
    /// 4 ms. The topic remains the fallback for members this node is not
    /// connected to and for every gov5 member.
    pub const fn with_direct_block_push(mut self, enabled: bool) -> Self {
        self.direct_push = enabled;
        self
    }

    /// Sizes the re-ask interval from the chain's block pacing.
    ///
    /// The service cannot see the pacing — it lives in the attributes builder,
    /// which answers `None` until the deadline passes — so the caller that
    /// knows it says so. Without this the re-ask is a constant and quantises
    /// the interval it is meant to be polling; see [`PROPOSE_RETRY`].
    pub fn with_block_pacing(mut self, pacing: Duration) -> Self {
        self.propose_retry = (pacing / PROPOSE_RETRY_FRACTION)
            .clamp(PROPOSE_RETRY_FLOOR, PROPOSE_RETRY);
        self.block_pacing = (!pacing.is_zero()).then_some(pacing);
        self
    }

    /// Lets the followers outside the quorum keep up. A quorum is 2f+1 of the
    /// set, so a leader whose blocks import faster on 2f+1 members than on
    /// the rest keeps proposing on their votes while the rest fall behind by
    /// one block per view -- and the next leader, if it is one of them,
    /// cannot propose until it has caught up: round 43 measured 10-40 s
    /// stalls at every tenure handover at 300 ms pacing against a 410-470 ms
    /// import. With a grace the leader, before proposing view v+1, waits
    /// until every validator's Round 1 vote for v has arrived or `grace` has
    /// passed since v was decided. Local policy: the protocol is untouched.
    pub fn with_straggler_grace(mut self, grace: Duration) -> Self {
        self.straggler_grace = (!grace.is_zero()).then_some(grace);
        // The followers' side of it: a block imported after its view passed
        // still tells that view's leader (a progress vote, not a vote).
        self.engine.set_progress_votes(self.straggler_grace.is_some());
        self
    }

    /// Verifies votes in same-message batches at each transport drain's end
    /// instead of one pairing per vote (`N42_VOTE_AGGREGATE_VERIFY=1`, read
    /// by [`Self::new`]; see `n42_h2_consensus`'s `vote_batch`). Local: the
    /// wire and what a vote attests are unchanged.
    pub fn with_vote_aggregate(mut self, on: bool) -> Self {
        self.engine.set_vote_aggregate(on);
        self
    }

    /// Chooses how votes travel (`N42_VOTE_TRANSPORT`, read by
    /// [`Self::new`]); see [`crate::direct_votes`].
    ///
    /// Under profile 1 ([`Self::with_vote_rules`]) every vote goes by the
    /// consensus topic alone: `gossip` whatever is asked.
    pub fn with_vote_transport(mut self, mode: crate::direct_votes::VoteTransport) -> Self {
        let mode = if self.vote_rules.direct_votes_allowed() { mode } else { crate::direct_votes::VoteTransport::Gossip };
        self.direct_votes = crate::direct_votes::DirectVotes::new(mode);
        self
    }

    /// Sets the profile-1 vote rules ([`n42_h2_consensus::VoteRules`]) on
    /// this node: the engine's Round 1 and `CommitVote` gates and its progress
    /// votes, the driver's vote before the slot and settlement tags, and the
    /// vote transport (E16: every vote is published on the consensus topic;
    /// `/n42/vote/1` is not a standard protocol). Once, before the node runs;
    /// the default is today's behaviour.
    pub fn with_vote_rules(mut self, rules: n42_h2_consensus::VoteRules) -> Self {
        self.vote_rules = rules;
        self.engine.set_vote_rules(rules);
        self.driver.set_vote_rules(rules);
        // The committed-head vote rule: Profile 1 only. C is unavailable
        // (every endorsement waits) until the first step seeds it.
        if rules.profile1 {
            self.engine.enable_committed_head_rule();
        }
        // Gate 5 of the standard (section 6, AM22) needs batched vote
        // verification in every client before 100 validators: on profile 1
        // it is the default, `N42_VOTE_AGGREGATE_VERIFY=0` still turns it off.
        self.engine.set_vote_aggregate(vote_aggregate_default(rules));
        if !rules.direct_votes_allowed()
            && self.direct_votes.mode() != crate::direct_votes::VoteTransport::Gossip
        {
            warn!(target: "n42.h2.node", "direct votes are not available on a profile-1 chain; votes go by the consensus topic");
            self.direct_votes = crate::direct_votes::DirectVotes::new(crate::direct_votes::VoteTransport::Gossip);
        }
        self
    }

    /// v1.4 V14-1 (Profile 1 only): `serve` answers view-report requests
    /// from any peer at most once a second each, never under the E < S
    /// silence; members (the configured fleet's peers, the set's
    /// `p2p_peer_id`s, peers a verified vote hello maps to a validator, or
    /// [`Self::add_view_report_member`]) are never evicted from the limiter; `collect` (a
    /// start with no journal and no operator floor) asks the peers in rounds
    /// until 2f + 1 counted replies of one round give N0, then sets the vote
    /// floor `VAT(N0)`. Until then the engine abstains: it signs nothing.
    /// `allowed`: this start may take a floor from reports, at once with
    /// `collect` or later, when one is given up; never without it.
    pub fn with_view_reports(mut self, serve: bool, collect: bool, allowed: bool) -> Self {
        if allowed {
            self.view_reports.allow();
        }
        if serve {
            // Members: the configured fleet's peers and any peer id the
            // validator set names (`p2p_peer_id`); hellos add more later.
            let named: Vec<PeerId> = self
                .engine
                .epoch_manager()
                .current_validator_set()
                .validator_infos()
                .iter()
                .filter_map(|info| info.p2p_peer_id.as_deref()?.parse().ok())
                .collect();
            self.view_reports.serve(self.transport.fleet_peer_ids().iter().copied().chain(named));
        }
        if collect {
            self.view_reports.collect(&self.engine);
        }
        self
    }

    /// Tracks `peer` as a member for view-report serving (a static mesh
    /// whose peer ids are known out of band); a member for `view_cert` too.
    pub fn add_view_report_member(&mut self, peer: PeerId) -> bool {
        self.view_certs.add_member(peer);
        self.view_reports.add_member(peer)
    }

    /// `/rpc/view_cert/1` (`docs/spec/VIEW_CERT_V1.md` draft 5, Profile 1):
    /// serves this node's highest entering certificate to any connected
    /// peer (one reply per peer per second, at most `2(n - 1) + 8` in total
    /// to peers not mapped to a member, also under the E < S silence) and, while stuck in a view after its own
    /// Timeout, asks the connected members plus at most `n` unmapped
    /// connected peers per step for one (R3). Members (peers mapped to a
    /// validator) are the configured fleet's peers, the set's
    /// `p2p_peer_id`s and peers a verified vote hello maps to a validator.
    pub fn with_view_certs(mut self, enabled: bool) -> Self {
        if enabled {
            let named: Vec<PeerId> = self
                .engine
                .epoch_manager()
                .current_validator_set()
                .validator_infos()
                .iter()
                .filter_map(|info| info.p2p_peer_id.as_deref()?.parse().ok())
                .collect();
            let view = self.engine.current_view();
            self.view_certs.enable(view, self.transport.fleet_peer_ids().iter().copied().chain(named));
        }
        self
    }

    /// The `view_cert` state (tests, diagnostics).
    pub const fn view_certs(&self) -> &crate::view_certs::ViewCerts {
        &self.view_certs
    }

    /// The validator count of the current view's set (R2's `G`, R3's `n`).
    fn view_cert_set_size(&self) -> usize {
        self.engine.epoch_manager().validator_set_for_view(self.engine.current_view()).len() as usize
    }

    /// Sends one `view_cert` request per peer, for the current view.
    fn ask_view_certs(&mut self, peers: Vec<PeerId>) {
        let view = self.engine.current_view();
        for peer in peers {
            debug!(target: "n42.h2.node", %peer, view, "view_cert: asking");
            self.transport.request_view_cert(peer, view);
        }
    }

    /// The scheduled `view_cert` ask (R3(b)), when due.
    fn view_cert_round(&mut self) {
        let peers = self.transport.connected_peer_ids();
        let n = self.view_cert_set_size();
        let ask = self.view_certs.due(std::time::Instant::now(), &peers, n);
        self.ask_view_certs(ask);
    }

    /// R3(a): a peer came up (or became mapped to a member); asked once if
    /// the start view's window is open.
    fn view_cert_peer_up(&mut self, peer: PeerId) {
        if self.transport.connected_peer_ids().contains(&peer)
            && self.view_certs.on_peer_up(&peer, std::time::Instant::now())
        {
            self.ask_view_certs(vec![peer]);
        }
    }

    /// The V14-1 state (tests, diagnostics).
    pub const fn view_reports(&self) -> &crate::view_reports::ViewReports {
        &self.view_reports
    }

    /// Starts a V14-1 round when one is due.
    fn view_report_round(&mut self) {
        if !self.is_halted() {
            self.view_reports.say_what_is_needed(&self.engine, std::time::Instant::now());
        }
        let peers = self.transport.connected_peer_ids();
        for (peer, nonce) in self.view_reports.due_round(std::time::Instant::now(), &peers) {
            self.transport.request_view_report(peer, nonce);
        }
    }

    /// The vote rules in force; see [`Self::with_vote_rules`].
    pub const fn vote_rules(&self) -> n42_h2_consensus::VoteRules {
        self.vote_rules
    }

    /// Holds this leader's proposals back while its execution layer carries
    /// too many unpersisted blocks (see [`crate::build_throttle`]). Local
    /// policy: the protocol and the wire are untouched, and a held leader
    /// keeps voting and importing.
    pub fn with_build_throttle(mut self, throttle: crate::build_throttle::BuildThrottle) -> Self {
        self.build_throttle = Some(throttle);
        self
    }

    /// Gossips the transactions this node's execution layer admits to its
    /// pool, read from its public JSON-RPC at `rpc_url` — the Engine API's
    /// auth endpoint accepts transactions but does not list them. Polled
    /// with `eth_newPendingTransactionFilter`; a Go leader seals what it
    /// hears here, exactly as a Rust leader seals what it hears from the
    /// Go members.
    pub fn with_transaction_source(mut self, rpc_url: url::Url) -> Self {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(crate::tx_source::poll_pending_transactions(rpc_url.clone(), tx));
        self.outbound_transactions = Some(rx);
        // The inbound direction of the same arrangement, and the same RPC. It
        // gets its own task rather than a turn in the loop for the reason on
        // `forward_transactions`: waiting for the pool is waiting with the
        // transport unread, and this is the one piece of work here whose size
        // the fleet sets rather than the chain.
        let (forward_tx, forward_rx) = mpsc::channel(TX_FORWARD_QUEUE);
        let (refused_tx, refused_rx) = mpsc::channel(TX_REFUSED_QUEUE);
        tokio::spawn(crate::tx_source::forward_transactions(rpc_url, forward_rx, Some(refused_tx)));
        self.inbound_forward = Some(forward_tx);
        self.refused_inbound = Some(refused_rx);
        self
    }

    /// Hands gossiped transactions to the execution layer over `door`, its
    /// authenticated transport, as gossip, so its pool takes them as external
    /// transactions; to `rpc_url`, the public JSON-RPC, when the execution
    /// layer has no method for it. Goes after
    /// [`Self::with_transaction_source`] and replaces only the inbound
    /// forwarder it set up. See
    /// [`crate::tx_source::forward_gossiped_transactions`].
    pub fn with_gossip_door<T: n42_h2_el_rpc::JsonRpcTransport>(mut self, door: T, rpc_url: url::Url) -> Self {
        let (forward_tx, forward_rx) = mpsc::channel(TX_FORWARD_QUEUE);
        let (refused_tx, refused_rx) = mpsc::channel(TX_REFUSED_QUEUE);
        tokio::spawn(crate::tx_source::forward_gossiped_transactions(door, rpc_url, forward_rx, Some(refused_tx)));
        self.inbound_forward = Some(forward_tx);
        self.refused_inbound = Some(refused_rx);
        self
    }

    /// Relays gov5's mobile-verification topics: messages from them are
    /// handed to `inbound` (dropped when it is full, never awaited), and what
    /// arrives on `outbound` is published. The transport must have joined the
    /// topics (`TransportConfig::mobileverify`).
    pub fn with_mobile_gossip(
        mut self,
        inbound: mpsc::Sender<(n42_h2_net::MobileTopic, Vec<u8>)>,
        outbound: mpsc::Receiver<(n42_h2_net::MobileTopic, Vec<u8>)>,
    ) -> Self {
        self.mobile_inbound = Some(inbound);
        self.mobile_outbound = Some(outbound);
        self
    }

    /// Hands gossiped transactions to the execution layer's binary ingest
    /// instead of its JSON-RPC. The outbound direction is unchanged, so this
    /// goes after [`Self::with_transaction_source`] and replaces only the
    /// inbound forwarder it set up. See
    /// [`crate::tx_source::forward_transactions_over_ingest`] for why.
    pub fn with_transaction_ingest(mut self, addr: String, connections: usize) -> Self {
        let (forward_tx, forward_rx) = mpsc::channel(TX_FORWARD_QUEUE * 4);
        let (refused_tx, refused_rx) = mpsc::channel(TX_REFUSED_QUEUE);
        tokio::spawn(crate::tx_source::forward_transactions_over_ingest(addr, forward_rx, connections, Some(refused_tx)));
        self.inbound_forward = Some(forward_tx);
        self.refused_inbound = Some(refused_rx);
        self
    }

    /// The transport, for dialing more peers or reading mesh state.
    pub const fn transport(&self) -> &H2V4Transport {
        &self.transport
    }

    /// The transport, mutably.
    pub const fn transport_mut(&mut self) -> &mut H2V4Transport {
        &mut self.transport
    }

    /// The consensus engine.
    pub const fn engine(&self) -> &ConsensusEngine {
        &self.engine
    }

    /// Hands the driver a block body it asked for via
    /// [`ServiceEvent::PayloadMissing`].
    pub fn cache_payload(
        &mut self,
        block_hash: B256,
        payload: alloy_rpc_types_engine::ExecutionData,
    ) {
        self.driver.cache_payload(block_hash, payload);
    }

    /// Profile 1: tells the transport the latest commit QC's view (AM36
    /// item 6), and after it the view this node is in, which says that both
    /// are given. An atomic store each; nothing without profile 1.
    fn raise_view_hints(&self) {
        if let Some(hint) = &self.commit_view_hint
            && let Some(qc) = self.engine.trusted_last_committed_qc()
        {
            hint.raise(qc.view);
        }
        if let Some(hint) = &self.current_view_hint {
            hint.raise(self.engine.current_view());
        }
    }

    /// Runs one iteration: waits for the next thing to happen, handles it, and
    /// drains everything it caused.
    ///
    /// Returns the events worth reporting. Callers that just want the node to
    /// run can loop on this and ignore the result.
    pub async fn step(&mut self) -> Result<Vec<ServiceEvent>, ServiceError> {
        let mut events = Vec::new();
        // A restored commit QC that fails its check (corrupt local consensus
        // state) and a halt location found unwritable at start end the run
        // before anything else: nothing is signed or written.
        self.check_restored_commit();
        if self.fatal.is_some() {
            self.check_local_faults()?;
        }
        self.retry_halt_persist();
        if !self.committed_head_started {
            Box::pin(self.start_committed_head()).await;
            self.layer_patient = false;
        }
        self.halt_on_found_conflict();
        // Boxed: the step future is near the limit of a test thread's stack.
        Box::pin(self.fill_committed_head_links()).await;
        self.report_committed_head_wait(std::time::Instant::now());
        self.report_checks(std::time::Instant::now());
        self.hold_view_clock_until_meshed();

        // Drain, then propose, then drain again — before waiting, not after.
        //
        // HotStuff-2 is responsive: a leader that has just formed a QC proposes
        // for the next view immediately. Deferring the attempt until after the
        // select makes it wait for some unrelated event first, and a leader that
        // has just committed has none coming, so it sits until the view times
        // out and the round is lost.
        //
        // The leading drain is what makes the view current: the commit that
        // ended the last round may still be sitting in the output channel, and
        // proposing before reading it proposes for the view just finished, which
        // the guard then skips.
        let mut still_advancing = false;
        for remaining in (0..MAX_PROPOSALS_PER_STEP).rev() {
            self.drain_outputs(&mut events).await?;
            let before = self.engine.current_view();
            self.propose_if_leader(&mut events).await?;
            self.drain_outputs(&mut events).await?;
            self.flush_prepare().await;
            // A commit lands in the drain *after* the proposal that caused it,
            // so one step can span several views. Stopping at one proposal per
            // step means the next view's proposal waits for the select to
            // return, and a leader that just committed has nothing else coming —
            // so it waits for a timeout it never needed.
            if self.engine.current_view() == before {
                break;
            }
            still_advancing = remaining == 0;
        }
        self.raise_view_hints();

        // A range reply half imported is finished the same way: the swarm
        // gets one poll and the step returns to import the next batch.
        if still_advancing || self.pull_has_work() {
            // The bound stopped a leader that was still making progress.
            // Blocking now would trade the rest of its views for a timeout, so
            // look at the network without waiting and come straight back —
            // skipping the look entirely would starve the transport of a node
            // that always has something to propose.
            tokio::select! {
                biased;
                event = self.transport.next_event() => {
                    let Some(event) = event else {
                        return Err(ServiceError::TransportEnded);
                    };
                    self.handle_transport_event(event)?;
                }
                () = std::future::ready(()) => {}
            }
            self.drain_checks();
            self.drain_commit_reports(&mut events).await?;
            // The own imports' reports too: a leader that keeps advancing
            // returns here every step and never reaches the select below,
            // and a commit the driver holds for an own import runs only on
            // that import's report.
            self.drain_own_import_reports(&mut events).await?;
            self.drain_outputs(&mut events).await?;
            self.forward_inbound_transactions();
            self.flush_outbox(&mut events);
            // A fault the engine raised in this step ends it here too: the
            // fast path is the one a node under load takes every step.
            self.check_local_faults()?;
            return Ok(events);
        }

        // A fault raised above ends the step here, not after the next event.
        self.check_local_faults()?;

        // Arm from the pacemaker every iteration rather than holding one sleep
        // across views: a commit resets the deadline, and a sleep armed for the
        // old view would fire late or not at all.
        let timeout = self.engine.pacemaker().timeout_sleep();
        tokio::pin!(timeout);
        // The re-ask while a proposal is deferred, and the pacing tick when
        // that is what it waits for: a sleep to the tick itself rather than a
        // poll every `propose_retry` (10 ms at 100 ms pacing, the floor),
        // which put the proposal a median 5.6 ms after the tick (loop289).
        let retry_at = tokio::time::Instant::now() + self.propose_retry;
        let tick = self.deferred_pacing_tick();
        let propose_at = tick.map_or(retry_at, |tick| retry_at.min(tick));
        let on_tick = tick.is_some_and(|tick| tick <= retry_at);
        let late_at = self.late_rebuild_at().map(tokio::time::Instant::from_std);
        let (propose_at, on_tick) = match late_at {
            Some(late) if late < propose_at => (late, false),
            _ => (propose_at, on_tick),
        };
        let retry_import_at = self.retry_wake().map(tokio::time::Instant::from_std);
        let retry_durable_at = self.durability_wake(std::time::Instant::now()).map(tokio::time::Instant::from_std);
        // What the last drain left can go, one import a drain.
        let blocks_left = !self.ready_bodies.is_empty();
        self.name_bodies_to_keep();
        // An unpersisted halt's next write: retried at the top of the step.
        let halt_retry_at = self.halt_unpersisted.as_ref().map(|pending| pending.next_try);
        let halt_retry_at = halt_retry_at.into_iter().chain(self.execution_halt_retry_at()).min().map(tokio::time::Instant::from_std);
        let layer_again_at = self.layer_again_at().map(tokio::time::Instant::from_std);
        let needs_a_floor = !self.is_halted() && self.view_reports.needs_an_operator(&self.engine);
        let outbound = self.outbound_transactions.as_mut();
        let mobile_outbound = self.mobile_outbound.as_mut();
        let body_rx = self.body_rx.as_mut();
        let own_imports = self.own_imports.as_mut();
        let own_import_ends = self.own_import_ends.as_mut();
        let foreign_imports = self.foreign_imports.as_mut();
        let commit_reports = self.commit_reports.as_mut();
        let pulled_reports = self.pulled_reports.as_mut();
        let layer_asked = self.layer_asked.as_mut();
        let pull_ticks = !self.in_import.is_empty()
            || self.catch_up.as_ref().is_some_and(|c| c.sched.is_some() || c.again_at.is_some());
        // Any view change cancels the pending asks, also one that reached
        // the loop without a ViewChanged output.
        self.view_certs.on_view(self.engine.current_view());
        let view_cert_at = self.view_certs.next_due().map(tokio::time::Instant::from_std);
        let view_report_due = self.view_reports.is_collecting() || needs_a_floor;
        let view_report_at = self
            .view_reports
            .next_round_at()
            .or_else(|| self.view_reports.say_at())
            .map_or_else(tokio::time::Instant::now, tokio::time::Instant::from_std);
        let checks_at = self.checks.wake_at(std::time::Instant::now()).map(tokio::time::Instant::from_std);

        tokio::select! {
            () = tokio::time::sleep_until(halt_retry_at.unwrap_or_else(tokio::time::Instant::now)), if halt_retry_at.is_some() => {
                self.retry_halt_persist();
            }
            batch = async {
                match pulled_reports {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // The pulled blocks' importer reported a run: the head moves
                // once for it, and the pull screens and releases more.
                if let Some(batch) = batch {
                    let at = std::time::Instant::now();
                    self.drain_pulled_imports(&mut events, Some(batch)).await;
                    self.loop_spend.note("pulled_report", at);
                }
            }
            () = tokio::time::sleep_until(view_report_at), if view_report_due => {
                self.view_report_round();
            }
            () = tokio::time::sleep_until(view_cert_at.unwrap_or_else(tokio::time::Instant::now)), if view_cert_at.is_some() => {
                self.view_cert_round();
            }
            () = tokio::time::sleep_until(retry_import_at.unwrap_or_else(tokio::time::Instant::now)), if retry_import_at.is_some() => {
                // An import's pause has passed: the next drain starts it
                // again.
            }
            () = tokio::time::sleep_until(retry_durable_at.unwrap_or_else(tokio::time::Instant::now)), if retry_durable_at.is_some() => {
                // A commit vote waits for a block that could not be
                // journalled yet: the next drain tries it again.
            }
            () = tokio::time::sleep(PULL_TICK), if pull_ticks => {
                // A pipelined pull's deadlines and stall watchdog are looked
                // at in the drain below, also when nothing else happens.
            }
            commit = async {
                match commit_reports {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // A commit forkchoice the driver sent from a task: the head,
                // the payload removal and the `Finalized` the awaited call
                // applied when it returned, applied now.
                if let Some(report) = commit {
                    let at = std::time::Instant::now();
                    for action in self.driver.finish_commit(report).await {
                        self.apply_driver_action(action, &mut events)?;
                    }
                    self.loop_spend.note("commit_report", at);
                }
            }
            verdict = async {
                match foreign_imports {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // A follower import that ran on a task: the same action an
                // awaited import returns, applied now.
                if let Some(report) = verdict {
                    let at = std::time::Instant::now();
                    for action in self.driver.finish_execute(report).await {
                        self.apply_driver_action(action, &mut events)?;
                    }
                    self.loop_spend.note("import_verdict", at);
                }
            }
            body = async {
                match body_rx {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(body) = body {
                    let at = std::time::Instant::now();
                    self.handle_direct_body(body);
                    self.loop_spend.note("body_in", at);
                }
            }
            event = self.transport.next_event() => {
                let Some(event) = event else {
                    return Err(ServiceError::TransportEnded);
                };
                self.handle_transport_event(event)?;
            }
            mobile = async {
                match mobile_outbound {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some((topic, data)) = mobile
                    && let Err(err) = self.transport.publish_mobile(topic, data)
                {
                    debug!(target: "n42.h2.node", %err, ?topic, "could not gossip a mobile-verification message");
                }
            }
            batch = async {
                match outbound {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(batch) = batch {
                    let count = batch.len();
                    let at = std::time::Instant::now();
                    self.publish_transactions(batch);
                    let ms = at.elapsed().as_millis() as u64;
                    if ms > 30 {
                        info!(target: "n42.h2.node", count, ms, "slow: publishing the pool's transactions");
                    }
                }
            }
            output = self.outputs.recv() => {
                let Some(output) = output else {
                    return Err(ServiceError::OutputChannelClosed);
                };
                self.handle_output(output, &mut events).await?;
                // Room was made: outputs the engine held behind a full
                // channel move on, in order.
                self.engine.release_outputs();
            }
            // Defect 17b: a fill a worker has prepared for a peer goes out
            // now, not on the drain after whatever event comes next. The
            // sender half lives on `self`, so this never ends.
            served = self.served_txns.1.recv(), if !fill_reply_on_drain() || self.pulled_roots.under_way() => {
                if let Some(served) = served {
                    self.respond_served(served);
                }
            }
            answer = async {
                match layer_asked {
                    Some(asked) => (&mut asked.task).await.ok().flatten(),
                    None => std::future::pending().await,
                }
            } => {
                self.settle_layer_answer(answer);
            }
            () = tokio::time::sleep_until(layer_again_at.unwrap_or_else(tokio::time::Instant::now)), if layer_again_at.is_some() => {
                // The next drain asks the execution layer again.
            }
            checked = self.checks.back.1.recv() => {
                if let Some(checked) = checked {
                    self.settle_check(checked);
                }
            }
            () = tokio::time::sleep_until(checks_at.unwrap_or_else(tokio::time::Instant::now)), if checks_at.is_some() => {
                // A budget has a unit again, or a far message is due.
                self.start_checks();
            }
            imported = async {
                match own_imports {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(hash) = imported {
                    self.on_own_import(hash, &mut events).await?;
                }
            }
            ended = async {
                match own_import_ends {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(end) = ended {
                    self.on_own_import_end(end, &mut events).await?;
                }
            }
            // Not this member's view to end: it signs nothing. It asks for the
            // certificate that leads on, as after an own Timeout.
            () = &mut timeout => if self.engine.vote_floor().is_abstaining() {
                self.engine.on_timeout()?;
                self.ask_for_the_way_on();
            } else {
                // A view that produced nothing advances only because of this.
                // Logged at warn, and with its cause, because this is the
                // fleet's dominant cost rather than an exceptional event: at
                // the 480M tier the median path is 442 ms and the measured
                // cycle 1,500 ms, and 0.37 timeouts a block at a 6 s
                // `baseTimeout` is the whole of that difference. Which of the
                // two shapes below it is decides what to fix.
                let view = self.engine.current_view();
                let leader = self.engine.is_current_leader();
                let proposed = self.broadcast_proposal_view == Some(view);
                let reason = view_timeout_reason(
                    leader,
                    proposed,
                    self.defer_reason,
                    self.payload_attributes.is_some(),
                    self.engine.may_propose_in(view),
                );
                warn!(target: "n42.h2.node", view, leader, proposed, reason, "view timed out");
                // A leader's build prepared ahead was on the block that just
                // went unanswered; the next proposal extends the last QC's
                // block, so that build is not the one it wants.
                if leader {
                    self.driver.discard_prepared();
                }
                metrics::counter!(crate::ops::METRIC_VIEW_TIMEOUTS_TOTAL).increment(1);
                let timed_out = self.engine.on_timeout();
                self.halt_on_found_conflict();
                timed_out?;
            },
            () = tokio::time::sleep_until(propose_at), if self.proposal_deferred => {
                // Nothing happened; the builder is asked again -- at once when
                // this was the pacing tick, else at the top of the next step.
                // Nothing arrived meanwhile, so the view is the one the
                // declined proposal was for.
                if on_tick {
                    self.propose_if_leader(&mut events).await?;
                }
            }
            // Not ready at the first look: whatever else is ready goes first,
            // a due view timer among it.
            () = tokio::task::yield_now(), if blocks_left => {
                // The drain below imports the next one.
            }
            () = tokio::time::sleep(self.body_grace), if !self.body_wait.is_empty() => {
                // A body's grace may have run out; checked below.
            }
        }
        self.request_overdue_bodies(&mut events);
        // Any other commit forkchoice that has been answered meanwhile: the
        // select takes one event, and a commit whose head has not been
        // applied is a block short of canonical.
        self.drain_commit_reports(&mut events).await?;

        // Everything the transport already has, not one event per step.
        //
        // The select above takes exactly one, and a step can spend a hundred
        // milliseconds or more awaiting the execution layer, so a node under
        // transaction gossip reads its mesh at whatever rate its own block
        // cycle runs. Block bodies then queue behind transaction batches on the
        // same mesh: measured at 6,000 senders as a median body arrival of
        // 380 ms against 32 ms at 64 senders, with the execution cost of the
        // block unchanged either way.
        // Timed in four, at info when a step is slow, because the follower's
        // import was measured to start ~180 ms after the proposal it needed had
        // been processed, with nothing logged in between. Whatever holds the
        // loop for that long is on the fleet's cycle.
        let at = std::time::Instant::now();
        let transport_events = self.drain_transport(&mut events).await?;
        let transport_ms = at.elapsed().as_millis() as u64;
        let at = std::time::Instant::now();
        self.drain_outputs(&mut events).await?;
        let outputs_ms = at.elapsed().as_millis() as u64;
        let at = std::time::Instant::now();
        self.flush_prepare().await;
        self.forward_inbound_transactions();
        self.flush_outbox(&mut events);
        let flush_ms = at.elapsed().as_millis() as u64;
        if transport_ms + flush_ms > 30 {
            let (poll_ms, handle_ms, slowest_ms, slowest_kind) = self.last_drain;
            info!(target: "n42.h2.node", transport_ms, transport_events, poll_ms, handle_ms, slowest_ms, slowest_kind, outputs_ms, flush_ms, "slow step");
        }
        self.check_local_faults()?;
        Ok(events)
    }

    /// Handles every transport event already queued, up to a bound.
    ///
    /// Bounded because the transport can always have more: an unbounded drain
    /// under sustained gossip would never return to the engine, which is the
    /// same starvation this fixes, pointed the other way.
    #[allow(clippy::needless_pass_by_ref_mut)] // hot-path method; the receiver is kept
    async fn drain_transport(&mut self, events: &mut Vec<ServiceEvent>) -> Result<usize, ServiceError> {
        let mut drained = 0;
        // The phase's time, split: polling the swarm (which runs libp2p's
        // whole state machine inline, on this loop) against handling what it
        // yielded, with the slowest single handling and its kind. A
        // follower's step after its vote measured 120-140 ms in this phase
        // with nothing logged, and the PrepareQC waited behind it (round 39).
        let mut poll = std::time::Duration::ZERO;
        let mut handle = std::time::Duration::ZERO;
        let mut slowest = (std::time::Duration::ZERO, "");
        for _ in 0..MAX_TRANSPORT_DRAIN {
            self.name_bodies_to_keep();
            // This node's own reports do not wait behind the whole drain: a
            // vote may hang on an import that has long been answered.
            if drained > 0 && drained % OWN_REPORTS_EVERY == 0 {
                self.drain_own_reports(events).await?;
            }
            self.drain_checks();
            let at = std::time::Instant::now();
            let ready = tokio::select! {
                biased;
                event = self.transport.next_event() => {
                    Some(event.ok_or(ServiceError::TransportEnded)?)
                }
                () = std::future::ready(()) => None,
            };
            poll += at.elapsed();
            match ready {
                Some(event) => {
                    let kind = transport_event_kind(&event);
                    let at = std::time::Instant::now();
                    self.handle_transport_event(event)?;
                    let took = at.elapsed();
                    handle += took;
                    if took > slowest.0 {
                        slowest = (took, kind);
                    }
                    drained += 1;
                }
                None => break,
            }
        }
        // The swarm's cost on this view's timing line: off the loop, what its
        // own task spent polling and how deep the inbound queue got; inline,
        // this drain's polls.
        let (queue_max, task_poll_us) = self.transport.take_loop_stats();
        let poll_us = if self.transport.is_off_loop() { task_poll_us } else { poll.as_micros() as u64 };
        self.engine.note_transport(queue_max, poll_us);
        // The drain boundary: the votes it queued are verified as batches.
        let at = std::time::Instant::now();
        self.flush_vote_batch();
        handle += at.elapsed();
        self.last_drain = (poll.as_millis() as u64, handle.as_millis() as u64, slowest.0.as_millis() as u64, slowest.1);
        Ok(drained)
    }

    /// Verifies the queued votes that make a quorum. Whether one left the queue.
    fn flush_vote_batch(&mut self) -> bool {
        let queued = self.engine.queued_votes();
        if queued > 0
            && let Err(err) = self.engine.flush_votes()
        {
            report_engine_error(&err, "vote batch", &mut self.fatal);
        }
        self.halt_on_found_conflict();
        self.engine.queued_votes() < queued
    }

    /// Passes gossiped transactions to the forwarder, without waiting for it.
    ///
    /// Nothing here awaits, which is the whole point: `try_send` either takes
    /// the batch or says the forwarder is behind, and a loop that blocked on
    /// either answer would be back to being deaf to its mesh while the pool
    /// thinks. See [`crate::tx_source::forward_transactions`] for what that
    /// cost.
    fn forward_inbound_transactions(&mut self) {
        self.take_refused_transactions();
        let Some(sink) = self.inbound_forward.clone() else {
            self.inbound_transactions.clear();
            return;
        };
        while !self.inbound_transactions.is_empty() {
            match sink.try_reserve() {
                Ok(place) => {
                    let batch = self.inbound_transactions.take(TX_FORWARD_MAX);
                    let offered = batch.len();
                    place.send(batch);
                    debug!(target: "n42.h2.node", offered, waiting = self.inbound_transactions.len(), "passed gossiped transactions to the forwarder");
                }
                // The pool is slower than the fleet: what waits stays for the
                // next step.
                Err(mpsc::error::TrySendError::Full(())) => return,
                Err(mpsc::error::TrySendError::Closed(())) => {
                    self.inbound_forward = None;
                    self.inbound_transactions.clear();
                    return;
                }
            }
        }
    }

    /// Takes the transactions the pool refused back out of
    /// `gossiped_transactions`: one occurrence per refusal, the oldest.
    ///
    /// A hash is remembered when its transaction is heard, before the pool
    /// has said anything, and a refused one must not stay remembered: the
    /// pool may admit the same transaction later from a local submission,
    /// and the source then reports it as this pool's own, to be gossiped.
    /// ("Already known" and "nonce too low" are not refusals and never get
    /// here; see [`crate::tx_source::refused_in_reply`].)
    ///
    /// One occurrence per refusal, not every one, for a transaction heard
    /// twice whose hearings got different verdicts: refused the first time
    /// (its sender not yet funded, a full pool) and admitted the second. The
    /// second hearing's occurrence stays, so the admitted copy is still not
    /// echoed; a transaction refused at both hearings loses both.
    ///
    /// Called every step and before every publish, so a refusal the
    /// forwarder reported before the pool's echo reached this loop is applied
    /// first. One pass over the ring per drain, whatever the refusal count.
    fn take_refused_transactions(&mut self) {
        let Some(rx) = self.refused_inbound.as_mut() else {
            return;
        };
        let mut refused: alloy_primitives::map::B256HashMap<usize> = Default::default();
        while let Ok(hashes) = rx.try_recv() {
            for hash in hashes {
                *refused.entry(hash).or_default() += 1;
            }
        }
        if refused.is_empty() {
            return;
        }
        self.gossiped_transactions.forget_oldest(refused);
    }

    /// Gossips transactions this node's pool admitted, leaving out the ones
    /// that came from the fleet in the first place (and that the pool
    /// admitted from there; see [`Self::take_refused_transactions`]).
    fn publish_transactions(&mut self, batch: Vec<Bytes>) {
        self.take_refused_transactions();
        let fresh: Vec<Bytes> = batch
            .into_iter()
            .filter(|raw| !self.gossiped_transactions.contains(&keccak256(raw)))
            .collect();
        if fresh.is_empty() {
            return;
        }
        for chunk in n42_h2_net::tx_batches(&fresh) {
            let encoded = match encode_tx_batch(chunk).and_then(|payload| {
                compress_block_rlp(&payload).map_err(|_| n42_h2_net::TxGossipError::TooLarge(payload.len()))
            }) {
                Ok(encoded) => encoded,
                Err(err) => {
                    debug!(target: "n42.h2.node", %err, "could not encode a transaction batch");
                    continue;
                }
            };
            if let Err(err) = self.transport.publish_transactions(encoded) {
                debug!(target: "n42.h2.node", %err, "could not gossip transactions");
            } else {
                debug!(target: "n42.h2.node", count = chunk.len(), "gossiped transactions");
            }
        }
    }

    /// Runs until the transport or the engine stops.
    pub async fn run(&mut self) -> Result<(), ServiceError> {
        loop {
            for event in self.step().await? {
                match event {
                    ServiceEvent::Committed {
                        view, block_hash, ..
                    } => {
                        info!(target: "n42.h2.node", view, ?block_hash, "committed");
                    }
                    ServiceEvent::SyncRequired {
                        local_view,
                        target_view,
                    } => {
                        warn!(target: "n42.h2.node", local_view, target_view, "behind the fleet");
                    }
                    ServiceEvent::PayloadMissing { block_hash } => {
                        warn!(target: "n42.h2.node", ?block_hash, "block body not available");
                    }
                    ServiceEvent::BodyReceived { block_hash } => {
                        info!(target: "n42.h2.node", ?block_hash, "block body received");
                    }
                    _ => {}
                }
            }
        }
    }

    fn handle_transport_event(&mut self, event: TransportEvent) -> Result<(), ServiceError> {
        let at = std::time::Instant::now();
        // Named for the leader-loop line: what a kind costs the loop is the
        // question, and "a transport event" is not an answer.
        let kind = match &event {
            TransportEvent::BlockRequest { .. } => "body_served",
            TransportEvent::BlockTxnsRequested { .. } => "txns_served",
            TransportEvent::BlockTxnsFetched { .. } => "txns_fetched",
            TransportEvent::BlockFetched { .. } | TransportEvent::BlockFetchFailed { .. } => "body_fetched",
            TransportEvent::BlockPushed { .. }
            | TransportEvent::Block { .. }
            | TransportEvent::BodyChecked { .. }
            | TransportEvent::BodyRefused { .. }
            | TransportEvent::BodyDropped { .. } => "body_in",
            TransportEvent::RangeRequest { .. }
            | TransportEvent::RangeFetched { .. }
            | TransportEvent::RangeNoRoom { .. } => "range",
            TransportEvent::RangeV2Request { .. } => "range_v2",
            TransportEvent::CommitQcRequest { .. } | TransportEvent::CommitQcFetched { .. } => "commit_qc",
            TransportEvent::Transactions { .. } => "tx_gossip",
            TransportEvent::Native { .. } | TransportEvent::Rejected { .. } => "consensus_msg",
            _ => "transport_other",
        };
        if self.void.is_some() {
            self.void_source(sender_of(&event));
        }
        let answer = self.handle_transport_event_inner(event);
        self.void_source(None);
        self.loop_spend.note(kind, at);
        answer
    }

    fn handle_transport_event_inner(&mut self, event: TransportEvent) -> Result<(), ServiceError> {
        match event {
            TransportEvent::Held { delivery, event } => {
                if let Some(envelope) = self.envelope_of(*event) {
                    self.message_arrived(delivery.peer(), checks::Road::Gossip(delivery), envelope);
                }
            }
            TransportEvent::DirectVote { peer, inner } if self.consensus_msg_on => {
                if let Some(envelope) = self.envelope_of(*inner) {
                    self.message_arrived(peer, checks::Road::Direct, envelope);
                }
            }
            TransportEvent::Envelope { envelope, .. } => {
                if !self.arriving_direct {
                    self.gossiped_timeouts.note(&envelope.message);
                    if self.gossip_timeout_delivered_by_rpc(&envelope) {
                        return Ok(());
                    }
                }
                self.accept_envelope(&envelope);
            }
            TransportEvent::Native { message, .. } => {
                if !self.arriving_direct {
                    self.gossiped_timeouts.note(&message);
                }
                // The native topic is chain-scoped by its fork digest and
                // carries no envelope; give the message the envelope the
                // bridge expects, under this node's own identity. The
                // signatures inside are chain-bound regardless — a gov5
                // fleet with interopV4 signs the v4 domains on this topic.
                let envelope = H2V4Envelope {
                    identity: self.identity,
                    changes_hash: B256::ZERO,
                    message: *message,
                };
                if !self.arriving_direct && self.gossip_timeout_delivered_by_rpc(&envelope) {
                    return Ok(());
                }
                self.accept_envelope(&envelope);
            }
            TransportEvent::Transactions { from, data } => {
                match decompress_block_gossip(&data).and_then(|payload| {
                    decode_tx_batch(&payload).map_err(|e| n42_h2_net::BlockGossipError::InvalidRewards(e.to_string()))
                }) {
                    Ok(transactions) => {
                        let mut dropped = 0;
                        for raw in transactions {
                            let number = self.gossiped_transactions.hear(keccak256(&raw));
                            // One that never reaches the pool is not remembered: it may
                            // come from this node's own users later.
                            for number in self.inbound_transactions.push(from, number, raw) {
                                self.gossiped_transactions.forget(number);
                                dropped += 1;
                            }
                        }
                        if dropped > 0 {
                            metrics::counter!("n42_h2_gossiped_transactions_dropped_total").increment(dropped);
                        }
                    }
                    Err(err) => debug!(target: "n42.h2.node", %err, "dropped a transaction message"),
                }
            }
            TransportEvent::Block { from, data } => {
                // Nothing here is trusted beyond its own consistency: the
                // header hashes to the block hash, the transactions hash to
                // the header's root. Whether the block is *valid* is the
                // execution layer's verdict, and whether it is *the* block is
                // consensus's — both check the same hash.
                if n42_h2_execution::body_once() {
                    match decompress_block_gossip(&data)
                        .map_err(|err| err.to_string())
                        .and_then(|rlp| {
                            self.accept_body_once(alloy_primitives::Bytes::from(rlp), from)
                                .map_err(|err| err.to_string())
                        }) {
                        Ok((block_hash, header, fresh)) => {
                            if let Some(peer) = from {
                                self.note_peer_height(peer, header.number);
                            }
                            if fresh {
                                self.import_unsolicited(block_hash, header.number);
                                self.body_arrived.insert(block_hash, std::time::Instant::now());
                                info!(target: "n42.h2.node", ?block_hash, "block body received (header only)");
                                self.received_bodies.push(block_hash);
                            }
                        }
                        Err(err) => {
                            let head = data.iter().take(256).map(|b| format!("{b:02x}")).collect::<String>();
                            debug!(target: "n42.h2.node", %err, len = data.len(), head, "dropped a block body");
                        }
                    }
                    return Ok(());
                }
                let decoded = decompress_block_gossip(&data).and_then(|rlp| {
                    self.decode_body(&rlp).map(|block| (block, rlp))
                });
                match decoded {
                    Ok((block, rlp)) if let Some(reason) = self.profile1_import_refusal(&block.header, Some(rlp.len())) => {
                        self.note_block_refused(block.block_hash, &reason);
                        debug!(target: "n42.h2.node", block_hash = ?block.block_hash, %reason, "dropped a block body refused by profile 1");
                    }
                    Ok((block, rlp)) if !self.takes_body(block.block_hash, &block.header, &rlp, from) => {
                        if let Some(peer) = from {
                            self.note_peer_height(peer, block.header.number);
                        }
                    }
                    Ok((block, rlp)) => {
                        let block_hash = block.block_hash;
                        if let Some(peer) = from {
                            self.note_peer_height(peer, block.header.number);
                        }
                        self.remember_body(block_hash, rlp);
                        self.remember_block(block_hash, &block.header);
                        let convert_at = std::time::Instant::now();
                        let txs = block.transactions.len();
                        self.driver.cache_payload(block_hash, block.execution_data());
                        let convert_ms = convert_at.elapsed().as_millis() as u64;
                        self.import_unsolicited(block_hash, block.header.number);
                        self.body_arrived.insert(block_hash, std::time::Instant::now());
                        info!(target: "n42.h2.node", ?block_hash, txs, convert_ms, "block body received");
                        self.received_bodies.push(block_hash);
                    }
                    Err(err) => {
                        // The bytes matter here: a body this node cannot read
                        // is a body it cannot vote on, and the usual cause is
                        // a wire-format difference with the producer.
                        let head = data.iter().take(256).map(|b| format!("{b:02x}")).collect::<String>();
                        debug!(target: "n42.h2.node", %err, len = data.len(), head, "dropped a block body");
                    }
                }
            }
            TransportEvent::BlockTxnsRequested { peer, request, channel } => {
                // Served from the body this node holds whole. A node that
                // took the block as a compact body has none and says so;
                // the asker then has the whole-body road.
                let held = self.body_store.get(&request.hash).map(|body| body.to_shared());
                // Every road below but the elided one is work off the loop
                // held to a per-peer and a total share.
                let elided = held.is_none() && self.elided_own.contains_key(&request.hash);
                let (slot, bucket) = if elided {
                    (None, None)
                } else if held.is_some() {
                    (ServeSlot::take(&self.fill_slots, peer), None)
                } else {
                    self.admit_block_read(peer).unzip()
                };
                if !elided && slot.is_none() {
                    debug!(target: "n42.h2.node", %peer, hash = ?request.hash, "too many requests in flight; fill refused");
                    self.transport.respond_block_txns(channel, Err("server busy".to_owned()));
                    return Ok(());
                }
                match held {
                    Some(body) => self.spawn_fill_from_body(peer, request, channel, body, slot),
                    // A member that took this block as a compact body holds
                    // no whole body -- and on a fleet where every member
                    // does that, "not held here whole" was every answer
                    // (loop196: 229-331 refusals a leg). It does hold the
                    // block itself once imported, so the execution layer
                    // answers instead, on the next drain.
                    //
                    // A last resort, and asked for as one: the execution
                    // layer hands back the whole block to serve a few
                    // hundred transactions of it. The member that built the
                    // block has the body in its store and is the one this
                    // node asks first, so this runs when that member is
                    // gone.
                    //
                    // A block this node took elided is fetched by its header
                    // on the next drain (it needs this loop's state); any
                    // other is looked up off the loop.
                    None if elided => {
                        if self.pending_txns_requests.len() >= MAX_PENDING_SERVES {
                            self.transport.respond_block_txns(channel, Err("server busy".to_owned()));
                        } else {
                            self.pending_txns_requests.push((peer, request, channel));
                        }
                    }
                    None => {
                        let el = self.driver.execution_layer_arc();
                        let back = self.served_txns.0.clone();
                        let asked_at = std::time::Instant::now();
                        let rate = self.range_rate;
                        tokio::spawn(async move {
                            let (reply, read) = txns_from_execution_layer(&*el, &request).await;
                            if let Some(bucket) = bucket {
                                ByteBucket::spend(&bucket, rate, read);
                            }
                            // Room first, then the slot back; a closed
                            // channel (shutdown) just ends the task.
                            let _ = back
                                .send(Served::Txns(ServedTxns {
                                    peer,
                                    channel,
                                    reply,
                                    hash: request.hash,
                                    wanted: request.indices.len(),
                                    asked_at,
                                    ready_at: std::time::Instant::now(),
                                }))
                                .await;
                            drop(slot);
                        });
                    }
                }
            }
            TransportEvent::BlockTxnsFetched { peer, request, reply } => {
                match reply {
                    Ok(txns) if txns.len() == request.indices.len() => {
                        let Some(frame) = self.compact_bodies.get(&request.hash).cloned() else {
                            debug!(target: "n42.h2.node", hash = ?request.hash, "the compact body this fill is for is gone");
                            return Ok(());
                        };
                        let fill: Vec<(usize, alloy_primitives::Bytes)> = request
                            .indices
                            .iter()
                            .map(|&i| i as usize)
                            .zip(txns)
                            .collect();
                        // Merged into the frame of record, which is then
                        // replaced by it: the next miss report is computed
                        // from every round's fill, not only this one's.
                        // Defect 18 appended each answer to the frame as it
                        // arrived and never kept the result, so each round
                        // undid the one before and the rounds alternated
                        // between two sets until the view timed out.
                        let filled = match n42_h2_consensus::merge_fill(&frame, &fill) {
                            Ok(filled) => alloy_primitives::Bytes::from(filled),
                            Err(err) => {
                                warn!(target: "n42.h2.node", hash = ?request.hash, %err, %peer, "a fill could not be merged into the compact body; asking for the whole body");
                                self.fill_asked.remove(&request.hash);
                                self.fill_rounds.remove(&request.hash);
                                self.forget_compact_body(request.hash);
                                return Ok(());
                            }
                        };
                        self.compact_bodies.insert(request.hash, filled.clone());
                        let round = match self.fill_rounds.get_mut(&request.hash) {
                            Some(rounds) => {
                                rounds.supplied.extend(request.indices.iter().copied());
                                rounds.rounds
                            }
                            None => 0,
                        };
                        let waited_ms = self
                            .fill_asked
                            .remove(&request.hash)
                            .map_or(0, |at| at.elapsed().as_millis() as u64);
                        info!(
                            target: "n42.h2.node",
                            hash = ?request.hash,
                            wanted = request.indices.len(),
                            filled = fill.len(),
                            round,
                            bytes = filled.len(),
                            waited_ms,
                            %peer,
                            "the peer supplied the missing transactions; assembling the block again"
                        );
                        // The same block, the same frame, with the holes
                        // filled: the execution layer checks every one of
                        // them against the hash the body names for its
                        // position and the transactions root as before.
                        let (number, timestamp) = self
                            .block_headers
                            .get(&request.hash)
                            .map_or((0, 0), |header| (header.number, header.timestamp));
                        self.driver.cache_body(n42_h2_execution::ForeignBody {
                            block_hash: request.hash,
                            number,
                            timestamp,
                            profile: self.header_profile,
                            rlp: filled,
                            compact: true,
                            // The frame of record's sender, who claimed its layout.
                            source: self
                                .body_from
                                .get(&request.hash)
                                .map(|from| n42_h2_execution::raw_engine::claim_source_of(&from.to_bytes())),
                        });
                        self.import_eagerly(request.hash);
                    }
                    Ok(txns) => {
                        warn!(
                            target: "n42.h2.node",
                            %peer,
                            hash = ?request.hash,
                            wanted = request.indices.len(),
                            got = txns.len(),
                            "a peer answered a named-transaction request with the wrong number of them"
                        );
                        self.ask_next_for_fill(request, "the wrong number of transactions");
                    }
                    Err(reason) => {
                        self.ask_next_for_fill(request, &reason);
                    }
                }
            }
            TransportEvent::BlockRequest { peer, hash, channel } => {
                // The store holds recent bodies byte for byte; anything older
                // is rebuilt from the execution layer on the next drain, the
                // way ranges are served.
                // Shared, not copied: a 26 MB `to_vec()` per request sat on
                // this loop, and loop196 asked for whole bodies 230-330
                // times a leg because every fill was refused.
                //
                // One that waits for its name is served too: by hash nothing is
                // said of a block but its bytes, and the asker judges them.
                let held = self.body_store.get(&hash).map(|body| body.to_shared());
                match held.or_else(|| self.unnamed.waiting_body(&hash)) {
                    Some(body) => {
                        debug!(target: "n42.h2.node", %peer, ?hash, "peer asked for a block; served from the store");
                        self.respond_block_within_budget(peer, channel, Some(body));
                    }
                    // A block this node took elided is fetched by its header
                    // on the next drain (it needs this loop's state).
                    None if self.elided_own.contains_key(&hash) => {
                        if self.pending_block_requests.len() >= MAX_PENDING_SERVES {
                            // A queue this deep is a peer asking faster than
                            // the execution layer answers; better a prompt
                            // refusal than a stall for everyone behind it.
                            debug!(target: "n42.h2.node", %peer, ?hash, "block request queue full; refused");
                            self.transport.respond_block_busy(channel);
                        } else {
                            self.pending_block_requests.push((peer, hash, channel));
                        }
                    }
                    // Any other is looked up off the loop, within the
                    // peer's share of requests in flight.
                    None => {
                        let Some((slot, bucket)) = self.admit_block_read(peer) else {
                            debug!(target: "n42.h2.node", %peer, ?hash, "too many requests in flight; block request refused");
                            self.transport.respond_block_busy(channel);
                            return Ok(());
                        };
                        let rate = self.range_rate;
                        let el = self.driver.execution_layer_arc();
                        let back = self.served_txns.0.clone();
                        tokio::spawn(async move {
                            let body = block_from_execution_layer(&*el, hash).await;
                            ByteBucket::spend(&bucket, rate, body.as_ref().map_or(0, |body| body.len()));
                            let _ = back.send(Served::Block { peer, hash, channel, body }).await;
                            drop(slot);
                        });
                    }
                }
            }
            TransportEvent::BlockFetched { peer, hash, reply } => match reply {
                Ok(_) if self.body_store.contains_key(&hash) => {
                    // Already here, pushed or fetched from another peer: a
                    // 19 MB decode for nothing.
                    debug!(target: "n42.h2.node", %peer, ?hash, "peer answered a block request this node no longer needs");
                }
                Ok(chunk) if n42_h2_execution::body_once() => {
                    // The same path a gossiped body takes; the hash the peer
                    // sent it under is checked by the decode, not trusted.
                    match self.accept_body_once(chunk.rlp, Some(peer)) {
                        Ok((block_hash, header, _)) if block_hash == hash => {
                            self.note_peer_height(peer, header.number);
                            self.import_eagerly(hash);
                            self.received_bodies.push(hash);
                        }
                        Ok((got, _, _)) => {
                            debug!(target: "n42.h2.node", %peer, ?hash, ?got, "peer answered a block request with the wrong block");
                        }
                        Err(err) => {
                            debug!(target: "n42.h2.node", %peer, ?hash, %err, "peer answered a block request with a body this node cannot read");
                        }
                    }
                }
                Ok(chunk) => {
                    // The same path a gossiped body takes; the hash the peer
                    // sent it under is checked by the decode, not trusted.
                    match self.decode_body_shared(&chunk.rlp) {
                        Ok(block) if let Some(reason) = self.profile1_import_refusal(&block.header, Some(chunk.rlp.len())) => {
                            self.note_block_refused(hash, &reason);
                            debug!(target: "n42.h2.node", %peer, ?hash, %reason, "peer answered a block request with a block profile 1 refuses");
                        }
                        Ok(block) if block.block_hash == hash && !self.takes_body(hash, &block.header, &chunk.rlp, Some(peer)) => {
                            self.note_peer_height(peer, block.header.number);
                        }
                        Ok(block) if block.block_hash == hash => {
                            self.note_peer_height(peer, block.header.number);
                            self.remember_block(hash, &block.header);
                            self.remember_body(hash, chunk.rlp.clone());
                            self.driver.cache_payload(hash, block.execution_data());
                            self.import_eagerly(hash);
                            self.received_bodies.push(hash);
                        }
                        Ok(block) => {
                            debug!(target: "n42.h2.node", %peer, ?hash, got = ?block.block_hash, "peer answered a block request with the wrong block");
                        }
                        Err(err) => {
                            debug!(target: "n42.h2.node", %peer, ?hash, %err, "peer answered a block request with a body this node cannot read");
                        }
                    }
                }
                Err(reason) => {
                    debug!(target: "n42.h2.node", %peer, ?hash, reason, "peer does not have a requested block");
                }
            },
            TransportEvent::BodyChecked { road, body } => self.take_checked_body(road, *body),
            TransportEvent::BodyDropped { block_hash, .. } => self.note_body_dropped(block_hash),
            TransportEvent::BodyRefused { peer, road, block_hash, reason } => {
                self.wrong_body_came(peer, road, block_hash, &reason);
            }
            TransportEvent::BlockPushed { peer, chunk } if n42_h2_execution::body_once() => {
                // As below, with only the header read here.
                match self.accept_body_once(chunk.rlp, Some(peer)) {
                    Ok((hash, header, true)) => {
                        self.note_peer_height(peer, header.number);
                        self.import_unsolicited(hash, header.number);
                        self.received_bodies.push(hash);
                    }
                    Ok((hash, header, false)) => {
                        self.note_peer_height(peer, header.number);
                        debug!(target: "n42.h2.node", %peer, ?hash, "a pushed body this node already holds");
                    }
                    Err(err) => debug!(target: "n42.h2.node", %peer, %err, "a pushed body could not be read"),
                }
            }
            TransportEvent::BlockPushed { peer, chunk } => {
                // A body the leader sent without being asked. It goes through
                // the same decode as a fetched one and is identified by what it
                // decodes to rather than by anything the sender claimed, so an
                // unsolicited push can introduce nothing a fetch could not.
                // Arriving twice — pushed and then gossiped — costs one decode:
                // everything below is idempotent, and `awaiting_bodies` has
                // already been emptied by whichever copy came first.
                match self.decode_body_shared(&chunk.rlp) {
                    Ok(block) if let Some(reason) = self.profile1_import_refusal(&block.header, Some(chunk.rlp.len())) => {
                        self.note_block_refused(block.block_hash, &reason);
                        debug!(target: "n42.h2.node", %peer, hash = ?block.block_hash, %reason, "a pushed body profile 1 refuses");
                    }
                    Ok(block) if !self.takes_body(block.block_hash, &block.header, &chunk.rlp, Some(peer)) => {
                        self.note_peer_height(peer, block.header.number);
                    }
                    Ok(block) => {
                        self.note_peer_height(peer, block.header.number);
                        let hash = block.block_hash;
                        if !self.body_store.contains_key(&hash) {
                            self.remember_block(hash, &block.header);
                            self.remember_body(hash, chunk.rlp.clone());
                            self.driver.cache_payload(hash, block.execution_data());
                            self.import_unsolicited(hash, block.header.number);
                            self.received_bodies.push(hash);
                        }
                    }
                    Err(err) => {
                        debug!(target: "n42.h2.node", %peer, %err, "a pushed body could not be read");
                    }
                }
            }
            TransportEvent::BlockFetchFailed { peer, hash, reason } => {
                debug!(target: "n42.h2.node", %peer, ?hash, reason, "block request failed");
            }
            TransportEvent::RangeRequest { peer, request, channel } => {
                // Served from the execution layer's canonical chain, which
                // has every block, rather than from the body store, which
                // has the recent ones. As many as it has from the start, in
                // order; gov5 reads until the stream closes.
                //
                // Off the loop: up to 32 sequential lookups and the replies'
                // bytes used to sit on this loop, which is the view's.
                //
                // Committed blocks only (sync standard Q-S5, B4): the
                // execution layer's canonical chain also holds the head
                // consensus has not committed and blocks pulled unproven.
                //
                // Over its byte rate (sync standard §6.3) or without a place
                // it is refused before the first block, which a client backs
                // off from; a listed member's waits for both a while.
                match self.admit_range(peer, true) {
                    Err(rated) => self.refuse_range(peer, Unserved::V1(channel), rated),
                    Ok(admitted) => {
                        let el = self.driver.execution_layer_arc();
                        let back = self.served_txns.0.clone();
                        let budget = self.serve_bytes.clone();
                        let ceiling = self.serve_ceiling();
                        tokio::spawn(async move {
                            let served = match admitted.place(|| channel.is_open()).await {
                                Err(rated) => Served::Refused { peer, to: Unserved::V1(channel), rated },
                                Ok((slot, allowance)) => {
                                    let range = serve_range_metered(&*el, request, &budget, ceiling, allowance).await;
                                    Served::Range { peer, request, channel, range, slot }
                                }
                            };
                            let _ = back.send(served).await;
                        });
                    }
                }
            }
            TransportEvent::RangeV2Request { peer, request, channel } => {
                // Sync v1.1 §5.1, under the same rate, slots, byte budget
                // and committed ceiling as `/1`.
                let one = request.headers_only().then(|| ServeSlot::take(&self.header_slots, peer));
                if matches!(one, Some(None)) {
                    self.refuse_range(peer, Unserved::V2(channel), false);
                    return Ok(());
                }
                match self.admit_range(peer, true) {
                    Err(rated) => self.refuse_range(peer, Unserved::V2(channel), rated),
                    Ok(admitted) => {
                        let el = self.driver.execution_layer_arc();
                        let back = self.served_txns.0.clone();
                        let budget = self.serve_bytes.clone();
                        let ceiling = self.serve_ceiling();
                        tokio::spawn(async move {
                            let served = match admitted.place(|| channel.is_open()).await {
                                Err(rated) => Served::Refused { peer, to: Unserved::V2(channel), rated },
                                Ok((slot, allowance)) => {
                                    let (reply, range) =
                                        serve_range_v2_metered(&*el, request, &budget, ceiling, allowance).await;
                                    Served::RangeV2 { peer, channel, reply, range, slot }
                                }
                            };
                            drop(one);
                            let _ = back.send(served).await;
                        });
                    }
                }
            }
            TransportEvent::CommitQcRequest { peer, request, channel } => {
                // Sync v1.1 §5.2: a commit QC reaching a committed block,
                // from the execution layer's canonical headers and the
                // engine's persisted commit QC. Shares the range slots.
                let one = (!request.is_highest()).then(|| ServeSlot::take(&self.header_slots, peer));
                if matches!(one, Some(None)) {
                    self.refuse_range(peer, Unserved::CommitQc(channel), false);
                    return Ok(());
                }
                match self.admit_range(peer, false) {
                    Err(rated) => self.refuse_range(peer, Unserved::CommitQc(channel), rated),
                    Ok(admitted) => {
                        let el = self.driver.execution_layer_arc();
                        let back = self.served_txns.0.clone();
                        let ceiling = self.serve_ceiling();
                        // A restored QC that failed its check is never served.
                        let last = self.carried_commit().and_then(|last| wire_bridge::qc_to_wire(&last).ok());
                        tokio::spawn(async move {
                            let served = match admitted.place(|| channel.is_open()).await {
                                Err(rated) => Served::Refused { peer, to: Unserved::CommitQc(channel), rated },
                                Ok((slot, _)) => {
                                    let (head, restored) = resolve_serve_ceiling(&*el, ceiling).await;
                                    let source = ElCommitQcSource { el: &*el, head, last };
                                    let reply = n42_h2_net::sync_v11::commit_qc::serve_commit_qc(&source, request).await;
                                    Served::CommitQc { peer, channel, reply, restored, slot }
                                }
                            };
                            drop(one);
                            let _ = back.send(served).await;
                        });
                    }
                }
            }
            TransportEvent::CommitQcFetched { peer, request, reply } => self.commit_qc_fetched(peer, request, reply),
            TransportEvent::RangeNoRoom { peer, request } => self.range_found_no_room(peer, request),
            TransportEvent::RangeFetched { peer, request, reply } => {
              if let Some(c) = self.catch_up.as_mut()
                  && let Some(sent) = c.sent.remove(&(peer, request.start))
              {
                  c.times.note_reply(sent.elapsed());
                  if let Ok(chunks) = &reply {
                      c.times.bytes += chunks.iter().map(|chunk| chunk.rlp.len() as u64).sum::<u64>();
                  }
              }
              self.range_came(peer, request, reply);
            }
            TransportEvent::StatusExchanged {
                peer,
                height,
                fork_matches,
                ..
            } => {
                if fork_matches {
                    debug!(target: "n42.h2.node", %peer, height, "peer on our chain");
                    self.pending_status.push((peer, height));
                } else {
                    // gov5 sends goodbye on a fork mismatch; a Rust peer on
                    // another chain would stay connected and keep asking, so
                    // this side hangs up too. The operator needs to know why.
                    warn!(target: "n42.h2.node", %peer, "peer is on a different chain; disconnecting");
                    self.peer_heights.remove(&peer);
                    self.transport.disconnect(peer);
                }
            }
            TransportEvent::PeerConnected(peer) => {
                debug!(target: "n42.h2.node", %peer, "peer connected");
                self.checks_of_connected(&peer);
                self.send_vote_hello(peer);
                self.view_cert_peer_up(peer);
                self.lock_wish_peer_up();
            }
            TransportEvent::PeerDisconnected(peer) => {
                self.direct_votes.forget_peer(&peer);
                // A height is only worth what the peer can still serve.
                self.peer_heights.remove(&peer);
                self.fill_bytes.forget(&peer);
                self.view_certs.forget_peer(&peer);
                self.consensus_msgs.forget_peer(&peer);
                self.forget_checks_of(&peer);
            }
            TransportEvent::VoteHello { peer, index, signature } => {
                if !self.direct_votes.hello_worth_verifying(index, peer) {
                    return Ok(());
                }
                let verified = n42_h2_primitives::BlsSignature::from_bytes(&signature).is_ok_and(|signature| {
                    self.engine
                        .verify_vote_hello(index, self.identity.genesis_hash, &peer.to_bytes(), &signature)
                });
                if verified {
                    debug!(target: "n42.h2.node", %peer, index, "validator announced for direct votes");
                    self.direct_votes.learn(index, peer);
                    // A verified hello proves the peer holds a validator's
                    // key: a member for V14-1 serving and for view_cert.
                    self.view_reports.add_member(peer);
                    if self.view_certs.add_member(peer) {
                        self.view_cert_peer_up(peer);
                    }
                } else {
                    debug!(target: "n42.h2.node", %peer, index, "vote hello did not verify; ignored");
                }
            }
            TransportEvent::DirectVote { inner, .. } => {
                self.direct_votes.note_direct();
                self.arriving_direct = true;
                let handled = self.handle_transport_event_inner(*inner);
                self.arriving_direct = false;
                return handled;
            }
            TransportEvent::MobilePacket { data, .. } => self.forward_mobile(n42_h2_net::MobileTopic::Packet, data),
            TransportEvent::MobileRegistration { data, .. } => {
                self.forward_mobile(n42_h2_net::MobileTopic::Registration, data);
            }
            TransportEvent::Rejected { reason, .. } => {
                debug!(target: "n42.h2.node", reason, "dropped a gossip payload");
            }
            TransportEvent::DialFailed { reason, .. } => {
                warn!(target: "n42.h2.node", reason, "dial failed");
            }
            TransportEvent::ViewReportRequest { peer, nonce, channel } => {
                // No report: the channel drops and the peer sees a no-reply.
                match self.answer_view_report(&peer, nonce) {
                    Ok(body) => self.transport.respond_view_report(channel, body),
                    Err(why) => debug!(target: "n42.h2.node", %peer, ?why, "view report request: no reply"),
                }
            }
            TransportEvent::ViewReportFetched { peer, nonce, reply } => {
                if self.void.is_some()
                    && let Ok(body) = &reply
                {
                    let members = self.engine.epoch_manager().current_validator_set().len() as usize;
                    let report = n42_h2_wire::view_report::ViewReport::decode(body);
                    self.look_at_answered_certificate(report.and_then(|report| report.decode_cert(members)).ok());
                }
                let _ = self.view_reports.on_reply(&mut self.engine, peer, nonce, reply);
                self.halt_on_found_conflict();
            }
            TransportEvent::ViewCertRequest { peer, view, channel } => {
                // Any connected peer (R2). A refusal drops the channel (the
                // peer sees a no-reply); `answer` logs it, rate-limited.
                if let Ok(reply) = self.view_certs.answer(&self.engine, &peer, view, std::time::Instant::now()) {
                    self.transport.respond_view_cert(channel, reply);
                }
            }
            TransportEvent::ConsensusMsgRequest { peer, channel, .. } if !self.consensus_msg_on => {
                // Not profile 1: never served. The transport does not
                // negotiate the protocol then, so this is a guard only; the
                // dropped channel is a no-reply.
                debug!(target: "n42.h2.node", %peer, "consensus_msg request off profile 1; not served");
                drop(channel);
            }
            TransportEvent::ConsensusMsgRequest { peer, bytes, channel } => {
                self.start_consensus_msg(peer, &bytes, channel);
            }
            TransportEvent::ConsensusMsgSent { .. } if !self.consensus_msg_on => {}
            TransportEvent::ConsensusMsgSent { peer, result, unsupported } => {
                if unsupported {
                    debug!(target: "n42.h2.node", %peer, "peer does not speak consensus_msg; skipped until it reconnects");
                } else if let Err(err) = &result {
                    debug!(target: "n42.h2.node", %peer, err, "consensus_msg not delivered");
                } else if let Ok(code) = result
                    && code != n42_h2_net::consensus_msg::RESULT_TAKEN
                {
                    debug!(target: "n42.h2.node", %peer, code, "consensus_msg refused");
                }
                // A peer left unanswered is tried again after 4 x base_eff.
                let retry_after = self.engine.pacemaker().timeout_duration(0) * 4;
                self.consensus_msgs.on_sent(peer, result.ok(), unsupported, std::time::Instant::now(), retry_after);
            }
            TransportEvent::ViewCertFetched { peer, view, reply } => {
                if self.void.is_some()
                    && let Ok(n42_h2_net::view_cert::ViewCertResponse::Cert(body)) = &reply
                {
                    let answer = n42_h2_wire::view_cert::ViewCertReply::decode(body);
                    self.look_at_answered_certificate(answer.and_then(|answer| answer.decode_cert()).ok());
                }
                // The engine's outputs (ViewChanged, sync) are drained by the
                // loop as for a gossip message.
                if let Err(err) = self.view_certs.on_reply(&mut self.engine, peer, view, reply) {
                    report_engine_error(&err, "view_cert reply", &mut self.fatal);
                }
                self.halt_on_found_conflict();
                self.view_certs.on_view(self.engine.current_view());
            }
            _ => {}
        }
        Ok(())
    }

    /// This node's signed view report for `peer`, or why it sends none. A halted
    /// one sends none.
    fn answer_view_report(&mut self, peer: &PeerId, nonce: B256) -> Result<Vec<u8>, crate::view_reports::NoReply> {
        if self.halt_on_found_conflict() || self.engine.voting_halted().is_some() {
            return Err(crate::view_reports::NoReply::Halted);
        }
        self.view_reports.answer(&mut self.engine, peer, nonce, std::time::Instant::now())
    }

    /// Hands a mobile-verification message to the relay task, if there is one.
    fn forward_mobile(&self, topic: n42_h2_net::MobileTopic, data: Vec<u8>) {
        if let Some(tx) = &self.mobile_inbound
            && tx.try_send((topic, data)).is_err()
        {
            debug!(target: "n42.h2.node", ?topic, "mobile-verification relay queue full; message dropped");
        }
    }

    /// The receiver's context for one request's `bytes`.
    fn consensus_msg_context(&self, bytes: &[u8]) -> crate::consensus_msgs::ReceiveContext {
        crate::consensus_msgs::ReceiveContext {
            identity: self.identity,
            validator_count: self.validator_count,
            commit_view: self.commit_view_hint.as_ref().map(n42_h2_net::CommitViewHint::get),
            // base_eff: the re-send interval (AM42 item 2), live.
            window: crate::consensus_msgs::rate_limit_window(self.engine.pacemaker().timeout_duration(0)),
            current_view: self.engine.current_view(),
            // Not-ready cause (i): a request is only handled inside `step`
            // (every transport event is), after the engine was built and its
            // stored state and block journal restored; before the first step
            // the swarm is not polled (or, off the loop, its events wait in
            // the queue for that step). From there the engine verifies and
            // uses a Timeout, also while the view clock waits for a mesh peer
            // and while catching up, so this node is ready whenever it can
            // judge a request.
            ready: true,
            // Cause (ii): the set for the view exactly, never the current
            // set's fallback (`validator_set_for_view`). With epochs off
            // (Profile 1, `epoch_length == 0`) every view is known.
            committee_known: crate::consensus_msgs::committee_known_for(bytes, |view| {
                self.engine.epoch_manager().known_validator_set_for_view(view).is_some()
            }),
        }
    }

    /// AM42 transport receiver: rate limit by transport peer, decode, AM36
    /// (cheap); then the road every consensus message takes.
    fn start_consensus_msg(&mut self, peer: PeerId, bytes: &[u8], channel: n42_h2_net::ConsensusMsgChannel) {
        let ctx = self.consensus_msg_context(bytes);
        match self.consensus_msgs.admit_and_decode(peer, bytes, std::time::Instant::now(), ctx) {
            crate::consensus_msgs::Admitted::Answer(code) => {
                debug!(target: "n42.h2.node", %peer, code, "consensus_msg request");
                self.transport.respond_consensus_msg(channel, code);
            }
            // Not gossiped: not noted as a gossiped timeout, and never
            // republished on gossip by this path.
            crate::consensus_msgs::Admitted::Verify(envelope) => {
                self.request_arrived(peer, channel, *envelope);
            }
        }
    }

    /// The owned inputs of a Timeout envelope's signature check, `None` when
    /// it cannot be checked (not a Timeout, or a sender outside the set).
    #[cfg(test)]
    fn consensus_msg_signature_check(&self, envelope: &H2V4Envelope) -> Option<n42_h2_consensus::protocol::TimeoutSignatureCheck> {
        match wire_bridge::to_engine(envelope, self.validator_count) {
            Ok(n42_h2_primitives::consensus::ConsensusMessage::Timeout(timeout)) => {
                self.engine.timeout_signature_check(&timeout)
            }
            _ => None,
        }
    }

    /// The whole receiver with the signature checked inline (tests).
    #[cfg(test)]
    pub(crate) fn receive_consensus_msg(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        now: std::time::Instant,
    ) -> crate::consensus_msgs::Judged {
        let ctx = self.consensus_msg_context(bytes);
        match self.consensus_msgs.admit_and_decode(peer, bytes, now, ctx) {
            crate::consensus_msgs::Admitted::Answer(code) => crate::consensus_msgs::Judged { code, envelope: None },
            crate::consensus_msgs::Admitted::Verify(envelope) => {
                let valid = self.consensus_msg_signature_check(&envelope).is_some_and(|check| check.verify());
                self.consensus_msgs.finish(*envelope, valid, self.identity.genesis_hash, now)
            }
        }
    }

    /// The gossip side of the delivered-to-engine set, after the transport
    /// gave the copy its verdict (and forwarded it on Accept): a Timeout the
    /// rpc path already handed to the engine is not handed again (true).
    fn gossip_timeout_delivered_by_rpc(&mut self, envelope: &H2V4Envelope) -> bool {
        if !self.consensus_msg_on || !matches!(envelope.message, H2Message::Timeout(_)) {
            return false;
        }
        self.consensus_msgs
            .set_delivered_ttl(crate::consensus_msgs::rate_limit_window(self.engine.pacemaker().timeout_duration(0)));
        self.consensus_msgs.gossip_timeout(self.identity.genesis_hash, envelope, std::time::Instant::now())
    }

    /// The consensus message in a transport event, under this chain's
    /// envelope. The native topic is chain-scoped by its fork digest and
    /// carries none, so it gets this node's own identity.
    fn envelope_of(&self, event: TransportEvent) -> Option<H2V4Envelope> {
        match event {
            TransportEvent::Envelope { envelope, .. } => Some(*envelope),
            TransportEvent::Native { message, .. } => {
                Some(H2V4Envelope { identity: self.identity, changes_hash: B256::ZERO, message: *message })
            }
            _ => None,
        }
    }

    fn accept_envelope(&mut self, envelope: &H2V4Envelope) {
        if self.refuses_wire_message(&envelope.message, None) {
            return;
        }
        // gov5's SyncInfo TC, before the message itself as gov5 orders it;
        // translated only when the view it leads to is ahead of this node
        // (R2-C1). Under rotate-on-timeout a TC for a view this node already
        // left by a QC can still move it (spec section 10.4 S11); with the
        // rule off this is the old `tc.view >= current_view`.
        if let Some(tc) = wire_bridge::embedded_tc(envelope)
            && self.engine.view_after_tc(tc.view) > self.engine.current_view()
        {
            match wire_bridge::tc_to_engine(tc, self.validator_count) {
                Ok(tc) => {
                    if let Err(err) = self.engine.adopt_embedded_tc(&tc) {
                        report_engine_error(&err, "piggybacked TC", &mut self.fatal);
                    }
                    self.halt_on_found_conflict();
                }
                Err(err) => debug!(target: "n42.h2.node", %err, "undecodable piggybacked TC; ignored"),
            }
        }
        match wire_bridge::to_engine(envelope, self.validator_count) {
            Ok(message) => self.accept_message(message),
            Err(err) => self.say_untranslatable(&err),
        }
    }

    /// Hands one message to the engine.
    fn accept_message(&mut self, message: n42_h2_primitives::consensus::ConsensusMessage) {
        if trace_messages() {
            info!(target: "n42.h2.trace", kind = message_kind(&message), view = message.view(), "recv");
        }
        // Where a vote stands between the transport and the engine
        // (target `n42.h2.node.vote`, debug): handed on, or dropped
        // here as the second copy. The engine's own drops are on
        // `n42::cl::voting`.
        let vote = match &message {
            n42_h2_primitives::consensus::ConsensusMessage::Vote(v) => Some(("vote", v.view, v.voter, v.block_hash)),
            n42_h2_primitives::consensus::ConsensusMessage::CommitVote(v) => Some(("commit_vote", v.view, v.voter, v.block_hash)),
            _ => None,
        };
        // A vote that came by both paths reaches the engine once
        // (only while direct votes are in use; see `direct_votes`).
        if !self.direct_votes.admit(&message) {
            if let Some((kind, view, voter, block_hash)) = vote {
                debug!(target: "n42.h2.node.vote", kind, view, voter, %block_hash,
                    direct = self.arriving_direct,
                    "vote dropped: duplicate of a copy already delivered by the other path");
            }
            return;
        }
        if let Some((kind, view, voter, block_hash)) = vote {
            debug!(target: "n42.h2.node.vote", kind, view, voter, %block_hash,
                direct = self.arriving_direct, current = self.engine.current_view(),
                "vote handed to the engine");
        }
        // `N42_VOTE_AGGREGATE_VERIFY`: a vote waits for its batch,
        // verified at the end of this drain (`flush_votes`). With the
        // switch off every message comes straight back.
        let Some(message) = self.engine.queue_vote(message) else {
            return;
        };
        // A message that fails the engine's own checks is a
        // peer problem, not a local one: log it and keep the
        // node running rather than taking the fleet's word for
        // when this process should stop. Only a fatal local fault
        // (the vote log failing) ends the step: no peer input can
        // make one.
        if let Err(err) = self.tell_engine(ConsensusEvent::Message(message))
        {
            report_engine_error(&err, "message", &mut self.fatal);
        }
    }

    /// Why a message from the fleet did not become one of the engine's.
    fn say_untranslatable(&self, err: &BridgeError) {
        if matches!(err, BridgeError::InvalidBitmap { .. }) {
            // Almost always a fleet running a different validator set size,
            // which is a configuration problem worth seeing rather than a
            // malformed-packet statistic.
            warn!(
                target: "n42.h2.node",
                expected = self.validator_count,
                "rejected a message whose signer bitmap does not match our validator set size",
            );
        } else {
            debug!(target: "n42.h2.node", %err, "undecodable consensus message");
        }
    }

    /// Drains the engine's output channel to empty.
    ///
    /// Not a `while let Some(..) = recv().await` loop: that would block waiting
    /// for the *next* output rather than stopping when the channel runs dry.
    async fn drain_outputs(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(), ServiceError> {
        let drain_at = std::time::Instant::now();
        let mut ran = DrainRan::new(self.driver.imports_awaited());
        // A commit whose forkchoice failed is sent again once its backoff
        // has passed (`ExecutionDriver::retry_failed_commit`).
        for action in self.driver.retry_failed_commit().await {
            self.apply_driver_action(action, events)?;
        }
        // An import that ended without a verdict is executed again once its
        // pause has passed, from what is held (audit 2026-10 round 2, R2-R3).
        for action in self.driver.retry_failed_imports().await {
            self.apply_driver_action(action, events)?;
        }
        self.recheck_withheld_entry().await;
        self.feed_handed_lock().await;
        self.drop_idle_durability();
        for (block_hash, _) in self.durability_pending.clone() {
            self.make_durable(block_hash).await;
        }
        self.drain_pulled_imports(events, None).await;
        // Before anything below asks for a body that only waited for its name.
        self.settle_unnamed(events).await;
        self.consider_catch_up(events).await;
        self.import_ranges(events).await;
        // Only blocks taken elided are queued. The first request for one
        // fetches its body into the store, so the ones behind it are served
        // from there; one the execution layer no longer holds is answered
        // "not here" without a second, whole-block lookup on this loop.
        for (peer, hash, channel) in std::mem::take(&mut self.pending_block_requests) {
            let body = self.queued_body(hash).await;
            debug!(target: "n42.h2.node", %peer, ?hash, found = body.is_some(), "peer asked for a block taken elided");
            self.respond_block_within_budget(peer, channel, body);
        }
        while let Ok(served) = self.served_txns.1.try_recv() {
            self.respond_served(served);
        }
        self.drain_checks();
        // The same for named transactions; the walk through the body runs
        // off the loop within the peer's share, as for a stored body.
        for (peer, request, channel) in std::mem::take(&mut self.pending_txns_requests) {
            let Some(body) = self.queued_body(request.hash).await else {
                debug!(target: "n42.h2.node", %peer, hash = ?request.hash, "peer asked for named transactions of a block no longer held");
                self.transport.respond_block_txns(channel, Err(format!("block {} is not here", request.hash)));
                continue;
            };
            let Some(slot) = ServeSlot::take(&self.fill_slots, peer) else {
                debug!(target: "n42.h2.node", %peer, hash = ?request.hash, "too many requests in flight; fill refused");
                self.transport.respond_block_txns(channel, Err("server busy".to_owned()));
                continue;
            };
            self.spawn_fill_from_body(peer, request, channel, body, Some(slot));
        }
        for block_hash in std::mem::take(&mut self.received_bodies) {
            events.push(ServiceEvent::BodyReceived { block_hash });
        }
        // A body that consensus already asked for re-runs the execution it
        // could not do at the time. Through the same path as the original
        // request, so the resulting BlockImported reaches the engine the same
        // way.
        self.refresh_layer_for_held().await;
        self.age_out_body_bookkeeping();
        for block_hash in self.held_bodies.clone() {
            if self.holds_far_ahead(block_hash) {
                self.say_held(block_hash);
            }
        }
        while self.drain_unwoken(&mut ran, events).await? {}
        self.loop_spend.note("driver_outputs", drain_at);
        // After this node's own messages.
        self.pass_on_repeats();
        Ok(())
    }

    /// One round over everything only this loop moves on: no channel and no
    /// timer wakes it for these, so it must not wait while one of them can go.
    /// A queue like that has its place here and nowhere else. Whether something
    /// moved, which may be what another was waiting for.
    ///
    /// Blocks are the exception, for the loop is held while one is imported: one
    /// such import a drain, or a chain of blocks held back would run as a whole
    /// with the view timer and the transport waiting. A block also runs once in a
    /// drain, or a refused one that is asked for again would hold the loop. What
    /// is left in `ready_bodies` by this can go, and [`Self::step`] does not wait
    /// while there is any.
    async fn drain_unwoken(
        &mut self,
        ran: &mut DrainRan,
        events: &mut Vec<ServiceEvent>,
    ) -> Result<bool, ServiceError> {
        // A commit may have come by a pull while a VALID was still unjudged:
        // an INVALID that stands after all halts here, not at the next output.
        self.judge_own_blocks().await;
        // Messages of views that came near; their results come by a channel.
        self.start_checks();
        // Votes that make a quorum, perhaps with this node's own of the last round.
        let mut moved = self.flush_vote_batch();
        // Blocks held back that now have room.
        for block_hash in std::mem::take(&mut self.held_bodies) {
            if self.holds_far_ahead(block_hash) {
                self.held_bodies.push(block_hash);
            } else {
                self.held_since.remove(&block_hash);
                self.held_warned.remove(&block_hash);
                self.ready_bodies.push(block_hash);
            }
        }
        // Blocks to execute.
        for block_hash in std::mem::take(&mut self.ready_bodies) {
            // One too far ahead does not run: it goes to those held back.
            if !self.holds_far_ahead(block_hash)
                && (ran.blocks.contains(&block_hash) || self.driver.imports_awaited() > ran.awaited_before)
            {
                if !self.ready_bodies.contains(&block_hash) {
                    self.ready_bodies.push(block_hash);
                }
                continue;
            }
            let awaited = self.driver.imports_awaited();
            self.answered_imported = false;
            self.handle_output(EngineOutput::ExecuteBlock(block_hash), events).await?;
            // Not one that was only noted, held back or found without a body.
            if self.answered_imported
                || self.driver.imports_awaited() > awaited
                || self.driver.importing().any(|hash| *hash == block_hash)
                || self.driver.is_importing(&block_hash)
            {
                ran.blocks.insert(block_hash);
                moved = true;
            }
        }
        // Before what is named is settled: the proof may import a block.
        moved |= self.secure_collected_floor(events).await?;
        // What was named, or has room now.
        moved |= self.settle_unnamed(events).await;
        while let Some(output) = self.next_output() {
            moved = true;
            self.handle_output(output, events).await?;
        }
        moved |= self.drain_layer_answer().await;
        self.look_below_held();
        moved |= Box::pin(self.return_head_to_placed(events)).await;
        // A commit whose headers have come since.
        if let Some(commit_qc) = self.placed_held_commit() {
            moved = true;
            let (view, block_hash) = (commit_qc.view, commit_qc.block_hash);
            self.handle_output(EngineOutput::BlockCommitted { view, block_hash, commit_qc, validator_changes: None }, events).await?;
        }
        Ok(moved)
    }

    /// Applies every commit forkchoice the driver has already been answered
    /// for, without waiting for another. Nothing when the driver runs the
    /// forkchoice on the loop, which is the default: the channel is then
    /// never written to.
    async fn drain_commit_reports(
        &mut self,
        events: &mut Vec<ServiceEvent>,
    ) -> Result<(), ServiceError> {
        loop {
            let Some(rx) = self.commit_reports.as_mut() else {
                return Ok(());
            };
            let Ok(report) = rx.try_recv() else {
                return Ok(());
            };
            for action in self.driver.finish_commit(report).await {
                self.apply_driver_action(action, events)?;
            }
            self.judge_own_blocks().await;
        }
    }

    /// Our own block is in the execution layer: the parent the next build
    /// ahead wants (flushed by the next `flush_prepare`).
    async fn on_own_import(&mut self, hash: B256, events: &mut Vec<ServiceEvent>) -> Result<(), ServiceError> {
        self.prepare_on = Some(hash);
        self.end_redrive_pause(hash);
        self.note_own_valid(hash);
        // And it is a block the execution layer holds, which is the two
        // things a follower import would have moved: the height the next
        // block is judged against, and a commit for it that was held or
        // answered SYNCING while it was landing. Without them the head stays
        // at the block before this node's own last one and every block after
        // it is held for ever (defect 12).
        if let Some(header) = self.block_headers.get(&hash) {
            self.note_imported(header.number);
        }
        self.tell_own_verdict(hash, true);
        // Asked for while the import ran: answered now, as an imported block
        // is (Round 1 needs the includability verdict too).
        if self.own_unanswered.remove(&hash) == Some(true) {
            self.ready_bodies.push(hash);
        }
        if let Some(action) = self.driver.own_block_imported(hash).await {
            self.apply_driver_action(action, events)?;
        }
        Ok(())
    }

    /// Our own block's import ended without a Valid answer: a commit the
    /// driver held for it is sent now (`ExecutionDriver::own_import_ended`).
    ///
    /// On profile 1 the block also stops counting as imported, which it did
    /// from the proposal on: the execution layer does not have it, so what
    /// asks for it next (its commit, a child, another leader's proposal)
    /// executes it like any block. An INVALID goes to the engine, which casts
    /// no later vote on the block and proposes nothing on it.
    async fn on_own_import_end(
        &mut self,
        end: n42_h2_execution::OwnImportEnd,
        events: &mut Vec<ServiceEvent>,
    ) -> Result<(), ServiceError> {
        let hash = end.block_hash;
        if let Some(reason) = &end.refused {
            self.tell_own_verdict(hash, false);
            self.note_own_refusal(hash, reason, false);
        }
        if let Some(asked) = self.own_unanswered.remove(&hash) {
            if self.imported.remove(&hash) {
                self.imported_order.retain(|known| *known != hash);
            }
            if end.refused.is_some() {
                // Nothing is built on it, a build ahead included.
                self.driver.discard_prepared();
                self.prepare_on.take_if(|parent| *parent == hash);
            } else if asked {
                self.ready_bodies.push(hash);
            }
        }
        if let Some(action) = self.driver.own_import_ended(hash).await {
            self.apply_driver_action(action, events)?;
        }
        Ok(())
    }

    /// Tells the engine the own execution layer's verdict on an own block; it
    /// ignores it off profile 1.
    fn tell_own_verdict(&mut self, block_hash: B256, valid: bool) {
        if let Err(err) = self.tell_engine(ConsensusEvent::OwnBlockVerdict { block_hash, valid }) {
            report_engine_error(&err, "own block verdict", &mut self.fatal);
        }
    }

    /// The own imports' reports already in their channels, without waiting.
    async fn drain_own_import_reports(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(), ServiceError> {
        while let Some(hash) = self.own_imports.as_mut().and_then(|rx| rx.try_recv().ok()) {
            self.on_own_import(hash, events).await?;
        }
        while let Some(end) = self.own_import_ends.as_mut().and_then(|rx| rx.try_recv().ok()) {
            self.on_own_import_end(end, events).await?;
        }
        Ok(())
    }

    /// Everything this node's own tasks have reported and the loop not yet
    /// taken: commit forkchoices, own imports, follower imports.
    async fn drain_own_reports(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(), ServiceError> {
        self.drain_commit_reports(events).await?;
        self.drain_own_import_reports(events).await?;
        while let Some(report) = self.foreign_imports.as_mut().and_then(|rx| rx.try_recv().ok()) {
            for action in self.driver.finish_execute(report).await {
                self.apply_driver_action(action, events)?;
            }
        }
        Ok(())
    }

    async fn handle_output(
        &mut self,
        output: EngineOutput,
        events: &mut Vec<ServiceEvent>,
    ) -> Result<(), ServiceError> {
        // A halted node sends nothing, executes nothing and commits nothing
        // (crate::safety_halt): what the engine still emits is dropped here.
        if self.halt_on_found_conflict() {
            if matches!(
                output,
                EngineOutput::BroadcastMessage(_)
                    | EngineOutput::SendToValidator(..)
                    | EngineOutput::ExecuteBlock(_)
                    | EngineOutput::BlockCommitted { .. }
            ) {
                debug!(target: "n42.h2.node", "safety halt: engine output dropped");
                return Ok(());
            }
        } else if let EngineOutput::BlockCommitted { block_hash, commit_qc, .. } = &output
            && self.commit_conflicts(*block_hash, commit_qc)
        {
            // Refused before the checkpoint, the header QC and the
            // forkchoice: nothing of the conflicting commit is written.
            return Ok(());
        }
        // Before any of the returns below: a commit of a block not imported
        // here, or not written down, may still be one of a refused own block.
        if matches!(output, EngineOutput::BlockCommitted { .. }) {
            self.judge_own_blocks().await;
        }
        // The committed-head marker: after the conflict checks, before the
        // checkpoint and the forkchoice. A failed write stops every
        // endorsement and finalises nothing (fail closed).
        if let EngineOutput::BlockCommitted { block_hash, commit_qc, .. } = &output
            && !self.commit_committed_head(*block_hash, commit_qc)
        {
            return Ok(());
        }
        // AM35: a commit vote waits for this block's durable write.
        if let EngineOutput::DurabilityWanted(block_hash) = output {
            self.make_durable(block_hash).await;
            return Ok(());
        }
        // Carried out only once its block is here and on the placed commit's
        // chain; until then it is a certificate to fetch that block by.
        if let EngineOutput::BlockCommitted { view, block_hash, commit_qc, .. } = &output
            && !self.engine.on_placed_chain(*block_hash)
        {
            self.hold_commit(commit_qc.clone());
            if let Err(error) = self.write_checkpoint() {
                self.checkpoint_failures += 1;
                metrics::counter!(METRIC_CHECKPOINT_FAILURES_TOTAL).increment(1);
                error!(target: "n42.h2.node", %error, view, ?block_hash, failures = self.checkpoint_failures, "could not persist consensus state");
            }
            self.import_unimported_ancestor(*block_hash);
            return Ok(());
        }
        // The engine's committed QC has moved: the next header this node
        // seals carries it, whatever happens to the commit below.
        if matches!(output, EngineOutput::BlockCommitted { .. }) {
            self.refresh_header_qc();
        }
        if let EngineOutput::BlockCommitted { block_hash, .. } = &output {
            self.prune_block_journal(*block_hash);
        }
        // Durability first, and only for the output that announces finality.
        // See the module docs: the Engine API has no way to un-finalise a block.
        if let EngineOutput::BlockCommitted { view, block_hash, .. } = &output
            && let Err(error) = self.write_checkpoint()
        {
            self.checkpoint_failures += 1;
            metrics::counter!(METRIC_CHECKPOINT_FAILURES_TOTAL).increment(1);
            error!(
                target: "n42.h2.node",
                %error, view, ?block_hash, failures = self.checkpoint_failures,
                "could not persist consensus state; the commit is not being finalised",
            );
            return Ok(());
        }

        // The execution driver sees every output and decides for itself which
        // ones concern it, so this does not have to duplicate that judgement.
        // A block whose import is in flight (deferred execution: voted for
        // on its check, still executing) is the driver's to commit once the
        // import lands; only a block the execution layer has not seen at all
        // is skipped.
        if let EngineOutput::BlockCommitted { view, block_hash, commit_qc, .. } = &output
            && !self.imported.contains(block_hash)
            && !self.driver.is_importing(block_hash)
            // An own block refused here is not on its way: its commit's
            // forkchoice goes out below, and voting halts
            // (`halt_on_commit_refusal`).
            && !self.engine.own_block_refused(block_hash)
        {
            // Still an anchor for the pull: a block committed before the
            // pull reached it is exactly the tail the pull holds unexecuted
            // without one (mixed 4b-R: a joiner's tail block waited ~28 s,
            // re-pulled every 3 s, for a commit this node had verified).
            let number = self.block_numbers.get(block_hash).copied();
            self.sync_note_commit(number, commit_qc, events);
            // The engine commits what the fleet certifies, imported here or
            // not; the execution layer follows only what it has. The pull
            // brings the rest, and the commits after it are for blocks it
            // holds. A block whose import has not started yet is still
            // coming: the driver keeps the commit and runs it when the import
            // lands (dropped, the block never became canonical and the node
            // fell behind for good: loop160 C10 node5, V10 node1).
            self.driver.commit_when_imported(*block_hash);
            debug!(target: "n42.h2.node", view, ?block_hash, "commit for a block the execution layer has not imported; finalised when its import lands");
            // Nothing else may start that import: a proposal this node's
            // lock refused emits no ExecuteBlock, and an unsolicited body
            // at or below the tip waits for one (AM37: a restored lock's
            // committed sibling sat unimported for minutes). A committed
            // block whose body is here is imported, or its lowest
            // unimported ancestor is.
            let block_hash = *block_hash;
            self.import_unimported_ancestor(block_hash);
            return Ok(());
        }
        // An own block still without its execution layer's answer is not
        // imported, whatever `imported` says: the answer replies to this ask.
        if let EngineOutput::ExecuteBlock(block_hash) = &output
            && let Some(asked) = self.own_unanswered.get_mut(block_hash)
        {
            *asked = true;
            return Ok(());
        }
        // A block the eager import already brought in: the engine asked because
        // the proposal has arrived, and the answer is already known. Asking the
        // execution layer again would be a round trip for a block it holds.
        if let EngineOutput::ExecuteBlock(block_hash) = &output
            && self.imported.contains(block_hash)
        {
            self.answered_imported = true;
            // The parent first, as for every import: a block the pull brought
            // in never told the engine, and an unknown parent withholds the
            // vote (audit 2026-10 round 2, R2-R1).
            if let Some(refusal) = self.vote_refusal(block_hash) {
                self.note_vote_refused(*block_hash, &refusal, "no vote");
                return Ok(());
            }
            if let Some(header) = self.block_headers.get(block_hash) {
                self.engine.remember_parent(*block_hash, header.parent_hash);
            }
            // Through the driver: on profile 1 the Round-1 vote needs the
            // execution layer's includability verdict, whatever road
            // imported the block (`vote_gate_executed`).
            let event = self.driver.imported_event(*block_hash).await;
            if let Err(err) = self.tell_engine(event) {
                debug!(target: "n42.h2.node", ?block_hash, "engine refused an import it had already been told of");
                report_engine_error(&err, "repeated import", &mut self.fatal);
            }
            return Ok(());
        }
        if let EngineOutput::ExecuteBlock(block_hash) = &output
            && !self.may_execute(*block_hash)
        {
            return Ok(());
        }
        if let EngineOutput::ExecuteBlock(block_hash) = &output
            && self.holds_far_ahead(*block_hash)
        {
            if !self.held_bodies.contains(block_hash) {
                if self.held_bodies.len() >= MAX_HELD_BODIES {
                    let oldest = self.held_bodies.remove(0);
                    self.held_since.remove(&oldest);
                    self.held_warned.remove(&oldest);
                }
                self.held_bodies.push(*block_hash);
            }
            self.say_held(*block_hash);
            return Ok(());
        }
        if let EngineOutput::ExecuteBlock(block_hash) = &output
            && let Some(at) = self.body_arrived.remove(block_hash)
        {
            info!(target: "n42.h2.node", ?block_hash, since_body_ms = at.elapsed().as_millis() as u64, "import starting");
            if self.body_arrived.len() > 256 {
                self.body_arrived.clear();
            }
        }
        if let EngineOutput::ExecuteBlock(block_hash) = &output {
            self.unnamed.note_started(block_hash);
        }
        let action = self.driver.handle_output(&output).await;
        self.apply_driver_action(action, events)?;
        // A commit forkchoice refused as Invalid, or the commit of an own
        // block refused here, halts voting before the
        // outputs below (or the next proposal) can carry another vote.
        self.judge_own_blocks().await;
        // To keep following, the node executes that own block again, as any
        // committed block the layer lacks -- unless the layer refused the
        // commit as well.
        if let EngineOutput::BlockCommitted { block_hash, .. } = &output
            && self.engine.own_block_refused(block_hash)
            && self.driver.first_commit_refusal().is_none_or(|refusal| refusal.block_hash != *block_hash)
        {
            self.import_unimported_ancestor(*block_hash);
        }

        match output {
            // v4 has no direct-to-validator transport: a vote to the leader goes
            // over the same topic as everything else, and the leader picks it
            // out. Treating these differently would mean inventing a channel
            // gov5 does not have.
            EngineOutput::BroadcastMessage(message) => {
                if let n42_h2_primitives::consensus::ConsensusMessage::Proposal(proposal) = &message
                    && proposal.proposer == self.engine.my_index()
                {
                    self.broadcast_proposal_view = Some(proposal.view);
                }
                // R3: an own Timeout of the current view starts the view_cert
                // schedule over, bounded by the timer it armed.
                if let n42_h2_primitives::consensus::ConsensusMessage::Timeout(timeout) = &message
                    && self.view_certs.is_enabled()
                    && timeout.sender == self.engine.my_index()
                    && timeout.view == self.engine.current_view()
                {
                    self.ask_for_the_way_on();
                }
                #[cfg(feature = "test-hooks")]
                let injected = self.test_equivocation.is_some().then(|| message.clone());
                self.publish(message, events);
                #[cfg(feature = "test-hooks")]
                if let Some(message) = injected {
                    self.inject_equivocation(None, &message, events);
                }
            }
            EngineOutput::SendToValidator(target, message) => {
                #[cfg(feature = "test-hooks")]
                let injected = self.test_equivocation.is_some().then(|| message.clone());
                self.send_to_validator(target, message, events);
                #[cfg(feature = "test-hooks")]
                if let Some(message) = injected {
                    self.inject_equivocation(Some(target), &message, events);
                }
            }
            EngineOutput::BlockCommitted {
                view,
                block_hash,
                commit_qc,
                ..
            } => {
                // The status handshake advertises the committed height; a
                // peer deciding whether this node is worth syncing from reads
                // it, and gov5 waits for a peer at or above its own height.
                metrics::gauge!(crate::ops::METRIC_COMMITTED_VIEW).set(view as f64);
                self.live_commit = true;
                if let Some(number) = self.block_numbers.get(&block_hash).copied() {
                    metrics::gauge!(crate::ops::METRIC_COMMITTED_NUMBER).set(number as f64);
                    // A pull may have shown a higher one: never lowered.
                    let height = self.committed_height.map_or(number, |height| height.max(number));
                    self.transport.set_advertised_height(height);
                    self.committed_height = Some(height);
                    self.note_range_mode_commit();
                    // A commit at or past the unproven run puts the head on
                    // the chain consensus decided.
                    if self.unproven_from.is_some_and(|from| number >= from) {
                        self.unproven_from = None;
                    }
                }
                // A live commit is an anchor for the catch-up too (sync
                // standard §3.3): pulled blocks it names, and those below
                // them, are executed on the next import step.
                let number = self.block_numbers.get(&block_hash).copied();
                self.sync_note_commit(number, &commit_qc, events);
                self.loop_spend.open(view);
                events.push(ServiceEvent::Committed {
                    view,
                    block_hash,
                    commit_qc: Box::new(commit_qc),
                });
            }
            EngineOutput::ViewChanged { new_view } => {
                self.view_certs.on_view(new_view);
                events.push(ServiceEvent::ViewChanged { new_view });
            }
            EngineOutput::SyncRequired {
                local_view,
                target_view,
            } => {
                events.push(ServiceEvent::SyncRequired {
                    local_view,
                    target_view,
                });
            }
            EngineOutput::EquivocationDetected { hash1, hash2, evidence, .. } => {
                self.record_equivocation(*evidence, hash1, hash2);
            }
            _ => {}
        }
        Ok(())
    }

    /// Keeps the first view from timing out before the node has anyone to talk
    /// to.
    ///
    /// A timeout vote is only useful if peers receive it. Broadcasting into an
    /// empty mesh burns views: by the time the node meshes it has already voted
    /// to abandon several, and every peer it meets is ahead of it. Once a mesh
    /// peer appears the clock starts for real, from that moment.
    fn hold_view_clock_until_meshed(&mut self) {
        if self.meshed {
            return;
        }
        // A node that reaches quorum by itself has nobody to wait for. Holding
        // the clock for a mesh peer would stop a single-validator chain dead:
        // the one member waits forever for a fleet that is already complete.
        if self.engine.quorum_size() <= 1 {
            self.meshed = true;
            return;
        }
        let view = self.engine.current_view();
        if self.transport.mesh_size() > 0 {
            self.meshed = true;
            // The first timer after a (re)start: AM46's restart arm as
            // AM46a amends it, `max(now + base_eff, anchor + m(0))`.
            self.engine.arm_restart_timer();
            debug!(target: "n42.h2.node", view, "mesh formed; view clock started");
            return;
        }
        self.engine.pacemaker_mut().extend_deadline(MESH_WAIT_STEP);
    }

    /// Starts a build before this node is leader, rather than when it becomes
    /// one.
    ///
    /// Off by default and kept behind a switch because the arithmetic for it
    /// is convincing and the measurement is not: a leader spends ~90 ms of a
    /// ~110 ms path waiting for the execution layer to fill a block, and
    /// starting that build a consensus round earlier should take it off the
    /// critical path. Measured, it took window 1 from 43,426 TPS to about
    /// 11,400 in three consecutive rounds. Something about asking the
    /// execution layer for a payload on a block the fleet has not committed
    /// costs far more than the wait it saves, and until that is understood
    /// this is not a default.
    /// Sends and receives bodies over the plain TCP channel, with the libp2p
    /// push kept for any peer the channel does not reach.
    pub fn with_body_channel(
        mut self,
        rx: mpsc::Receiver<crate::body_channel::BodyBuf>,
        pushers: crate::body_channel::BodyPushers,
    ) -> Self {
        self.body_rx = Some(rx);
        // The receivers learn who pushed them a body, so a member that
        // cannot assemble one knows exactly whom to ask for the rest.
        pushers.announce(self.transport.local_peer_id().to_string());
        self.body_pushers = Some(pushers);
        self
    }

    /// Enables or disables building the next payload before this node is the leader (off by default).
    pub const fn with_build_ahead(mut self, enabled: bool) -> Self {
        self.prepare_ahead = enabled;
        self
    }

    /// Whether a leader builds the block it prepared ahead once more shortly
    /// before its tick, with the transactions that came since (off by
    /// default). The proposal goes out at its tick with whichever block is
    /// there: nothing waits for the second
    /// ([`n42_h2_execution::ExecutionDriver::start_second_build`]).
    pub const fn with_late_rebuild(mut self, enabled: bool) -> Self {
        self.late_rebuild = enabled;
        self
    }

    /// When the second build of `view`'s block on `head` starts, and the tick
    /// it is for: a sixteenth of the block interval before the tick, at most
    /// [`LATE_REBUILD_MAX`]. `None` when it is off, was asked for already, the
    /// tick is not known here, or the interval is under
    /// [`LATE_REBUILD_MIN_INTERVAL`] (the next block is near enough).
    fn late_rebuild_window(&self, head: &B256, view: u64) -> Option<(std::time::Instant, std::time::Instant)> {
        if !self.late_rebuild || self.late_asked == Some(view) {
            return None;
        }
        let interval = match self.header_rules.slot_grid {
            Some(grid) => Duration::from_millis(grid.interval_ms),
            None => self.block_pacing?,
        };
        if interval < LATE_REBUILD_MIN_INTERVAL {
            return None;
        }
        let tick = self.pacing_tick(head, view)?;
        Some((tick.checked_sub((interval / 16).min(LATE_REBUILD_MAX))?, tick))
    }

    /// The wake for the second build, while the proposal waits for its tick.
    fn late_rebuild_at(&self) -> Option<std::time::Instant> {
        let view = self.engine.current_view();
        // Only while the proposal waits for its tick: then every step ends in
        // `ask_late_rebuild`, and the wake is not armed again.
        if !self.proposal_deferred
            || self.declined_view != Some(view)
            || self.defer_reason != Some("the attribute builder declined")
        {
            return None;
        }
        self.late_rebuild_window(&self.proposal_parent(), view).map(|(start, _)| start)
    }

    /// Asks for the second build when its time has come. Never waits.
    fn ask_late_rebuild(&mut self, head: B256, view: u64) {
        let Some((start, tick)) = self.late_rebuild_window(&head, view) else { return };
        let now = std::time::Instant::now();
        if now < start {
            return;
        }
        self.late_asked = Some(view);
        if now >= tick {
            return;
        }
        if let Err(why) = self.driver.start_second_build(head, view) {
            debug!(target: "n42.h2.node", view, why, "no second build of the next block");
        }
    }

    /// With the second build on, a block prepared for a view that is over is
    /// not used in a later one.
    fn drop_builds_of_past_views(&mut self) {
        if self.late_rebuild && self.prepared_view.is_some_and(|view| view < self.engine.current_view()) {
            self.prepared_view = None;
            self.driver.drop_builds_ahead();
        }
    }

    /// Starts the execution layer assembling the block this node will propose
    /// next, while the fleet is still voting on the one it just imported.
    ///
    /// The parent of a leader's block is the block committed in the view
    /// before it, and this node learns that block when it imports it — which
    /// is before the votes are in. If the next view is this node's to lead,
    /// the builder can have the whole rest of the consensus round to fill the
    /// block instead of the node waiting 95 ms for it afterwards.
    ///
    /// Same attributes builder as the proposal itself, so a prepared build is
    /// either exactly the block that gets proposed or is discarded: the driver
    /// keeps the parent and the attributes it started on and refuses to
    /// collect a build that does not match what the proposal asks for.
    /// Acts on the last import, if the next view is this node's to lead.
    async fn flush_prepare(&mut self) {
        let Some(parent) = self.prepare_on.take() else { return };
        if self.prepare_ahead {
            // The import's completion: an own block's on-seal build, when it
            // was refused, is replaced here by the forkchoice build (the
            // driver treats a refused build as none); a peer's block goes
            // this way from the start.
            self.prepare_next_build(parent, false).await;
        }
    }

    /// Forgets an old slot of (`parent`, `view`), as long as no vote or
    /// proposal of `view` is on record: from the reservation on
    /// (`ConsensusEngine::reserve_proposal`) the view's slot stays, whatever
    /// its age.
    fn forget_old_slot(&self, parent: B256, view: u64) {
        if self.engine.may_propose_in(view) {
            self.proposal_slots.forget_old(parent, view);
        }
    }

    /// `on_seal`: `parent` is a block this node built and sealed a moment ago,
    /// so the build may start on the builder's own post-state (`N42_BUILD_ON_SEAL`).
    /// A block imported from a peer -- the parent at a tenure change -- has no
    /// such build to start from, and asking for one only earns a refusal and a
    /// proposal built on the critical path (loop111 S2: 2-3 a window, 410-670
    /// ms each); that parent takes the forkchoice path directly.
    async fn prepare_next_build(&mut self, parent: B256, on_seal: bool) {
        if self.safety_halt.is_some() {
            return;
        }
        if self.engine.refused_own_ancestor(parent).is_some() {
            return;
        }
        // Cloned, not borrowed: installing the chain sealer below needs
        // `&mut self`, and it is one `Arc`.
        let Some(build_attributes) = self.payload_attributes.clone() else {
            return;
        };
        let next = self.engine.current_view().saturating_add(1);
        if !self.engine.is_leader_for_view(next) {
            return;
        }
        // Not for a view the engine would not propose in (the AM43 vote
        // floor, a halt): even an unsealed build ahead is a forkchoice with
        // attributes for a block that must not exist.
        if !self.engine.may_propose_in(next) {
            self.note_proposal_refused(next, "no build ahead");
            return;
        }
        // The chain runs only where consensus says the height after the one
        // being built is ours as well -- the tenure. The execution layer is
        // never told to guess: no hint, no chain.
        let chain = (SEAL_AHEAD
            && on_seal
            && self.build_on_seal
            && build_chain()
            && self.engine.is_leader_for_view(next.saturating_add(1))
            && self.install_chain_sealer())
        .then_some(n42_h2_execution::ChainAhead { view: next });
        let Some(header) = self.block_headers.get(&parent).cloned() else {
            info!(target: "n42.h2.node", ?parent, next, "no build ahead: the parent's header is not remembered");
            return;
        };
        if let Some(committed) = stale_build_parent(header.number, self.committed_height) {
            // The import that set `prepare_on` completes behind the votes:
            // with imports pipelined (a block is checked and voted on before
            // its execution lands) the block whose import just finished can
            // be two or three heights below what consensus has committed
            // (loop351 X9j: 1020's import landed at the handover to view
            // 1024, with 1023 committed). A build there is a sibling of a
            // committed block; the execution layer refuses it, or reverts
            // its state tree to compute it.
            warn!(
                target: "n42.h2.node",
                ?parent,
                parent_number = header.number,
                committed,
                next,
                "no build ahead: the parent is below the committed height"
            );
            return;
        }
        let head_timestamp = self.block_timestamps.get(&parent).copied().or(Some(header.timestamp));
        self.forget_old_slot(parent, next);
        let slot_start_ms = self.proposal_slots.slot_start_ms(
            self.header_rules.slot_grid,
            parent,
            next,
            head_timestamp,
            Some(header.parent_hash),
        );
        let context = ProposalContext {
            view: next,
            preparing: true,
            head: parent,
            head_timestamp: self.block_timestamps.get(&parent).copied(),
            head_header: Some(header.clone()),
            head_seen: self.block_seen.get(&parent).copied(),
            slot_time: slot_start_ms.map(|ms| ms / 1000),
            slot_start_ms,
        };
        // The builder declines while pacing; that is a "not yet", not a "no",
        // and the proposal will ask again. Nothing to prepare in that case.
        let Some(attrs) = build_attributes(context) else {
            info!(target: "n42.h2.node", ?parent, next, "no build ahead: the attributes builder declined");
            return;
        };
        let on_seal = on_seal && self.build_on_seal;
        info!(target: "n42.h2.node", ?parent, next, on_seal, chain = chain.is_some(), "build ahead requested");
        // Else the driver would keep a build of a past view for this one, where
        // parent and attributes are the same.
        self.drop_builds_of_past_views();
        self.prepared_view = Some(next);
        let started = if on_seal {
            self.driver.prepare_build_on_sealed_for_view(parent, header, attrs, chain, SEAL_AHEAD.then_some(next)).await
        } else {
            self.driver.prepare_build_on(parent, attrs).await
        };
        if let Err(err) = started {
            warn!(target: "n42.h2.node", %err, ?parent, "could not start a build ahead of leading");
        }
    }

    /// Hands the execution layer's client what it needs to run the build
    /// chain: the header this node will propose for a block the builder has
    /// just sealed, and the attributes of the block after it.
    ///
    /// Both halves are the very functions the proposal path uses -- gov5's
    /// header profile with this node's seal key, and the same attributes
    /// closure `propose_if_leader` calls -- because a chained build is only
    /// worth anything if it is the block the request would have asked for.
    /// The parent hash it carries is the hash of the header sealed here, so
    /// one field out of place would be a block this node could not propose;
    /// the request that arrives compares parent and attributes and discards
    /// the build rather than repairing it.
    ///
    /// Returns whether the chain can run at all. It cannot on a profile whose
    /// sealing rule is not known here (any custom normalizer), which is the
    /// safe answer: no sealer, no hint, no chain.
    fn install_chain_sealer(&mut self) -> bool {
        if self.chain_sealer_installed {
            return true;
        }
        let (Some(key), Some(attributes)) = (self.chain_seal_key.clone(), self.payload_attributes.clone())
        else {
            return false;
        };
        if self.header_profile != HeaderProfile::Gov5H2 {
            return false;
        }
        let header_qc = Arc::clone(&self.header_qc);
        let slots = self.proposal_slots.clone();
        let grid = self.header_rules.slot_grid;
        let sealer: n42_h2_execution::ChainSealer = Arc::new(move |built, built_with, view| {
            // The withdrawals are the block's rewards and live in the
            // attributes it was built with; the header carries only their
            // root, so they cannot be recovered from it.
            let withdrawals = built_with.withdrawals.clone().unwrap_or_default();
            // The QC the proposal path will embed for this block, so both
            // produce the same header.
            let qc = HeaderQc::for_block(&header_qc, built.number, view);
            let sealed = n42_h2_consensus::gov5_h2_header_for_view_with_qc(
                built.clone(),
                &withdrawals,
                view,
                &qc,
                Some(&key),
            )
                .map_err(|err| {
                    warn!(target: "n42.h2.node", %err, number = built.number, "the chain could not seal the built header");
                })
                .ok()?;
            let head = sealed.hash_slow();
            let slot_start_ms = slots.slot_start_ms(
                grid,
                head,
                view.saturating_add(1),
                Some(sealed.timestamp),
                Some(sealed.parent_hash),
            );
            // `preparing` is what tells the builder to leave the pacing to
            // the proposal, exactly as a build ahead asks for it; and with
            // it the "when was the head seen" pacing input is unread, which
            // is why the chain does not have to invent one.
            let next = attributes(ProposalContext {
                view: view.saturating_add(1),
                preparing: true,
                head,
                head_timestamp: Some(sealed.timestamp),
                head_header: Some(sealed.clone()),
                head_seen: None,
                slot_time: slot_start_ms.map(|ms| ms / 1000),
                slot_start_ms,
            })?;
            Some((sealed, next))
        });
        self.driver.execution_layer().set_chain_sealer(sealer);
        self.chain_sealer_installed = true;
        true
    }

    /// The pacing tick for a proposal on `head`: `pacing` after the head was
    /// seen, which is the instant the attribute builder stops declining (it
    /// compares `head_seen.elapsed()` with the pacing). `None` when the pacing
    /// or the head's arrival is not known here.
    fn pacing_tick(&self, head: &B256, view: u64) -> Option<std::time::Instant> {
        // A17 / AM27: on a slot grid the tick is the slot's boundary.
        if self.header_rules.slot_grid.is_some() {
            return self.proposal_slots.remembered(head, view).map(instant_of_unix_ms);
        }
        let pacing = self.block_pacing?;
        let seen = self.block_seen.get(head)?;
        seen.checked_add(pacing)
    }

    /// The engine's next output without waiting. Outputs the engine held
    /// behind a full channel are moved into it first, so they come out in
    /// the order they were made.
    fn next_output(&mut self) -> Option<EngineOutput> {
        self.engine.release_outputs();
        self.outputs.try_recv().ok()
    }

    /// Handles the engine's outputs in order up to and including this
    /// leader's proposal, so the proposal is published the moment the engine
    /// makes it. What follows it stays for the step's drain.
    async fn send_own_proposal(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(), ServiceError> {
        while let Some(output) = self.next_output() {
            let proposal = matches!(
                &output,
                EngineOutput::BroadcastMessage(n42_h2_primitives::consensus::ConsensusMessage::Proposal(_))
            );
            self.handle_output(output, events).await?;
            if proposal {
                break;
            }
        }
        Ok(())
    }

    /// The pacing tick a deferred proposal waits for, when the attribute
    /// builder declined this view for the pacing and the tick is still ahead.
    fn deferred_pacing_tick(&self) -> Option<tokio::time::Instant> {
        let view = self.engine.current_view();
        // A proposal the build throttle holds wakes at the throttle's target
        // (or at the ordinary re-ask, which re-reads the count, if sooner).
        if self.proposal_deferred && self.defer_reason == Some(crate::build_throttle::THROTTLE_REASON) {
            let at = self.build_throttle.as_ref()?.wake_for(view)?;
            return (at > std::time::Instant::now()).then(|| tokio::time::Instant::from_std(at));
        }
        if !self.proposal_deferred
            || self.declined_view != Some(view)
            || self.defer_reason != Some("the attribute builder declined")
        {
            return None;
        }
        let head = self.proposal_parent();
        let tick = self.pacing_tick(&head, view)?;
        (tick > std::time::Instant::now()).then(|| tokio::time::Instant::from_std(tick))
    }

    /// The quorum straggler rule ([`crate::straggler::StragglerRule::Quorum`]):
    /// true when the proposal of `view` is deferred.
    fn quorum_straggler_defers(&mut self, view: u64, grace: Duration) -> bool {
        let previous = view - 1;
        // Only a leader that led the previous view has a ledger for it, the
        // same gate as the `All` rule's `seen > 0`.
        if self.engine.voters_seen(previous) == 0 {
            return false;
        }
        let Some(decided_at) = self.engine.last_committed_view_timing().and_then(|t| t.commit_qc_formed) else {
            return false;
        };
        let me = self.engine.my_index();
        let tenure = self.engine.leader_tenure();
        let next_leader = crate::straggler::next_tenure_leader(view, tenure, me, |v| self.engine.leader_of_view(v));
        let validator_count = self.engine.validator_count();
        if self.engine.vote_aggregate() {
            // Settle, for the voters the rule might wait for, the votes
            // batching parked unverified: the next leader, every voter not
            // verified within the bound, and the given-up ones (whose return
            // ends their exclusion).
            let behind: Vec<u32> = (0..validator_count)
                .filter(|v| *v != me)
                .filter(|v| {
                    Some(*v) == next_leader
                        || self
                            .engine
                            .voter_last_seen(*v)
                            .is_none_or(|seen| seen + crate::straggler::LAG_VIEWS < view)
                })
                .collect();
            if !behind.is_empty() {
                let oldest = view.saturating_sub(n42_h2_consensus::VOTERS_SEEN_WINDOW as u64 + 1);
                for v in oldest..view {
                    self.engine.settle_voters_seen(v, Some(&behind));
                }
            }
        }
        let engine = &self.engine;
        let last_seen = |voter: u32| engine.voter_last_seen(voter);
        let ledger = crate::straggler::Ledger {
            view,
            validator_count,
            me,
            next_leader,
            last_seen: &last_seen,
        };
        match self.quorum_rule.decide(&ledger, decided_at, grace, std::time::Instant::now()) {
            crate::straggler::Verdict::Proceed => false,
            crate::straggler::Verdict::Wait(waited) => {
                if self.straggler_wait.is_none_or(|(v, _)| v != view) {
                    debug!(target: "n42.h2.node", view, ?waited, next_leader, "quorum straggler rule: waiting");
                }
                self.proposal_deferred = true;
                self.defer_reason = Some("waiting for the next leader or a lagging voter");
                self.note_straggler_wait(view, decided_at);
                true
            }
        }
    }

    /// Remembers that the straggler rule deferred `view`, decided at `at`.
    fn note_straggler_wait(&mut self, view: u64, at: std::time::Instant) {
        if self.straggler_wait.is_none_or(|(v, _)| v != view) {
            self.straggler_wait = Some((view, at));
            self.straggler_waits += 1;
        }
    }

    /// The straggler wait behind the proposal of `view`, in microseconds
    /// (0 when the rule did not defer it).
    fn take_straggler_wait_us(&mut self, view: u64) -> u64 {
        match self.straggler_wait {
            Some((v, at)) if v == view => {
                self.straggler_wait = None;
                at.elapsed().as_micros() as u64
            }
            _ => 0,
        }
    }

    /// The parent of this leader's next block: the block its highest QC
    /// certifies ([`ConsensusEngine::proposal_parent`]), the genesis block
    /// for the genesis QC. The execution layer's head only when the engine
    /// names no genesis block (a harness without one).
    fn proposal_parent(&self) -> B256 {
        match self.engine.proposal_parent() {
            B256::ZERO => self.driver.head(),
            parent => parent,
        }
    }

    /// A view this leader's engine will not propose in (the AM43 vote floor,
    /// a halt, a vote already cast): logged at info once per view, at debug
    /// on every later ask in it. `what` names the asker.
    fn note_proposal_refused(&mut self, view: u64, what: &'static str) {
        let floor = self.engine.vote_floor().floor();
        if self.refusal_logged_views.contains(&Some(view)) {
            debug!(target: "n42.h2.node", view, ?floor, what, "the engine will not propose in this view; building nothing");
            return;
        }
        self.refusal_logged_views = [Some(view), self.refusal_logged_views[0]];
        self.refusal_logs = self.refusal_logs.saturating_add(1);
        info!(target: "n42.h2.node", view, ?floor, halted = ?self.engine.voting_halted(), what,
            "the engine will not propose in this view (vote floor, halt or a vote already cast); building nothing");
    }

    /// AM42 item 4: a leader that reached its view but cannot build there
    /// broadcasts Timeout(v) at once instead of skipping the view silently
    /// until its timer. Not for a parent still importing here, which lands
    /// in milliseconds and is retried, nor for one whose body may still come.
    /// The view is not proposed in again: the Timeout forbids the leader's own
    /// vote (E7a).
    fn leader_cannot_build(&mut self, view: u64, reason: &'static str) -> Result<(), ServiceError> {
        self.proposed_view = Some(view);
        self.proposal_deferred = false;
        if self.engine.current_view() != view
            || self.engine.current_phase() == n42_h2_consensus::Phase::TimedOut
        {
            return Ok(());
        }
        warn!(target: "n42.h2.node", view, reason, "AM42: the leader cannot build in its view; timing it out at once");
        let timed_out = self.engine.on_timeout();
        self.halt_on_found_conflict();
        timed_out?;
        Ok(())
    }

    /// Builds and announces a block when this node is the leader of a view it
    /// has not yet proposed for.
    async fn propose_if_leader(&mut self, events: &mut Vec<ServiceEvent>) -> Result<(), ServiceError> {
        if self.payload_attributes.is_none() || self.halt_on_found_conflict() {
            return Ok(());
        }
        self.drop_builds_of_past_views();
        let view = self.engine.current_view();
        if self.proposed_view == Some(view) || !self.engine.is_current_leader() {
            self.proposal_deferred = false;
            self.defer_reason = None;
            return Ok(());
        }
        // F6: the engine signs at most one proposal per view; its own vote in
        // the view, persisted in the vote log, is the watermark. A leader that
        // already voted in this view (it proposed before a restart) builds
        // nothing: a second sealed block for the view would never be proposed.
        if self.engine.last_voted_view() >= view && !self.engine.proposal_reserved(view) {
            debug!(target: "n42.h2.node", view, "already voted in this view; no second proposal");
            self.proposed_view = Some(view);
            self.proposal_deferred = false;
            self.defer_reason = None;
            return Ok(());
        }
        // A block of this node's for `view` is sealed with its key: nothing
        // is built, sealed, published or imported for a view the engine
        // would not propose in (the AM43 vote floor, a halt, a vote already
        // cast). The same predicate the engine applies when it signs.
        if !self.engine.may_propose_in(view) && !self.engine.proposal_reserved(view) {
            self.note_proposal_refused(view, "no proposal");
            self.proposed_view = Some(view);
            self.proposal_deferred = false;
            self.defer_reason = None;
            return Ok(());
        }
        if view > 2 {
            self.check_silent_keys(view);
        }
        // The stragglers' grace: see `with_straggler_grace`.
        if let Some(grace) = self.straggler_grace {
            if view > 1 && self.straggler_rule == crate::straggler::StragglerRule::Quorum {
                if self.quorum_straggler_defers(view, grace) {
                    return Ok(());
                }
            } else if view > 1 {
                let previous = view - 1;
                // Batched verification parks the late votes unverified;
                // this rule reads every voter, so all of them are settled.
                if self.engine.vote_aggregate() {
                    self.engine.settle_voters_seen(previous, None);
                }
                let seen = self.engine.voters_seen(previous);
                let all = self.engine.validator_count() as usize;
                let decided_at = self.engine.last_committed_view_timing().and_then(|t| t.commit_qc_formed);
                if seen > 0 && seen < all
                    && let Some(at) = decided_at
                {
                    if at.elapsed() < grace {
                        self.proposal_deferred = true;
                        self.defer_reason = Some("waiting for the stragglers' votes");
                        self.note_straggler_wait(view, at);
                        return Ok(());
                    }
                    debug!(target: "n42.h2.node", view, seen, all, "stragglers' grace ran out; proposing without them");
                }
            }
        }
        let Some(build_attributes) = self.payload_attributes.as_ref() else {
            return Ok(());
        };
        // The parent is the block the highest QC certifies, not whatever the
        // execution layer imported last: a proposal has to extend its justify
        // QC's block (the fleet refuses one that does not), and a leader that
        // has yet to import that block — it joined after the block went round,
        // or the QC reached it before the body — would otherwise propose a
        // sibling from a stale head. Such a leader asks for the block and
        // proposes once it has it. The genesis QC certifies the genesis block:
        // a block the execution layer imported without a QC (a proposal the
        // fleet refused, then a timeout certificate) is not a parent.
        // Timed from here to the build, because the phase analysis says a
        // leader spends 1,397 ms between committing and publishing a body while
        // building and sealing account for 887 of it. The 510 ms in between is
        // this function, and nothing here looks like 510 ms -- which is exactly
        // why it gets measured rather than reasoned about.
        let decided = std::time::Instant::now();
        let head = self.proposal_parent();
        // The lock names an own block this node's execution layer called
        // INVALID, or a descendant of one no quorum committed. A proposal has
        // to extend the lock, so there is no other parent to take: this leader
        // proposes nothing, until the layer has executed the block again and
        // accepted it (`settle_own_valids`). The price is this leader's views
        // until then.
        if let Some(refused) = self.engine.refused_own_ancestor(head) {
            error!(target: "n42.h2.node", view, parent = ?head, ?refused,
                "the highest QC certifies an own block this node's execution layer calls INVALID, or a descendant of it; proposing nothing in this view");
            self.leader_cannot_build(view, "own execution layer refused the parent")?;
            return Ok(());
        }
        let from_el = !self.block_headers.contains_key(&head);
        let head_header = match self.block_headers.get(&head) {
            Some(header) => Some(header.clone()),
            None => match self.driver.execution_layer().block_by_hash(head).await {
                Ok(Some(block)) => Some(block.header),
                Ok(None) => None,
                Err(err) => {
                    debug!(target: "n42.h2.node", ?head, %err, "execution layer could not serve the head's header");
                    None
                }
            },
        };
        // The genesis block is every execution layer's from the start; it is
        // never asked for (no peer serves it as a body).
        if head != self.driver.head() && head != self.identity.genesis_hash && head_header.is_none() {
            if self.await_body(head) {
                warn!(target: "n42.h2.node", view, certified = ?head, imported = ?self.driver.head(), "the block our highest QC certifies is not imported; asking for it before proposing");
                for peer in self.transport.connected_peer_ids() {
                    self.request_body(peer, head);
                }
            }
            self.defer_reason = Some("the QC's block is not imported here");
            // As a rule its body is on the way: asked again at the next step,
            // while half a view timeout is left to build and collect votes.
            let pacemaker = self.engine.pacemaker();
            if !self.refused_blocks.contains(&head) && pacemaker.remaining() > pacemaker.timeout_duration(0) / 2 {
                self.proposal_deferred = true;
                return Ok(());
            }
            self.leader_cannot_build(view, "the QC's block is not imported here")?;
            return Ok(());
        }
        // Marked before the build, not after: a build that fails should not be
        // retried on every subsequent event in the same view, which would pin
        // the loop against a broken execution layer.
        let head_timestamp = head_stamp(self.block_timestamps.get(&head).copied(), head_header.as_ref());
        self.forget_old_slot(head, view);
        let slot_start_ms = self.proposal_slots.slot_start_ms(
            self.header_rules.slot_grid,
            head,
            view,
            head_timestamp,
            head_header.as_ref().map(|header| header.parent_hash),
        );
        let context = ProposalContext {
            view,
            preparing: false,
            head,
            head_timestamp,
            head_header,
            head_seen: self.block_seen.get(&head).copied(),
            slot_time: slot_start_ms.map(|ms| ms / 1000),
            slot_start_ms,
        };
        let header_at = decided.elapsed();
        let Some(attrs) = build_attributes(context) else {
            // Declined for now — not marked as proposed, so the next step asks
            // again. This is how a leader paces itself against a clock coarser
            // than its commit latency.
            self.proposal_deferred = true;
            self.defer_reason = Some("the attribute builder declined");
            self.declined_view = Some(view);
            self.ask_late_rebuild(head, view);
            return Ok(());
        };
        // The build throttle: a leader whose execution layer carries too many
        // unpersisted blocks proposes later, which is a later take of the
        // build made for this proposal and a later start of the one after it.
        // Deferred like the pacing, never waited for here: the loop goes on
        // voting and importing, and asks again at the target.
        if let Some(throttle) = self.build_throttle.as_mut()
            && let crate::build_throttle::Verdict::WaitUntil(_) =
                throttle.ask(view, self.block_pacing, std::time::Instant::now())
        {
            self.proposal_deferred = true;
            self.defer_reason = Some(crate::build_throttle::THROTTLE_REASON);
            return Ok(());
        }
        let attrs_at = decided.elapsed();
        // The proposal's timeline from here: when the builder had declined
        // for this view the proposal waited for the pacing tick, and the
        // clock starts at the tick; otherwise at the decision above (the
        // quorum, the seal or the parent's import came after the tick).
        let tick = (self.declined_view == Some(view)).then(|| self.pacing_tick(&head, view)).flatten();
        let tick_late_us = tick.map_or(0, |tick| decided.saturating_duration_since(tick).as_micros() as u64);
        let timeline_from = tick.unwrap_or(decided);
        self.proposal_deferred = false;
        self.defer_reason = None;
        self.proposed_view = Some(view);
        info!(
            target: "n42.h2.node",
            view,
            header_ms = header_at.as_millis() as u64,
            attrs_ms = attrs_at.saturating_sub(header_at).as_millis() as u64,
            from_el,
            "proposal preamble"
        );
        if let Some((gap_us, spent)) = self.loop_spend.close(view) {
            // One line per slow view, naming every kind the loop handled in
            // the window and what it cost. `unnamed_ms` is the window minus
            // the parts -- a wait, or work no kind covers.
            let named: u64 = spent.iter().map(|(_, _, us)| us).sum();
            let parts = spent
                .iter()
                .map(|(kind, count, us)| format!("{kind}={count}/{}ms", us / 1000))
                .collect::<Vec<_>>()
                .join(" ");
            info!(
                target: "n42.h2.node",
                view,
                gap_ms = gap_us / 1000,
                unnamed_ms = gap_us.saturating_sub(named) / 1000,
                parts,
                "leader loop between commit and preamble"
            );
        }
        // The self-vote is recorded before the block is sealed: the seal is
        // this key's signature at `view`, and no signature leaves a record
        // behind (E >= S covers seals). Refused or failed: nothing is built.
        match self.engine.reserve_proposal() {
            Ok(true) => {}
            Ok(false) => {
                // The committed-head rule waits (a link or a commit not
                // here yet): not this view's last word, the next step asks
                // again. Nothing was recorded or sealed.
                if self.engine.committed_head() != n42_h2_consensus::CommittedHead::Unavailable
                    && matches!(
                        self.engine.committed_head_child_verdict(self.engine.locked_qc().block_hash),
                        n42_h2_consensus::ChVerdict::Wait(_)
                    )
                {
                    self.proposed_view = None;
                    return Ok(());
                }
                self.note_proposal_refused(view, "no reservation");
                return Ok(());
            }
            Err(err) => {
                report_engine_error(&err, "own block reservation", &mut self.fatal);
                // Not marked proposed: the next step asks again, as a failed
                // self-vote write is retried.
                self.proposed_view = None;
                return Ok(());
            }
        }
        // Before anything of this block is sealed: a pull may have shown a newer commit.
        self.refresh_header_qc();
        // The first build of a tenure: the parent is the previous leader's
        // last block, which this node executed as a follower but whose import
        // into the engine's tree may still be behind. Asked for on that
        // execution's published output instead of through the forkchoice.
        let first_header = (self.build_on_seal
            && tenure_first_on_output()
            && self.first_on_output_view != Some(view)
            && view > 1
            && !self.engine.is_leader_for_view(view - 1))
        .then(|| self.block_headers.get(&head).cloned())
        .flatten();
        let first_on_output = match first_header {
            Some(header) => {
                self.first_on_output_view = Some(view);
                let chain = (SEAL_AHEAD
                    && build_chain()
                    && self.engine.is_leader_for_view(view.saturating_add(1))
                    && self.install_chain_sealer())
                .then_some(n42_h2_execution::ChainAhead { view });
                match self.driver.prepare_first_build_on_output(head, header, attrs.clone(), chain).await {
                    Ok(what) => {
                        info!(target: "n42.h2.node", view, parent = ?head, what, chain = chain.is_some(), "first build of the tenure asked for on the parent's published output");
                        Some(what)
                    }
                    Err(err) => {
                        info!(target: "n42.h2.node", %err, view, parent = ?head, "first build of the tenure not on the parent's published output: the request could not be started; building the ordinary way");
                        None
                    }
                }
            }
            None => None,
        };
        let built_at = decided.elapsed();
        let built = self.driver.build_block_on(head, attrs, view).await;
        if let Some(via) = first_on_output {
            let waited_ms = decided.elapsed().as_millis() as u64;
            match (self.driver.last_build_path(), &built) {
                ((true, _), Ok(_)) => {
                    info!(target: "n42.h2.node", view, parent = ?head, waited_ms, via, "first build of the tenure on the parent's published output");
                }
                ((_, why), result) => {
                    let why = why.unwrap_or("the build failed after it was taken");
                    let fallback_err = result.as_ref().err().map(ToString::to_string);
                    info!(target: "n42.h2.node", view, parent = ?head, waited_ms, why, ?fallback_err, "first build of the tenure fell back to the forkchoice build");
                }
            }
        }
        #[cfg(test)]
        if built.is_ok()
            && let Some(hook) = self.after_build_hook.as_mut()
        {
            hook(&mut self.engine);
        }
        match built {
            Ok(built) => {
                // The QC may have moved while the block was being built -- a
                // leader that was behind when its tenure began sees Decides
                // arrive during the build -- and the proposal carries the QC
                // of the moment it is made. A block on the old QC's parent
                // would be refused by every voter ("does not extend its
                // justify QC's block") and the view lost; build again on the
                // block the QC certifies now.
                let certified_now = self.engine.locked_qc().block_hash;
                if certified_now != B256::ZERO && certified_now != head {
                    warn!(
                        target: "n42.h2.node",
                        view, built_on = ?head, certified = ?certified_now,
                        "the QC moved during the build; the block would not extend it, building again"
                    );
                    // Memory only: the block was sealed but nothing of it was
                    // published, imported or named in a forkchoice, so the
                    // block built again is the view's only seal on the wire.
                    self.driver.discard_prepared();
                    self.proposed_view = None;
                    self.proposal_deferred = true;
                    self.defer_reason = Some("the QC moved during the build");
                    return Ok(());
                }
                debug!(target: "n42.h2.node", view, block = ?built.hash, txs = built.tx_count, "built a block to propose");
                // The header the seal already built, not a second decode of
                // the block to find it again. That decode was a clone and a
                // full RLP walk of the whole payload: 648 ms between finishing
                // a 163,000-transaction block and publishing its body, against
                // 150 ms for the seal that had just constructed the same
                // header.
                if let Some(header) = built.header.clone() {
                    self.remember_block(built.hash, &header);
                } else {
                    match built.execution_data.clone().into_block_raw() {
                        Ok(block) => self.remember_block(
                            built.hash,
                            &n42_h2_consensus::header_engine::block_with_payload_root(block, &built.execution_data.payload).header,
                        ),
                        Err(err) => debug!(target: "n42.h2.node", %err, "built payload has no header to remember"),
                    }
                }
                // The engine checks the block's parent against the justify it
                // signs (the extends rule on the leader's own block); the
                // build's parent is `head`, the block the build was asked on.
                let parent = built.header.as_ref().map_or(head, |header| header.parent_hash);
                self.engine.remember_parent(built.hash, parent);
                // The engine takes the block before anything of it leaves the
                // node. The sealed header is this key's signature at `view`:
                // a block the engine refuses, or one AM38 item 6 rebuilds,
                // must not be on the wire beside the block that replaces it
                // (two seals by one key in one view). The engine's proposal
                // waits in its output channel until `send_own_proposal`
                // below, so the body still goes out first.
                let publish_at = std::time::Instant::now();
                let ready = self.tell_engine(ConsensusEvent::BlockReady(built.hash, None));
                let taken = self.engine.own_block_taken(view, built.hash);
                if let Err(err) = ready {
                    warn!(target: "n42.h2.node", %err, view, taken, "engine refused our own block");
                    report_engine_error(&err, "own block", &mut self.fatal);
                    // AM38 item 6: the lock rose after the block was chosen
                    // (a late Timeout's high QC, item 1, moves it without a
                    // view change) and the block's header view is no longer
                    // above the justify the proposal would send. Liveness
                    // only: a fresh block for this view, once per view, while
                    // a fresh header view can still lie above the lock. Safe
                    // because the refused block never left the node.
                    if !taken
                        && matches!(err, n42_h2_consensus::ConsensusError::HeaderViewOutOfRange { .. })
                        && self.engine.current_view() == view
                        && self.engine.locked_qc().view < view
                        && self.item6_rebuilt_view != Some(view)
                    {
                        info!(target: "n42.h2.node", view, block = ?built.hash, "own block's header view is outside the justify range; building a fresh block (AM38 item 6)");
                        self.item6_rebuilt_view = Some(view);
                        self.driver.discard_prepared();
                        self.proposed_view = None;
                        self.proposal_deferred = true;
                        self.defer_reason = Some("the header view fell out of the justify range");
                        return Ok(());
                    }
                }
                if !taken {
                    // Not proposed: not published, not imported, not built
                    // on. The view stays marked, so nothing is sealed in it
                    // again.
                    info!(target: "n42.h2.node", view, block = ?built.hash, "the engine did not take our own block; nothing of it leaves the node");
                    return Ok(());
                }
                let ready_us = publish_at.elapsed().as_micros() as u64;
                // Before it counts as imported: the awaits below handle engine
                // outputs, and an ExecuteBlock for it must not be answered
                // from `imported` while its import has not even started.
                // An error between here and the spawned import would leave the
                // entry with nothing to end it; that is safe only because
                // every error of `step` ends the service (`h2_validator`'s
                // loop returns it).
                if self.engine.vote_rules().leader_commit_needs_own_verdict() {
                    self.own_unanswered.insert(built.hash, false);
                }
                self.remember_imported(built.hash);
                // The proposal names the hash; the body has to get there by
                // itself, and before the proposal if the followers are to vote
                // in the first round. Publishing it first is the best order
                // gossip can offer.
                let describe_at = std::time::Instant::now();
                if built.elided {
                    // Taken without its transactions (`N42_TAKE_COMPACT`):
                    // the compact body is all there is to publish.
                    self.publish_elided_body(&built);
                } else {
                    let encoded = self.driver.take_encoded_body(built.hash);
                    self.publish_body(
                        &built.execution_data,
                        built.header.as_ref(),
                        &built.tx_hashes,
                        &built.frame_layout,
                        encoded,
                    );
                }
                let describe_us = describe_at.elapsed().as_micros() as u64;
                let send_at = std::time::Instant::now();
                // The proposal is in the engine's output channel now; it used
                // to wait there for the step's drain, behind the next build's
                // request and the own import's spawn below. Handled here, in
                // order, up to and including the proposal.
                self.send_own_proposal(events).await?;
                // Flush before importing, and import before returning.
                //
                // Before: the flush at the end of the step meant the 80 ms of
                // re-executing our own block sat between the block existing and
                // the fleet hearing about it. Flushing here puts the proposal on
                // the wire first, so the followers spend that 80 ms executing
                // the block rather than waiting for it.
                //
                // It is still awaited rather than deferred to the end of the
                // step, because a step may propose up to MAX_PROPOSALS_PER_STEP
                // times and the next proposal builds on this block: an
                // un-imported parent makes the execution layer answer the next
                // forkchoice with SYNCING.
                // Flush, then start the import without waiting for it.
                //
                // Behind the proposal was the first half; not awaited is the
                // rest. At the 163,000-transaction tier the import is 710 ms,
                // and a loop that awaits it cannot read the votes for the block
                // it has just proposed. The engine will ask for the block to be
                // executed like any other, and that request finds it already in
                // the tree.
                self.flush_outbox(events);
                // Always on, one line a proposal: the leader's path from the
                // pacing tick (or the decision, when something else came
                // after the tick) to the proposal on the wire, part by part
                // (`docs/BREAKTHROUGH_DESIGN.md` 10.34). `publish_us` is the
                // engine's proposal (its vote persisted first) and the gossip
                // publish.
                let timing = self.driver.last_build_timing();
                let sent_at = std::time::Instant::now();
                let (build_start_after_prev_send_us, build_start_trigger) =
                    build_start_fields(timing.start, self.last_proposal_sent_at);
                // -1: no throttle, or the count was not known.
                let (throttle_in_mem, throttle_delay_ms, throttle_hard_holds) =
                    self.build_throttle.as_ref().map_or((-1, 0, 0), |throttle| {
                        let applied = throttle.last_applied();
                        (
                            applied.in_mem.map_or(-1, |n| i64::try_from(n).unwrap_or(i64::MAX)),
                            applied.delay_ms,
                            throttle.hard_holds(),
                        )
                    });
                self.last_proposal_sent_at = Some(sent_at);
                let trigger_slot = match build_start_trigger {
                    "seal" => 0,
                    "send" => 1,
                    "commit" => 2,
                    _ => 3,
                };
                self.build_start_counts[trigger_slot] += 1;
                let [build_starts_seal, build_starts_send, build_starts_commit, build_starts_other] =
                    self.build_start_counts;
                let straggler_wait_us = self.take_straggler_wait_us(view);
                let straggler_waits = self.straggler_waits;
                info!(
                    target: "n42.h2.node",
                    view,
                    block = ?built.hash,
                    tick_bound = tick.is_some(),
                    tick_late_us,
                    preamble_us = built_at.as_micros() as u64,
                    take_sealed_us = timing.take_us,
                    sign_us = timing.seal_us,
                    cache_us = timing.cache_us,
                    presealed = timing.presealed,
                    describe_us,
                    publish_us = ready_us + send_at.elapsed().as_micros() as u64,
                    tick_to_send_us = timeline_from.elapsed().as_micros() as u64,
                    build_start_after_prev_send_us,
                    build_start_trigger,
                    build_starts_seal,
                    build_starts_send,
                    build_starts_commit,
                    build_starts_other,
                    answer_elided = timing.elided,
                    answer_bytes = timing.answer.map_or(0, |a| a.bytes),
                    answer_layout_only = timing.answer.is_some_and(|a| a.layout_only),
                    answer_read_end_us = timing.answer.map_or(0, |a| a.read_end_us),
                    answer_decode_end_us = timing.answer.map_or(0, |a| a.decode_end_us),
                    throttle_in_mem,
                    throttle_delay_ms,
                    throttle_hard_holds,
                    straggler_waits,
                    straggler_wait_us,
                    direct_received = self.direct_votes.received,
                    direct_duplicates = self.direct_votes.duplicates,
                    direct_sent = self.direct_votes.sent,
                    direct_fallbacks = self.direct_votes.fallbacks,
                    "proposal sent"
                );
                // Build-on-seal: the next build starts here, on this block's
                // own post-state, before the import below is even sent.
                // Without it the build waits for the import's answer and a
                // forkchoice on the block -- 62 + 72 ms of the leader's
                // chain at the bench tier, with the leader then waiting for
                // its own build on nearly every block (loop108). The import's
                // completion asks again and finds this build prepared; if the
                // execution layer refused it, that later request builds ahead
                // the ordinary way on a parent the engine then knows.
                if self.build_on_seal {
                    self.prepare_next_build(built.hash, true).await;
                }
                self.driver.spawn_import_own_block(&built);
            }
            Err(err) => {
                // Under deferred execution a new leader's parent -- the block
                // it just voted for on its check -- may still be importing,
                // and the execution layer cannot build on it yet (loop134 A1:
                // "forkchoiceUpdated returned no payload id (status Syncing)"
                // at every tenure boundary, then a full view timeout). Ask
                // again once it lands, as with a declined attribute builder.
                // The parent may also be this leader's own block, whose import
                // runs on a task the follower set does not count (loop162 C13:
                // view 276 lost that way in the middle of a tenure).
                if self.driver.is_importing(&head) || self.driver.is_importing_own_block(&head) {
                    info!(target: "n42.h2.node", %err, view, parent = ?head, "the parent is still importing; proposing once it lands");
                    self.proposed_view = None;
                    self.proposal_deferred = true;
                    self.defer_reason = Some("the parent is still importing");
                    return Ok(());
                }
                // A leader that cannot produce gives the view up at once
                // (AM42 item 4) rather than leaving it to the timer.
                warn!(target: "n42.h2.node", %err, view, "could not build a block to propose");
                self.leader_cannot_build(view, "the build failed")?;
            }
        }
        Ok(())
    }

    fn apply_driver_action(
        &mut self,
        action: DriverAction,
        events: &mut Vec<ServiceEvent>,
    ) -> Result<(), ServiceError> {
        match action {
            DriverAction::Consensus(event) => {
                // A block gov5 refuses for its header QC is not voted for,
                // nor built on (audit 2026-10 round 3, R3-C2).
                if let ConsensusEvent::BlockImported(block_hash)
                | ConsensusEvent::BlockChecked(block_hash)
                | ConsensusEvent::BlockNotIncludable(block_hash) = event.as_ref()
                    && let Some(refusal) = self.vote_refusal(block_hash)
                {
                    self.note_vote_refused(*block_hash, &refusal, "no vote");
                    return Ok(());
                }
                // The engine's extends rule reads the parent of an imported
                // block; every block imported here came with its header.
                if let ConsensusEvent::BlockImported(block_hash) | ConsensusEvent::BlockChecked(block_hash) =
                    event.as_ref()
                    && let Some(rounds) = self.fill_rounds.remove(block_hash)
                {
                    info!(
                        target: "n42.h2.node",
                        ?block_hash,
                        rounds = rounds.rounds,
                        wanted_first = rounds.wanted_first,
                        // The block assembled: nothing is missing now.
                        wanted_last = 0u64,
                        last_asked = rounds.wanted_last,
                        supplied = rounds.supplied.len(),
                        "fill converged"
                    );
                }
                if let ConsensusEvent::BlockImported(block_hash) | ConsensusEvent::BlockNotIncludable(block_hash) =
                    event.as_ref()
                {
                    self.remember_imported(*block_hash);
                    if let Some(header) = self.block_headers.get(block_hash) {
                        self.engine.remember_parent(*block_hash, header.parent_hash);
                        self.note_imported(header.number);
                    }
                    self.prepare_on = Some(*block_hash);
                }
                // A checked block (deferred execution) is voted for on the
                // same extends rule; it is not imported yet, so nothing else
                // moves.
                if let ConsensusEvent::BlockChecked(block_hash) = event.as_ref()
                    && let Some(header) = self.block_headers.get(block_hash)
                {
                    self.engine.remember_parent(*block_hash, header.parent_hash);
                }
                if let Err(err) = self.tell_engine(*event) {
                    report_engine_error(&err, "execution event", &mut self.fatal);
                }
            }
            DriverAction::TransactionsMissing { block_hash, indices } => {
                let max_rounds = fill_rounds_max();
                let rounds = self.fill_rounds.entry(block_hash).or_default();
                if let FillStep::WholeBody { resupplied } = rounds.next(&indices, max_rounds) {
                    info!(
                        target: "n42.h2.node",
                        ?block_hash,
                        rounds = rounds.rounds,
                        max_rounds,
                        wanted_first = rounds.wanted_first,
                        wanted_last = rounds.wanted_last,
                        resupplied,
                        "fill did not converge; asking for the whole body"
                    );
                    self.fill_rounds.remove(&block_hash);
                    self.fill_asked.remove(&block_hash);
                    self.forget_compact_body(block_hash);
                    return Ok(());
                }
                // The compact body is this block; it is only incomplete
                // here. Ask a peer for those positions alone -- tens of
                // kilobytes against the 26 MB body -- and hand the frame
                // back with them filled in. A peer that cannot answer, or
                // does not speak the protocol, leaves the whole-body road.
                // The member that pushed the body built the block, so it is
                // the one certain to hold every transaction of it; the rest
                // are tried in turn behind it, one at a time. loop196 asked
                // whichever peer came first and was refused 229-331 times a
                // leg, each refusal then asking every peer for the whole
                // 26 MB body.
                let built_by = self.body_from.get(&block_hash).copied();
                let mut rest: Vec<PeerId> = self
                    .transport
                    .connected_peer_ids()
                    .into_iter()
                    .filter(|peer| Some(*peer) != built_by)
                    .collect();
                rest.reverse();
                let next = built_by.or_else(|| rest.pop());
                let Some(peer) = next else {
                    debug!(target: "n42.h2.node", ?block_hash, "no peer to ask for the missing transactions");
                    self.forget_compact_body(block_hash);
                    return Ok(());
                };
                info!(
                    target: "n42.h2.node",
                    ?block_hash,
                    wanted = indices.len(),
                    %peer,
                    proposer = built_by.is_some(),
                    "asking a peer for the transactions this node does not hold"
                );
                self.fill_peers.insert(block_hash, rest);
                self.fill_asked.insert(block_hash, std::time::Instant::now());
                self.transport.request_block_txns(
                    peer,
                    n42_h2_net::BlockTxnsRequest { hash: block_hash, indices },
                );
            }
            // Nothing is fetched for a block nobody has named.
            DriverAction::PayloadMissing { block_hash } if !self.may_fetch(&block_hash) => {
                debug!(target: "n42.h2.node", ?block_hash, "an unnamed block's body is gone; not asked for");
            }
            DriverAction::PayloadMissing { block_hash } => {
                self.keep_asking(block_hash);
                // The body may still be in flight on the block topic; ask
                // for it too, as gov5 does, from everyone connected. An
                // answer that arrives after the gossip copy is a duplicate
                // the cache absorbs.
                //
                // Once per interval, though, and not once per pass: see
                // BODY_REQUEST_INTERVAL. The event goes out on the same
                // schedule, because a caller that logs every pass is how the
                // spin was found and a gigabyte of log is not a better signal
                // than one line.
                // A compact body this node could not assemble ends here:
                // forget that it was taken, or the whole body that arrives
                // next would be recognised as a duplicate and dropped. And
                // ask for the body at once rather than through the grace
                // below: the grace is for a body still in flight, and this
                // one has arrived and been read.
                let compact_fallback = self.compact_bodies.contains_key(&block_hash);
                if compact_fallback {
                    self.compact_bodies.remove(&block_hash);
                    self.compact_order.retain(|hash| hash != &block_hash);
                    self.driver.forget_payload(block_hash);
                    info!(target: "n42.h2.node", ?block_hash, "the compact body did not assemble here; asking for the whole body");
                }
                if !compact_fallback && !self.body_grace.is_zero() && !self.body_store.contains_key(&block_hash) {
                    // Deferred: `request_overdue_bodies` asks once the grace
                    // has passed without the body arriving on its own.
                    self.body_wait.entry(block_hash).or_insert_with(std::time::Instant::now);
                } else if self.body_request_due(block_hash) {
                    self.await_body(block_hash);
                    for peer in self.transport.connected_peer_ids() {
                        self.request_body(peer, block_hash);
                    }
                    events.push(ServiceEvent::PayloadMissing { block_hash });
                }
            }
            DriverAction::Rejected { block_hash, reason } => {
                // Consensus must not vote for it. Under deferred execution the
                // vote may have gone out on the check already: the engine
                // withdraws the block's import evidence, so the hash is
                // checked again if it is ever proposed again.
                warn!(target: "n42.h2.node", ?block_hash, reason, "execution layer rejected a block");
                if reason != n42_h2_execution::HELD_IMPORT_DROPPED
                    && let Some(Ok(block)) = self.body_store.get(&block_hash).map(|body| self.decode_body(body))
                {
                    self.note_refused_body(&block, &reason, false);
                }
                // The hash names the header, not the transactions: the
                // rejected bytes may be a forgery under an honest block's
                // hash. Forgotten, so the next copy is taken and imported
                // rather than dropped as a duplicate, and the forgery is not
                // served on (audit 2026-10 round 2, R2-I3).
                let body = self.body_store.get(&block_hash).map(|body| body.to_shared());
                self.forget_rejected_body(block_hash);
                // A dropped import is no verdict on the block.
                let verdict = reason != n42_h2_execution::HELD_IMPORT_DROPPED;
                self.named_block_rejected(block_hash, body.as_ref(), verdict);
                if let Err(err) = self.tell_engine(ConsensusEvent::BlockRejected(block_hash)) {
                    debug!(target: "n42.h2.node", ?block_hash, "engine refused the withdrawal of import evidence");
                    report_engine_error(&err, "import withdrawal", &mut self.fatal);
                }
            }
            DriverAction::Finalized { .. } | DriverAction::Ignored => {}
        }
        Ok(())
    }

    /// Whether this block's body may be asked of the fleet again, recording
    /// the ask if so.
    fn body_request_due(&mut self, block_hash: B256) -> bool {
        self.body_request_due_at(block_hash, std::time::Instant::now())
    }

    fn body_request_due_at(&mut self, block_hash: B256, now: std::time::Instant) -> bool {
        if let Some(last) = self.body_requested_at.get(&block_hash)
            && now.duration_since(*last) < BODY_REQUEST_INTERVAL
        {
            return false;
        }
        if self.body_requested_at.insert(block_hash, now).is_none() {
            self.body_requested_order.push_back(block_hash);
            while self.body_requested_order.len() > MAX_BODY_REQUEST_TIMES {
                if let Some(oldest) = self.body_requested_order.pop_front() {
                    self.body_requested_at.remove(&oldest);
                }
            }
        }
        true
    }

    /// Announces this validator to `peer` for direct votes, when this node
    /// uses them (see [`crate::direct_votes`]).
    fn send_vote_hello(&mut self, peer: PeerId) {
        if !self.direct_votes.announces() {
            return;
        }
        let index = self.engine.my_index();
        if index >= self.engine.validator_count() {
            return;
        }
        let signature = match self.vote_hello {
            Some(signature) => signature,
            None => {
                let signature = self
                    .engine
                    .sign_vote_hello(self.identity.genesis_hash, &self.transport.local_peer_id().to_bytes())
                    .to_bytes();
                self.vote_hello = Some(signature);
                signature
            }
        };
        self.transport.send_vote(peer, n42_h2_net::VoteRequest::Hello { index, signature });
    }

    /// A message addressed to one validator (a vote to the leader): straight
    /// to it when direct votes are on and its peer is known, by gossip
    /// otherwise or as well (`both`).
    fn send_to_validator(
        &mut self,
        target: u32,
        message: n42_h2_primitives::consensus::ConsensusMessage,
        events: &mut Vec<ServiceEvent>,
    ) {
        use crate::direct_votes::VoteTransport;
        use n42_h2_primitives::consensus::ConsensusMessage as M;
        let mode = if self.vote_rules.direct_votes_allowed() { self.direct_votes.mode() } else { VoteTransport::Gossip };
        if mode != VoteTransport::Gossip && matches!(message, M::Vote(_) | M::CommitVote(_)) {
            match self.direct_votes.peer_of(target) {
                Some(peer) => {
                    if self.send_direct_vote(peer, &message) {
                        self.direct_votes.sent += 1;
                        if mode == VoteTransport::Direct {
                            return;
                        }
                    }
                }
                None => {
                    if mode == VoteTransport::Direct {
                        self.direct_votes.fallbacks += 1;
                    }
                }
            }
        }
        // A peer's timeout that arrived by gossip is on its way to the target
        // by gossip already: publishing it again is refused as a duplicate.
        if let M::Timeout(timeout) = &message
            && timeout.sender != self.engine.my_index()
            && self.gossiped_timeouts.contains(timeout.view, timeout.sender)
        {
            debug!(target: "n42.h2.node", view = timeout.view, sender = timeout.sender, target,
                   "timeout relay left to gossip");
            return;
        }
        // Not fanned out again when the gossip layer already holds it: a
        // relayed timeout is one this node received from the topic, which
        // carries it to the target too. Fanning every relay out to every
        // connected peer made a view change cost each node O(n^2) direct
        // sends (gate 5, docs/PROFILE1_100_VALIDATORS.md). This node's own
        // Timeout addressed to one member (the AM42 item-6 answer to its stale
        // Timeout) is the exception: refused as a gossip duplicate, it goes
        // to that member directly (see [`addressed_duplicate_timeout`]).
        let fallback = addressed_duplicate_timeout(&message, self.engine.my_index(), target);
        self.publish_with(message, events, fallback);
    }

    /// Encodes `message` as its gossip bytes and sends it to `peer` over the
    /// vote protocol; false if it cannot be encoded.
    fn send_direct_vote(&mut self, peer: PeerId, message: &n42_h2_primitives::consensus::ConsensusMessage) -> bool {
        if self.safety_halt.is_some() {
            return false;
        }
        let Ok(mut envelope) = wire_bridge::to_wire(message, self.identity, B256::ZERO) else {
            return false;
        };
        self.attach_high_tc(&mut envelope);
        let request = if self.native_wire {
            match n42_h2_wire::h2_wire::encode_gov5_gossip_message(&envelope.message) {
                Ok(bytes) => n42_h2_net::VoteRequest::Native(bytes),
                Err(_) => return false,
            }
        } else {
            match n42_h2_wire::h2_v4::encode_gossip(&envelope) {
                Ok(bytes) => n42_h2_net::VoteRequest::Envelope(bytes),
                Err(_) => return false,
            }
        };
        if trace_messages() {
            info!(target: "n42.h2.trace", kind = message_kind(message), view = message.view(), %peer, "send direct");
        }
        self.transport.send_vote(peer, request);
        true
    }

    /// Publishes a message, queueing it if the mesh is not ready.
    fn publish(
        &mut self,
        message: n42_h2_primitives::consensus::ConsensusMessage,
        events: &mut Vec<ServiceEvent>,
    ) {
        self.publish_with(message, events, DuplicateTimeout::AllPeers);
    }

    /// [`Self::publish`]; `duplicate_timeout` says where a timeout the
    /// gossip layer refuses as a duplicate is sent directly: to every
    /// connected peer for this node's own timeout, re-sent while its view
    /// stays timed out (a late subscriber may have missed the first copy); to
    /// one member for this node's own answer to that member's stale Timeout;
    /// nowhere for a relay of a peer's timeout.
    fn publish_with(
        &mut self,
        message: n42_h2_primitives::consensus::ConsensusMessage,
        events: &mut Vec<ServiceEvent>,
        duplicate_timeout: DuplicateTimeout,
    ) {
        self.publish_or_keep(message, events, duplicate_timeout, false);
    }

    /// [`Self::publish_with`]; `was_lost`: gossipsub noted these bytes as
    /// published once and nobody got them, so a duplicate is no success.
    fn publish_or_keep(
        &mut self,
        message: n42_h2_primitives::consensus::ConsensusMessage,
        events: &mut Vec<ServiceEvent>,
        duplicate_timeout: DuplicateTimeout,
        was_lost: bool,
    ) {
        let view = message.view();
        if self.safety_halt.is_some() {
            debug!(target: "n42.h2.node", kind = message_kind(&message), view, "safety halt: consensus message not sent");
            return;
        }
        if trace_messages() {
            info!(target: "n42.h2.trace", kind = message_kind(&message), view, "send");
        }
        // The v4 profile is static-validator, so the changes hash is zero
        // throughout. `wire_bridge` refuses a Decide that disagrees with this
        // rather than letting a mismatch onto the wire.
        let mut envelope = match wire_bridge::to_wire(&message, self.identity, B256::ZERO) {
            Ok(envelope) => envelope,
            Err(err) => {
                // Refusing to send is the right outcome — the alternative is a
                // message peers read differently than we meant it — but it
                // means this node is not participating, so it is not a debug
                // line.
                warn!(target: "n42.h2.node", %err, view, "cannot encode our own consensus message");
                return;
            }
        };
        self.attach_high_tc(&mut envelope);

        // AM42 transport: a re-send, an entry announce or an item-6 answer
        // also goes straight to the peers, gossip duplicate or not.
        let rpc_peers = match self.consensus_msg_targets(&message, duplicate_timeout) {
            Some(target) => {
                let peers = duplicate_timeout_peers(
                    target,
                    |index| self.direct_votes.peer_of(index),
                    self.transport.connected_peer_ids(),
                );
                self.send_consensus_msg(&envelope, &peers);
                Some(peers)
            }
            None => None,
        };

        let result = if self.native_wire {
            // What a Go member does: consensus on the native topic, and the
            // Decide proof additionally on the chain-bound v4 topic, where
            // observers verify finality without joining consensus.
            if matches!(envelope.message, H2Message::Decide(_)) {
                let _ = self.transport.publish(&envelope);
            }
            self.transport.publish_native(&envelope.message)
        } else {
            self.transport.publish(&envelope)
        };
        match result {
            // A duplicate is already on the wire — engines re-broadcast by
            // design, and gov5's message id is a hash of the payload.
            Ok(_) => events.push(ServiceEvent::Published { view }),
            Err(err) if was_lost && err.is_already_published() => {
                self.send_timeout_directly(&message, &envelope, duplicate_timeout, rpc_peers.is_some());
                self.lost_publish.keep_again(message, duplicate_timeout, std::time::Instant::now());
            }
            Err(err) if err.is_already_published() => {
                // Local gossip de-duplication does not mean late subscribers
                // received this timeout. Retries must remain deliverable after
                // the gossip history has expired while its id is still cached.
                self.send_timeout_directly(&message, &envelope, duplicate_timeout, rpc_peers.is_some());
                events.push(ServiceEvent::Published { view });
            }
            Err(err) if err.is_lost_to_full_queues() => {
                warn!(target: "n42.h2.node", kind = message_kind(&message), view, waiting = self.lost_publish.len(),
                      "every peer's send queue is full; nobody got the message, kept for a later publish");
                self.send_timeout_directly(&message, &envelope, duplicate_timeout, rpc_peers.is_some());
                self.lost_publish.keep(message, duplicate_timeout, std::time::Instant::now());
            }
            Err(err) if err.is_transient() => {
                debug!(target: "n42.h2.node", view, "mesh not ready; queueing");
                self.outbox.push(message);
            }
            Err(err) => {
                warn!(target: "n42.h2.node", %err, view, "publish failed");
            }
        }
    }

    /// Hands a Timeout gossip does not carry now to the peers directly, over
    /// the vote protocol; any other message, and a relayed one, is left.
    fn send_timeout_directly(
        &mut self,
        message: &n42_h2_primitives::consensus::ConsensusMessage,
        envelope: &H2V4Envelope,
        to: DuplicateTimeout,
        sent_by_rpc: bool,
    ) {
        if to == DuplicateTimeout::Drop
            || !matches!(message, n42_h2_primitives::consensus::ConsensusMessage::Timeout(_))
        {
            return;
        }
        let peers = duplicate_timeout_peers(
            to,
            |index| self.direct_votes.peer_of(index),
            self.transport.connected_peer_ids(),
        );
        // A peer that took it over the AM42 transport needs no second copy;
        // the others (older n42-rs pins) keep the vote-protocol fallback
        // during the roll-out.
        let peers = if sent_by_rpc { self.consensus_msgs.fallback_peers(&peers) } else { peers };
        debug!(target: "n42.h2.node", view = message.view(), peers = peers.len(),
               "duplicate timeout gossip; retransmitting directly");
        // Bind RPC retries to the full chain identity even when normal
        // consensus gossip uses the native topic.
        if let Ok(bytes) = n42_h2_wire::h2_v4::encode_gossip(envelope) {
            for peer in peers {
                self.transport.send_vote(peer, n42_h2_net::VoteRequest::Envelope(bytes.clone()));
            }
        }
    }

    /// Where `message` goes over the AM42 transport, if anywhere: this
    /// node's own Timeout when it is a re-send of the view's Timeout to every
    /// peer (AM42 item 2), the view's entry announce (item 1), or an answer
    /// addressed to one member (item 6). Nothing else uses it.
    fn consensus_msg_targets(
        &mut self,
        message: &n42_h2_primitives::consensus::ConsensusMessage,
        duplicate_timeout: DuplicateTimeout,
    ) -> Option<DuplicateTimeout> {
        // Not profile 1: nothing goes over it, and the `/n42/vote/1`
        // fallback below sees every peer, as before AM42.
        if !self.consensus_msg_on {
            return None;
        }
        let n42_h2_primitives::consensus::ConsensusMessage::Timeout(timeout) = message else {
            return None;
        };
        if timeout.sender != self.engine.my_index() {
            return None;
        }
        match duplicate_timeout {
            DuplicateTimeout::Drop => None,
            DuplicateTimeout::Validator(_) => Some(duplicate_timeout),
            DuplicateTimeout::AllPeers => {
                // A Timeout for a view behind this node (ruling 52 (e)): to
                // every peer directly as well, the first time too, since gov5
                // drops one far below its own view from gossip. The record a
                // re-send of the current view is told by stays.
                if timeout.view < self.engine.current_view() {
                    return Some(DuplicateTimeout::AllPeers);
                }
                let resend = self.last_own_timeout_view == Some(timeout.view);
                let announce = self.announce_timeout_view == Some(timeout.view);
                self.last_own_timeout_view = Some(timeout.view);
                if announce {
                    self.announce_timeout_view = None;
                }
                (resend || announce).then_some(DuplicateTimeout::AllPeers)
            }
        }
    }

    /// Sends `envelope` (uncompressed) over the AM42 transport to each of
    /// `peers` that has not refused the protocol.
    fn send_consensus_msg(&mut self, envelope: &H2V4Envelope, peers: &[PeerId]) {
        let Ok(bytes) = n42_h2_wire::h2_v4::encode_envelope(envelope) else {
            return;
        };
        let targets = self.consensus_msgs.rpc_peers(peers, std::time::Instant::now());
        debug!(target: "n42.h2.node", peers = targets.len(), "consensus_msg send");
        for peer in targets {
            self.consensus_msgs.sent += 1;
            self.transport.send_consensus_msg(peer, bytes.clone());
        }
    }

    /// Starts a catch-up if a peer's status shows it ahead of the execution
    /// layer and none is running.
    async fn consider_catch_up(&mut self, events: &mut Vec<ServiceEvent>) {
        for (peer, height) in std::mem::take(&mut self.pending_status) {
            self.note_peer_height(peer, height);
        }
        // At start-up, on the first drain: the commit restored from the
        // consensus store is this node's committed head until a live one
        // lands -- served, advertised and the base of a pull at once.
        if !self.unproven_checked {
            self.unproven_checked = true;
            if let Some(from) = self.unproven_after_restart().await {
                self.unproven_from = Some(self.unproven_from.map_or(from, |known| known.min(from)));
            }
        }
        self.request_missing_held_parent(events);
        self.request_restored_lock_block(std::time::Instant::now());
        self.redrive_standing_proposal(events);
        self.announce_view_if_due();
        // A pull's last imports are reported before another starts: the
        // next one reads the execution layer's height.
        if self.sync_safety.halt().is_some()
            || self.safety_halt.is_some()
            || self.catch_up.is_some()
            || !self.in_import.is_empty()
            || self
                .catch_up_retry_after
                .is_some_and(|after| std::time::Instant::now() < after)
        {
            return;
        }
        // The peer known to be highest — another than the one whose pull
        // failed last, when there is another. A peer's height comes from its
        // status at connect and from every block it gossips or serves since,
        // so a node that falls behind later finds a peer to pull from too.
        let failed = self.failed_peer;
        // A peer that served a block whose certificate did not verify is not
        // asked again until the gap it was asked for is closed.
        if let Some(tip) = self.imported_height {
            self.refused_range_peers.retain(|_, at| *at > tip);
        }
        // One that sent a wrong body comes after every other that has more
        // than this node.
        let now = std::time::Instant::now();
        self.asked_last.retain(|_, until| now < *until);
        let refused = &self.refused_range_peers;
        let aside: HashSet<PeerId> = self.peer_heights.keys().filter(|peer| self.is_set_aside(peer)).copied().collect();
        let (last, tip) = (&self.asked_last, self.imported_height);
        let in_turn = |peer: &PeerId, height: u64| {
            last.is_empty() || (!last.contains_key(peer) && tip.is_none_or(|tip| height > tip))
        };
        let best = |exclude: Option<PeerId>, any: bool| {
            self.peer_heights
                .iter()
                .filter(|(peer, height)| {
                    Some(**peer) != exclude && !refused.contains_key(*peer) && !aside.contains(*peer) && (any || in_turn(peer, **height))
                })
                .max_by_key(|(_, height)| **height)
                .map(|(peer, height)| (*peer, *height))
        };
        let Some((peer, height)) = best(failed, false).or_else(|| best(None, false)).or_else(|| best(None, true)) else {
            return;
        };
        // How far to go: the (f+1)-th highest height peers advertise, never
        // one peer's alone (sync standard §3.4.1, §6.4) -- a peer claiming a
        // height no f others back neither starts a pull nor sizes one.
        // Before the first live commit this node's own certificate counts too,
        // up to what a peer claims to hold: of two members started from one
        // bundle at the same time, neither reads the height the other learns
        // after they connected (a status goes out once per connection). Later
        // the blocks come by gossip and by hash, and a certificate that runs
        // ahead of a body on its way here must not start a pull for it.
        let certified = if self.live_commit { None } else { self.sync_safety.committed_head().map(|(number, _)| number) };
        let Some(height) = self.quorum_height().map(|quorum| quorum.max(certified.unwrap_or(0)).min(height)) else {
            return;
        };
        // The execution layer is asked only when a peer may be past what was
        // last read from it -- below the unproven start, when pulled blocks
        // wait for a proof: that start stays put, and the layer was read on
        // every drain while it did (audit 2026-10 round 2, R2-R5).
        let replaced_from = self.unproven_from.into_iter().chain(self.left_proposal_from()).min();
        let held = self
            .imported_height
            .map(|tip| replaced_from.map_or(tip, |from| tip.min(from.saturating_sub(1))));
        if held.is_some_and(|held| height <= held) {
            return;
        }
        let latest = match self.driver.execution_layer().latest_block_number().await {
            Ok(Some(latest)) => latest,
            // An execution layer that does not say cannot be caught up.
            Ok(None) => return,
            Err(err) => {
                debug!(target: "n42.h2.node", %err, "could not read the execution layer's height");
                return;
            }
        };
        self.imported_height = Some(latest);
        // Pulled blocks nothing has proven do not count as held: the pull
        // starts below them, and an honest peer's chain replaces them
        // through the forkchoice that follows its blocks.
        let latest = replaced_from.map_or(latest, |from| latest.min(from - 1));
        // Under the anchor rule a pull starts on a certified block -- the
        // committed head, or the highest block a pull released -- when the
        // execution layer holds uncommitted ones above it, so the first
        // pulled block is checked to join it (sync standard §3.3).
        let latest = match (self.sync_anchor_mode, self.certified_head()) {
            (SyncAnchorMode::Enforce, Some((certified, _))) if certified < latest => certified,
            _ => latest,
        };
        // Statuses arrive on connect, and a block the fleet gossiped before
        // this node connected never comes by itself — however small the gap.
        if height <= latest {
            return;
        }
        // An advertised height is not certified: a status or a relayed
        // header can name any number. The first window is capped near the
        // tip; a peer that really is further ahead serves it full and the
        // pull probes on window by window (see `import_ranges`), so the cap
        // costs a real catch-up one short request and a false height one
        // short pull.
        let advertised = height;
        let height = capped_catch_up_target(advertised, latest, far_ahead_limit());
        info!(target: "n42.h2.node", %peer, from = latest, to = height, advertised, "behind a peer; pulling the gap by range");
        let mut catch_up = CatchUp::new(peer, latest, height);
        // Commits heard before this pull: its tail may be one of them.
        for commit_qc in &self.recent_commit_qcs {
            anchor_catch_up_by_commit(&mut catch_up, commit_qc);
        }
        self.catch_up = Some(catch_up);
        self.pull_released = None;
        if self.sync_pipeline {
            // Profile 1's nodes are sized for 0.5 GB: the pull's bytes in
            // flight and in the reorder buffer are bounded for them.
            let budget = if self.header_rules.is_profile1() {
                crate::sync_pipeline::PullBudget::profile1()
            } else {
                crate::sync_pipeline::PullBudget::DEFAULT
            };
            if let Some(c) = self.catch_up.as_mut() {
                let mut sched = crate::sync_pipeline::RangeScheduler::with_budget(latest + 1, budget);
                for (peer, until) in &self.asked_last {
                    sched.ask_last(*peer, *until);
                }
                c.sched = Some(sched);
            }
            self.pull_progress_at = Some(std::time::Instant::now());
            if self.range_mode.is_none() {
                info!(target: "n42.h2.node", from = latest, to = height, "sync mode: range");
                self.range_mode = Some(0);
            }
            self.pipeline_assign();
        } else {
            self.request_next_range();
        }
        events.push(ServiceEvent::Syncing {
            from: latest,
            to: height,
        });
    }

    /// Tells the transport which bodies do not give way to others: of the
    /// block this view's proposal names, and of the highest certificate's.
    /// Those of commits that wait to be carried out give way last.
    fn name_bodies_to_keep(&mut self) {
        let named = [self.engine.standing_proposal_block(), Some(self.proposal_parent())];
        self.transport.keep_bodies(named, self.held_commits.iter().map(|qc| qc.block_hash));
    }

    /// Takes the answer to a range into the pull that asked for it.
    fn take_range(&mut self, peer: PeerId, request: RangeRequest, reply: Result<Vec<BlockChunk>, String>) {
        if self.catch_up.as_ref().is_some_and(|c| c.sched.is_some()) {
            return self.pipeline_reply(peer, request, reply);
        }
        match reply {
            Ok(chunks) => {
                if let Some(c) = self.catch_up.as_mut().filter(|c| c.peer == peer) {
                    c.busy = 0;
                }
                self.pending_imports.push((peer, request, chunks));
            }
            Err(reason) if says_busy(&reason) => self.serial_peer_busy(peer, request, &reason),
            Err(reason) => {
                if let Some(c) = self.catch_up.as_mut().filter(|c| c.peer == peer) {
                    c.busy = 0;
                    // Handed to the import loop as an empty reply: a
                    // refusal of a probe past the peer's head is the end
                    // of its chain, anything else stops the catch-up.
                    debug!(target: "n42.h2.node", %peer, ?request, reason, "range request refused");
                    self.pending_imports.push((peer, request, Vec::new()));
                } else {
                    warn!(target: "n42.h2.node", %peer, ?request, reason, "range request refused");
                }
            }
        }
    }

    /// The answer to `request` was dropped for want of room here: the range is
    /// asked for again after a pause. What is known of `peer` stays as it is.
    fn range_found_no_room(&mut self, peer: PeerId, request: RangeRequest) {
        let now = std::time::Instant::now();
        let Some(c) = self.catch_up.as_mut() else {
            return;
        };
        c.sent.remove(&(peer, request.start));
        debug!(target: "n42.h2.node", %peer, ?request, "no room here for a range; asking for it again");
        if let Some(sched) = c.sched.as_mut() {
            sched.on_no_room(peer, &request, now);
        } else if c.peer == peer && c.next == request.start {
            c.again_at = Some(now + crate::sync_pipeline::NO_ROOM_PAUSE);
        }
    }

    /// The peer of a serial pull said it is busy: the same range is asked for
    /// again after a pause, [`MAX_BUSY_ASKS`] times. No sign of its head.
    fn serial_peer_busy(&mut self, peer: PeerId, request: RangeRequest, reason: &str) {
        let Some(c) = self.catch_up.as_mut().filter(|c| c.peer == peer && c.next == request.start) else {
            return;
        };
        debug!(target: "n42.h2.node", %peer, ?request, reason, "range request refused as busy");
        let pause = if c.busy < MAX_BUSY_ASKS { Duration::from_secs(1 << c.busy) } else { Duration::ZERO };
        c.busy += 1;
        c.again_at = Some(std::time::Instant::now() + pause);
    }

    /// Asks again for the range a serial pull waits with, once it is due, or
    /// ends the pull whose peer stays busy.
    fn ask_range_again(&mut self, events: &mut Vec<ServiceEvent>) {
        let Some(c) = self.catch_up.as_mut() else {
            return;
        };
        if c.again_at.is_none_or(|at| std::time::Instant::now() < at) {
            return;
        }
        c.again_at = None;
        if c.busy > MAX_BUSY_ASKS {
            let complete = c.probing || c.next > c.started_at + 1;
            self.finish_catch_up(events, complete);
        } else {
            self.request_next_range();
        }
    }

    fn request_next_range(&mut self) {
        let Some(catch_up) = self.catch_up.as_mut() else {
            return;
        };
        let count = (catch_up.target - catch_up.next + 1).min(MAX_RANGE_BLOCKS);
        catch_up.times.requests += 1;
        catch_up.sent.insert((catch_up.peer, catch_up.next), std::time::Instant::now());
        self.transport.request_range(
            catch_up.peer,
            RangeRequest {
                start: catch_up.next,
                count,
                step: 1,
            },
        );
    }

    /// Imports the ranges that came back, in order, through the execution
    /// layer, at most [`PULLED_BLOCKS_PER_STEP`] per call — what is left of a
    /// reply waits for the next step; asks for the next range while the
    /// target is not reached.
    ///
    /// Under `N42_SYNC_ANCHOR=enforce` (the default) a pulled block is
    /// screened and buffered, and only the blocks a verified anchor
    /// authenticates are executed, in order (see [`Self::buffer_pulled`]).
    async fn import_ranges(&mut self, events: &mut Vec<ServiceEvent>) {
        let enforce = self.sync_anchor_mode == SyncAnchorMode::Enforce;
        let pipelined = self.catch_up.as_ref().is_some_and(|c| c.sched.is_some());
        if pipelined {
            self.pipeline_tick(events);
        } else {
            self.ask_range_again(events);
        }
        // A pull waiting on its tail's commit QC (sync v1.1): applied and
        // ended once answered, nothing else done meanwhile.
        if self
            .catch_up
            .as_ref()
            .is_some_and(|c| matches!(c.commit_qc, CommitQcAsk::Waiting(..) | CommitQcAsk::Verified { .. }))
        {
            if matches!(self.catch_up.as_ref().map(|c| &c.commit_qc), Some(CommitQcAsk::Verified { .. })) {
                self.apply_commit_qc_answer(events).await;
            }
            return;
        }
        if self.catch_up.as_ref().is_some_and(|c| matches!(c.commit_qc, CommitQcAsk::Answered) && c.end.is_none()) {
            self.apply_commit_qc_answer(events).await;
            return;
        }
        // Pulled blocks a live commit anchored since the last step.
        if enforce && self.catch_up.is_some() && !self.release_anchored(events).await {
            return;
        }
        let mut budget = PULLED_BLOCKS_PER_STEP;
        let mut replies = std::mem::take(&mut self.pending_imports).into_iter();
        while let Some((peer, request, chunks)) = replies.next() {
            let Some(catch_up) = self.catch_up.as_ref() else {
                continue;
            };
            if (!pipelined && catch_up.peer != peer) || request.start != catch_up.next {
                debug!(target: "n42.h2.node", %peer, ?request, "range reply not part of the catch-up; dropped");
                continue;
            }
            if chunks.is_empty() {
                if catch_up.probing {
                    self.finish_catch_up(events, true);
                } else if catch_up.next > catch_up.started_at + 1 {
                    // This pull already took blocks: an empty answer (or a
                    // refusal, which reaches here as one) after them is
                    // where the peer's served chain ends -- its committed
                    // head, or a gov5 main / n42-26 server's stored one. Not
                    // a fault (sync standard §3.5); what is left arrives by
                    // gossip or from another peer's pull.
                    debug!(target: "n42.h2.node", %peer, ?request, "peer served up to its head; catch-up done");
                    self.finish_catch_up(events, true);
                } else {
                    warn!(target: "n42.h2.node", %peer, ?request, "peer served none of the range; catch-up stopped");
                    self.finish_catch_up(events, false);
                }
                continue;
            }
            let mut chunks = std::collections::VecDeque::from(chunks);
            if enforce {
                let prescreen_at = std::time::Instant::now();
                self.prescreen_reply(&chunks);
                if let Some(c) = self.catch_up.as_mut() {
                    c.times.verify += prescreen_at.elapsed();
                }
            }
            // Pipelined, the importer's queue bounds the screening too:
            // what does not fit waits here, in order.
            while budget > 0 && (!pipelined || self.import_room()) {
                let Some(chunk) = chunks.pop_front() else {
                    break;
                };
                budget -= 1;
                let screened_at = std::time::Instant::now();
                let expected = self.catch_up.as_ref().map(|c| c.next).unwrap_or_default();
                let block = match self.decode_body(&chunk.rlp) {
                    Ok(block) => block,
                    // The header reads: the body is wrong, the block may not be.
                    Err(err)
                        if self.header_rules.is_profile1()
                            && n42_h2_consensus::decode_block_body_header(&chunk.rlp, self.header_profile).is_ok() =>
                    {
                        let rest = chunks.len() as u64 + 1;
                        self.range_body_wrong(peer, expected, rest, &err.to_string(), replies.collect(), events);
                        return;
                    }
                    Err(err) => {
                        warn!(target: "n42.h2.node", %peer, %err, "peer served a block this node cannot read");
                        if self.pull_fault(peer, expected, events) {
                            self.requeue_after_fault(peer, chunks.len() as u64, replies.collect());
                        }
                        return;
                    }
                };
                if block.header.number != expected {
                    warn!(target: "n42.h2.node", %peer, got = block.header.number, expected, "peer served blocks out of order");
                    if self.pull_fault(peer, expected, events) {
                        self.requeue_after_fault(peer, chunks.len() as u64, replies.collect());
                    }
                    return;
                }
                if let Some(reason) = self.pulled_body_unbound(&block, &chunk.rlp) {
                    self.range_body_wrong(peer, expected, chunks.len() as u64 + 1, reason, replies.collect(), events);
                    return;
                }
                self.void_source(Some(peer));
                if self.void_header_refusal(&block.header).is_some() {
                    if self.pulled_void_block(peer, events) {
                        self.requeue_after_fault(peer, chunks.len() as u64, replies.collect());
                    }
                    return;
                }
                let hash = block.block_hash;
                let number = block.header.number;
                self.note_peer_height(peer, number);
                if enforce {
                    // `buffer_pulled` releases what an anchor covers; the
                    // execution inside it is timed apart and taken out.
                    let executing_before = self.catch_up.as_ref().map(|c| c.times.new_payload + c.times.forkchoice);
                    // Lazy screening verifies the certificates of a reply's
                    // last block, and of every LAZY_VERIFY_TAIL-th unanchored
                    // one, only (`docs/P1_CATCHUP_PERF.md`, section 4).
                    let verify = !self.sync_lazy_verify
                        || chunks.is_empty()
                        || self.catch_up.as_ref().is_none_or(|c| c.anchored.tail().0 + 1 >= LAZY_VERIFY_TAIL);
                    if verify && let Some(c) = self.catch_up.as_mut() {
                        c.times.checked += 1;
                    }
                    if !self.buffer_pulled(peer, block, chunk.rlp, events, verify).await {
                        // A pipelined pull goes on without the peer.
                        if self.catch_up.is_some() {
                            self.requeue_after_fault(peer, chunks.len() as u64, replies.collect());
                        }
                        return;
                    }
                    if let (Some(c), Some(before)) = (self.catch_up.as_mut(), executing_before) {
                        let executing = (c.times.new_payload + c.times.forkchoice).saturating_sub(before);
                        c.times.verify += screened_at.elapsed().saturating_sub(executing);
                    }
                    continue;
                }
                // Gossip may have got there first: bodies held back while
                // the pull was far behind are executed as it closes in, and
                // their commits finalise them. A forkchoice back to a block
                // behind the finalised one is a reorg reth refuses.
                if self.imported.contains(&hash) {
                    self.observe_pulled(peer, &block.header, hash, chunk.rlp.len());
                    if let Some(c) = self.catch_up.as_mut() {
                        c.next += 1;
                        c.prev_hash = Some(hash);
                    }
                    continue;
                }
                // The certificate the header carries, before the execution
                // layer sees the block: the first block that fails ends the
                // batch (what passed before it stays imported), and its peer
                // is not asked for this gap again.
                let proven = match self.check_pulled_block(&block.header, chunk.rlp.len()) {
                    Ok(proven) => {
                        if self.header_rules.is_profile1() {
                            self.last_pulled_header = Some(block.header.clone());
                        }
                        proven
                    }
                    Err(reason) => {
                        warn!(target: "n42.h2.node", %peer, number, %reason, "peer served a block whose certificate does not verify; the rest of its range is dropped");
                        if self.pull_fault(peer, number, events) {
                            self.requeue_after_fault(peer, chunks.len() as u64, replies.collect());
                        }
                        return;
                    }
                };
                if proven.is_none()
                    && self.committed_height.is_some_and(|committed| number > committed.saturating_add(MAX_UNPROVEN_PAST_COMMITTED))
                {
                    warn!(
                        target: "n42.h2.node",
                        %peer, number, committed = ?self.committed_height,
                        "peer served a block far past the committed height that nothing proves; the pull stops and the peer is not asked for this gap again"
                    );
                    self.refused_range_peers.insert(peer, number);
                    self.finish_catch_up(events, false);
                    return;
                }
                self.observe_pulled(peer, &block.header, hash, chunk.rlp.len());
                if let Some(c) = self.catch_up.as_mut() {
                    c.times.verify += screened_at.elapsed();
                }
                if pipelined {
                    let payload = block.execution_data();
                    self.dispatch_pulled(number, hash, block.header, payload, chunk.rlp, Some(proven));
                    if let Some(c) = self.catch_up.as_mut() {
                        c.next += 1;
                        c.prev_hash = Some(hash);
                    }
                    continue;
                }
                match self.import_pulled_timed(block.execution_data()).await {
                    Ok(_) => {
                        // A verified header QC proves the chain up to the
                        // block it names; this block, above it, is still
                        // unproven (audit 2026-10 A-7).
                        let from = match proven {
                            Some(certified) => {
                                self.unproven_from.filter(|from| *from > certified).unwrap_or(certified + 1)
                            }
                            None => self.unproven_from.unwrap_or(number),
                        };
                        self.unproven_from = Some(from.min(number));
                        self.remember_imported(hash);
                        self.note_imported(number);
                        self.remember_block(hash, &block.header);
                        self.remember_body(hash, chunk.rlp.clone());
                        if let Some(c) = self.catch_up.as_mut() {
                            c.next += 1;
                            c.prev_hash = Some(hash);
                        }
                    }
                    Err(err) => {
                        warn!(target: "n42.h2.node", %peer, number = block.header.number, %err, "could not import a pulled block; catch-up stopped");
                        if n42_h2_execution::is_block_rejection(&err.0) {
                            self.note_refused_body(&block, &err.0, false);
                        }
                        self.finish_unexecuted(events, block.header.number, &err.0);
                        return;
                    }
                }
            }
            let known_height = self.peer_heights.get(&peer).copied();
            let Some(catch_up) = self.catch_up.as_mut() else {
                continue;
            };
            if !chunks.is_empty() {
                // Out of budget with this reply unfinished: back where it
                // was, under the start the catch-up now expects, ahead of the
                // replies not yet looked at.
                let rest = RangeRequest {
                    start: catch_up.next,
                    count: chunks.len() as u64,
                    step: request.step,
                };
                let mut pending = vec![(peer, rest, Vec::from(chunks))];
                pending.extend(replies);
                self.pending_imports = pending;
                return;
            }
            if catch_up.sched.is_some() {
                // The scheduler asks for what comes next.
                continue;
            }
            let window_filled = catch_up.next > catch_up.target;
            if window_filled {
                // The status's target is reached, or a probe window came back
                // full: the fleet kept producing while this pull ran, and a
                // gap of a whole window is not one gossip's future queue
                // closes. Probe on until the peer serves nothing, or serves
                // short at the height it was known at when the probe began.
                if !catch_up.probing {
                    catch_up.probing = true;
                    catch_up.probe_height = known_height.unwrap_or(0).max(catch_up.next - 1);
                }
                catch_up.target = catch_up.next + MAX_RANGE_BLOCKS - 1;
                self.request_next_range();
            } else if catch_up.probing && catch_up.next > catch_up.probe_height {
                // Short, and at the height the peer was known at when the
                // probe began: the rest is what the fleet made since, which
                // gossip carries.
                self.finish_catch_up(events, true);
            } else {
                // Short of the window. A server caps a reply by bytes (this
                // node at 128 MB) and by blocks, so a short reply is not
                // the peer's head by itself: ask on from where it got to.
                self.request_next_range();
            }
        }
        if pipelined {
            self.pipeline_assign();
        }
    }

    /// The anchored import (sync standard §3.4, `N42_SYNC_ANCHOR=enforce`):
    /// screens one pulled block, harvests the anchor its header QC names,
    /// buffers it, and executes the buffered blocks an anchor now covers.
    ///
    /// - Screening: the block extends the one pulled before it, its header
    ///   extra decodes (gov5's profile), and its QC is no later than its own
    ///   view and, under a known set, verifies. A failure is the peer's fault:
    ///   the rest of its range is dropped and it is not asked for the gap
    ///   again.
    /// - A commit-domain QC verified under the set of its exact view names
    ///   an anchor ([`Self::sync_anchor_of`]); the block it names and every
    ///   buffered block below it are authenticated (the buffer is
    ///   parent-linked), and a live commit is an anchor too.
    /// - Only an authenticated block at the head of the buffer is executed.
    ///   The unanchored tail above the highest anchor waits, unexecuted, for
    ///   a later QC or a commit. Past [`crate::sync_anchor::MAX_TAIL_BLOCKS`]
    ///   blocks or [`crate::sync_anchor::MAX_TAIL_BYTES`] it is dropped and
    ///   the pull ends with a reason; the peer is not blamed (§3.5), what was
    ///   executed stays.
    ///
    /// `false` when the pull ended.
    async fn buffer_pulled(
        &mut self,
        peer: PeerId,
        block: n42_h2_net::RawGossipBlock,
        rlp: Bytes,
        events: &mut Vec<ServiceEvent>,
        verify: bool,
    ) -> bool {
        let (hash, number) = (block.block_hash, block.header.number);
        // The header's own QC first: a forged one is this peer's fault
        // whatever came before it. Lazy screening (`verify` false) decodes it
        // and checks its view, but neither verifies it nor harvests an
        // anchor from it: the block waits, parent-linked in the buffer, for
        // a verified anchor at or above it.
        let anchor = if verify {
            self.sync_anchor_of(&block.header)
        } else {
            self.header_qc_wire(&block.header).map(|_| None)
        };
        let anchor = match anchor {
            Ok(anchor) => anchor,
            Err(reason) => {
                warn!(target: "n42.h2.node", %peer, number, %reason, "peer served a block whose certificate does not verify; the rest of its range is dropped");
                self.pull_fault(peer, number, events);
                return false;
            }
        };
        // AM38 item 1: a verified QC delivered with a fetched block raises
        // the lock (never lowers it; not persisted until durable, AM35).
        if let Some(qc) = anchor.as_ref() {
            // The block it names is the one before, as a rule.
            if let Some(named) = self.last_pulled_header.clone() {
                self.note_committed_head_link(qc.block_hash, &named);
            }
            if self.adopt_pulled_qc(qc) {
                return false;
            }
        }
        let breaks_link =
            self.catch_up.as_ref().and_then(|c| c.prev_hash).is_some_and(|prev| block.header.parent_hash != prev);
        if breaks_link && !verify && let Err(reason) = self.sync_anchor_of(&block.header) {
            // Lazy screening left this block's certificate unchecked: before
            // weighing whose fault a broken link is, a forged certificate
            // settles it.
            warn!(target: "n42.h2.node", %peer, number, %reason, "peer served a block that does not extend the one before it and whose certificate does not verify");
            self.pull_fault(peer, number, events);
            return false;
        }
        if let Some(c) = self.catch_up.as_ref()
            && let Some(prev) = c.prev_hash
            && block.header.parent_hash != prev
        {
            // The peer's fault when the block before is its own or is
            // authenticated. Across two peers' replies above the last
            // anchor either may be the forger: the pull ends, no one blamed.
            let certified = c.anchored.authenticated_to().is_some_and(|to| to + 1 >= number) || c.executed + 1 >= number;
            if c.prev_peer == Some(peer) || certified {
                warn!(target: "n42.h2.node", %peer, number, parent = %block.header.parent_hash, %prev, "peer served a block that does not extend the one before it; the rest of its range is dropped");
                self.pull_fault(peer, number, events);
            } else {
                warn!(target: "n42.h2.node", %peer, number, parent = %block.header.parent_hash, %prev, prev_peer = ?c.prev_peer, "two peers' replies do not link above the last anchor; the pull ends, neither is blamed");
                self.finish_catch_up(events, false);
            }
            return false;
        }
        // Profile 1: every header rule but the clock, seal included, and
        // the parent rules against the block pulled before it, before
        // anything is buffered for execution. A refusal is the peer's fault,
        // as a forged certificate is.
        if let Some(reason) = self.profile1_pulled_refusal(&block.header, Some(rlp.len()), verify) {
            warn!(target: "n42.h2.node", %peer, number, %reason, "peer served a block profile 1 refuses; the rest of its range is dropped");
            self.pull_fault(peer, number, events);
            return false;
        }
        if self.header_rules.is_profile1() {
            self.last_pulled_header = Some(block.header.clone());
        }
        let Some(c) = self.catch_up.as_mut() else {
            return false;
        };
        // Every verified anchor is recorded against what this node and
        // its peers certified before (sync standard §3.3): by its height
        // when the block it names is buffered, else by its view.
        let mut fault = None;
        if let Some(qc) = anchor {
            let mark = c.anchored.authenticated_to();
            match c.anchored.anchor(qc.block_hash) {
                Some(named) => {
                    if mark.is_none_or(|mark| named >= mark) {
                        c.top_anchor = Some(qc.clone());
                    }
                    fault = self.sync_safety.note_anchor(Some(named), qc.block_hash, &qc).err();
                }
                None => {
                    fault = self.sync_safety.note_anchor(None, qc.block_hash, &qc).err();
                    if c.pending_qcs.len() >= MAX_PENDING_ANCHOR_QCS {
                        c.pending_qcs.clear();
                    }
                    c.pending_qcs.insert(qc.block_hash, qc);
                }
            }
        }
        if c.anchored.push(Buffered { number, hash, bytes: rlp.len(), item: (block, rlp) })
            && let Some(qc) = c.pending_qcs.remove(&hash)
        {
            fault = fault.or_else(|| self.sync_safety.note_anchor(Some(number), hash, &qc).err());
            c.top_anchor = Some(qc);
        }
        c.next += 1;
        c.prev_hash = Some(hash);
        c.prev_peer = Some(peer);
        if let Some(halt) = fault {
            self.halt_sync(halt, events);
            return false;
        }
        if !self.release_anchored(events).await {
            return false;
        }
        let Some(c) = self.catch_up.as_mut() else {
            return false;
        };
        if c.anchored.tail_over_bound() {
            let (blocks, bytes) = c.anchored.tail();
            c.anchored.clear();
            warn!(
                target: "n42.h2.node",
                %peer, number, blocks, bytes, executed = c.executed,
                "no verified anchor covers the pulled blocks within the unanchored-tail bound (64 blocks / 512 MiB): the tail is dropped unexecuted and the pull ends; the peer is not blamed"
            );
            self.finish_catch_up(events, false);
            return false;
        }
        true
    }

    /// A pulled block failed its screening: a provable fault of `peer`
    /// (sync standard §3.5), which is not asked for this gap again. A serial
    /// pull ends. A pipelined one goes on without it (`true`): the peer is
    /// excluded for the rest of the pull and its ranges go to the others
    /// ([`Self::requeue_after_fault`]).
    fn pull_fault(&mut self, peer: PeerId, number: u64, events: &mut Vec<ServiceEvent>) -> bool {
        self.refused_range_peers.insert(peer, number);
        // Scored and dropped: under lazy screening a forged run is caught at
        // its verified block or its broken link, not at every block, so the
        // peer that served it is cut off rather than left to serve again.
        let faults = self.sync_faults.entry(peer).or_default();
        *faults = faults.saturating_add(1);
        warn!(target: "n42.h2.node", %peer, number, faults = *faults, "pull fault: the peer is disconnected");
        self.transport.disconnect(peer);
        if self.catch_up.as_ref().is_some_and(|c| c.sched.is_some()) {
            info!(target: "n42.h2.node", %peer, number, "pipelined pull: the peer is excluded for the rest of the pull, its ranges go to the others");
            return true;
        }
        self.finish_catch_up(events, false);
        false
    }

    /// After a screening fault of `peer` in a pipelined pull that goes on:
    /// the failing block, the `rest` of its reply after it, every range of
    /// the peer's in flight or buffered, go back to be asked of another
    /// peer; the `later` replies queued behind it go back to the reorder
    /// buffer.
    fn requeue_after_fault(&mut self, peer: PeerId, rest: u64, later: Vec<(PeerId, RangeRequest, Vec<BlockChunk>)>) {
        let Some(c) = self.catch_up.as_mut() else {
            return;
        };
        if c.sched.is_none() {
            return;
        }
        let failed = c.next;
        // The unanchored tail below the failing block is suspect too: under
        // lazy screening most of it was never verified, and a block whose own
        // certificate verified may still be one the next block does not
        // extend. It is dropped unexecuted and asked again, from the last
        // authenticated block, of the peers that remain.
        if c.anchored.drop_unanchored() > 0 {
            let (next, prev) = match c.anchored.top() {
                Some((number, hash)) => (number + 1, Some(hash)),
                None => (c.started_at + 1, None),
            };
            c.next = next;
            c.prev_hash = prev;
            c.prev_peer = None;
            self.last_pulled_header = c.anchored.top_block().map(|(block, _)| block.header.clone());
        }
        let next = c.next;
        let Some(sched) = c.sched.as_mut() else {
            return;
        };
        sched.exclude(peer, Some((next, failed.saturating_sub(next) + rest + 1)));
        for (from, request, chunks) in later {
            sched.put_back(from, request.start, chunks);
        }
    }

    /// Executes, in order, the buffered pulled blocks an anchor covers.
    /// `false` when the pull ended (the execution layer refused one, or
    /// there is no pull).
    async fn release_anchored(&mut self, events: &mut Vec<ServiceEvent>) -> bool {
        loop {
            let room = self.import_room();
            let Some(c) = self.catch_up.as_mut() else {
                return false;
            };
            let pipelined = c.sched.is_some();
            if pipelined && !room {
                // Released as the importer reports.
                return true;
            }
            let Some(ready) = c.anchored.pop_ready() else {
                return true;
            };
            // An authenticated block, and for the pull's first its parent,
            // checked against what is certified at their heights: a chain
            // that does not join the committed one halts the importer
            // before anything of it is executed (sync standard §3.3).
            if let Some(qc) = c.top_anchor.clone() {
                let first = ready.number == c.started_at + 1;
                let parent = ready.item.0.header.parent_hash;
                let checked = if first && ready.number > 0 {
                    self.sync_safety.note_anchor(Some(ready.number - 1), parent, &qc)
                } else {
                    Ok(())
                };
                if let Err(halt) = checked.and_then(|()| self.sync_safety.note_anchor(Some(ready.number), ready.hash, &qc)) {
                    self.halt_sync(halt, events);
                    return false;
                }
                // Authenticated below a verified anchor: committed, a
                // committed-head source on the hash-linked chain.
                self.note_committed_head_sync(ready.hash, &ready.item.0.header, qc);
            }
            let Some(c) = self.catch_up.as_mut() else {
                return false;
            };
            let (block, rlp) = ready.item;
            if pipelined {
                self.sync_head = Some((ready.number, ready.hash));
                if self.imported.contains(&ready.hash) && self.in_import.is_empty() {
                    c.executed = ready.number;
                } else {
                    let payload = block.execution_data();
                    self.dispatch_pulled(ready.number, ready.hash, block.header, payload, rlp, None);
                }
                continue;
            }
            let canonical = if self.imported.contains(&ready.hash) {
                // Executed before, which does not say that the layer's chain
                // is on it.
                self.make_pulled_canonical(ready.number, ready.hash).await
            } else {
                if let Err(err) = self.import_pulled_timed(block.execution_data()).await {
                    warn!(target: "n42.h2.node", number = ready.number, %err, "could not import an anchored pulled block; catch-up stopped");
                    if n42_h2_execution::is_block_rejection(&err.0) {
                        self.note_refused_body(&block, &err.0, true);
                    }
                    self.finish_unexecuted(events, ready.number, &err.0);
                    return false;
                }
                self.remember_imported(ready.hash);
                self.note_imported(ready.number);
                self.remember_block(ready.hash, &block.header);
                self.remember_body(ready.hash, rlp);
                true
            };
            self.sync_head = Some((ready.number, ready.hash));
            if let Some(c) = self.catch_up.as_mut() {
                c.executed = ready.number;
            }
            if canonical && self.engine.placed_covers(ready.hash) {
                self.learn_held_commit(ready.number);
            }
        }
    }

    /// Whether the execution layer's chain has the committed block
    /// `block_hash` at `number`, after moving the head to it if it was on
    /// another block and is not past that height.
    async fn make_pulled_canonical(&mut self, number: u64, block_hash: B256) -> bool {
        if self.safety_halt.is_some() {
            return false;
        }
        let layer = committed_head::Layer { el: self.driver.execution_layer_arc(), pace: None };
        if layer.canonical(number, block_hash).await {
            return true;
        }
        let current = self.block_numbers.get(&self.driver.head()).copied();
        if current.is_some_and(|current| current > number) || !self.may_head_pulled(number, block_hash).await {
            return false;
        }
        if let Err(err) = self.driver.head_to_pulled(block_hash).await {
            warn!(target: "n42.h2.node", number, ?block_hash, %err, "forkchoice to a pulled block executed before failed; its height is not advertised");
            return false;
        }
        layer.canonical(number, block_hash).await
    }

    /// A live commit, for the sync importer: recorded against the anchors
    /// peers' data carried (a contradicting one is a conflict), and applied
    /// as an anchor to a pull's buffer (sync standard §3.3).
    fn sync_note_commit(&mut self, number: Option<u64>, commit_qc: &QuorumCertificate, events: &mut Vec<ServiceEvent>) {
        if let Err(halt) = self.sync_safety.note_committed(number, commit_qc) {
            self.halt_sync(halt, events);
        }
        self.anchor_by_commit(commit_qc);
    }

    /// A verified commit as an anchor of this pull and of those started later.
    fn anchor_by_commit(&mut self, commit_qc: &QuorumCertificate) {
        if self.recent_commit_qcs.len() >= RECENT_COMMIT_QCS {
            self.recent_commit_qcs.pop_front();
        }
        self.recent_commit_qcs.push_back(commit_qc.clone());
        if let Some(catch_up) = self.catch_up.as_mut() {
            anchor_catch_up_by_commit(catch_up, commit_qc);
        }
    }

    /// Halts the sync importer on a safety violation (sync standard §3.3):
    /// one error line with both blocks and both QCs' views, the
    /// [`crate::sync_safety::METRIC_SYNC_HALTED`] gauge, and the pull ended
    /// with nothing more of it executed. No later pull starts and nothing is
    /// reorged; the whole node then enters the safety halt
    /// ([`crate::safety_halt`]: no vote, no proposal, no import).
    /// Read back with [`Self::sync_halt`] and [`Self::safety_halt`].
    fn halt_sync(&mut self, halt: crate::sync_safety::SyncHalt, events: &mut Vec<ServiceEvent>) {
        let (first, second) = (&halt.first, &halt.second);
        error!(
            target: "n42.h2.node",
            kind = halt.kind.label(),
            number = ?first.number.or(second.number),
            first = %first.hash,
            first_number = ?first.number,
            first_qc_view = first.qc.view,
            first_qc_names = %first.qc.block_hash,
            first_origin = ?first.origin,
            second = %second.hash,
            second_number = ?second.number,
            second_qc_view = second.qc.view,
            second_qc_names = %second.qc.block_hash,
            second_origin = ?second.origin,
            "{LINE_SYNC_HALTED} two verified certificates contradict each other (sync standard 3.3); the sync importer executes and reorgs nothing more and the node enters the safety halt; operator action needed"
        );
        metrics::gauge!(crate::sync_safety::METRIC_SYNC_HALTED, "reason" => halt.kind.label()).set(1.0);
        if halt.kind == crate::sync_safety::HaltKind::Equivocation {
            metrics::counter!(crate::sync_safety::METRIC_SYNC_EQUIVOCATIONS_TOTAL).increment(1);
        }
        // Proof of a conflicting commit stops the whole node, not only the
        // importer (owner rule, fail closed: crate::safety_halt). Written
        // before the pull ends, which then enters no view.
        let pull = self.catch_up.take();
        self.enter_safety_halt(&halt, "sync", None);
        if pull.is_some() {
            self.abandon_pulled_imports();
            self.catch_up = pull;
            self.finish_catch_up(events, false);
        }
    }

    /// The safety violation that halted the sync importer, if one did
    /// (sync standard §3.3): both blocks and both certificates.
    pub const fn sync_halt(&self) -> Option<&crate::sync_safety::SyncHalt> {
        self.sync_safety.halt()
    }

    /// Every anchor equivocation seen, both certificates of each (bounded;
    /// mixed production standard E15).
    pub fn sync_equivocation_evidence(&self) -> impl Iterator<Item = &crate::sync_safety::SyncHalt> {
        self.sync_safety.evidence().iter()
    }

    /// The highest block certified here: this node's committed head, or the
    /// highest block a pull released under an anchor.
    fn certified_head(&self) -> Option<(u64, B256)> {
        match (self.sync_safety.committed_head(), self.sync_head) {
            (Some(a), Some(b)) => Some(if b.0 > a.0 { b } else { a }),
            (a, b) => a.or(b),
        }
    }

    /// The candidates of a pipelined pull: every peer with a known height
    /// that has not served a block that failed its check in this gap, its
    /// height capped at [`Self::quorum_height`]: no range is asked past
    /// what f+1 peers advertise.
    fn pipeline_peers(&self) -> Vec<(PeerId, u64)> {
        let cap = self.quorum_height().unwrap_or(0);
        self.peer_heights
            .iter()
            .filter(|(peer, _)| !self.refused_range_peers.contains_key(*peer) && !self.is_set_aside(peer))
            .map(|(peer, height)| (*peer, (*height).min(cap)))
            .collect()
    }

    /// The catch-up target from advertised heights (sync standard §3.4.1):
    /// the (f+1)-th highest height among the peers not refused for the gap,
    /// f the fault tolerance of the current validator set -- at least one
    /// honest peer is at or past it. With fewer than f+1 such peers, the
    /// lowest of them. `None` with no peer.
    fn quorum_height(&self) -> Option<u64> {
        let mut heights: Vec<u64> = self
            .peer_heights
            .iter()
            .filter(|(peer, _)| !self.refused_range_peers.contains_key(*peer) && !self.is_set_aside(peer))
            .map(|(_, height)| *height)
            .collect();
        heights.sort_unstable_by(|a, b| b.cmp(a));
        let backed = self.engine.epoch_manager().current_validator_set().fault_tolerance() as usize + 1;
        heights.get(backed - 1).or_else(|| heights.last()).copied()
    }

    /// Sends the range requests the scheduler hands out now.
    fn pipeline_assign(&mut self) {
        let peers = self.pipeline_peers();
        let Some(c) = self.catch_up.as_mut() else {
            return;
        };
        let deliver = c.next;
        let Some(sched) = c.sched.as_mut() else {
            return;
        };
        let now = std::time::Instant::now();
        for (peer, request) in sched.assign(deliver, &peers, now) {
            debug!(target: "n42.h2.node", %peer, ?request, rate = ?sched.rate(&peer), "pipelined range requested");
            c.times.requests += 1;
            c.sent.insert((peer, request.start), now);
            self.transport.request_range_bounded(peer, request, sched.slot_max_bytes(&peer));
        }
    }

    /// A range reply (or refusal) of a pipelined pull, into the reorder
    /// buffer.
    fn pipeline_reply(&mut self, peer: PeerId, request: RangeRequest, reply: Result<Vec<BlockChunk>, String>) {
        let idle = self.in_import.is_empty();
        let Some(sched) = self.catch_up.as_mut().and_then(|c| c.sched.as_mut()) else {
            return;
        };
        let was_empty = sched.buffered() == 0;
        if let Err(reason) = &reply
            && says_busy(reason)
        {
            // Over a server quota (sync standard §6.3): back off, no score,
            // and the range goes to whichever peer is free.
            debug!(target: "n42.h2.node", %peer, ?request, reason, "pipelined range refused as busy; the peer backs off");
            sched.on_busy(peer, &request, std::time::Instant::now());
            return;
        }
        let chunks = reply.unwrap_or_else(|reason| {
            debug!(target: "n42.h2.node", %peer, ?request, reason, "pipelined range refused");
            Vec::new()
        });
        match sched.on_reply(peer, &request, chunks, std::time::Instant::now()) {
            crate::sync_pipeline::ReplyOutcome::Buffered(_) => {
                // Pulled blocks now wait: the stall watchdog counts from
                // here when nothing waited before.
                if was_empty && idle {
                    self.pull_progress_at = Some(std::time::Instant::now());
                }
            }
            crate::sync_pipeline::ReplyOutcome::Empty => {
                debug!(target: "n42.h2.node", %peer, ?request, "peer served nothing from the range's start; not asked past it again in this pull");
            }
            crate::sync_pipeline::ReplyOutcome::Stale => {
                debug!(target: "n42.h2.node", %peer, ?request, "range reply not in flight (reassigned or after the pull); dropped");
            }
        }
    }

    /// A pipelined pull's housekeeping, once per drain: ranges past their
    /// deadline reassigned, the end of the pull, buffered replies handed to
    /// the screening in height order, and the next requests.
    fn pipeline_tick(&mut self, events: &mut Vec<ServiceEvent>) {
        let peers = self.pipeline_peers();
        let pending_empty = self.pending_imports.is_empty();
        let in_import_empty = self.in_import.is_empty();
        let Some(c) = self.catch_up.as_mut() else {
            return;
        };
        let Some(sched) = c.sched.as_mut() else {
            return;
        };
        let now = std::time::Instant::now();
        for (peer, start, count) in sched.on_deadlines(now) {
            info!(target: "n42.h2.node", %peer, start, count, "pipelined range missed its deadline; reassigned, the peer backs off");
        }
        if c.end.is_none() && pending_empty && sched.exhausted(&peers) {
            // Every peer is served up to where it can go. An empty answer
            // after blocks were taken is where the peers' served chain ends
            // (sync standard §3.5); none at all is a failed pull.
            let complete = c.next > c.started_at + 1;
            if !complete {
                warn!(target: "n42.h2.node", from = c.started_at + 1, "no peer served any of the range; catch-up stopped");
            }
            if in_import_empty {
                self.finish_catch_up(events, complete);
            } else {
                c.end = Some(complete);
            }
            return;
        }
        if pending_empty {
            let mut deliver = c.next;
            while let Some((peer, request, chunks)) = sched.pop_ready(deliver) {
                deliver = request.start + chunks.len() as u64;
                self.pending_imports.push((peer, request, chunks));
            }
        }
        self.pipeline_assign();
    }

    /// Whether the importer can take another pulled block (always, before it
    /// is spawned).
    fn import_room(&self) -> bool {
        self.pulled_importer.as_ref().is_none_or(|importer| importer.capacity() > 0)
    }

    /// Whether a pull has screening it can do now: the step's fast path
    /// comes straight back for it.
    fn pull_has_work(&self) -> bool {
        let Some(c) = self.catch_up.as_ref() else {
            return !self.pending_imports.is_empty();
        };
        if c.sched.is_none() {
            return !self.pending_imports.is_empty();
        }
        self.import_room()
            && (!self.pending_imports.is_empty() || c.sched.as_ref().is_some_and(|s| s.has_ready(c.next)))
    }

    /// Sends a screened (and, under the anchor rule, authenticated) pulled
    /// block to the importer, spawning it on first use. The settlement
    /// bookkeeping is noted here, in height order, for the forkchoice its
    /// report brings.
    fn dispatch_pulled(
        &mut self,
        number: u64,
        hash: B256,
        header: Header,
        payload: alloy_rpc_types_engine::ExecutionData,
        rlp: Bytes,
        proven: Option<Option<u64>>,
    ) {
        if self.pulled_importer.is_none() {
            // Runs only under the enforced anchor rule: there every block
            // queued here is authenticated by a verified commit QC.
            let batched = self.sync_batch_import && self.sync_anchor_mode == SyncAnchorMode::Enforce;
            let el = self.driver.execution_layer_arc();
            let (importer, reports) = if batched {
                crate::sync_pipeline::PulledImporter::spawn_batched(el)
            } else {
                crate::sync_pipeline::PulledImporter::spawn_per_block(el)
            };
            self.pulled_importer = Some(importer);
            self.pulled_reports = Some(reports);
        }
        self.driver.note_pulled(&payload);
        self.note_pull_released(number);
        let job = crate::sync_pipeline::ImportJob { generation: self.import_generation, number, hash, payload };
        let Some(importer) = self.pulled_importer.as_ref() else {
            return;
        };
        if importer.try_send(job).is_err() {
            // The caller checked for room; a closed queue is an importer
            // that died, which the stall watchdog turns into a fallback.
            warn!(target: "n42.h2.node", number, "the pulled-block importer did not take a block");
            return;
        }
        if self.in_import.is_empty() {
            self.pull_progress_at = Some(std::time::Instant::now());
        }
        self.in_import.push_back(InImport { number, hash, header, rlp, proven });
    }

    /// Applies the importer's reports: the bookkeeping of every executed
    /// block, one forkchoice for the highest, the end of a pull that waited
    /// for them -- and the stall watchdog: when the executed head has not
    /// moved for [`Self::sync_stall`] while pulled blocks wait, the pipeline
    /// is given up for the serial pull.
    pub(crate) async fn drain_pulled_imports(
        &mut self,
        events: &mut Vec<ServiceEvent>,
        first: Option<crate::sync_pipeline::ImportBatch>,
    ) {
        let mut batches: Vec<_> = first.into_iter().collect();
        if let Some(rx) = self.pulled_reports.as_mut() {
            while let Ok(batch) = rx.try_recv() {
                batches.push(batch);
            }
        }
        let mut head = None;
        for batch in batches {
            if batch.generation != self.import_generation {
                continue;
            }
            if let Some(c) = self.catch_up.as_mut() {
                c.times.new_payload += batch.new_payload;
            }
            for (number, hash) in batch.done {
                let Some(sent) = self.in_import.pop_front() else {
                    break;
                };
                if sent.hash != hash {
                    warn!(target: "n42.h2.node", number, reported = %hash, sent = %sent.hash, sent_number = sent.number, "the importer reported another block than was sent; the pull's imports are abandoned");
                    self.abandon_pulled_imports();
                    self.finish_catch_up(events, false);
                    return;
                }
                // Sent without a `proven`: a verified commit QC covers it.
                let certified = sent.proven.is_none();
                if let Some(proven) = sent.proven {
                    let from = match proven {
                        Some(certified) => self.unproven_from.filter(|from| *from > certified).unwrap_or(certified + 1),
                        None => self.unproven_from.unwrap_or(number),
                    };
                    self.unproven_from = Some(from.min(number));
                }
                self.remember_imported(hash);
                self.note_imported(number);
                self.remember_block(hash, &sent.header);
                self.remember_body(hash, sent.rlp);
                if let Some(c) = self.catch_up.as_mut() {
                    c.executed = c.executed.max(number);
                    c.times.executed += 1;
                }
                self.pull_progress_at = Some(std::time::Instant::now());
                head = Some((number, hash, certified));
            }
            if let Some((number, hash, err)) = batch.failed {
                warn!(target: "n42.h2.node", number, %hash, %err, "could not import a pulled block; catch-up stopped");
                if n42_h2_execution::is_block_rejection(&err)
                    && let Some(sent) = self.in_import.iter().find(|sent| sent.hash == hash)
                    && let Ok(block) = self.decode_body(&sent.rlp)
                {
                    // Without a `proven`, a verified commit QC covers it.
                    let certified = sent.proven.is_none();
                    self.note_refused_body(&block, &err, certified);
                }
                self.abandon_pulled_imports();
                self.finish_unexecuted(events, number, &err);
                break;
            }
        }
        // The head moves forward only: a live import or commit that got
        // past the batch meanwhile keeps its head.
        let current = self.block_numbers.get(&self.driver.head()).copied();
        if let Some((head_number, head, certified)) = head.filter(|(number, ..)| current.is_none_or(|current| *number > current)) {
            let at = std::time::Instant::now();
            let headed = if self.may_head_pulled(head_number, head).await {
                self.driver.head_to_pulled(head).await
            } else {
                Err(n42_h2_execution::ElError::new(NOT_ON_PLACED_CHAIN))
            };
            // A head a certificate proves is committed: a build ahead may name
            // it the head. One in the unproven tail is not, and a build ahead
            // on it waits for the next commit.
            let covered = headed.is_ok() && self.engine.placed_covers(head);
            if covered && pulled_head_proven(self.unproven_from, head_number) {
                self.driver.note_committed(head);
            }
            // Whatever is unproven above the commit restored at start: this
            // block lies at or below a verified commit QC.
            if covered && certified {
                self.learn_held_commit(head_number);
            }
            if let Some(c) = self.catch_up.as_mut() {
                c.times.forkchoice += at.elapsed();
                c.times.forkchoices += 1;
            }
            if let Err(err) = headed {
                warn!(target: "n42.h2.node", %head, %err, "forkchoice to a pulled block failed; catch-up stopped");
                self.abandon_pulled_imports();
                self.finish_catch_up(events, false);
            }
        }
        if self.in_import.is_empty()
            && let Some(complete) = self.catch_up.as_ref().and_then(|c| c.end)
        {
            self.finish_catch_up(events, complete);
        }
        self.watch_pull_stall(events);
    }

    /// The stall watchdog (the livelock gov5's run 98 showed): progress is
    /// the executed head moving, nothing else. When pulled blocks wait --
    /// with the importer, in the reorder buffer, or screened replies queued
    /// -- and the head has not moved for [`Self::sync_stall`], the pipeline
    /// is turned off for the rest of the run, its imports abandoned, the
    /// pull ended, and the next pull runs serially. The live path never
    /// waits on the pull either way.
    fn watch_pull_stall(&mut self, events: &mut Vec<ServiceEvent>) {
        let pipelined = self.catch_up.as_ref().is_some_and(|c| c.sched.is_some());
        let waiting = !self.in_import.is_empty()
            || (pipelined
                && (!self.pending_imports.is_empty()
                    || self.catch_up.as_ref().and_then(|c| c.sched.as_ref()).is_some_and(|s| s.buffered() > 0)));
        let Some(since) = self.pull_progress_at else {
            return;
        };
        if !waiting || since.elapsed() < self.sync_stall {
            return;
        }
        warn!(
            target: "n42.h2.node",
            stalled_ms = since.elapsed().as_millis() as u64,
            in_import = self.in_import.len(),
            executed = ?self.imported_height,
            "sync pipeline: the executed head has not moved while pulled blocks wait; falling back to the serial pull for the rest of this run"
        );
        self.sync_pipeline = false;
        self.abandon_pulled_imports();
        self.pulled_importer = None;
        self.pulled_reports = None;
        self.pending_imports.clear();
        self.finish_catch_up(events, false);
    }

    /// Forgets the pulled blocks sent to the importer and not reported:
    /// their late reports are ignored (a new generation).
    fn abandon_pulled_imports(&mut self) {
        self.in_import.clear();
        self.import_generation += 1;
    }

    /// A live commit in Range mode: three consecutive commits with the gap
    /// to the peers at most 2 return the node to Live mode (sync standard
    /// §3.4.7).
    fn note_range_mode_commit(&mut self) {
        let Some(near) = self.range_mode else {
            return;
        };
        let best = self.quorum_height().unwrap_or(0);
        let tip = self.imported_height.unwrap_or(0);
        let near = if best.saturating_sub(tip) <= 2 { near.saturating_add(1) } else { 0 };
        if near >= 3 && self.catch_up.is_none() {
            info!(target: "n42.h2.node", tip, best, "sync mode: live");
            self.range_mode = None;
        } else {
            self.range_mode = Some(near);
        }
    }

    /// The serial import of one pulled block -- `newPayload`, then the
    /// forkchoice that makes it the head -- each timed into the pull's
    /// [`crate::sync_pipeline::CatchUpTimes`].
    async fn import_pulled_timed(&mut self, payload: alloy_rpc_types_engine::ExecutionData) -> Result<(), n42_h2_execution::ElError> {
        let (number, block_hash) = (payload.block_number(), payload.block_hash());
        // Its payload was made from a header that hashes to its name.
        self.note_payload_link(number, block_hash, payload.parent_hash());
        if self.safety_halt.is_some() {
            return Err(n42_h2_execution::ElError::new(NOT_ON_PLACED_CHAIN));
        }
        self.driver.note_pulled(&payload);
        self.note_pull_released(number);
        let at = std::time::Instant::now();
        let el = self.driver.execution_layer_arc();
        let executed = ExecutionDriver::pulled_new_payload(&*el, payload).await;
        let new_payload = at.elapsed();
        let at = std::time::Instant::now();
        let headed = match executed {
            Ok(()) if self.may_head_pulled(number, block_hash).await => self.driver.head_to_pulled(block_hash).await,
            Ok(()) => Err(n42_h2_execution::ElError::new(NOT_ON_PLACED_CHAIN)),
            Err(err) => Err(err),
        };
        if let Some(c) = self.catch_up.as_mut() {
            c.times.new_payload += new_payload;
            if headed.is_ok() {
                c.times.forkchoice += at.elapsed();
                c.times.forkchoices += 1;
                c.times.executed += 1;
            }
        }
        headed
    }

    /// Under `N42_SYNC_ANCHOR=observe`: the anchored import's bookkeeping
    /// beside the import as it was, logging what `enforce` would have done
    /// differently -- a QC it would refuse, a pull it would end at the tail
    /// bound. The blocks it would have left unexecuted are logged when the
    /// pull ends ([`Self::finish_catch_up`]).
    fn observe_pulled(&mut self, peer: PeerId, header: &Header, hash: B256, bytes: usize) {
        if self.sync_anchor_mode != SyncAnchorMode::Observe {
            return;
        }
        let number = header.number;
        let anchor = match self.sync_anchor_of(header) {
            Ok(anchor) => anchor,
            Err(reason) => {
                self.sync_anchor_would_refuse += 1;
                warn!(target: "n42.h2.node", %peer, number, %reason, "sync anchor (observe): enforce would refuse this block's QC and end the pull");
                None
            }
        };
        let Some(c) = self.catch_up.as_mut() else {
            return;
        };
        if let Some(qc) = anchor {
            c.shadow.anchor(qc.block_hash);
        }
        c.shadow.push(Buffered { number, hash, bytes, item: () });
        while c.shadow.pop_ready().is_some() {}
        if c.shadow.tail_over_bound() {
            let (blocks, bytes) = c.shadow.tail();
            c.shadow.clear();
            self.sync_anchor_would_refuse += 1;
            warn!(
                target: "n42.h2.node",
                %peer, number, blocks, bytes,
                "sync anchor (observe): no verified anchor within the unanchored-tail bound; enforce would have executed none of these blocks and ended the pull here"
            );
        }
    }

    /// The anchor a pulled header's embedded QC names, for the sync
    /// importer: the block hash of a commit-domain QC that verifies against
    /// the set of its exact view
    /// ([`ConsensusEngine::verify_sync_anchor_qc`]). No QC, the genesis
    /// sentinel, a prepare-domain QC and a QC whose set this node does not
    /// know name none (the last fails closed: nothing it would cover is
    /// executed); none of them is the peer's fault. A QC that does not
    /// decode (gov5's profile), names a view past the header's own, or does
    /// not verify under a known set is an error: a provable fault.
    fn sync_anchor_of(&self, header: &Header) -> Result<Option<QuorumCertificate>, String> {
        let Some((key, wire)) = self.header_qc_wire(header)? else {
            return Ok(None);
        };
        if let Some(qc) = self.sync_anchor_qcs.borrow().get(&key) {
            return Ok(Some(qc));
        }
        if let Some(qc) = self.prescreened_qcs.borrow_mut().remove(&key) {
            return Ok(Some(qc));
        }
        match self.engine.verify_sync_anchor_qc(&wire) {
            n42_h2_consensus::SyncQcVerdict::Anchor(qc) => {
                self.sync_anchor_qcs.borrow_mut().insert(key, (*qc).clone());
                Ok(Some(*qc))
            }
            n42_h2_consensus::SyncQcVerdict::Genesis | n42_h2_consensus::SyncQcVerdict::Void => Ok(None),
            n42_h2_consensus::SyncQcVerdict::PrepareDomain => {
                debug!(target: "n42.h2.node", qc_view = wire.view, number = header.number, "header QC verifies only in the prepare domain: not a sync anchor");
                Ok(None)
            }
            n42_h2_consensus::SyncQcVerdict::UnknownSet => {
                warn!(
                    target: "n42.h2.node",
                    qc_view = wire.view,
                    number = header.number,
                    "no validator set known for the header QC's view: not a sync anchor (fails closed); pulled blocks above the last anchor are not executed"
                );
                Ok(None)
            }
            n42_h2_consensus::SyncQcVerdict::Invalid(reason) => Err(format!("header QC does not verify: {reason}")),
        }
    }

    /// The screening's BLS checks for the blocks of one range reply that
    /// will be verified, done ahead and in parallel on rayon's global pool
    /// (`RAYON_NUM_THREADS`; profile 1 sizes it to its cores): each header
    /// QC against the set of its view, and on profile 1 the proposer's seal.
    /// Eager screening checks every block; lazy screening the reply's last
    /// block and every [`LAZY_VERIFY_TAIL`]-th. What verified is left in
    /// [`Self::prescreened_qcs`] / [`Self::prescreened_seals`] for the
    /// per-block screening, which runs every other rule in order as before;
    /// what did not is not recorded, so the per-block check finds it again
    /// and refuses it in its place. Nothing is decided here.
    fn prescreen_reply(&self, chunks: &std::collections::VecDeque<BlockChunk>) {
        use rayon::prelude::*;
        // Bounded: what a reply left unused (a block refused before its turn)
        // does not pile up. A reply cut by the screening budget comes back in
        // pieces, so the memos are not cleared per call.
        if self.prescreened_qcs.borrow().len() > PRESCREEN_MEMO {
            self.prescreened_qcs.borrow_mut().clear();
        }
        if self.prescreened_seals.borrow().len() > PRESCREEN_MEMO {
            self.prescreened_seals.borrow_mut().clear();
        }
        let last = chunks.len().saturating_sub(1);
        let picked: Vec<&BlockChunk> = chunks
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.sync_lazy_verify || *i == last || (i + 1) % LAZY_VERIFY_TAIL == 0)
            .map(|(_, chunk)| chunk)
            .collect();
        if picked.len() < 2 {
            return;
        }
        let profile = self.header_profile;
        let headers: Vec<(B256, Header)> = picked
            .par_iter()
            .filter_map(|chunk| n42_h2_consensus::decode_block_body_header(&chunk.rlp, profile).ok())
            .collect();
        // The engine's part, in order: the set of each QC's view, the
        // proposer of each view.
        enum Seal<'a> {
            Info(&'a n42_h2_consensus::ValidatorInfo),
            Key(n42_h2_primitives::BlsPublicKey),
        }
        let rules = &self.header_rules;
        let mut qc_jobs = Vec::with_capacity(headers.len());
        let mut seal_jobs = Vec::new();
        for (_, header) in &headers {
            if let Ok(Some((key, wire))) = self.header_qc_wire(header)
                && self.sync_anchor_qcs.borrow().get(&key).is_none()
                && !self.prescreened_qcs.borrow().contains_key(&key)
            {
                qc_jobs.push((key, self.engine.sync_anchor_qc_job(&wire)));
            }
            if rules.is_profile1()
                && header.number > 0
                && let Ok(extra) = n42_h2_consensus::validate_profile1_header(header, rules)
            {
                // Keyed as the per-block check reads it.
                let hash = header.hash_slow();
                if self.prescreened_seals.borrow().contains(&hash) {
                    continue;
                }
                let seal = match &rules.proposers {
                    Some(schedule) => schedule.proposer(extra.view).map(Seal::Info),
                    None => self.engine.leader_public_key_for_view(extra.view).map(Seal::Key),
                };
                if let Some(seal) = seal {
                    seal_jobs.push((hash, header, seal));
                }
            }
        }
        let (anchors, seals) = rayon::join(
            || {
                qc_jobs
                    .into_par_iter()
                    .filter_map(|(key, job)| match job.verify() {
                        n42_h2_consensus::SyncQcVerdict::Anchor(qc) => Some((key, *qc)),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            },
            || {
                seal_jobs
                    .into_par_iter()
                    .filter_map(|(hash, header, seal)| {
                        let ok = match seal {
                            Seal::Info(proposer) => n42_h2_consensus::verify_profile1_seal(header, proposer).is_ok(),
                            Seal::Key(key) => n42_h2_consensus::verify_seal(header, &key).is_ok(),
                        };
                        ok.then_some(hash)
                    })
                    .collect::<Vec<_>>()
            },
        );
        self.prescreened_qcs.borrow_mut().extend(anchors);
        self.prescreened_seals.borrow_mut().extend(seals);
    }

    /// What a range-pulled block has to show before it is imported.
    ///
    /// - It extends the block this pull imported last.
    /// - The committed QC its leader embedded in the header, when there is
    ///   one (gov5's leaders and, since 6.9, this node's embed it), verifies
    ///   against the validator set for that QC's exact view through the
    ///   engine's proposal-path check ([`ConsensusEngine::verify_header_qc`]),
    ///   is no later than the header's own view (gov5's `VerifyHeader` rule),
    ///   and names a block on this block's parent chain as far as this node
    ///   holds the headers. When this node knows no validator set for the
    ///   QC's view (a cold node, or one further behind than the epoch history
    ///   it keeps) the QC is unchecked and only the parent link is, as gov5's
    ///   `verifyHeaderWithBatch` does.
    ///
    /// None of this authenticates the block itself: a header QC proves that a
    /// quorum certified the block it names, and a range server can copy one
    /// real QC into blocks it made up above that one (gov5 accepts them as
    /// well). The defence is that a pulled block is head only -- never
    /// committed, `safe` or `finalized` (the driver's `import_pulled`) --
    /// until a commit-domain QC from live consensus names it or a
    /// descendant, as gov5 canonicalizes only from a commit (audit 2026-10
    /// A-7); and that catch-up keeps counting it as unproven.
    ///
    /// The seal is not checked: the live path does not check it either (a
    /// block is authenticated by the certificates on the wire, see
    /// `HotStuffConsensus`). A header without the `HotStuff` extra layout is
    /// refused on a gov5 chain and carries no certificate on another.
    ///
    /// `Ok(Some(height))` when a certificate verified and names the block at
    /// `height` on this block's parent chain (the chain up to it is the one
    /// the validator set certified), `Ok(None)` when nothing was proven.
    fn check_pulled_block(&self, header: &Header, block_bytes: usize) -> Result<Option<u64>, String> {
        // Profile 1: every header rule but the clock, seal included (AM4:
        // import of a committed block is checked too, B4's bound is not),
        // and B15 on the wire bytes the peer served.
        if let Some(reason) = self.profile1_pulled_refusal(header, Some(block_bytes), true) {
            return Err(reason);
        }
        if let Some(prev) = self.catch_up.as_ref().and_then(|c| c.prev_hash)
            && header.parent_hash != prev
        {
            return Err(format!("parent {} is not the block pulled before it, {prev}", header.parent_hash));
        }
        let Some(qc) = self.check_header_qc(header)? else {
            return Ok(None);
        };
        if qc.view == 0 {
            return Ok(None);
        }
        self.certified_is_an_ancestor(header, qc.block_hash)
    }

    /// The committed QC a header embeds, checked as gov5's
    /// `verifyHeaderWithBatch` does: extra data that does not decode (QC
    /// then seal, or the legacy QC alone) is refused, as is a QC whose view
    /// is past the header's own or that does not verify against the set for
    /// its exact view. No QC, or no set known for its view, is `Ok(None)`:
    /// gov5 checks nothing more either. A QC that verified once is not
    /// verified again ([`VerifiedHeaderQcs`]): the live path asks for every
    /// block it votes on.
    fn check_header_qc(&self, header: &Header) -> Result<Option<QuorumCertificate>, String> {
        let Some((key, wire)) = self.header_qc_wire(header)? else {
            return Ok(None);
        };
        if let Some(qc) = self.verified_header_qcs.borrow().get(&key) {
            // An answer from memory names its block as the check did.
            self.engine.name_certified(&qc);
            return Ok(Some(qc));
        }
        let Some(qc) = self.engine.verify_header_qc(&wire).map_err(|err| err.to_string())? else {
            debug!(
                target: "n42.h2.node",
                qc_view = wire.view,
                number = header.number,
                "validator set for the certificate's view is not known; the header QC is unchecked"
            );
            return Ok(None);
        };
        self.verified_header_qcs.borrow_mut().insert(key, qc.clone());
        Ok(Some(qc))
    }

    /// The QC a header embeds, decoded, with the keccak of its bytes (the
    /// key of the verified-QC caches): `None` when it embeds none, or when
    /// its extra data is not the `HotStuff` layout outside gov5's profile.
    /// Extra data that does not decode under gov5's profile, a QC that does
    /// not decode, and one whose view is past the header's own are refused.
    fn header_qc_wire(
        &self,
        header: &Header,
    ) -> Result<Option<(B256, n42_h2_wire::h2_wire::H2QuorumCertificate)>, String> {
        let extra = match n42_h2_consensus::HeaderExtra::decode(&header.extra_data) {
            Ok(extra) => extra,
            Err(err) if self.header_profile == HeaderProfile::Gov5H2 => return Err(err.to_string()),
            Err(_) => return Ok(None),
        };
        if extra.qc.is_empty() {
            return Ok(None);
        }
        // gov5's `decodeHeaderExtra`: QC then seal, or (legacy) a QC alone.
        let wire = n42_h2_wire::h2_wire::decode_h2_qc(&extra.qc)
            .or_else(|err| {
                n42_h2_wire::h2_wire::decode_h2_qc(&header.extra_data[n42_h2_consensus::header_profile::EXTRA_MIN_LEN..])
                    .map_err(|_| err)
            })
            .map_err(|err| format!("header QC does not decode: {err}"))?;
        if wire.view > extra.view {
            return Err(format!("header QC view {} is past the header's view {}", wire.view, extra.view));
        }
        Ok(Some((alloy_primitives::keccak256(&extra.qc), wire)))
    }

    /// AM38 item 1 for a fetched block's header: its embedded QC, when it is
    /// above the lock and verifies ([`Self::check_header_qc`], cached), raises
    /// the lock. Anything else (no QC, lower, unknown set, invalid) changes
    /// nothing here; the vote and import paths judge the block as before.
    fn adopt_header_qc(&mut self, header: &Header) {
        let Ok(Some((_, wire))) = self.header_qc_wire(header) else {
            return;
        };
        if wire.view <= self.engine.locked_qc().view {
            return;
        }
        if let Ok(Some(qc)) = self.check_header_qc(header) {
            self.adopt_fetched_qc(&qc, "block by hash", None);
        }
    }

    /// Raises the lock to a QC this node verified with its engine and, when
    /// the view is at or below the QC's, enters the view after it (the QC
    /// jump, journalled with the QC): a fleet started fresh on a snapshot
    /// otherwise waits at view 1 for TCs. A single QC: a `commit_qc/1`
    /// answer or a block fetched by hash. A range reply's QCs only raise the
    /// lock ([`Self::adopt_pulled_qc`]); the pull enters by it once, when it
    /// ends. `domain` is the domain the QC was verified in when the engine
    /// did not record it (a sync anchor).
    fn adopt_fetched_qc(&mut self, qc: &QuorumCertificate, road: &'static str, domain: Option<QcDomain>) {
        match self.engine.adopt_verified_qc_and_enter(qc, domain) {
            Ok((lock_raised, entered)) => {
                if lock_raised {
                    debug!(target: "n42.h2.node", qc_view = qc.view, block = ?qc.block_hash, road, "a fetched block's QC raised the lock (AM38)");
                }
                if entered {
                    info!(target: "n42.h2.node", qc_view = qc.view, view = self.engine.current_view(), road,
                        "a fetched QC is at or above the view: QC jump");
                }
            }
            // A Fatal (the vote log kept failing on the entry write) ends
            // the loop as on every other road.
            Err(err) => report_engine_error(&err, "fetched QC jump", &mut self.fatal),
        }
        self.halt_on_found_conflict();
    }

    /// A range reply's verified anchor raises the lock (AM38 item 1), in the
    /// domain it verified in, when it is at or below the view; one above it
    /// is held by the engine (AM48 1.1) and the view, with the lock, follows
    /// when the pull ends ([`Self::enter_after_pull`]).
    ///
    /// The committed-head rule has it before the lock, whatever becomes of
    /// the pull: `true` when it contradicts the committed chain and this node
    /// is halted, the lock where it was.
    fn adopt_pulled_qc(&mut self, qc: &QuorumCertificate) -> bool {
        self.engine.note_verified_qc_domain(qc, SYNC_ANCHOR_DOMAIN);
        self.engine.offer_pulled_commit(qc);
        if self.halt_on_found_conflict() {
            return true;
        }
        if self.engine.adopt_verified_qc(qc) {
            debug!(target: "n42.h2.node", qc_view = qc.view, block = ?qc.block_hash, "a pulled block's QC raised the lock (AM38)");
        }
        false
    }

    /// The end of a pull: the QC jump by the lock its QCs raised, once.
    fn enter_after_pull(&mut self) {
        if self.halt_on_found_conflict() {
            return;
        }
        match self.engine.enter_after_lock() {
            Ok(true) => info!(target: "n42.h2.node", qc_view = self.engine.locked_qc().view,
                view = self.engine.current_view(), "the pull's lock is at or above the view: QC jump"),
            Ok(false) => {}
            Err(err) => report_engine_error(&err, "pull QC jump", &mut self.fatal),
        }
        self.halt_on_found_conflict();
    }

    /// What the mobile service needs of a committed block: its number and,
    /// when its own header carries it, its receipts root (audit 2026-10
    /// round 3, R3-P5). Under deferred execution a header's execution fields
    /// are its parent's, so no root is given: an attestation then waits
    /// rather than certifying the wrong one. `None` for a block whose header
    /// this node does not hold.
    pub fn mobile_commit_facts(&self, block_hash: &B256) -> Option<(u64, Option<B256>)> {
        let header = self.block_headers.get(block_hash)?;
        let root = (!self.driver.is_deferred_at(header.timestamp)).then_some(header.receipts_root);
        Some((header.number, root))
    }

    /// Why a block's import must not reach the engine, when its header --
    /// held since its body arrived -- carries a QC gov5 refuses (audit
    /// 2026-10 round 3, R3-C2). A block whose header this node does not hold
    /// passes, as before.
    fn header_qc_refusal(&self, block_hash: &B256) -> Option<String> {
        let header = self.block_headers.get(block_hash)?;
        self.check_header_qc(header).err()
    }

    /// Why this node must not vote for a block (or count it imported): its
    /// header QC ([`Self::header_qc_refusal`]), and on profile 1 every
    /// header rule, the seal, the clock bound of B4 and the commit domain of
    /// the embedded QC (B1, E13). A profile-1 block whose header this node
    /// does not hold is refused: its rules cannot have been checked.
    fn vote_refusal(&self, block_hash: &B256) -> Option<VoteRefusal> {
        // A node halted on a conflicting commit votes on no road
        // (crate::safety_halt); the engine is halted too, this says why.
        if self.safety_halt.is_some() {
            return Some(VoteRefusal::Other("safety halt: proof of a conflicting commit".to_owned()));
        }
        if let Some(reason) = self.header_qc_refusal(block_hash) {
            return Some(VoteRefusal::Other(reason));
        }
        if !self.header_rules.is_profile1() {
            return None;
        }
        let Some(header) = self.block_headers.get(block_hash) else {
            return Some(VoteRefusal::Other("profile 1: the block's header is not held here".to_owned()));
        };
        if let Some(reason) = self.profile1_import_refusal(header, None) {
            return Some(VoteRefusal::Other(reason));
        }
        let now_ms = unix_ms();
        if let Err(err) = n42_h2_consensus::check_profile1_vote_time(header.timestamp, now_ms / 1000) {
            let ahead_ms = header.timestamp.saturating_mul(1000).saturating_sub(now_ms);
            return Some(VoteRefusal::AheadOfClock { ahead_ms, reason: err.to_string() });
        }
        match self.header_qc_wire(header) {
            Err(reason) => Some(VoteRefusal::Other(reason)),
            Ok(None) => None,
            Ok(Some((_, wire))) => match self.engine.verify_sync_anchor_qc(&wire) {
                n42_h2_consensus::SyncQcVerdict::Anchor(_) | n42_h2_consensus::SyncQcVerdict::Genesis => None,
                other => Some(VoteRefusal::Other(format!(
                    "B1: the embedded QC is not a commit-domain QC of its view's set: {other:?}"
                ))),
            },
        }
    }

    /// Counts and logs a refusal of [`Self::vote_refusal`]. A block ahead of
    /// this node's clock is refused again at every retry of its import: it is
    /// named once a view, and only if it is the block of this view's proposal,
    /// whose signature and justify hold.
    fn note_vote_refused(&mut self, block_hash: B256, refusal: &VoteRefusal, so: &str) {
        let (VoteRefusal::AheadOfClock { reason, .. } | VoteRefusal::Other(reason)) = refusal;
        self.note_block_refused(block_hash, reason);
        let VoteRefusal::AheadOfClock { ahead_ms, .. } = refusal else {
            warn!(target: "n42.h2.node", ?block_hash, %reason, "block's header refused; {so}");
            return;
        };
        debug!(target: "n42.h2.node", ?block_hash, %reason, "block ahead of this node's clock; {so}");
        let view = self.engine.current_view();
        if self.engine.standing_proposal_block() == Some(block_hash) && self.clock_warned_view != Some(view) {
            self.clock_warned_view = Some(view);
            let bound_ms = n42_h2_consensus::PROFILE1_FUTURE_SLACK_SECS * 1000;
            warn!(target: "n42.h2.node", view, ?block_hash, ahead_ms, bound_ms, "the proposal is ahead of this node's clock; check this host's clock");
        }
    }

    /// [`Self::profile1_import_refusal`] for a block range catch-up pulled,
    /// before it executes: its parent is the block pulled before it, whose
    /// header is not remembered yet, so the parent rules (B4's lower bound,
    /// B13, B14) are checked against that one.
    ///
    /// `check_seal` false leaves out the seal (B2/B3), the one BLS
    /// verification of the rules: the lazy screening (`N42_SYNC_LAZY_VERIFY`)
    /// does so for a block that executes only once a verified commit QC of a
    /// descendant authenticates it (`docs/P1_CATCHUP_PERF.md`, section 4).
    fn profile1_pulled_refusal(&self, header: &Header, block_bytes: Option<usize>, check_seal: bool) -> Option<String> {
        if let Some(reason) = self.profile1_header_refusal(header, block_bytes, check_seal) {
            return Some(reason);
        }
        if let Some(parent) = self.last_pulled_header.as_ref()
            && !self.block_headers.contains_key(&header.parent_hash)
            && parent.hash_slow() == header.parent_hash
            && let Err(err) = self.header_rules.check_against_parent(header, parent, header.parent_hash)
        {
            return Some(err.to_string());
        }
        None
    }

    /// A gov5 body as this node decodes it: under profile 1 a body with a
    /// verifier entry or a fifth item is refused (stage H, `body_verifiers`
    /// and `body_zkproof`; [`n42_h2_consensus::check_profile1_body_shape`]),
    /// on every road a body arrives by, as the execution layer's decode does.
    /// On profile 1 its lists are read within the chain's bounds.
    fn decode_body(&self, rlp: &[u8]) -> Result<n42_h2_net::RawGossipBlock, n42_h2_net::BlockGossipError> {
        let limits = self.header_rules.body_limits();
        Ok(n42_h2_consensus::decode_raw_block_body_within(rlp, None, self.header_profile, self.profile1_body(), limits)?)
    }

    /// [`Self::decode_body`] over a shared buffer (the transactions are slices of it).
    fn decode_body_shared(
        &self,
        rlp: &alloy_primitives::Bytes,
    ) -> Result<n42_h2_net::RawGossipBlock, n42_h2_net::BlockGossipError> {
        let limits = self.header_rules.body_limits();
        Ok(n42_h2_consensus::decode_raw_block_body_within(rlp, Some(rlp), self.header_profile, self.profile1_body(), limits)?)
    }

    /// Whether profile 1's body rules hold here: the chain's header rules
    /// say profile 1, or the process was started on a profile-1 genesis.
    fn profile1_body(&self) -> bool {
        self.header_rules.is_profile1() || n42_h2_consensus::profile1_body_rules()
    }

    /// Why a header that arrived on any road is not taken on profile 1:
    /// the header rules that need no clock (B1-B3, B5, B6, B8-B12, A23), the
    /// seal of its view's proposer (B2), the rules against its parent when
    /// the parent's header is held (B4's lower bound, B13, B14), and the
    /// block's decoded size when the caller has it (B15). `None` on every
    /// other chain.
    fn profile1_import_refusal(&self, header: &Header, block_bytes: Option<usize>) -> Option<String> {
        self.profile1_header_refusal(header, block_bytes, true)
    }

    /// [`Self::profile1_import_refusal`], the seal left out when
    /// `check_seal` is false.
    fn profile1_header_refusal(&self, header: &Header, block_bytes: Option<usize>, check_seal: bool) -> Option<String> {
        // On every chain, and before a signature is looked at.
        if let Some(reason) = self.void_header_refusal(header) {
            return Some(reason);
        }
        let rules = &self.header_rules;
        if !rules.is_profile1() {
            return None;
        }
        if let Some(len) = block_bytes
            && let Err(err) = rules.check_block_bytes(len)
        {
            return Some(err.to_string());
        }
        // Genesis carries no seal and every node has it from its own genesis
        // file: a block of number 0 from anywhere else is nobody's block.
        if header.number == 0 {
            return Some("a block of number 0: genesis is never sent".to_owned());
        }
        let extra = match n42_h2_consensus::validate_profile1_header(header, rules) {
            Ok(extra) => extra,
            Err(err) => return Some(err.to_string()),
        };
        // The seal (B2) and the coinbase (B3) against the proposer the
        // rules name; without a schedule, the seal against the leader key
        // the engine knows for the view.
        let prescreened = check_seal && {
            let mut seals = self.prescreened_seals.borrow_mut();
            !seals.is_empty() && seals.remove(&header.hash_slow())
        };
        let sealed = match &rules.proposers {
            _ if !check_seal || prescreened => Ok(()),
            Some(schedule) => match schedule.proposer(extra.view) {
                Some(proposer) => n42_h2_consensus::verify_profile1_seal(header, proposer).map_err(|err| err.to_string()),
                None => Err(format!("B2: no proposer for view {}", extra.view)),
            },
            None => match self.engine.leader_public_key_for_view(extra.view) {
                Some(key) => n42_h2_consensus::verify_seal(header, &key).map_err(|err| format!("B2: seal: {err}")),
                None => Err(format!("B2: no validator set known for view {}", extra.view)),
            },
        };
        if let Err(reason) = sealed {
            return Some(reason);
        }
        if let Some(parent) = self.block_headers.get(&header.parent_hash)
            && let Err(err) = rules.check_against_parent(header, parent, header.parent_hash)
        {
            return Some(err.to_string());
        }
        // B1: a QC whose block is known here names an ancestor (gov5's
        // reading: walked at most 4096 blocks; an unknown block, or a link of
        // the walk not known here, is checked by its signature alone -- the
        // body is kept and its parent fetched by hash).
        if let Err(err) = rules.check_qc_ancestry(header, |hash| {
            self.block_headers.get(hash).map(|known| (known.number, known.parent_hash))
        }) {
            return Some(err.to_string());
        }
        None
    }

    /// After a restart: the height past which the execution layer holds
    /// blocks consensus has not committed here, when the restored commit is
    /// a real one the layer holds. Blocks above it may be a chain a range
    /// server made up before the restart, so a pull from an honest peer
    /// starts above the commit. `None` on a fresh consensus state (a node
    /// started on a snapshot has nothing to measure from) or when the layer
    /// is not ahead.
    async fn unproven_after_restart(&mut self) -> Option<u64> {
        self.check_restored_commit();
        // A restored QC that failed its check is absent: a fresh state.
        let qc = self.carried_commit()?;
        let el = self.driver.execution_layer_arc();
        let committed = el.block_by_hash(qc.block_hash).await.ok().flatten()?.header.number;
        self.learn_restored_commit((qc.block_hash, committed));
        let latest = el.latest_block_number().await.ok().flatten()?;
        (latest > committed).then_some(committed + 1)
    }

    /// The highest block this node serves by range: what it knows committed
    /// (sync standard Q-S5: v1 serves committed blocks only; B4).
    ///
    /// - The committed height ([`Self::committed_height`]): the last live
    ///   commit's, or that of blocks held below a verified commit QC.
    /// - Before the first live commit, the block of the commit restored at
    ///   start (the engine's persisted `last_committed_qc`, commit domain
    ///   only), by the number the execution layer gives it; while that does
    ///   not hold the block, the highest verified commit below it that its
    ///   chain holds ([`Self::held_below_placed`]).
    /// - Nothing committed at all (a fresh consensus state, also a node
    ///   started on a snapshot): genesis only.
    fn serve_ceiling(&self) -> ServeCeiling {
        if let Some(height) = self.committed_height {
            return ServeCeiling::Height(height);
        }
        // Nothing committed, or only a restored QC that failed its check
        // (absent): genesis only.
        let Some(qc) = self.carried_commit() else {
            return ServeCeiling::Height(0);
        };
        if let Some((hash, number)) = self.restored_committed
            && hash == qc.block_hash
        {
            return ServeCeiling::Height(number);
        }
        match self.block_numbers.get(&qc.block_hash) {
            Some(number) => ServeCeiling::Height(*number),
            None => {
                let below = self.held_below_placed.filter(|(hash, _)| !self.engine.beside_placed_chain(*hash));
                ServeCeiling::Block(qc.block_hash, below.map_or(0, |(_, height)| height))
            }
        }
    }

    /// Records the restored commit's number, and while no live commit has
    /// landed takes it as the committed height: advertised (the status
    /// height is the committed head, sync standard §4.1), served, and the
    /// certified base a pull starts on and is checked against (§3.3).
    fn learn_restored_commit(&mut self, restored: (B256, u64)) {
        if self.restored_committed == Some(restored) {
            return;
        }
        // A restored QC that failed its check is absent: its block is no
        // committed height, advertised or served.
        let current = self.engine.last_committed_qc().clone();
        if current.block_hash == restored.0 && self.committed_qc_verdict(&current).is_err() {
            return;
        }
        self.restored_committed = Some(restored);
        if self.committed_height.is_none() {
            self.transport.set_advertised_height(restored.1);
            self.committed_height = Some(restored.1);
        }
        let Some(qc) = self.carried_commit().filter(|qc| qc.block_hash == restored.0) else {
            return;
        };
        // Only a verified commit is recorded: a corrupt checkpoint QC must
        // not halt the node through sync safety.
        if let Err(err) = self.committed_qc_verdict(&qc) {
            warn!(target: "n42.h2.node", view = qc.view, block = %qc.block_hash, %err,
                "the restored commit's QC does not verify; not recorded with sync safety");
            return;
        }
        if let Err(halt) = self.sync_safety.note_committed(Some(restored.1), &qc) {
            // Only an anchor recorded before the restored commit's number
            // was known can contradict it; there is no pull to end yet.
            let mut events = Vec::new();
            self.halt_sync(halt, &mut events);
        }
    }

    /// Checks the commit restored from the checkpoint (the engine's
    /// `last_committed_qc` at load) once, in full: the commit domain against
    /// the epoch manager's set for its view, the BLS aggregate, the same
    /// check every other committed-head source gets. One that fails is
    /// logged, never a halt (a corrupt checkpoint must not stop the node),
    /// and treated as absent everywhere: not a committed-head source, not
    /// recorded with sync safety, not advertised or served as a committed
    /// height, not served as a commit QC, not embedded in a sealed header,
    /// and the engine no longer takes a QC equal to it as already verified
    /// or offers it as a held certificate. The node learns its committed
    /// height from verified sources, or waits.
    ///
    /// A launcher that already ran the engine's check
    /// (`ConsensusEngine::check_restored_commit`, which `h2_validator` logs
    /// with the checkpoint file's path) is not logged twice.
    pub(crate) fn check_restored_commit(&mut self) {
        if self.restored_commit_check.is_some() {
            return;
        }
        let qc = self.engine.last_committed_qc().clone();
        if qc.view == 0 {
            // Nothing restored: every later committed QC is a live one.
            self.restored_commit_check = Some(None);
            return;
        }
        let verdict = if self.engine.restored_commit_distrusted() {
            Err("the restored commit QC failed its load check".to_owned())
        } else {
            let verdict = self.engine.check_restored_commit();
            if let Err(err) = &verdict {
                error!(target: "n42.h2.node", view = qc.view, block = %qc.block_hash, %err,
                    "the checkpoint's last committed QC does not verify: corrupt local consensus state; this validator refuses to run. Operator: rebuild this member's consensus state under R5");
            }
            verdict
        };
        if let Err(err) = &verdict {
            self.fatal.get_or_insert_with(|| {
                (RESTORED_COMMIT_CORRUPT, format!("the restored commit QC of view {} does not verify: {err}", qc.view))
            });
        }
        let absent = verdict.is_err();
        self.restored_commit_check = Some(Some((qc, verdict)));
        if absent {
            // Headers sealed from here on carry no QC rather than this one.
            self.refresh_header_qc();
        }
    }

    /// Whether `qc`, the engine's last committed QC, may be relied on: the
    /// restored one by its check at load, a later one because the engine
    /// sets it only from a commit it verified.
    pub(crate) fn committed_qc_verdict(&mut self, qc: &QuorumCertificate) -> Result<(), String> {
        self.check_restored_commit();
        match &self.restored_commit_check {
            Some(Some((checked, verdict))) if checked == qc => verdict.clone(),
            _ if qc.view == 0 => Err("the genesis QC commits nothing".to_owned()),
            _ => Ok(()),
        }
    }

    /// Whether `certified` lies on `header`'s parent chain, walking the
    /// headers this node holds: its height when the walk reaches it. A
    /// certified block this node holds no header for, or a walk that leaves
    /// the held headers before reaching its height, is not a contradiction
    /// and passes, but proves nothing (`None`): the QC itself verified.
    fn certified_is_an_ancestor(&self, header: &Header, certified: B256) -> Result<Option<u64>, String> {
        /// Steps the walk takes at most; a committed QC names a block one
        /// to a few heights below the header.
        const MAX_WALK: usize = 256;
        let Some(target) = self.block_headers.get(&certified).map(|h| h.number) else {
            return Ok(None);
        };
        if target >= header.number {
            return Err(format!("header QC certifies block {certified} at height {target}, not below {}", header.number));
        }
        let mut cursor = header.parent_hash;
        for _ in 0..MAX_WALK {
            if cursor == certified {
                return Ok(Some(target));
            }
            let Some(parent) = self.block_headers.get(&cursor) else {
                return Ok(None);
            };
            if parent.number <= target {
                return Err(format!("header QC certifies block {certified}, not on this block's parent chain"));
            }
            cursor = parent.parent_hash;
        }
        Ok(None)
    }

    /// Ends a pull at a block the execution layer did not take. Without a
    /// verdict on the block the fault is this node's own: the next pull would
    /// stop at the same height, so the pause doubles until it is imported.
    fn finish_unexecuted(&mut self, events: &mut Vec<ServiceEvent>, number: u64, err: &str) {
        self.finish_catch_up(events, false);
        if n42_h2_execution::is_block_rejection(err) {
            return;
        }
        let doublings = match self.unexecuted {
            Some((height, doublings)) if height == number => (doublings + 1).min(CATCH_UP_RETRY_DOUBLINGS),
            _ => 0,
        };
        self.unexecuted = Some((number, doublings));
        self.catch_up_retry_after = Some(std::time::Instant::now() + CATCH_UP_RETRY * 2u32.pow(doublings));
    }

    fn finish_catch_up(&mut self, events: &mut Vec<ServiceEvent>, complete: bool) {
        if complete && self.ask_commit_qc_before_finishing() {
            return;
        }
        let Some(catch_up) = self.catch_up.take() else {
            return;
        };
        self.enter_after_pull();
        self.pulled_roots.forget();
        if catch_up.sched.is_some() {
            // Replies still in flight are dropped as not part of a pull;
            // queued ones go with the pull.
            self.pending_imports.clear();
        }
        let pulled = catch_up.next.saturating_sub(1);
        // What this pull executed: under the anchor rule the unanchored tail
        // is not, and it is dropped with the pull -- the live path or the
        // next pull brings it once a QC or a commit covers it.
        let height = match self.sync_anchor_mode {
            SyncAnchorMode::Enforce => {
                let (held, _) = catch_up.anchored.tail();
                if held > 0 {
                    info!(target: "n42.h2.node", held, executed = catch_up.executed, pulled, "pulled blocks no verified anchor covers are left unexecuted");
                }
                catch_up.executed
            }
            SyncAnchorMode::Observe => {
                let (held, _) = catch_up.shadow.tail();
                if held > 0 {
                    self.sync_anchor_would_refuse += held as u64;
                    warn!(target: "n42.h2.node", held, pulled, "sync anchor (observe): enforce would have left these pulled blocks unexecuted (no verified anchor covers them)");
                }
                pulled
            }
            SyncAnchorMode::Off => pulled,
        };
        // The status height stays the committed head (sync standard §4.1).
        // Blocks pulled under a verified commit QC raised it as they were
        // executed ([`Self::learn_held_commit`]); any other pulled block is
        // unproven until a commit names it, and is neither advertised nor
        // served.
        self.catch_up_retry_after = Some(std::time::Instant::now() + CATCH_UP_RETRY);
        self.failed_peer = (!complete).then_some(catch_up.peer);
        // What the peer actually served replaces what it advertised, so a
        // height it cannot back stops starting a pull every retry; blocks it
        // gossips later raise it again.
        if let Some(sched) = catch_up.sched.as_ref() {
            // Pipelined, each peer that served nothing from a height is
            // known up to below it; the others keep what they advertised.
            for (peer, known) in &mut self.peer_heights {
                if let Some(from) = sched.exhausted_from(peer) {
                    *known = (*known).min(from.saturating_sub(1).max(catch_up.started_at));
                }
            }
        } else if catch_up.busy == 0
            && let Some(known) = self.peer_heights.get_mut(&catch_up.peer)
        {
            // A peer that was busy to the end did not show where its chain ends.
            *known = (*known).min(pulled.max(catch_up.started_at));
        }
        info!(target: "n42.h2.node", from = catch_up.started_at, height, target = catch_up.target, complete, "catch-up finished");
        catch_up.times.log(if catch_up.sched.is_some() { "pipeline" } else { "serial" }, complete);
        self.last_catch_up_times = Some(catch_up.times);
        // Range mode (sync standard §3.4.7): a pull that reached its peers'
        // heads is followed at once by the next while the gap stays open.
        if complete && self.range_mode.is_some() && height > catch_up.started_at {
            self.catch_up_retry_after = Some(std::time::Instant::now() + CATCH_UP_RETRY_IN_RANGE);
        }
        if complete {
            self.announce_due = true;
            self.announce_after_restart = false;
        }
        events.push(ServiceEvent::Synced { height, complete });
    }

    /// Whether a block, by the header this node holds for it, runs more
    /// than [`FAR_AHEAD_BLOCKS`] past the execution layer's last known
    /// import. Unknown either way is not far.
    fn far_ahead(&self, block_hash: B256) -> bool {
        match (self.block_headers.get(&block_hash), self.imported_tip()) {
            // A block whose parent this node has imported can be executed
            // here whatever the height says, and holding it is how a node
            // that has stopped importing stays stopped: the tip is read from
            // the head, and the head only moves when a block is imported or a
            // commit lands (defect 12).
            (Some(header), _) if self.imported.contains(&header.parent_hash) => false,
            (Some(header), Some(tip)) => runs_far_ahead(header.number, tip),
            _ => false,
        }
    }

    /// The hold decision: whether a block is held back from the driver.
    /// [`Self::far_ahead`], unless `N42_CHECK_AHEAD_UNHELD` is on and the
    /// driver admits the block to its queue for a check ahead of the slot
    /// ([`ExecutionDriver::check_ahead_admits`]); a block the driver refuses
    /// (no body, no check-ahead, parent not in its pipeline, or the pipeline
    /// at its cap) is held as before.
    fn holds_far_ahead(&self, block_hash: B256) -> bool {
        self.far_ahead(block_hash) && !(self.check_ahead_unheld && self.driver.check_ahead_admits(&block_hash))
    }

    /// Once a block has been held past [`HELD_TOO_LONG`], reads the layer's
    /// height instead of waiting for a peer's height to prompt it: with one
    /// layer shared by many keys the layer is already at the tip, no peer is
    /// ever ahead of it, and the pull never starts.
    async fn refresh_layer_for_held(&mut self) {
        let now = std::time::Instant::now();
        let overdue = self.held_since.values().any(|since| now.duration_since(*since) >= HELD_TOO_LONG);
        if !overdue
            || self.last_forced_layer_read.is_some_and(|at| now.duration_since(at) < HELD_TOO_LONG)
        {
            return;
        }
        self.last_forced_layer_read = Some(now);
        match self.driver.execution_layer().latest_block_number().await {
            Ok(Some(latest)) => self.note_imported(latest),
            Ok(None) => {}
            Err(err) => {
                debug!(target: "n42.h2.node", %err, "could not read the execution layer's height for a held block");
            }
        }
    }

    /// Names a key that has not voted for [`SILENT_KEY_VIEWS`] views, once per
    /// episode. Looks at the view before the previous one, whose votes have
    /// had a full view to arrive.
    fn check_silent_keys(&mut self, view: u64) {
        let Some(observed) = view.checked_sub(2).filter(|v| *v > 0) else { return };
        if self.silent_checked_view == Some(observed) {
            return;
        }
        self.silent_checked_view = Some(observed);
        let validators = self.engine.validator_count();
        let me = self.engine.my_index();
        if self.engine.vote_aggregate() {
            // Batched verification parks late votes unverified; settle them
            // for the keys that look silent so a slow vote is not read as none.
            let stale: Vec<u32> = (0..validators)
                .filter(|v| *v != me)
                .filter(|v| self.engine.voter_last_seen(*v).is_none_or(|seen| seen < observed))
                .collect();
            if !stale.is_empty() {
                self.engine.settle_voters_seen(observed, Some(&stale));
            }
        }
        let engine = &self.engine;
        // A gov5 member sends its votes to the leader only, so this node sees
        // them as signers of the certificates it verifies, not as votes: a key
        // in a verified QC or TC has voted.
        let silent = self.silent_keys.observe(observed, validators, me, |voter| {
            last_participation(engine.voter_last_seen(voter), engine.certificate_signer_last_seen(voter))
        });
        for (key, silent_views) in silent {
            warn!(
                target: "n42.h2.node",
                key,
                silent_views,
                view,
                "a validator key has not voted for many views; the leader is waiting on it every view"
            );
        }
    }

    /// Says that a block is being held, without saying it for every block on
    /// every drain: once when the block is first held, at most one line every
    /// [`HELD_LOG_EVERY`], and one WARN per block once it has been held for
    /// [`HELD_TOO_LONG`] -- which no healthy node ever reaches, and which is
    /// the line that would have named defect 12 in one leg instead of five.
    fn say_held(&mut self, block_hash: B256) {
        let now = std::time::Instant::now();
        let since = *self.held_since.entry(block_hash).or_insert(now);
        let number = self.block_headers.get(&block_hash).map(|header| header.number);
        let held_ms = now.duration_since(since).as_millis() as u64;
        // Once per block, and at most one every `HELD_TOO_LONG`: a node
        // genuinely catching up holds thousands of blocks, and the line is
        // there to name a node that has stopped, not to narrate a pull.
        let warn_due = self.last_held_warn.is_none_or(|at| now.duration_since(at) >= HELD_TOO_LONG);
        if held_ms >= HELD_TOO_LONG.as_millis() as u64 && warn_due && self.held_warned.insert(block_hash) {
            self.last_held_warn = Some(now);
            warn!(
                target: "n42.h2.node",
                ?block_hash,
                ?number,
                tip = ?self.imported_tip(),
                layer_height = ?self.imported_height,
                head = ?self.driver.head(),
                held_ms,
                held = self.held_bodies.len(),
                reason = "the execution layer's tip has not moved; this node is importing nothing",
                "a block body has been held far too long"
            );
            return;
        }
        if self.last_held_log.is_none_or(|at| now.duration_since(at) >= HELD_LOG_EVERY) {
            self.last_held_log = Some(now);
            info!(
                target: "n42.h2.node",
                ?block_hash,
                ?number,
                tip = ?self.imported_tip(),
                held_ms,
                held = self.held_bodies.len(),
                "block runs ahead of the execution layer; held until the pull reaches it"
            );
        }
    }

    /// The execution layer's height, as fresh as this node can know it.
    ///
    /// `imported_height` is set when the `BlockImported` event is drained,
    /// which is one hop behind the driver's own head — and at a threshold of one
    /// there is no slack for that hop: the next block arrives looking two past a
    /// tip that has already moved, and is held. The driver's head advances
    /// synchronously with the import, so its height is the truthful answer when
    /// the header is known; `imported_height` remains the fallback for a head
    /// this node never saw a header for.
    ///
    /// Under deferred execution a block is checked, voted for and then
    /// imported beside the loop, and the next block arrives while it is
    /// still executing: the blocks in flight count as the tip too, or every
    /// second block would be held until the first one lands (loop133 A1:
    /// ~250 ms of every cycle).
    fn imported_tip(&self) -> Option<u64> {
        let head = self
            .block_headers
            .get(&self.driver.head())
            .map(|header| header.number);
        let in_flight = self
            .driver
            .importing()
            .filter_map(|hash| self.block_headers.get(hash))
            .map(|header| header.number)
            .max();
        tip_of(head, in_flight, self.imported_height)
    }

    /// The tip without the blocks in flight: their imports may all end
    /// without a verdict, so nothing is asked for on their account.
    fn settled_tip(&self) -> Option<u64> {
        let head = self.block_headers.get(&self.driver.head()).map(|header| header.number);
        tip_of(head, None, self.imported_height)
    }


    /// Starts importing a body the moment it arrives, proposal or no proposal.
    ///
    /// The engine asks for a block to be executed when the *proposal* for it
    /// arrives, and a leader publishes the body before the proposal, so on
    /// every follower the body sat in the cache while the proposal crossed the
    /// mesh -- measured on the seven-node fleet as ~240 ms between a body
    /// Asks peers for the bodies whose grace has run out without them
    /// arriving on their own (see `body_wait`).
    fn request_overdue_bodies(&mut self, events: &mut Vec<ServiceEvent>) {
        if self.body_wait.is_empty() {
            return;
        }
        let grace = self.body_grace;
        let overdue: Vec<B256> = self
            .body_wait
            .iter()
            .filter(|(_, since)| since.elapsed() >= grace)
            .map(|(hash, _)| *hash)
            .collect();
        for block_hash in overdue {
            self.body_wait.remove(&block_hash);
            if self.body_store.contains_key(&block_hash) || self.imported.contains(&block_hash) {
                continue;
            }
            // The list of open blocks brings it when the tip comes near.
            if self.gates_unnamed()
                && let Some(number) = self.too_far_to_ask(&block_hash)
            {
                self.want_block(block_hash, Some(number));
                continue;
            }
            if self.body_request_due(block_hash) {
                info!(target: "n42.h2.node", ?block_hash, grace_ms = grace.as_millis() as u64, "body did not arrive within the grace; asking peers");
                self.await_body(block_hash);
                for peer in self.transport.connected_peer_ids() {
                    self.request_body(peer, block_hash);
                }
                events.push(ServiceEvent::PayloadMissing { block_hash });
            }
        }
    }

    /// arriving and its vote leaving that the execution layer's own import did
    /// not account for. A body is self-validating; importing it early risks
    /// nothing but the work, and the vote still waits for the proposal.
    fn import_eagerly(&mut self, block_hash: B256) {
        if let Some(at) = self.body_arrived.get(&block_hash) {
            debug!(target: "n42.h2.node", ?block_hash, waited_ms = at.elapsed().as_millis() as u64, "eager import queued");
        }
        self.awaiting_bodies.remove(&block_hash);
        self.awaiting_since.remove(&block_hash);
        self.body_wait.remove(&block_hash);
        if !self.imported.contains(&block_hash) && !self.ready_bodies.contains(&block_hash) {
            self.ready_bodies.push(block_hash);
        }
    }

    /// A body nobody asked for -- gossiped, or pushed by a peer -- is imported
    /// at once only when it is the first such body at its height, or one
    /// consensus already waits for. A sibling after it is kept (the body
    /// store and the driver hold it) and imported when a proposal names it,
    /// as any named body is. A peer is free to make, and an honest fleet
    /// sends one body per height (two after a timeout), so a stream of
    /// self-consistent blocks nobody proposed takes at most one import slot
    /// per height instead of one per block (audit 2026-10 B-3).
    ///
    /// And only in the window just above the execution layer's tip: below it
    /// the height is settled, far above it the body would only be held, and a
    /// stream of self-consistent blocks at fresh low heights took one import
    /// each, every one of them "first" (audit 2026-10 round 2, R2-I1). A
    /// height below every remembered one is not first either: inserted, it
    /// was read as first and then evicted.
    fn import_unsolicited(&mut self, block_hash: B256, number: u64) {
        /// Heights remembered; far more than the window a body is useful in.
        const REMEMBERED_HEIGHTS: usize = 256;
        // On Profile 1 `takes_body` has judged it, by its view.
        if self.header_rules.is_profile1() {
            self.import_eagerly(block_hash);
            return;
        }
        if !self.awaiting_bodies.contains(&block_hash) {
            let in_window = self.imported_tip().is_none_or(|tip| {
                number > tip && number <= tip.saturating_add(far_ahead_limit()).saturating_add(1)
            });
            let below_remembered = self.unsolicited_heights.len() >= REMEMBERED_HEIGHTS
                && self.unsolicited_heights.first_key_value().is_some_and(|(lowest, _)| number < *lowest);
            if !in_window || below_remembered {
                debug!(target: "n42.h2.node", ?block_hash, number, tip = ?self.imported_tip(), "an unsolicited body outside the tip's window waits for a proposal to name it");
                return;
            }
        }
        let first = *self.unsolicited_heights.entry(number).or_insert(block_hash);
        while self.unsolicited_heights.len() > REMEMBERED_HEIGHTS {
            self.unsolicited_heights.pop_first();
        }
        if first != block_hash && !self.awaiting_bodies.contains(&block_hash) {
            // The view's leader sealed it: the block an anonymous peer's
            // made-up one took the height from (audit 2026-10 round 2,
            // R2-R2). A seal costs one verification, and only a sibling
            // that would otherwise wait pays it.
            if self.sealed_by_its_leader(&block_hash) {
                debug!(target: "n42.h2.node", ?block_hash, number, first = ?first, "an unsolicited sibling sealed by its view's leader is imported at once");
                self.unsolicited_heights.insert(number, block_hash);
                self.import_eagerly(block_hash);
                return;
            }
            debug!(target: "n42.h2.node", ?block_hash, number, first = ?first, "an unsolicited sibling waits for a proposal to name it");
            return;
        }
        self.import_eagerly(block_hash);
    }

    /// Whether the header held for `block_hash` carries a seal by the leader
    /// of the view it names, under the set known for that exact view.
    fn sealed_by_its_leader(&self, block_hash: &B256) -> bool {
        let Some(header) = self.block_headers.get(block_hash) else {
            return false;
        };
        let Ok(view) = n42_h2_consensus::header_view(header) else {
            return false;
        };
        self.engine
            .leader_public_key_for_view(view)
            .is_some_and(|leader| n42_h2_consensus::verify_seal(header, &leader).is_ok())
    }

    /// At an orderly stop: the lock goes to the disk, where the next signature
    /// would have taken it. A halted node writes what of its halt is not there
    /// yet and nothing else: its directory stays as the halt found it.
    pub fn write_lock_at_stop(&mut self) -> Result<(), String> {
        if self.check_committed_head_conflict() {
            self.persist_halt();
            self.persist_execution_halt();
            return if self.halt_unpersisted.is_some() { Err("the safety halt's evidence is not on the disk".to_owned()) } else { Ok(()) };
        }
        let written = self.engine.write_lock().map_err(|error| error.to_string());
        if !self.persist_execution_halt() {
            return Err("the execution halt is not on the disk".to_owned());
        }
        written
    }

    /// Writes the checkpoint, when the node keeps one. It ends no abstention:
    /// that is for [`Self::secure_collected_floor`] alone.
    fn write_checkpoint(&mut self) -> Result<(), String> {
        let Some(write) = self.checkpoint.as_ref() else { return Ok(()) };
        write(&self.engine)?;
        let committed = self.engine.last_committed_qc();
        self.checkpointed = Some((committed.view, committed.block_hash));
        self.note_commit_for_floor();
        Ok(())
    }

    /// AM35: makes `block_hash` and every ancestor durable here, then tells
    /// the engine ([`ConsensusEvent::BlockDurable`]), which releases the
    /// commit vote it holds. An ancestor at or below the execution layer's
    /// persisted height is durable there; any other one not journalled yet
    /// is journalled with the block, ancestors first. A body or header not
    /// here yet leaves the block pending, tried again on the next drain.
    ///
    /// Rule 5e (iii), profile 1: a header view on the disk counts for this
    /// member's floor, so it is bounded before it gets there. The block's is at
    /// most the view it is certified in, and each parent's is below its
    /// child's. A header that names no view gives no bound of its own; the one
    /// in force stays.
    async fn make_durable(&mut self, block_hash: B256) {
        let certified = self.engine.certified_view(&block_hash);
        self.make_durable_under(block_hash, certified).await;
    }

    /// [`Self::make_durable`] for a block certified in the view `certified`.
    async fn make_durable_under(&mut self, block_hash: B256, certified: u64) {
        /// The most blocks one request journals (the block and the
        /// ancestors above the persisted height that are not journalled).
        const MAX_WALK: usize = 64;
        if self.block_journal.is_none() {
            if !self.durability_warned {
                self.durability_warned = true;
                warn!(target: "n42.h2.node", "no block journal (no datadir): commit votes are not held for a durable write; this node keeps nothing across a restart");
            }
            self.report_durable(block_hash);
            return;
        }
        let started = std::time::Instant::now();
        let persisted = match self.driver.persisted_height() {
            n42_h2_execution::PersistedHeight::Known(number) => Some(number),
            _ => None,
        };
        let el = self.driver.execution_layer_arc();
        let mut chain: Vec<(u64, B256, B256)> = Vec::new();
        let mut below = certified.saturating_add(1);
        let mut current = block_hash;
        let mut complete = false;
        while chain.len() < MAX_WALK {
            let journal = self.block_journal.as_ref().expect("checked above");
            if journal.contains(&current) {
                complete = true;
                break;
            }
            if current == self.identity.genesis_hash && current != block_hash {
                complete = true;
                break;
            }
            // The header here, else the execution layer's (after a restart
            // the layer holds blocks this node has no header for).
            let header = match self.block_headers.get(&current) {
                Some(header) => Some((header.number, header.parent_hash, n42_h2_consensus::header_view(header))),
                None => match el.block_by_hash(current).await {
                    Ok(Some(block)) => {
                        Some((block.header.number, block.header.parent_hash, n42_h2_consensus::header_view(&block.header)))
                    }
                    _ => None,
                },
            };
            let Some((number, parent, view)) = header else { break };
            // Persisted by hash, not by height: the layer's canonical block
            // at this number is this one, and the number is persisted.
            if let Some(persisted) = persisted
                && number <= persisted
                // The layer's canonical block at this number is this one.
                && matches!(el.block_by_number(number).await, Ok(Some(block)) if block.header.hash_slow() == current)
            {
                complete = true;
                break;
            }
            if self.header_rules.is_profile1()
                && let Some(view) = view.ok().filter(|view| *view > 0)
            {
                if view >= below {
                    error!(target: "n42.h2.node", ?block_hash, refused = ?current, number, view, below,
                        "not journalled: a header's view is not below its child's, or is above the certified one; no commit vote for the block");
                    self.durability_pending.retain(|(pending, _)| *pending != block_hash);
                    return;
                }
                below = view;
            }
            chain.push((number, current, parent));
            current = parent;
        }
        if !complete {
            self.durability_wait(block_hash, "an ancestor is neither journalled, persisted nor known here");
            return;
        }
        let mut bytes = 0usize;
        let written = chain.len();
        for (number, hash, parent) in chain.into_iter().rev() {
            // The body store (or, taken elided, the own block's body), else
            // the execution layer: a body that reached this node only in
            // compact form is not in the store.
            let body = match self.queued_body(hash).await {
                Some(body) => Some(body),
                None => block_from_execution_layer(self.driver.execution_layer(), hash).await,
            };
            let Some(body) = body else {
                self.durability_wait(block_hash, "a body to journal is not here");
                return;
            };
            bytes += body.len();
            let journal = self.block_journal.as_mut().expect("checked above");
            if let Err(err) = journal.append(number, hash, parent, &body) {
                error!(target: "n42.h2.node", %err, ?hash, "could not journal a block; its commit vote stays held");
                self.durability_wait(block_hash, "the journal write failed");
                return;
            }
        }
        let elapsed = started.elapsed();
        metrics::histogram!("n42_h2_block_journal_seconds").record(elapsed.as_secs_f64());
        info!(
            target: "n42.h2.node",
            ?block_hash,
            journalled = written,
            bytes,
            journal_us = elapsed.as_micros() as u64,
            "durable commit vote: block journalled"
        );
        self.report_durable(block_hash);
    }

    fn durability_wait(&mut self, block_hash: B256, reason: &str) {
        if !self.durability_pending.iter().any(|(pending, _)| *pending == block_hash) {
            info!(target: "n42.h2.node", ?block_hash, reason, "durable commit vote: not durable yet; tried again on every drain and on a timer");
            // Bounded: only the current view's block matters to the engine.
            if self.durability_pending.len() >= 16 {
                self.durability_pending.remove(0);
            }
            self.durability_pending.push((block_hash, self.known_height(&block_hash)));
            // A new block starts with the short pause.
            self.durability_retry = None;
        }
    }

    /// When the loop has to wake to try the blocks waiting for their journal
    /// write again: what they wait for may arrive without an event here (the
    /// execution layer has the body a moment later), and the commit vote would
    /// then wait for the view timer. The pause doubles from
    /// [`DURABILITY_RETRY_MIN`] to [`DURABILITY_RETRY_MAX`]; the drains before
    /// this call have just tried them.
    fn durability_wake(&mut self, now: std::time::Instant) -> Option<std::time::Instant> {
        self.drop_idle_durability();
        if self.durability_pending.is_empty() {
            self.durability_retry = None;
            return None;
        }
        let (at, pause) = match self.durability_retry {
            None => (now + DURABILITY_RETRY_MIN, DURABILITY_RETRY_MIN),
            Some((at, pause)) if at <= now => {
                let pause = (pause * 2).min(DURABILITY_RETRY_MAX);
                (now + pause, pause)
            }
            Some(armed) => armed,
        };
        self.durability_retry = Some((at, pause));
        Some(at)
    }

    /// Drops the blocks no vote waits for any more: those at or below the
    /// committed height, and all of them once this node has stopped voting.
    /// A committed block can be certified again in a later view, for members
    /// that missed its Decide; it stays while a commit vote is held for it.
    fn drop_idle_durability(&mut self) {
        if self.durability_pending.is_empty() {
            return;
        }
        if self.safety_halt.is_some() || self.engine.voting_halted().is_some() {
            self.durability_pending.clear();
            return;
        }
        let mut pending = std::mem::take(&mut self.durability_pending);
        pending.retain_mut(|(block, height)| {
            *height = height.or_else(|| self.known_height(block));
            self.engine.holds_vote_for_durable(block)
                || height.is_none_or(|height| self.committed_height.is_none_or(|committed| height > committed))
        });
        self.durability_pending = pending;
    }

    /// The height of a block whose header, or its link in the committed-head
    /// rule, is held here.
    fn known_height(&self, block_hash: &B256) -> Option<u64> {
        self.block_numbers.get(block_hash).copied().or_else(|| self.engine.header_link(block_hash).map(|(height, _)| height))
    }

    fn report_durable(&mut self, block_hash: B256) {
        self.durability_pending.retain(|(pending, _)| *pending != block_hash);
        if let Err(err) = self.tell_engine(ConsensusEvent::BlockDurable(block_hash)) {
            report_engine_error(&err, "durable block", &mut self.fatal);
        }
    }

    /// Drops, by hash, the journalled blocks a restart no longer needs once
    /// `committed` is committed: those on its chain (walked by parent hash)
    /// at or below the execution layer's persisted height -- the layer holds
    /// them, its canonical chain being the committed one -- and the siblings
    /// at or below the committed height, which no certificate can commit.
    fn prune_block_journal(&mut self, committed: B256) {
        let n42_h2_execution::PersistedHeight::Known(persisted) = self.driver.persisted_height() else { return };
        let Some(journal) = self.block_journal.as_ref() else { return };
        let Some(lowest) = journal.lowest() else { return };
        let Some(committed_number) = self.block_headers.get(&committed).map(|h| h.number) else { return };
        let mut chain = std::collections::HashSet::new();
        let mut current = committed;
        while let Some(header) = self.block_headers.get(&current) {
            if header.number < lowest {
                break;
            }
            chain.insert(current);
            current = header.parent_hash;
        }
        let journal = self.block_journal.as_mut().expect("checked above");
        let removed = journal.prune_where(|number, hash| {
            (number <= persisted && chain.contains(hash)) || (number <= committed_number && !chain.contains(hash))
        });
        if removed > 0 {
            debug!(target: "n42.h2.node", persisted, committed_number, removed, left = journal.len(), "block journal pruned");
        }
    }

    /// AM35 at start: every journalled block above the execution layer's
    /// head that it does not hold is imported into it again (lowest first,
    /// as a pulled block:
    /// head only, neither safe nor finalized) and kept to serve, before
    /// the node serves, votes or builds. Returns how many were imported.
    /// A block that does not import stops the replay: those above it
    /// descend from it. Last, the lock is raised to the journalled entry
    /// certificate's QC when its block proves held here
    /// (`Self::lock_from_held_entry`). A start that is refused
    /// ([`Self::refusal_to_run`]) replays nothing.
    pub async fn restore_block_journal(&mut self) -> Result<usize, ServiceError> {
        self.check_restored_commit();
        self.refusal_to_run()?;
        let Some(journal) = self.block_journal.as_ref() else { return Ok(0) };
        let mut entries = journal
            .entries()
            .map_err(|err| ServiceError::Fatal { reason: "block_journal", detail: err.to_string() })?;
        // Keyed by hash: a block the layer holds is not imported again. One
        // it lacks at or below its head is executed back in without a
        // forkchoice, which would move the head back; one above it is
        // imported as a pulled block and made the head.
        let el_head = self.driver.execution_layer().latest_block_number().await.ok().flatten();
        // The committed chain inside the journal: the restored commit's block
        // and its journalled ancestors. Only these may become the head. A
        // journalled block above the commit (a lock the set may never
        // commit) is executed back in as a side block: made the head, it
        // left the committed sibling at its height looking like a fork the
        // node never imported, and the node stalled until a range pull
        // reorganised it (AM37, run am35-am37rs4 kill 2).
        // A restored commit QC that failed its check is absent: no journalled
        // block is taken as committed by it.
        self.restore_placed_commit().await;
        let committed_block = self.carried_commit().map_or(B256::ZERO, |qc| qc.block_hash);
        // A first start from a bundle has committed nothing itself: the
        // bundle's `CommitQC`, verified, names the block after its pivot.
        let committed_block = match &self.start_anchor {
            Some((qc, _)) if self.engine.last_committed_qc().view == 0 => qc.block_hash,
            _ => committed_block,
        };
        let committed_chain = journal_committed_chain(&entries, committed_block);
        // Of one height the committed chain's block comes first, whatever order the directory
        // gave them in: a block beside it can halt this node, whose head is then its own block.
        entries.sort_by_key(|entry| (entry.number, !committed_chain.contains(&entry.hash)));
        let mut imported = 0;
        let mut restored = Vec::new();
        for entry in entries {
            let block = match self.decode_body(&entry.body) {
                Ok(block) if block.block_hash == entry.hash => block,
                Ok(block) => {
                    warn!(target: "n42.h2.node", file_hash = ?entry.hash, body_hash = ?block.block_hash, "a journalled body does not hash to its file name; skipped");
                    continue;
                }
                Err(err) => {
                    warn!(target: "n42.h2.node", hash = ?entry.hash, %err, "a journalled body does not decode; skipped");
                    continue;
                }
            };
            if self.header_rules.is_profile1() && block.header.number == 0 {
                warn!(target: "n42.h2.node", hash = ?entry.hash, "a journalled body of number 0 is no block of this chain; skipped");
                continue;
            }
            let held = matches!(self.driver.execution_layer().block_by_hash(entry.hash).await, Ok(Some(_)));
            let committed = committed_chain.contains(&entry.hash);
            if !held && (!committed || el_head.is_some_and(|head| entry.number <= head)) {
                // Not on the canonical chain at its height, or not committed:
                // executed back into the layer (served and voted on by hash),
                // not made the head.
                let el = self.driver.execution_layer_arc();
                if let Err(err) = ExecutionDriver::pulled_new_payload(&*el, block.execution_data()).await {
                    warn!(target: "n42.h2.node", number = entry.number, hash = ?entry.hash, %err, "could not re-import a journalled side block; skipped");
                    if n42_h2_execution::is_block_rejection(&err.0) {
                        self.note_refused_body(&block, &err.0, committed);
                    }
                    continue;
                }
                imported += 1;
                info!(target: "n42.h2.node", number = entry.number, hash = ?entry.hash, committed, "journalled side block re-imported (not made the head)");
            } else if !held {
                if let Err(err) = self.import_pulled_timed(block.execution_data()).await {
                    warn!(target: "n42.h2.node", number = entry.number, hash = ?entry.hash, %err, "could not re-import a journalled block; the replay stops here");
                    if n42_h2_execution::is_block_rejection(&err.0) {
                        self.note_refused_body(&block, &err.0, committed);
                    }
                    break;
                }
                imported += 1;
                info!(target: "n42.h2.node", number = entry.number, hash = ?entry.hash, "journalled block re-imported");
            }
            self.remember_imported(entry.hash);
            // The tip moves only along the committed chain: an uncommitted
            // block's height must not push its committed sibling out of the
            // window an unsolicited body is imported in.
            if committed {
                self.note_imported(entry.number);
            }
            // What this node wrote down itself is named.
            self.unnamed.name_by_lineage(entry.hash);
            self.remember_block(entry.hash, &block.header);
            self.remember_body(entry.hash, entry.body.clone());
            self.engine.remember_parent(entry.hash, entry.parent);
            // The engine's gates see it as imported and durable (it is in
            // the layer and in the journal): a vote waiting on it after the
            // restart is not held forever.
            restored.push((entry.hash, block.header.parent_hash));
        }
        // On profile 1 a restored block releases Round 1 only with a passed
        // includability verdict from the execution layer (it answers for a
        // block it executed, the re-imports above included); none is
        // `BlockNotIncludable`, fail-closed (`vote_gate_executed`).
        let mut verified = std::collections::HashMap::new();
        for (hash, parent) in &restored {
            let event = self.driver.imported_event(*hash).await;
            if matches!(event, ConsensusEvent::BlockImported(_)) {
                verified.insert(*hash, *parent);
            }
            self.tell_engine(event)?;
            self.tell_engine(ConsensusEvent::BlockDurable(*hash))?;
        }
        // Before the lock's block is reported below: this may raise the lock.
        self.lock_from_held_entry(&verified).await;
        // The restored lock's and commit's blocks, matched against the layer
        // by hash: one the layer holds is imported for the engine's gates
        // (its durability is settled on demand by `make_durable`).
        for hash in [self.engine.locked_qc().block_hash, committed_block] {
            if hash != B256::ZERO
                && !restored.iter().any(|(held, _)| *held == hash)
                && matches!(self.driver.execution_layer().block_by_hash(hash).await, Ok(Some(_)))
            {
                self.remember_imported(hash);
                let event = self.driver.imported_event(hash).await;
                self.tell_engine(event)?;
            }
        }
        self.want_restored_lock_block().await;
        Ok(imported)
    }

    /// When the loop has to wake to start an import again if nothing else
    /// wakes it: the driver's next retry, or the end of the standing
    /// proposal's pause; also the next look at what ends an abstention or a
    /// hold-back, which on a chain that stands still nothing else brings. A
    /// time already past wakes it at once. That does not
    /// spin: every step begins with a drain, which takes each due retry off
    /// the driver's list (a halted driver arms none) and, on the conditions
    /// this asks for too, starts a new pause of the re-drive, before anything
    /// else in the drain can return early. A re-drive that is not possible now
    /// (a pull runs, the block is importing, held or not here) arms nothing.
    fn retry_wake(&self) -> Option<std::time::Instant> {
        let redrive = self
            .standing_redrive
            .as_ref()
            .filter(|last| self.standing_block_to_import() == Some(last.block) && self.body_is_here(&last.block))
            .map(|last| last.at + last.pause);
        redrive
            .into_iter()
            .chain(self.driver.next_import_retry())
            .chain(self.next_unnamed_wake())
            .chain(self.floor_wake())
            .chain(self.withheld_wake())
            .chain(self.handed_wake())
            .min()
    }

    /// The standing proposal's block, unless it is imported or on its way, or
    /// a pull runs.
    fn standing_block_to_import(&self) -> Option<B256> {
        if self.catch_up.is_some() {
            return None;
        }
        self.engine.standing_proposal_block().filter(|block_hash| !self.imported_or_importing(block_hash))
    }

    fn body_is_here(&self, block_hash: &B256) -> bool {
        self.body_store.contains_key(block_hash) || self.driver.has_body(block_hash) || self.driver.has_payload(block_hash)
    }

    /// The execution layer has `block_hash` now: a standing proposal on it
    /// need not wait out its pause.
    fn end_redrive_pause(&mut self, block_hash: B256) {
        self.standing_redrive.take_if(|last| last.parent == Some(block_hash));
    }

    fn remember_imported(&mut self, block_hash: B256) {
        self.committed_head_held = None;
        self.end_redrive_pause(block_hash);
        self.note_own_valid(block_hash);
        if self.imported.insert(block_hash) {
            self.imported_order.push_back(block_hash);
            while self.imported_order.len() > MAX_IMPORTED {
                if let Some(oldest) = self.imported_order.pop_front() {
                    self.imported.remove(&oldest);
                }
            }
        }
    }

    fn note_imported(&mut self, number: u64) {
        if self.unexecuted.take_if(|(height, _)| *height <= number).is_some() {
            self.catch_up_retry_after = None;
        }
        self.imported_height = Some(self.imported_height.map_or(number, |tip| tip.max(number)));
    }

    /// gov5's `SyncInfo` on a Timeout: the highest TC this node holds rides
    /// with it, so a member behind the TC jumps on one message (AM42 item 1).
    /// A TC verifies on its own, whoever relays it.
    fn attach_high_tc(&self, envelope: &mut H2V4Envelope) {
        let H2Message::Timeout(timeout) = &mut envelope.message else { return };
        if timeout.high_tc.is_some() {
            return;
        }
        if let Some(tc) = self.engine.high_tc() {
            timeout.high_tc = wire_bridge::tc_to_wire(tc).ok();
        }
    }

    /// AM42 item 3: the current view's proposal this node took and has not
    /// voted for, because its block could not be checked yet -- typically it
    /// arrived while catch-up was still pulling the block's parent, was held
    /// as far ahead of the execution layer, and its body was evicted from the
    /// bounded store by the pull's own traffic before the pull reached it.
    /// Nothing asked for it again, so the vote waited for the view timer
    /// (rsM1: 47 s). Once no pull runs, the block is imported if its body is
    /// here and asked of the peers by hash if not, the first time once
    /// `body_grace` has passed without it; the import releases the
    /// vote through the ordinary checks (execution validation, AM35, the
    /// AM38 header-view range, the lock).
    fn redrive_standing_proposal(&mut self, events: &mut Vec<ServiceEvent>) {
        let Some(block_hash) = self.standing_block_to_import() else { return };
        if self.body_is_here(&block_hash) {
            // Paused per block, and so is the line below: an import that ends
            // without a verdict wakes this loop, which comes straight back.
            let parent = self.block_headers.get(&block_hash).map(|header| header.parent_hash);
            if !StandingRedrive::due(&mut self.standing_redrive, block_hash, parent, std::time::Instant::now()) {
                return;
            }
            info!(target: "n42.h2.node", ?block_hash, view = self.engine.current_view(),
                  "standing proposal: its block is here and not imported; importing it (AM42 item 3)");
            self.ready_bodies.push(block_hash);
            return;
        }
        // Nobody to ask: no wait is begun either, for its end would record an
        // ask that reached no one and hold the next one back.
        let peers = self.transport.connected_peer_ids();
        if peers.is_empty() {
            return;
        }
        // Never asked for: as a rule the body is a moment behind its proposal
        // (the leader's push), not lost, so the first ask waits out the grace
        // any missing body gets (`body_wait`, which also wakes the loop).
        if !self.body_requested_at.contains_key(&block_hash) {
            let since = *self.body_wait.entry(block_hash).or_insert_with(std::time::Instant::now);
            if since.elapsed() < self.body_grace {
                return;
            }
        }
        if !self.body_request_due(block_hash) {
            return;
        }
        self.body_wait.remove(&block_hash);
        self.await_body(block_hash);
        for peer in peers {
            self.request_body(peer, block_hash);
        }
        info!(target: "n42.h2.node", ?block_hash, view = self.engine.current_view(),
              "standing proposal: its body is not here yet; asking peers by hash (AM42 item 3)");
        events.push(ServiceEvent::PayloadMissing { block_hash });
    }

    /// Asks every connected peer for a body by hash, once per
    /// [`BODY_REQUEST_INTERVAL`]. Returns whether they were asked now.
    fn ask_all_peers_by_hash(&mut self, block_hash: B256, now: std::time::Instant) -> bool {
        let peers = self.transport.connected_peer_ids();
        if peers.is_empty() || self.is_void_block(&block_hash) || !self.body_request_due_at(block_hash, now) {
            return false;
        }
        self.await_body(block_hash);
        for peer in peers {
            self.request_body(peer, block_hash);
        }
        true
    }

    /// Asks one connected peer for a body by hash, at most once per
    /// [`BODY_REQUEST_INTERVAL`]: the one after `last`, which then names it.
    /// Returns whether one was asked now.
    fn ask_next_peer_by_hash(&mut self, block_hash: B256, last: &mut Option<PeerId>, now: std::time::Instant) -> bool {
        let mut peers = self.transport.connected_peer_ids();
        peers.sort_unstable();
        let next = peers.iter().find(|peer| last.is_some_and(|last| **peer > last)).or_else(|| peers.first()).copied();
        let Some(peer) = next.filter(|_| self.body_request_due_at(block_hash, now)) else {
            return false;
        };
        *last = Some(peer);
        self.await_body(block_hash);
        self.request_body(peer, block_hash);
        true
    }

    /// Whether a block is imported or on its way to it.
    fn imported_or_importing(&self, block_hash: &B256) -> bool {
        self.imported.contains(block_hash)
            || self.engine.has_imported_block(block_hash)
            || self.driver.importing().any(|hash| hash == block_hash)
            || self.held_bodies.contains(block_hash)
            || self.ready_bodies.contains(block_hash)
    }

    /// AM42 item 1: once meshed and out of catch-up, a node that left a pull
    /// or started with a stored view announces its view at once.
    fn announce_view_if_due(&mut self) {
        if !self.announce_due || self.catch_up.is_some() || !self.meshed {
            return;
        }
        self.announce_due = false;
        // R3(a) of view_cert is bound to the view announced in.
        self.view_certs.on_announce(self.engine.current_view());
        let announced = if std::mem::take(&mut self.announce_after_restart) {
            self.engine.announce_view_after_restart()
        } else {
            self.engine.announce_view()
        };
        match announced {
            // The Timeout's output opens R3(a) (`on_own_timeout`); it also
            // goes over the AM42 transport (`consensus_msg_targets`).
            Ok(true) => self.announce_timeout_view = Some(self.engine.current_view()),
            // No Timeout (mxv2: a CP1 start below its floor, "already voted
            // in this view"): the peers already connected came up before
            // R3(a) could open, so they are asked now, once each.
            Ok(false) => self.view_cert_start_ask(),
            Err(err) => report_engine_error(&err, "view announcement", &mut self.fatal),
        }
        self.halt_on_found_conflict();
    }

    /// Starts the `view_cert` schedule of the current view over, bounded by
    /// the view's timer.
    fn ask_for_the_way_on(&mut self) {
        let now = std::time::Instant::now();
        let deadline = now + self.engine.pacemaker().remaining();
        let peers = self.transport.connected_peer_ids();
        let n = self.view_cert_set_size();
        let ask = self.view_certs.on_own_timeout(self.engine.current_view(), now, deadline, &peers, n);
        self.ask_view_certs(ask);
    }

    /// R3(a) of `view_cert` in a start view AM42 sent no Timeout in: every
    /// connected peer once (members, at most `n` unmapped), only while still
    /// in the start view and only if R3(a) never opened.
    fn view_cert_start_ask(&mut self) {
        let view = self.engine.current_view();
        let peers = self.transport.connected_peer_ids();
        let n = self.view_cert_set_size();
        let ask = self.view_certs.on_start_without_timeout(view, std::time::Instant::now(), &peers, n);
        if !ask.is_empty() {
            info!(target: "n42.h2.node", view, asked = ask.len(),
                "view_cert: start view without an own Timeout; asking the connected peers");
        }
        self.ask_view_certs(ask);
    }

    /// A direct body may carry no source identity or arrive before its peer's
    /// status is refreshed. The earliest held child's parent hash still names
    /// exactly what is missing, without trusting an advertised height.
    ///
    /// A held child at any height counts too when its parent is not
    /// imported: the tip is then a block on another branch (a restored lock
    /// the set never committed, or a lock this node never had), and the gap
    /// is a parent hash, not a height. A parent
    /// whose body is here is imported (see [`Self::import_unimported_ancestor`])
    /// instead of being asked for.
    fn request_missing_held_parent(&mut self, events: &mut Vec<ServiceEvent>) {
        let Some(tip) = self.imported_tip() else { return };
        let Some(parent) = self.held_bodies.iter()
            .filter_map(|hash| self.block_headers.get(hash))
            .filter(|header| header.number > tip.saturating_add(1) || !self.imported.contains(&header.parent_hash))
            // A child only a proposal names does not name its parent.
            .filter(|header| self.may_fetch_parent(&header.parent_hash))
            .min_by_key(|header| header.number)
            .map(|header| header.parent_hash) else { return };
        if self.imported.contains(&parent) || self.driver.importing().any(|hash| *hash == parent) {
            return;
        }
        if self.body_store.contains_key(&parent) || self.driver.has_body(&parent) || self.driver.has_payload(&parent) {
            self.start_at_a_pause(parent);
            return;
        }
        // Its header is known, so the walk down has been past it: the bodies
        // come from the tip up, where the list of open blocks brings them.
        if self.gates_unnamed() && self.too_far_to_ask(&parent).is_some() {
            return;
        }
        let peers = self.transport.connected_peer_ids();
        // A parent refused with its own body is executed again with every
        // copy: at a growing pause, not never, for the refusal may have been
        // the layer's fault and nothing else asks for the block again.
        if peers.is_empty()
            || (self.unnamed.is_refused(&parent) && !self.unnamed.start_due(parent, std::time::Instant::now()))
            || !self.body_request_due(parent)
        {
            return;
        }
        // Its child came first: nobody is asked for a refused block.
        if self.is_void_block(&parent) {
            return;
        }
        self.await_body(parent);
        for peer in peers {
            self.request_body(peer, parent);
        }
        info!(target: "n42.h2.node", block_hash = ?parent, tip,
              "held child is missing its parent; asking peers by hash");
        events.push(ServiceEvent::PayloadMissing { block_hash: parent });
    }

    /// Starts the import of the lowest block on `start`'s branch that this
    /// node holds the body of but has not imported, when that block's parent
    /// is imported. Walks at most [`ANCESTOR_WALK`] parents; returns whether
    /// an import was queued. For a block consensus has named (held, or
    /// committed): its unimported ancestors are on the certified branch, so
    /// this is not the unsolicited-body path (audit 2026-10 B-3, R2-I1).
    ///
    /// Called on every pass of the loop while the block is missing, so one
    /// whose import ended without a verdict is left to the driver's own pause
    /// (`ExecutionDriver::import_retry_pending`): started here it was sent
    /// 167 times in a second. Only the block to start is: one above it may be
    /// waiting for exactly this import.
    fn import_unimported_ancestor(&mut self, start: B256) -> bool {
        if self.is_certified(&start) {
            self.name_ancestors(start);
        }
        let Some(ancestor) = self.importable_ancestor(start) else { return false };
        info!(target: "n42.h2.node", block_hash = ?ancestor, from = ?start,
              "a named block's unimported ancestor has its parent imported; importing it");
        self.release_held(ancestor);
        self.import_eagerly(ancestor);
        true
    }

    /// The block [`Self::import_unimported_ancestor`] would import.
    fn importable_ancestor(&self, start: B256) -> Option<B256> {
        const ANCESTOR_WALK: usize = 16;
        let mut cursor = start;
        for _ in 0..ANCESTOR_WALK {
            if self.imported.contains(&cursor)
                || self.driver.importing().any(|hash| *hash == cursor)
                || self.ready_bodies.contains(&cursor)
                || !(self.body_store.contains_key(&cursor)
                    || self.driver.has_body(&cursor)
                    || self.driver.has_payload(&cursor))
            {
                return None;
            }
            let parent = self.block_headers.get(&cursor)?.parent_hash;
            if self.imported.contains(&parent) {
                return (!self.driver.import_retry_pending(&cursor)).then_some(cursor);
            }
            cursor = parent;
        }
        None
    }

    fn note_peer_height(&mut self, peer: PeerId, height: u64) {
        let known = self.peer_heights.entry(peer).or_insert(height);
        *known = (*known).max(height);
    }

    /// Drops every copy of a body the execution layer rejected.
    fn forget_rejected_body(&mut self, block_hash: B256) {
        if self.body_store.remove(&block_hash).is_some() {
            self.body_store_order.retain(|hash| hash != &block_hash);
        }
        if self.compact_bodies.remove(&block_hash).is_some() {
            self.compact_order.retain(|hash| hash != &block_hash);
        }
        self.compact_claims.remove(&block_hash);
        self.driver.forget_payload(block_hash);
    }

    fn remember_body(&mut self, block_hash: B256, rlp: impl Into<crate::body_channel::BodyBuf>) {
        if self.body_store.insert(block_hash, rlp.into()).is_none() {
            self.body_store_order.push(block_hash);
            for oldest in n42_h2_execution::spare::evict(&mut self.body_store_order, self.unnamed.spare(), remembered_bodies()) {
                self.body_store.remove(&oldest);
                self.forget_evicted_body(oldest);
            }
        }
    }

    /// Marks `block_hash` as awaiting its body; returns whether it was not
    /// awaited already. Bounded: past [`MAX_AWAITING_BODIES`] the oldest
    /// entry is forgotten.
    fn await_body(&mut self, block_hash: B256) -> bool {
        let added = self.awaiting_bodies.insert(block_hash);
        self.awaiting_since.entry(block_hash).or_insert_with(std::time::Instant::now);
        while self.awaiting_bodies.len() > MAX_AWAITING_BODIES {
            let oldest = self
                .awaiting_bodies
                .iter()
                .min_by_key(|hash| self.awaiting_since.get(*hash).copied())
                .copied();
            let Some(oldest) = oldest else { break };
            self.awaiting_bodies.remove(&oldest);
            self.awaiting_since.remove(&oldest);
        }
        added
    }

    /// Stops holding `block_hash` (the far-ahead hold) and its log state.
    fn release_held(&mut self, block_hash: B256) {
        self.held_bodies.retain(|hash| *hash != block_hash);
        self.held_since.remove(&block_hash);
        self.held_warned.remove(&block_hash);
    }

    /// A body evicted from `body_store`: a held entry whose body the driver
    /// does not hold either can never execute from here, and an awaited
    /// one is no longer worth waiting for.
    fn forget_evicted_body(&mut self, block_hash: B256) {
        if self.held_bodies.contains(&block_hash) && !self.driver.has_body(&block_hash) {
            debug!(target: "n42.h2.node", ?block_hash, "held body evicted from the store; no longer held");
            self.release_held(block_hash);
        }
        if self.awaiting_bodies.remove(&block_hash) {
            self.awaiting_since.remove(&block_hash);
        }
    }

    /// Ages out awaited and held blocks older than [`BODY_BOOKKEEPING_TTL`],
    /// at most once per [`BODY_AGE_OUT_EVERY`]. Lineage is not touched.
    fn age_out_body_bookkeeping(&mut self) {
        let now = std::time::Instant::now();
        if self.last_body_age_out.is_some_and(|at| now.duration_since(at) < BODY_AGE_OUT_EVERY) {
            return;
        }
        self.last_body_age_out = Some(now);

        // An entry without a time (put in directly) starts its clock now.
        for hash in &self.awaiting_bodies {
            self.awaiting_since.entry(*hash).or_insert(now);
        }
        let awaiting = &self.awaiting_bodies;
        self.awaiting_since.retain(|hash, _| awaiting.contains(hash));
        let stale: Vec<B256> = self
            .awaiting_since
            .iter()
            .filter(|(_, since)| now.duration_since(**since) >= BODY_BOOKKEEPING_TTL)
            .map(|(hash, _)| *hash)
            .collect();
        for hash in &stale {
            self.awaiting_bodies.remove(hash);
            self.awaiting_since.remove(hash);
        }

        let held: Vec<B256> = self
            .held_bodies
            .iter()
            .filter(|hash| {
                self.held_since
                    .get(*hash)
                    .is_some_and(|since| now.duration_since(*since) >= BODY_BOOKKEEPING_TTL)
            })
            .copied()
            .collect();
        for hash in &held {
            self.release_held(*hash);
        }
        if !stale.is_empty() || !held.is_empty() {
            info!(target: "n42.h2.node", awaited = stale.len(), held = held.len(),
                  ttl_s = BODY_BOOKKEEPING_TTL.as_secs(), "forgot blocks awaited or held past the limit");
        }
    }

    /// A body that arrived, handed to the driver as the bytes it arrived in
    /// (`N42_BODY_ONCE=1`): only the header is read here -- enough to know
    /// which block this is and to remember it -- and the execution layer
    /// decodes the transactions once, straight into the block it imports.
    ///
    /// What this node no longer does before its vote: walk 163,000
    /// transactions out of the body, build a payload from them, and encode
    /// that payload into a second 26 MB frame (36.6 ms of decode and 51.5 ms
    /// of hand-off on a 261 ms R1, loop179). Nothing is dropped: the body
    /// store serves peers from these same bytes, and the payload is made --
    /// off the vote road, on the import's own task -- only if the execution
    /// layer refuses the body.
    /// Idempotent, and says whether this body was new: a body arrives twice
    /// on a fleet that pushes and gossips, and the second copy must not be
    /// imported again.
    fn accept_body_once(
        &mut self,
        rlp: alloy_primitives::Bytes,
        from: Option<PeerId>,
    ) -> Result<(B256, Header, bool), n42_h2_consensus::BlockBodyError> {
        let (block_hash, header) =
            n42_h2_consensus::decode_block_body_header(&rlp, self.header_profile)?;
        // Profile 1's body shape before the body is kept or imported: the
        // rest of it is read by the execution layer, which refuses the same.
        if self.profile1_body()
            && self.header_profile == HeaderProfile::Gov5H2
            && let Err(err) = n42_h2_consensus::check_profile1_body_shape(&rlp)
        {
            // The bytes are refused, not the block: the header hashes the
            // same under a padded copy, and the four-item body of the same
            // block is still taken from whoever sends it.
            debug!(target: "n42.h2.node", ?block_hash, %err, "refused a profile-1 body by its shape");
            return Err(err);
        }
        if let Some(reason) = self.profile1_import_refusal(&header, Some(rlp.len())) {
            self.note_block_refused(block_hash, &reason);
            return Err(n42_h2_consensus::BlockBodyError::HeaderProfile(self.header_profile, reason));
        }
        if self.body_store.contains_key(&block_hash) {
            return Ok((block_hash, header, false));
        }
        if self.compact_bodies.contains_key(&block_hash) {
            // The compact body reached this node first and its import is
            // under way or done. The bytes are still worth keeping -- this
            // is what a peer asking `block_by_hash` is served -- but the
            // block must not be imported a second time.
            self.remember_block(block_hash, &header);
            self.remember_body(block_hash, rlp);
            return Ok((block_hash, header, false));
        }
        if !self.takes_body(block_hash, &header, &rlp, from) {
            return Ok((block_hash, header, false));
        }
        self.remember_block(block_hash, &header);
        self.driver.cache_body(n42_h2_execution::ForeignBody {
            block_hash,
            number: header.number,
            timestamp: header.timestamp,
            profile: self.header_profile,
            rlp: rlp.clone(),
            compact: false,
            source: None,
        });
        self.remember_body(block_hash, rlp);
        Ok((block_hash, header, true))
    }

    /// The place for reading a whole block for `peer`, and the bucket its
    /// bytes come from: the one of the peer's ranges, whatever part is asked for.
    fn admit_block_read(&mut self, peer: PeerId) -> Option<(ServeSlot, SharedBucket)> {
        if !self.range_bucket_allows(peer) {
            self.range_rate_limited += 1;
            return None;
        }
        let bucket = self.range_buckets.get(&peer).map(Arc::clone)?;
        Some((ServeSlot::take(&self.fill_slots, peer)?, bucket))
    }

    /// Whether `peer`'s range byte bucket holds anything (refilled first).
    /// The serving task takes each block's bytes from it as it reads them
    /// ([`serve_range_metered`]).
    fn range_bucket_allows(&mut self, peer: PeerId) -> bool {
        let now = std::time::Instant::now();
        let rate = self.range_rate;
        if self.range_buckets.len() >= MAX_RANGE_BUCKETS && !self.range_buckets.contains_key(&peer) {
            // Forget the buckets that are full again: they hold no debt.
            self.range_buckets.retain(|_, bucket| {
                let mut bucket = bucket.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                bucket.refill(rate, now);
                bucket.tokens < rate.1
            });
        }
        let bucket = self
            .range_buckets
            .entry(peer)
            .or_insert_with(|| Arc::new(std::sync::Mutex::new(ByteBucket { tokens: rate.1, at: now })));
        let mut bucket = bucket.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.refill(rate, now);
        bucket.tokens > 0.0
    }

    /// Hands a fill prepared on a worker to the swarm, and says how long it
    /// took: `walk_ms` on the worker, `waited_ms` from ready to handed over
    /// (the wait defect 17b was, 5.5-5.9 s in loop247).
    fn respond_served(&mut self, served: Served) {
        match served {
            Served::Txns(served) => self.respond_served_txns(served),
            Served::Block { peer, hash, channel, body } => {
                debug!(target: "n42.h2.node", %peer, ?hash, found = body.is_some(), "peer asked for a block; execution layer consulted");
                self.respond_block_within_budget(peer, channel, body);
            }
            Served::Range { peer, request, channel, mut range, slot } => {
                debug!(target: "n42.h2.node", %peer, ?request, served = range.rlps.len(), short_of_budget = range.short_of_budget, ceiling = ?range.ceiling, "peer asked for a range");
                if let Some(restored) = range.restored {
                    self.learn_restored_commit(restored);
                }
                if range.rlps.is_empty() && range.short_of_budget {
                    self.transport.respond_range_error(channel, "server busy".to_owned());
                    return;
                }
                if range.rlps.is_empty() {
                    // Not one block to serve -- the start is past what this
                    // node has committed, or not held: gov5's answer for a
                    // first block it does not have, one error chunk with
                    // the server-error code (`ErrInvalidBlockNr`). A reply
                    // with blocks always ends cleanly (sync standard §4.3).
                    self.transport.respond_range_error(channel, "invalid block number".to_owned());
                    return;
                }
                let rlps = std::mem::take(&mut range.rlps);
                self.transport.respond_range_holding(channel, rlps, n42_h2_net::ServeGuard::new((range, slot)));
            }
            Served::RangeV2 { peer, channel, reply, range, slot } => {
                let served = if let n42_h2_net::sync_v11::bodies::RangeV2Reply::Served { payloads, .. } = &reply { payloads.len() } else { 0 };
                debug!(target: "n42.h2.node", %peer, served, ceiling = range.ceiling, "peer asked for a range over bodies_by_range/2");
                if let Some(restored) = range.restored {
                    self.learn_restored_commit(restored);
                }
                self.transport.respond_range_v2(channel, reply, Some(n42_h2_net::ServeGuard::new((range, slot))));
            }
            Served::Refused { peer, to, rated } => self.refuse_range(peer, to, rated),
            Served::Pulled { peer, request, chunks, judged } => self.range_judged(peer, request, chunks, judged),
            Served::CommitQc { peer, channel, reply, restored, slot } => {
                debug!(target: "n42.h2.node", %peer, answered = reply.is_ok(), "peer asked for a commit QC");
                if let Some(restored) = restored {
                    self.learn_restored_commit(restored);
                }
                drop(slot);
                self.transport.respond_commit_qc(channel, reply);
            }
        }
    }

    /// The answer to the `commit_qc/1` question a pull asked for its tail:
    /// checked as gov5's `ReadCommitQC` checks it, the QC verified against
    /// the validator set of its view (commit domain only), and kept for the
    /// importer to apply as an anchor. Whatever comes back, the pull then
    /// ends; a provable fault of the server keeps it out of the next pull.
    fn commit_qc_fetched(
        &mut self,
        peer: PeerId,
        request: n42_h2_net::sync_v11::commit_qc::CommitQcRequest,
        reply: Result<Vec<u8>, String>,
    ) {
        if request.is_highest() {
            return self.highest_commit_fetched(peer, reply);
        }
        let Some(c) = self.catch_up.as_ref() else {
            return;
        };
        if !matches!(&c.commit_qc, CommitQcAsk::Waiting(asked, at) if *asked == peer && *at == request) {
            debug!(target: "n42.h2.node", %peer, ?request, "commit QC answer not part of the pull; dropped");
            return;
        }
        let answer = match reply {
            Err(reason) => {
                info!(target: "n42.h2.node", %peer, number = request.number, reason, "no commit QC for the pulled tail; it stays unexecuted");
                CommitQcAsk::Answered
            }
            Ok(payload) => match n42_h2_net::sync_v11::commit_qc::check_commit_qc(&request, &payload) {
                Err(fault) => {
                    warn!(target: "n42.h2.node", %peer, number = request.number, fault, "commit_qc/1 reply is a provable fault; the peer is not asked for this gap again");
                    self.refused_range_peers.insert(peer, request.number);
                    CommitQcAsk::Answered
                }
                Ok(checked)
                    if self.shows_a_wrong_last_view(&checked.qc)
                        || self.engine.refuses_view(checked.qc.view)
                        || checked.headers.iter().any(|(_, header)| self.void_header_refusal(header).is_some()) =>
                {
                    self.set_peer_aside(peer);
                    CommitQcAsk::Answered
                }
                Ok(checked) if checked.headers.is_empty() => {
                    info!(target: "n42.h2.node", %peer, number = request.number, "commit QC too far above the pulled tail to link; it stays unexecuted");
                    CommitQcAsk::Answered
                }
                Ok(checked) => match self.engine.verify_sync_anchor_qc(&checked.qc) {
                    n42_h2_consensus::SyncQcVerdict::Anchor(qc) => {
                        self.engine.note_shown_view(qc.view.saturating_add(1));
                        self.engine.note_own_quorum(&qc);
                        let number = checked.headers[0].1.number;
                        info!(target: "n42.h2.node", %peer, tail = request.number, qc_view = qc.view, certified = number, "commit_qc/1 anchors the pulled tail");
                        CommitQcAsk::Verified { hash: request.hash, number, qc: *qc }
                    }
                    n42_h2_consensus::SyncQcVerdict::Invalid(reason) => {
                        warn!(target: "n42.h2.node", %peer, number = request.number, reason, "commit_qc/1 QC does not verify; the peer is not asked for this gap again");
                        self.refused_range_peers.insert(peer, request.number);
                        CommitQcAsk::Answered
                    }
                    other => {
                        info!(target: "n42.h2.node", %peer, number = request.number, verdict = ?other, "commit_qc/1 QC is not an anchor; the pulled tail stays unexecuted");
                        CommitQcAsk::Answered
                    }
                },
            },
        };
        if let Some(c) = self.catch_up.as_mut() {
            c.commit_qc = answer;
        }
    }

    /// Before a complete pull ends with an unanchored tail under the anchor
    /// rule: asks the peer that served its top for a commit QC reaching it
    /// (sync v1.1 §5.2), once. `true` while the pull waits for that answer
    /// and must not end yet. A peer that does not speak `commit_qc/1` is not
    /// asked, and the pull ends as it did before.
    fn ask_commit_qc_before_finishing(&mut self) -> bool {
        if self.sync_anchor_mode != SyncAnchorMode::Enforce {
            return false;
        }
        let Some(c) = self.catch_up.as_mut() else {
            return false;
        };
        match c.commit_qc {
            CommitQcAsk::Waiting(..) | CommitQcAsk::Verified { .. } => return true,
            CommitQcAsk::Answered => return false,
            CommitQcAsk::NotAsked => {}
        }
        let Some((number, hash)) = c.anchored.unanchored_top() else {
            return false;
        };
        let peer = c.prev_peer.unwrap_or(c.peer);
        if !self.transport.speaks_commit_qc(&peer) {
            // A `/1`-only peer (gov5's main line, n42-26): ends as before.
            return false;
        }
        let request = n42_h2_net::sync_v11::commit_qc::CommitQcRequest { number, hash };
        c.commit_qc = CommitQcAsk::Waiting(peer, request);
        debug!(target: "n42.h2.node", %peer, number, "asking for a commit QC over the pulled tail before the pull ends");
        self.transport.request_commit_qc(peer, request);
        true
    }

    /// The importer's side of [`Self::commit_qc_fetched`]: a verified
    /// answer anchors the tail (recorded against what is certified, sync
    /// standard §3.3) and the anchored blocks are executed; any answer then
    /// ends the pull that waited for it. `false` when the pull ended.
    async fn apply_commit_qc_answer(&mut self, events: &mut Vec<ServiceEvent>) -> bool {
        let Some(c) = self.catch_up.as_mut() else {
            return false;
        };
        match std::mem::replace(&mut c.commit_qc, CommitQcAsk::Answered) {
            CommitQcAsk::Verified { hash, number, qc } => {
                // AM38 item 1, as for a range reply's header QC, and the QC
                // jump when the view is at or below it.
                self.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
                let Some(c) = self.catch_up.as_mut() else {
                    return false;
                };
                let mark = c.anchored.authenticated_to();
                if let Some(named) = c.anchored.anchor(hash)
                    && mark.is_none_or(|mark| named >= mark)
                {
                    c.top_anchor = Some(qc.clone());
                }
                self.sync_v11_anchors += 1;
                if let Err(halt) = self.sync_safety.note_anchor(Some(number), qc.block_hash, &qc) {
                    self.halt_sync(halt, events);
                    return false;
                }
                if !self.release_anchored(events).await {
                    return false;
                }
            }
            CommitQcAsk::Answered => {}
            waiting => {
                c.commit_qc = waiting;
                return true;
            }
        }
        let Some(c) = self.catch_up.as_mut() else {
            return false;
        };
        if c.sched.is_some() && !self.in_import.is_empty() {
            // The pipeline ends once the importer has reported the last.
            c.end = Some(true);
            return true;
        }
        self.finish_catch_up(events, true);
        false
    }

    fn respond_served_txns(&mut self, served: ServedTxns) {
        let ServedTxns { peer, channel, reply, hash, wanted, asked_at, ready_at } = served;
        info!(
            target: "n42.h2.node",
            %peer,
            ?hash,
            wanted,
            served = reply.as_ref().map(Vec::len).unwrap_or(0),
            walk_ms = ready_at.saturating_duration_since(asked_at).as_millis() as u64,
            waited_ms = ready_at.elapsed().as_millis() as u64,
            "served a peer the transactions it was missing"
        );
        let Ok(txns) = reply else {
            self.transport.respond_block_txns(channel, reply);
            return;
        };
        let bytes = txns.iter().map(|tx| tx.len()).sum();
        match self.fill_bytes.permit(peer, bytes) {
            Some(permit) => {
                self.transport.respond_block_txns_holding(channel, Ok(txns), n42_h2_net::ServeGuard::new(permit));
            }
            None => {
                debug!(target: "n42.h2.node", %peer, ?hash, bytes, "fill byte budget spent; fill refused");
                self.transport.respond_block_txns(channel, Err("server busy".to_owned()));
            }
        }
    }

    /// Answers a block request within [`MAX_FILL_SERVE_BYTES`]: the reply
    /// holds its share until libp2p has sent it, and one the budget cannot
    /// cover now is answered "not found", which sends the asker to another
    /// peer (audit 2026-10 R2-I6).
    fn respond_block_within_budget(
        &mut self,
        peer: PeerId,
        channel: n42_h2_net::BlockRequestChannel,
        body: Option<alloy_primitives::Bytes>,
    ) {
        let Some(body) = body else {
            self.transport.respond_block(channel, None);
            return;
        };
        match self.fill_bytes.permit(peer, body.len()) {
            Some(permit) => {
                self.transport.respond_block_holding(channel, Some(body), n42_h2_net::ServeGuard::new(permit));
            }
            None => {
                debug!(target: "n42.h2.node", %peer, bytes = body.len(), "fill byte budget spent; block request refused");
                self.transport.respond_block_busy(channel);
            }
        }
    }

    /// Asks the next peer for a fill this one could not answer, and only
    /// when none is left gives up on the compact body.
    fn ask_next_for_fill(&mut self, request: n42_h2_net::BlockTxnsRequest, reason: &str) {
        let next = self.fill_peers.get_mut(&request.hash).and_then(Vec::pop);
        match next {
            Some(peer) => {
                debug!(
                    target: "n42.h2.node",
                    hash = ?request.hash,
                    %peer,
                    reason,
                    "asking the next peer for the missing transactions"
                );
                self.transport.request_block_txns(peer, request);
            }
            None => {
                info!(
                    target: "n42.h2.node",
                    hash = ?request.hash,
                    wanted = request.indices.len(),
                    reason,
                    "no peer could supply the missing transactions; asking for the whole body"
                );
                self.forget_compact_body(request.hash);
            }
        }
    }

    /// Gives up on a block's compact body: the whole body is asked for
    /// instead, and the copy that arrives is the one that imports it.
    fn forget_compact_body(&mut self, block_hash: B256) {
        self.fill_rounds.remove(&block_hash);
        if self.compact_bodies.remove(&block_hash).is_some() {
            self.compact_order.retain(|hash| hash != &block_hash);
            self.driver.forget_payload(block_hash);
        }
        self.compact_claims.remove(&block_hash);
        if self.body_request_due(block_hash) {
            self.await_body(block_hash);
            // One peer, not every peer: a whole body is 26 MB, and six of
            // them answering at once is 156 MB read off six consensus loops
            // for one block. The member that pushed the compact body is
            // asked, since it built the block.
            let peer = self
                .body_from
                .get(&block_hash)
                .copied()
                .or_else(|| self.transport.connected_peer_ids().first().copied());
            if let Some(peer) = peer {
                self.request_body(peer, block_hash);
            }
        }
    }

    /// A *compact* body that arrived on the direct channel
    /// (`N42_COMPACT_BODY=1`): the header is read here, as for a body once,
    /// and the transactions -- which this body names rather than carries --
    /// are found by the execution layer in its own queue.
    ///
    /// Nothing goes into the body store: what is stored there is served to
    /// peers as gov5's body, and this is not that. A peer asking for this
    /// block by hash is answered from the execution layer, the way a range
    /// is served, once the block is imported.
    fn accept_compact_body(
        &mut self,
        bytes: alloy_primitives::Bytes,
        from: Option<PeerId>,
    ) -> Result<(B256, Header, bool), n42_h2_consensus::BlockBodyError> {
        // Never on profile 1 (`Profile1Compact`), whatever the flags say.
        let (block_hash, header) =
            n42_h2_consensus::decode_compact_body_header_with(&bytes, self.header_profile, self.profile1_body())?;
        if let Some(reason) = self.profile1_import_refusal(&header, None) {
            self.note_block_refused(block_hash, &reason);
            return Err(n42_h2_consensus::BlockBodyError::HeaderProfile(self.header_profile, reason));
        }
        // A second copy must not replace the frame of record: that one may
        // carry fills this one does not (defect 18).
        if self.body_store.contains_key(&block_hash) || self.compact_bodies.contains_key(&block_hash) {
            self.forward_other_claim(block_hash, &header, bytes, from);
            return Ok((block_hash, header, false));
        }
        self.compact_bodies.insert(block_hash, bytes.clone());
        // Bounded the way the other per-block maps are, oldest first: what
        // this guards against is a double import of a block whose gossip
        // copy follows its push, and anything this far back is long
        // committed.
        if let Some(from) = from {
            self.body_from.insert(block_hash, from);
        }
        self.compact_order.push_back(block_hash);
        while self.compact_order.len() > REMEMBERED_COMPACT_BODIES {
            if let Some(oldest) = self.compact_order.pop_front() {
                self.compact_bodies.remove(&oldest);
                self.compact_claims.remove(&oldest);
                self.body_from.remove(&oldest);
                self.fill_peers.remove(&oldest);
                self.fill_asked.remove(&oldest);
                self.fill_rounds.remove(&oldest);
            }
        }
        self.remember_block(block_hash, &header);
        self.driver.cache_body(n42_h2_execution::ForeignBody {
            block_hash,
            number: header.number,
            timestamp: header.timestamp,
            profile: self.header_profile,
            rlp: bytes,
            compact: true,
            source: from.map(|peer| n42_h2_execution::raw_engine::claim_source_of(&peer.to_bytes())),
        });
        Ok((block_hash, header, true))
    }

    /// A second compact body of a block whose first is the frame of record:
    /// when it is a frame description from a peer not yet heard on the block
    /// with a layout not yet seen, its claim goes to the execution layer
    /// under that peer's source (audit 2026-10 round 2, R2-X4) -- the layout
    /// is not in the header, and the first body's may be wrong while this
    /// one's is right. [`CLAIMS_PER_BLOCK`] layouts at most per block, one per
    /// peer; the rest are dropped. Nothing is imported or stored, and a block
    /// that only ever arrives once costs nothing here.
    fn forward_other_claim(
        &mut self,
        block_hash: B256,
        header: &Header,
        bytes: alloy_primitives::Bytes,
        from: Option<PeerId>,
    ) {
        use n42_h2_execution::raw_engine::claim_source_of;
        let (Some(peer), Some(first)) = (from, self.compact_bodies.get(&block_hash)) else { return };
        if !n42_h2_consensus::is_compact_frame_body(&bytes) {
            return;
        }
        let profile = self.header_profile;
        let digest = |body: &[u8]| -> Option<B256> {
            let frames = n42_h2_consensus::decode_compact_body(body, profile).ok()?.frames?;
            let mut flat = Vec::with_capacity(frames.len() * 36);
            for (id, count) in &frames {
                flat.extend_from_slice(id.as_slice());
                flat.extend_from_slice(&count.to_le_bytes());
            }
            Some(keccak256(&flat))
        };
        let source = claim_source_of(&peer.to_bytes());
        if !self.compact_claims.contains_key(&block_hash) {
            // The frame of record's claim, made lazily: the first body's
            // path stays as it was.
            let first_source = self.body_from.get(&block_hash).map(|from| claim_source_of(&from.to_bytes()));
            let first_digest = digest(first).unwrap_or(B256::ZERO);
            self.compact_claims.insert(block_hash, vec![(first_source, first_digest)]);
        }
        let Some(claims) = self.compact_claims.get_mut(&block_hash) else { return };
        if claims.len() >= CLAIMS_PER_BLOCK || claims.iter().any(|(known, _)| *known == Some(source)) {
            return;
        }
        let Some(layout) = digest(&bytes) else { return };
        if claims.iter().any(|(_, known)| *known == layout) {
            return;
        }
        claims.push((Some(source), layout));
        debug!(target: "n42.h2.node", ?block_hash, %peer, claims = claims.len(), "another peer's frame layout for a compact block; forwarding its claim");
        self.driver.forward_claim(n42_h2_execution::ForeignBody {
            block_hash,
            number: header.number,
            timestamp: header.timestamp,
            profile,
            rlp: bytes,
            compact: true,
            source: Some(source),
        });
    }

    fn remember_block(&mut self, block_hash: B256, header: &Header) {
        if self.block_timestamps.insert(block_hash, header.timestamp).is_none() {
            // AM46: the view timer's `P` when this block is the highQC's.
            self.engine.remember_block_time(block_hash, header.timestamp);
            self.block_numbers.insert(block_hash, header.number);
            self.block_headers.insert(block_hash, header.clone());
            self.note_committed_head_link(block_hash, header);
            // AM38 item 6: the engine checks the header view against the
            // proposal's (justify view, view]; only gov5's `N42H` layout
            // carries one. A Profile-1 rule: gov5 and n42-26 apply it only on
            // Profile 1, and a pre-profile chain's leaders re-propose blocks
            // sealed in an earlier view, so recording it there refuses them.
            if self.header_rules.is_profile1()
                && let Ok(extra) = n42_h2_consensus::HeaderExtra::decode(&header.extra_data)
            {
                self.engine.remember_header_view(block_hash, extra.view);
            }
            // A commit decided before this header was held is checked now,
            // before anything votes for or imports the block.
            if let Some(qc) = self.unchecked_commits.remove(&block_hash)
                && self.safety_halt.is_none()
            {
                let found = self.sync_safety.live_commit_conflict(Some(header.number), block_hash, &qc, |from, n, at| {
                    self.header_ancestor(from, n, at)
                });
                if let Some((halt, height)) = found {
                    self.enter_safety_halt(&halt, "live-commit", Some(height));
                }
            }
            // gov5's header vote under its two-phase gate (audit 2026-10
            // R2-C9): the header releases Round 1, once its QC passes the
            // check every vote of this node passes (R3-C2).
            if self.engine.two_phase_vote_gate() && self.safety_halt.is_none() {
                if let Some(refusal) = self.vote_refusal(&block_hash) {
                    self.note_vote_refused(block_hash, &refusal, "no header vote");
                } else if let Err(err) = self.engine.header_known(block_hash, header.parent_hash) {
                    report_engine_error(&err, "header vote", &mut self.fatal);
                }
            }
            // AM38 item 1: the header QC of a block this node asked for by
            // hash raises the lock when it is higher and verifies.
            if self.awaiting_bodies.contains(&block_hash) {
                self.adopt_header_qc(header);
            }
            self.halt_on_found_conflict();
            self.block_seen.insert(block_hash, std::time::Instant::now());
            self.timestamp_order.push(block_hash);
            while self.timestamp_order.len() > REMEMBERED_TIMESTAMPS {
                let oldest = self.timestamp_order.remove(0);
                self.block_timestamps.remove(&oldest);
                self.block_numbers.remove(&oldest);
                self.block_headers.remove(&oldest);
                self.block_seen.remove(&oldest);
            }
            self.header_came(block_hash);
        }
    }

    /// Publishes the body of a block taken without its transactions
    /// (`N42_TAKE_COMPACT`): its compact body, made from the sealed header,
    /// the rewards, the access list and the hashes (or frame layout) the
    /// execution layer sent -- byte for byte the compact body
    /// [`Self::publish_body`] makes of the whole block. It goes to the
    /// direct-push peers that read compact bodies; a peer that does not, the
    /// topic and the libp2p push get nothing here and fetch the block by
    /// hash, which is then served from the execution layer
    /// ([`Self::elided_body`]).
    fn publish_elided_body(&mut self, built: &n42_h2_execution::BuiltBlock) {
        let block_hash = built.hash;
        let started = std::time::Instant::now();
        let Some(header) = built.header.as_ref() else {
            warn!(target: "n42.h2.node", ?block_hash, "a block taken elided has no sealed header; cannot publish it");
            return;
        };
        let compact = match elided_compact_body(
            &built.execution_data,
            header,
            built.tx_count,
            &built.tx_hashes,
            &built.frame_layout,
            self.header_profile,
        ) {
            Ok(compact) => alloy_primitives::Bytes::from(compact),
            Err(err) => {
                warn!(target: "n42.h2.node", %err, ?block_hash, "cannot make a compact body for our own block taken elided");
                return;
            }
        };
        let bal = match &built.execution_data.payload {
            alloy_rpc_types_engine::ExecutionPayload::V4(v4) => Some(v4.block_access_list.clone()),
            _ => None,
        };
        self.remember_elided(block_hash, header.clone(), bal);
        let compact_ms = started.elapsed().as_millis() as u64;
        let (peers, taken) = match (&self.body_pushers, self.direct_push) {
            (Some(pushers), true) if !pushers.is_empty() => (
                pushers.len(),
                pushers.push(crate::body_channel::OfferedBody {
                    full: alloy_primitives::Bytes::new(),
                    compact: Some(compact.clone()),
                }),
            ),
            _ => (0, 0),
        };
        info!(
            target: "n42.h2.node",
            ?block_hash,
            bytes = 0,
            compact_bytes = compact.len(),
            compact_ms,
            elided = true,
            peers,
            taken,
            push_ms = (started.elapsed().as_millis() as u64).saturating_sub(compact_ms),
            "block body prepared"
        );
    }

    /// Records a block taken elided, for [`Self::elided_body`].
    fn remember_elided(&mut self, block_hash: B256, header: Header, bal: Option<alloy_primitives::Bytes>) {
        if self.elided_own.insert(block_hash, (header, bal)).is_none() {
            self.elided_order.push_back(block_hash);
            while self.elided_order.len() > remembered_bodies() {
                if let Some(oldest) = self.elided_order.pop_front() {
                    self.elided_own.remove(&oldest);
                }
            }
        }
    }

    /// The body a queued request is served from: the store first (an
    /// earlier request may have fetched it), then the execution layer for a
    /// block taken elided. `None` when it is held nowhere.
    async fn queued_body(&mut self, block_hash: B256) -> Option<alloy_primitives::Bytes> {
        if let Some(body) = self.body_store.get(&block_hash) {
            return Some(body.to_shared());
        }
        self.elided_body(block_hash).await
    }

    /// Answers a fill from a body this node holds. The body is shared, not
    /// copied, and the walk that picks the named transactions out of its
    /// 26 MB happens on a worker: this loop is the leader's between
    /// committing one view and proposing the next, and loop196 put 230-330 of
    /// these a leg on it. `slot`, when given, goes back once the answer is
    /// handed on.
    fn spawn_fill_from_body(
        &self,
        peer: PeerId,
        request: n42_h2_net::BlockTxnsRequest,
        channel: n42_h2_net::BlockTxnsChannel,
        body: alloy_primitives::Bytes,
        slot: Option<ServeSlot>,
    ) {
        let profile = self.header_profile;
        let profile1 = self.profile1_body();
        let back = self.served_txns.0.clone();
        let asked_at = std::time::Instant::now();
        tokio::task::spawn_blocking(move || {
            let reply = fill_from_body(&body, profile, profile1, &request);
            debug!(
                target: "n42.h2.node",
                %peer,
                hash = ?request.hash,
                wanted = request.indices.len(),
                served = reply.as_ref().map(Vec::len).unwrap_or(0),
                "peer asked for named transactions; served from the stored body"
            );
            // The loop wakes on this (see the step's select): a follower is
            // waiting on it to vote. Waits for room in the channel (this is a
            // blocking-pool thread); a closed one (shutdown) just ends it.
            // The slot goes back once the answer is handed on, not when the
            // loop hands it to the peer.
            let _ = back.blocking_send(Served::Txns(ServedTxns {
                peer,
                channel,
                reply,
                hash: request.hash,
                wanted: request.indices.len(),
                asked_at,
                ready_at: std::time::Instant::now(),
            }));
            drop(slot);
        });
    }

    /// The gov5 body of a block this node took elided, fetched from the
    /// execution layer on demand and kept in the body store, so the next
    /// peer that asks is served from there. `None` for any other block, or
    /// when the execution layer no longer has it.
    async fn elided_body(&mut self, block_hash: B256) -> Option<alloy_primitives::Bytes> {
        let (header, bal) = self.elided_own.get(&block_hash).cloned()?;
        let block = match self.driver.execution_layer().own_block_body(&header).await {
            Ok(Some(block)) => block,
            Ok(None) => {
                debug!(target: "n42.h2.node", ?block_hash, "the execution layer no longer holds a block taken elided");
                return None;
            }
            Err(err) => {
                debug!(target: "n42.h2.node", ?block_hash, %err, "could not fetch a block taken elided");
                return None;
            }
        };
        let body = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(
            &header,
            &block.transactions,
            &withdrawals_to_rewards(block.withdrawals.as_deref().unwrap_or(&[])),
            bal.as_ref(),
        ));
        self.elided_own.remove(&block_hash);
        self.elided_order.retain(|hash| *hash != block_hash);
        self.remember_body(block_hash, body.clone());
        Some(body)
    }

    /// Publishes a block body, queueing it if the mesh is not ready.
    #[allow(unused_assignments)] // initial value documents the loop state
    fn publish_body(
        &mut self,
        execution: &alloy_rpc_types_engine::ExecutionData,
        sealed: Option<&Header>,
        tx_hashes: &[B256],
        frame_layout: &[(B256, u32)],
        encoded: Option<alloy_primitives::Bytes>,
    ) {
        let block_hash = execution.block_hash();
        // Timed in three because the gap between a leader finishing a block and
        // the fleet hearing about it is 418 ms at the 163,000-transaction tier
        // and nothing else is left in it. Encoding walks the whole block into
        // gov5's RLP; compressing walks the result again; and both are on the
        // consensus loop.
        let started = std::time::Instant::now();
        // A node that built this block does not have to take it apart to send
        // it. The payload already carries every transaction as the EIP-2718
        // bytes this encoding wants, and the header came out of sealing, so the
        // general path's decode-and-re-encode -- plus a transaction-root trie
        // rebuilt over the whole block to check our own work -- is 346-401 ms
        // at the 163,000-transaction tier against 9-10 ms to compress the
        // result. The general path stays for blocks this node did not build.
        // Encoded ahead when the block was sealed ahead (the driver's build
        // task, with this same function), else here.
        let own = encoded.or_else(|| {
            sealed.map(|header| alloy_primitives::Bytes::from(encode_own_body(execution, header, self.profile1_body())))
        });
        let mut pushed_to_all = false;
        let rlp = match own.map(Ok).unwrap_or_else(|| {
            encode_block_rlp(execution, self.header_profile).map(alloy_primitives::Bytes::from)
        }) {
            Ok(rlp) => rlp,
            Err(err) => {
                // A block nobody else can receive is a block nobody else can
                // vote on: the view is going to time out, and this is why.
                warn!(target: "n42.h2.node", %err, ?block_hash, "cannot encode our own block for the fleet");
                return;
            }
        };
        // Shared from here: the pushes to every member and the body store
        // hold the same bytes; the leader used to copy the 19 MB once more
        // for the pushers.
        let encoded = started.elapsed();
        // Beside the body, not instead of it: the compact form for the
        // members that read it, the whole body for everyone else and for
        // the topic, the store and every peer that asks by hash.
        //
        // The hashes are the execution layer's, sent with the block it
        // built. Without them there is no compact body for this block --
        // hashing its 26 MB here to find them again is most of what the
        // compact body saves -- and the fleet simply gets the body.
        let compact_at = std::time::Instant::now();
        // `N42_FRAME_BLOCKS=1`: a block built from whole frames goes out as
        // its frame description (the frame ids and counts, version 2), which
        // the members' execution layers assemble by reference.
        let transactions = execution.payload.as_v1().transactions.len();
        let frames = n42_tx_types::frame_blocks_requested()
            && !frame_layout.is_empty()
            && frame_layout.iter().map(|(_, count)| *count as usize).sum::<usize>() == transactions;
        let compact = (n42_h2_execution::compact_body() && (frames || tx_hashes.len() == transactions))
        .then(|| {
            let encoded = if frames {
                n42_h2_consensus::encode_compact_frame_body(&rlp, frame_layout, self.header_profile)
            } else {
                n42_h2_consensus::encode_compact_body(&rlp, tx_hashes, self.header_profile)
            };
            encoded
                .inspect_err(|err| {
                    warn!(target: "n42.h2.node", %err, ?block_hash, "cannot make a compact body for our own block");
                })
                .ok()
                .map(alloy_primitives::Bytes::from)
        })
        .flatten();
        let compact_ms = compact_at.elapsed().as_millis() as u64;
        pushed_to_all = self.push_body(&rlp, compact.as_ref(), block_hash);
        let pushed = started.elapsed();
        // Compressed only for the topic: when the push reached every member
        // the topic is not used, and snappy over 19 MB is ~15 ms of the
        // leader's path for nothing.
        let topic = !(pushed_to_all && !self.always_publish_topic);
        let data = if topic {
            match compress_block_rlp(&rlp) {
                Ok(data) => Some(data),
                Err(err) => {
                    warn!(target: "n42.h2.node", %err, ?block_hash, "cannot compress our own block");
                    None
                }
            }
        } else {
            None
        };
        if rlp.len() > 1_000_000 {
            info!(
                target: "n42.h2.node",
                ?block_hash,
                bytes = rlp.len(),
                compact_bytes = compact.as_ref().map_or(0, |b| b.len()),
                compact_ms,
                wire = data.as_ref().map_or(0, Vec::len),
                encode_ms = encoded.as_millis() as u64,
                push_ms = pushed.saturating_sub(encoded).as_millis() as u64,
                compress_ms = started.elapsed().saturating_sub(pushed).as_millis() as u64,
                "block body prepared"
            );
        }
        self.remember_body(block_hash, rlp);
        let Some(data) = data else {
            if topic {
                return;
            }
            self.remember_topic_skipped(block_hash);
            return;
        };
        // The topic, unless the direct push already reached every member.
        //
        // Both used to go out for every block. On a static full mesh the
        // topic then delivers each body a second time to each member, and
        // every member forwards the 15 MB message on to its mesh peers -- six
        // more copies per node per block, read and written on the consensus
        // loop, because the swarm is polled from it. Measured on the follower
        // as ~210 ms in the transport drain for one event, the body, before
        // its import could start. A member that was not pushed to (a gov5
        // node, or a peer not yet connected) still gets the topic, and any
        // member can fetch by hash.
        self.send_body(data, block_hash);
    }

    #[allow(clippy::needless_pass_by_ref_mut)] // hot-path method; the receiver is kept
    fn remember_topic_skipped(&mut self, block_hash: B256) {
        debug!(target: "n42.h2.node", ?block_hash, "body pushed to every member; topic not used");
    }

    /// Hands the body straight to every connected member, alongside the topic.
    ///
    /// The mesh is the fallback rather than the other way round: a push reaches
    /// a member in one hop, and the topic reaches the ones this node is not
    /// connected to and every gov5 member, which does not speak the protocol.
    /// A body that arrives twice costs one decode and is then recognised as
    /// held.
    /// Pushes the body straight to every connected member. Returns whether
    /// that reached the whole mesh, so the caller can skip the topic.
    ///
    /// The TCP channel first: if every one of its peers took the body, the
    /// libp2p push is not used either. Otherwise the libp2p push covers
    /// everyone, at the cost of a duplicate to the peers the channel reached,
    /// which the receiver's body store absorbs.
    fn push_body(
        &mut self,
        rlp: &alloy_primitives::Bytes,
        compact: Option<&alloy_primitives::Bytes>,
        block_hash: B256,
    ) -> bool {
        if !self.direct_push {
            return false;
        }
        if let Some(pushers) = &self.body_pushers
            && !pushers.is_empty()
        {
            // Both shapes are offered; each peer's own task sends the one
            // that peer greeted for, so a member that does not read compact
            // bodies is sent exactly what it was always sent.
            let taken = pushers.push(crate::body_channel::OfferedBody {
                full: rlp.clone(),
                compact: compact.cloned(),
            });
            debug!(target: "n42.h2.node", ?block_hash, taken, peers = pushers.len(), "offered the body to the channel");
            if taken == pushers.len() {
                return true;
            }
        }
        let peers = self.transport.connected_peer_ids().len();
        let sent = self.transport.push_block_to_all(rlp);
        debug!(target: "n42.h2.node", ?block_hash, peers = sent, "pushed the body to the fleet");
        sent > 0 && sent == peers
    }

    /// A body that came over the TCP channel: the same decode and the same
    /// bookkeeping as a pushed one, identified by what it decodes to.
    fn handle_direct_body(&mut self, rlp: crate::body_channel::BodyBuf) {
        let started = std::time::Instant::now();
        let from = rlp.from().and_then(|id| id.parse::<PeerId>().ok());
        // A direct push can replace gossip entirely. Its peer/height hint must
        // still reach the range pull, or missing an early parent leaves this
        // EL at genesis while every later body is held waiting for that parent.
        if !rlp.is_compact()
            && let Some(peer) = from
            && self.transport.connected_peer_ids().contains(&peer)
            && let Ok((_, header)) = n42_h2_consensus::decode_block_body_header(&rlp, self.header_profile)
            && header.number > 0
        {
            self.note_peer_height(peer, header.number);
        }
        if rlp.is_compact() {
            // 5.2 MB instead of 26: the block with its transactions named by
            // hash, which this node already holds, decoded and with their
            // senders, because it ingests every transaction the leader does.
            let shared = alloy_primitives::Bytes::copy_from_slice(&rlp[..]);
            drop(rlp);
            match self.accept_compact_body(shared, from) {
                Ok((hash, _, true)) => {
                    self.import_eagerly(hash);
                    self.body_arrived.insert(hash, std::time::Instant::now());
                    self.received_bodies.push(hash);
                    info!(target: "n42.h2.node", block_hash = ?hash, decode_ms = started.elapsed().as_millis() as u64, "compact block body received (header only)");
                }
                Ok((hash, _, false)) => {
                    debug!(target: "n42.h2.node", block_hash = ?hash, "a compact body for a block this node already holds");
                }
                Err(err) => debug!(target: "n42.h2.node", %err, "a compact body from the channel could not be read"),
            }
            return;
        }
        if n42_h2_execution::body_once() {
            // Out of the channel's pooled buffer once, so the buffer goes
            // straight back and one allocation is shared by the body store,
            // the driver and the frame the execution layer is sent.
            let shared = alloy_primitives::Bytes::copy_from_slice(&rlp[..]);
            drop(rlp);
            match self.accept_body_once(shared, from) {
                Ok((hash, _, true)) => {
                    self.import_eagerly(hash);
                    self.body_arrived.insert(hash, std::time::Instant::now());
                    self.received_bodies.push(hash);
                    info!(target: "n42.h2.node", block_hash = ?hash, decode_ms = started.elapsed().as_millis() as u64, "block body received (header only)");
                }
                Ok((hash, _, false)) => {
                    debug!(target: "n42.h2.node", block_hash = ?hash, "a body from the channel this node already holds");
                }
                Err(err) => debug!(target: "n42.h2.node", %err, "a body from the channel could not be read"),
            }
            return;
        }
        match self.decode_body(&rlp[..]) {
            // The direct channel is refused on profile 1 (`p1_args`); were a
            // body to come this way, it meets the intake's rules, B15 on the
            // bytes received included.
            Ok(block) if let Some(reason) = self.profile1_import_refusal(&block.header, Some(rlp.len())) => {
                debug!(target: "n42.h2.node", block_hash = ?block.block_hash, %reason, "a channel body profile 1 refuses");
            }
            Ok(block) if !self.takes_body(block.block_hash, &block.header, &rlp[..], from) => {}
            Ok(block) => {
                let hash = block.block_hash;
                if !self.body_store.contains_key(&hash) {
                    let txs = block.transactions.len();
                    self.remember_block(hash, &block.header);
                    self.driver.cache_payload(hash, block.execution_data());
                    self.remember_body(hash, rlp);
                    self.import_eagerly(hash);
                    self.body_arrived.insert(hash, std::time::Instant::now());
                    self.received_bodies.push(hash);
                    info!(target: "n42.h2.node", block_hash = ?hash, txs, decode_ms = started.elapsed().as_millis() as u64, "block body received");
                }
            }
            Err(err) => {
                debug!(target: "n42.h2.node", %err, "a body from the channel could not be read");
            }
        }
    }

    fn send_body(&mut self, data: Vec<u8>, block_hash: B256) {
        // Queue before publishing when there is no mesh, rather than cloning
        // the body so the failure path can have a copy. A full block's body is
        // megabytes -- the largest object this node handles -- and it was being
        // copied on every publish to serve a branch that only runs while the
        // mesh is still forming.
        if self.transport.mesh_size() == 0 {
            debug!(target: "n42.h2.node", ?block_hash, "mesh not ready; queueing block body");
            self.body_outbox.push(data);
            return;
        }
        let bytes = data.len();
        match self.transport.publish_block(data) {
            // Timestamped on both sides so the fleet's block-body latency is a
            // measurement rather than a residual: at the 480M tier the cycle has
            // ~173 ms in it that the leader's build, the followers' import and
            // the quorum do not account for, and encoding and compressing the
            // body is only 4 ms of that (`examples/gossip_cost`).
            Ok(_) => info!(target: "n42.h2.node", ?block_hash, bytes, "published block body"),
            Err(err) if err.is_already_published() => {}
            // A publish that fails with a mesh present is not fatal and is not
            // worth another copy of the body: peers that miss it ask for it by
            // hash, which is the path that already carries every block a
            // follower joins late for.
            Err(err) => {
                warn!(target: "n42.h2.node", %err, ?block_hash, "block body publish failed; peers will have to fetch it");
            }
        }
    }

    /// Retries queued messages once the mesh exists.
    ///
    /// Only worth attempting when there is somewhere to send: retrying into an
    /// empty mesh just re-queues everything and burns the loop.
    fn flush_outbox(&mut self, events: &mut Vec<ServiceEvent>) {
        self.halt_on_found_conflict();
        let v4_mesh = self.transport.mesh_size();
        if v4_mesh > 0 {
            for data in std::mem::take(&mut self.body_outbox) {
                self.send_body(data, B256::ZERO);
            }
        }
        // Native consensus has an independently formed gossip mesh. Observer
        // readiness on v4 must not prevent queued timeouts/proposals leaving.
        let consensus_mesh = if self.native_wire {
            self.transport.native_mesh_size()
        } else {
            v4_mesh
        };
        if consensus_mesh == 0 {
            return;
        }
        let lost = self.lost_publish.take_due(std::time::Instant::now(), self.engine.current_view());
        for message in std::mem::take(&mut self.outbox) {
            self.publish(message, events);
        }
        for (message, to) in lost {
            self.publish_or_keep(message, events, to, true);
        }
    }

    /// How long the current view has left before the pacemaker fires.
    pub fn time_to_timeout(&self) -> Duration {
        self.engine.pacemaker().remaining()
    }
}

/// The blocks of a range an execution layer can produce, from the start
/// until the first it does not have.
///
/// At most [`MAX_SERVED_RANGE_BLOCKS`] blocks and
/// [`n42_h2_net::MAX_RANGE_REPLY_BYTES`] of them (one block always), so one
/// request costs a bounded number of lookups and bytes; and none above
/// `ceiling`, the committed height: a request reaching past it is served the
/// committed prefix and ends cleanly.
#[cfg(test)]
async fn serve_range<E: ExecutionLayer>(
    el: &E,
    request: n42_h2_net::RangeRequest,
    budget: &Arc<tokio::sync::Semaphore>,
    ceiling: ServeCeiling,
) -> ServedRange {
    serve_range_metered(el, request, budget, ceiling, range_room::Allowance::default()).await
}

/// Sync v1.1's `RATE_LIMITED` answer, retry after gov5's default.
fn sync_v11_rate_limited() -> n42_h2_net::sync_v11::frame::CodeError {
    use n42_h2_net::sync_v11::frame;
    frame::CodeError { code: frame::CODE_RATE_LIMITED, message: frame::DEFAULT_RETRY_AFTER_MS.to_string() }
}

/// The committed height a reply is capped at, and the restored commit's
/// block and number when that had to be looked up: one the execution layer does
/// not give leaves the height that comes with it, genesis where none is known.
async fn resolve_serve_ceiling<E: ExecutionLayer>(el: &E, ceiling: ServeCeiling) -> (u64, Option<(B256, u64)>) {
    match ceiling {
        ServeCeiling::Height(height) => (height, None),
        ServeCeiling::Block(hash, below) => match el.block_by_hash(hash).await {
            Ok(Some(block)) => (block.header.number, Some((hash, block.header.number))),
            Ok(None) => (below, None),
            Err(err) => {
                debug!(target: "n42.h2.node", ?hash, %err, "execution layer could not give the restored commit's number");
                (below, None)
            }
        },
    }
}

/// A `bodies_by_range/2` reply (sync v1.1 §5.1) from the execution layer's
/// canonical chain up to the committed ceiling: gov5's `ServeRangeV2`
/// ([`n42_h2_net::sync_v11::bodies::RangeV2Builder`]) under this node's own
/// limits -- [`MAX_SERVED_RANGE_BLOCKS`] (`COUNT_CAP`), the shared byte budget
/// and the peer's byte bucket (`RATE_LIMITED`).
async fn serve_range_v2_metered<E: ExecutionLayer>(
    el: &E,
    request: n42_h2_net::sync_v11::bodies::RangeV2Request,
    budget: &Arc<tokio::sync::Semaphore>,
    ceiling: ServeCeiling,
    allowance: range_room::Allowance,
) -> (n42_h2_net::sync_v11::bodies::RangeV2Reply, ServedRange) {
    use n42_h2_net::sync_v11::{bodies::RangeItem, bodies::RangeV2Builder, frame::EndReason};
    let (ceiling, restored) = resolve_serve_ceiling(el, ceiling).await;
    let floor = serve_floor(el).await;
    let mut builder = RangeV2Builder::new(request, ceiling);
    let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let mut short_of_budget = false;
    let mut served = 0u64;
    let mut bytes = 0usize;
    // The range in one read when the execution layer offers it, as the /1
    // path does; a block the read did not carry is read on its own.
    let count = request.count.min(MAX_SERVED_RANGE_BLOCKS).min(ceiling.saturating_add(1).saturating_sub(request.start));
    let headers_only = request.headers_only();
    let most = allowance.most_read(usize::try_from(request.budget()).unwrap_or(usize::MAX));
    let read = if headers_only { Ok(None) } else { el.blocks_by_range(request.start, count, most).await };
    let mut unpaid = 0;
    let mut bulk = match read {
        Ok(Some(blocks)) => {
            unpaid = blocks.iter().map(transaction_bytes).sum();
            Some(blocks.into_iter().peekable())
        }
        Ok(None) => None,
        Err(err) => {
            debug!(target: "n42.h2.node", %err, "execution layer could not read the range in one call; block by block");
            None
        }
    };
    while let Some(number) = builder.wanted() {
        if served >= MAX_SERVED_RANGE_BLOCKS {
            builder.stop(EndReason::CountCap);
            break;
        }
        if below_serve_floor(number, floor) {
            builder.offer(None);
            break;
        }
        let pre = bulk.as_mut().and_then(|blocks| blocks.next_if(|block| block.header.number == number));
        let alone = pre.is_none();
        let read = match pre {
            Some(block) => Ok(Some(block)),
            None if headers_only => el.header_by_number(number).await.map(|header| {
                header.map(|header| n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None })
            }),
            None => el.block_by_number(number).await,
        };
        let block = match read {
            Ok(block) => block,
            Err(err) => {
                debug!(target: "n42.h2.node", number, %err, "execution layer could not serve a block");
                None
            }
        };
        let Some(block) = block else {
            builder.offer(None);
            break;
        };
        let whole = transaction_bytes(&block);
        unpaid += if alone { whole } else { 0 };
        let payload = if headers_only {
            alloy_rlp::encode(&block.header)
        } else {
            n42_h2_net::encode_block_rlp_raw(
                &block.header,
                &block.transactions,
                &withdrawals_to_rewards(block.withdrawals.as_deref().unwrap_or(&[])),
                None,
            )
        };
        let len = payload.len();
        let (hash, parent) = (block.header.hash_slow(), block.header.parent_hash);
        drop(block);
        // The asker's bound first: a block over it needs no room.
        if !builder.takes(parent, len as u64) {
            break;
        }
        match allowance.room(budget, served as usize, bytes, len, &mut bulk).await {
            Ok(None) => {}
            Ok(Some(permit)) => match held.as_mut() {
                Some(held) => held.merge(permit),
                None => held = Some(permit),
            },
            Err(()) => {
                short_of_budget = true;
                builder.stop(EndReason::RateLimited);
                break;
            }
        }
        if !builder.offer(Some(RangeItem { payload: payload.into(), hash, parent })) {
            break;
        }
        served += 1;
        bytes += len;
        unpaid = unpaid.saturating_sub(whole);
        if allowance.spent(served as usize, len) {
            builder.stop(EndReason::RateLimited);
            break;
        }
    }
    allowance.spent(0, unpaid);
    (builder.into_reply(), ServedRange { rlps: Vec::new(), held, short_of_budget, ceiling, restored })
}

/// What a `commit_qc/1` server reads, over the execution layer's canonical
/// chain up to the committed ceiling and the engine's persisted commit QC.
struct ElCommitQcSource<'a, E> {
    el: &'a E,
    head: u64,
    last: Option<n42_h2_wire::h2_wire::H2QuorumCertificate>,
}

impl<E: ExecutionLayer> n42_h2_net::sync_v11::commit_qc::CommitQcSource for ElCommitQcSource<'_, E> {
    fn committed_head(&self) -> u64 {
        self.head
    }

    async fn canonical_header(&self, number: u64) -> Option<Header> {
        self.el.header_by_number(number).await.ok().flatten()
    }

    async fn header_by_hash(&self, hash: B256) -> Option<Header> {
        self.el.header_by_hash(hash).await.ok().flatten()
    }

    fn last_committed_qc(&self) -> Option<n42_h2_wire::h2_wire::H2QuorumCertificate> {
        self.last.clone()
    }
}

/// [`serve_range`], each block's bytes taken from the asking peer's byte
/// bucket (sync standard §6.3) as it is read: the reply ends cleanly after
/// the block that empties it.
async fn serve_range_metered<E: ExecutionLayer>(
    el: &E,
    request: n42_h2_net::RangeRequest,
    budget: &Arc<tokio::sync::Semaphore>,
    ceiling: ServeCeiling,
    allowance: range_room::Allowance,
) -> ServedRange {
    let (ceiling, restored) = resolve_serve_ceiling(el, ceiling).await;
    let count = request
        .count
        .min(MAX_RANGE_BLOCKS)
        .min(MAX_SERVED_RANGE_BLOCKS)
        .min(ceiling.saturating_add(1).saturating_sub(request.start));
    let mut rlps = Vec::new();
    let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let mut short_of_budget = false;
    let mut bytes = 0usize;
    // The whole range in one read when the execution layer offers it
    // (`n42Engine_blocksByRange`); block by block otherwise. Either way each
    // block goes through the same caps below, in order.
    // One read is held to BULK_RANGE_READ_BYTES (its answer is hex inside
    // JSON); a reply it leaves short is asked on from where it ended.
    let floor = serve_floor(el).await;
    let most = allowance.most_read(n42_h2_net::MAX_RANGE_REPLY_BYTES);
    let mut unpaid = 0;
    let mut bulk = match el.blocks_by_range(request.start, count, most).await {
        Ok(Some(blocks)) => {
            unpaid = blocks.iter().map(transaction_bytes).sum();
            Some(blocks.into_iter())
        }
        Ok(None) => None,
        Err(err) => {
            debug!(target: "n42.h2.node", %err, "execution layer could not read the range in one call; block by block");
            None
        }
    };
    for number in request.start..request.start.saturating_add(count) {
        if below_serve_floor(number, floor) {
            break;
        }
        let read = match bulk.as_mut() {
            Some(blocks) => match blocks.next().filter(|block| block.header.number == number) {
                // The read ended after its first block, for its bytes: the
                // second is read on its own.
                None if rlps.len() == 1 => el.block_by_number(number).await.inspect(|block| unpaid += block.as_ref().map_or(0, transaction_bytes)),
                block => Ok(block),
            },
            None => el.block_by_number(number).await.inspect(|block| unpaid += block.as_ref().map_or(0, transaction_bytes)),
        };
        match read {
            Ok(Some(block)) => {
                let rlp = n42_h2_net::encode_block_rlp_raw(
                    &block.header,
                    &block.transactions,
                    &withdrawals_to_rewards(block.withdrawals.as_deref().unwrap_or(&[])),
                    None,
                );
                let whole = transaction_bytes(&block);
                drop(block);
                if !range_reply_takes(rlps.len(), bytes, rlp.len()) {
                    break;
                }
                // The shared byte budget, in KiB: a reply it cannot cover in
                // full is cut short, which the asker reads as a short window.
                match allowance.room(budget, rlps.len(), bytes, rlp.len(), &mut bulk).await {
                    Ok(None) => {}
                    Ok(Some(permit)) => match held.as_mut() {
                        Some(held) => held.merge(permit),
                        None => held = Some(permit),
                    },
                    Err(()) => {
                        short_of_budget = true;
                        break;
                    }
                }
                bytes = bytes.saturating_add(rlp.len());
                unpaid = unpaid.saturating_sub(whole);
                let spent = allowance.spent(rlps.len() + 1, rlp.len());
                rlps.push(rlp);
                if spent {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                debug!(target: "n42.h2.node", number, %err, "execution layer could not serve a block");
                break;
            }
        }
    }
    allowance.spent(0, unpaid);
    ServedRange { rlps, held, short_of_budget, ceiling, restored }
}

/// What a block read and not sent counts in a peer's byte bucket.
fn transaction_bytes(block: &n42_h2_execution::ChainBlock) -> usize {
    block.transactions.iter().map(|tx| tx.len()).sum()
}

/// The highest block a range reply may carry: the committed height (v1
/// serves committed blocks only, sync standard Q-S5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServeCeiling {
    /// The height, known.
    Height(u64),
    /// The block of the commit restored at start, whose number the
    /// execution layer gives, and the height while it does not hold it.
    Block(B256, u64),
}

/// A range reply and the share of [`MAX_SERVE_BYTES`] it holds until it is
/// dropped.
#[derive(Debug)]
struct ServedRange {
    rlps: Vec<Vec<u8>>,
    /// Never read: given back to the budget when the reply is dropped.
    #[allow(dead_code)]
    held: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The budget ran out before the reply was complete.
    short_of_budget: bool,
    /// The committed height the reply was capped at.
    ceiling: u64,
    /// The restored commit's block and number, when this reply looked it up.
    restored: Option<(B256, u64)>,
}

/// A share of `budget` (KiB permits) for a reply of `bytes`, or none while
/// the budget cannot cover it. A reply larger than the whole budget asks
/// for all of it rather than never being served. Fills now go through
/// [`FillBudget`]; the R2-I6 budget tests still use it.
#[cfg(test)]
fn reply_permit(budget: &Arc<tokio::sync::Semaphore>, bytes: usize) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let kib = bytes.div_ceil(1024).clamp(1, MAX_FILL_SERVE_BYTES >> 10);
    Arc::clone(budget).try_acquire_many_owned(u32::try_from(kib).unwrap_or(u32::MAX)).ok()
}

/// The shares of the fill budget one peer may hold: 64 MiB of 512, still
/// two of the largest bodies a 5M-tier block has carried.
const FILL_PEER_SHARES: usize = 8;

/// Peers with a share kept before the idle ones are dropped: one connected
/// again after its disconnect was seen would otherwise stay for good.
const MAX_FILL_PEERS: usize = 1024;

/// The fill and block-by-hash byte budget (KiB permits), and each peer's
/// share of it: one peer asking for large bodies faster than libp2p sends
/// them holds its share, not every reply's (audit 2026-10 round 3, R3-G2).
#[derive(Debug)]
struct FillBudget {
    total: Arc<tokio::sync::Semaphore>,
    per_peer: std::collections::HashMap<PeerId, Arc<tokio::sync::Semaphore>>,
    total_kib: usize,
    peer_kib: usize,
}

impl FillBudget {
    fn new(total_kib: usize) -> Self {
        Self {
            total: Arc::new(tokio::sync::Semaphore::new(total_kib)),
            per_peer: std::collections::HashMap::new(),
            total_kib,
            peer_kib: (total_kib / FILL_PEER_SHARES).max(1),
        }
    }

    /// A reply of `bytes` to `peer`, held against both its share and the
    /// whole, or none while either cannot cover it. A reply larger than a
    /// share asks for all of it rather than never being served.
    fn permit(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Option<(tokio::sync::OwnedSemaphorePermit, tokio::sync::OwnedSemaphorePermit)> {
        if self.per_peer.len() >= MAX_FILL_PEERS && !self.per_peer.contains_key(&peer) {
            let whole = self.peer_kib;
            self.per_peer.retain(|_, share| share.available_permits() < whole);
        }
        let peer_kib = self.peer_kib;
        let share = self.per_peer.entry(peer).or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(peer_kib)));
        let kib = bytes.div_ceil(1024).max(1);
        let take = |budget: &Arc<tokio::sync::Semaphore>, cap: usize| {
            Arc::clone(budget).try_acquire_many_owned(u32::try_from(kib.min(cap)).unwrap_or(u32::MAX)).ok()
        };
        let own = take(share, peer_kib)?;
        Some((own, take(&self.total, self.total_kib)?))
    }

    /// Drops a peer's share; replies still held keep theirs until sent.
    fn forget(&mut self, peer: &PeerId) {
        self.per_peer.remove(peer);
    }
}

/// Header QCs that verified, keyed by the hash of their bytes, oldest
/// dropped first. Consecutive headers mostly embed the same committed QC,
/// and the live path checks the header of every block it votes on: without
/// it that is a BLS aggregate verification per block (R3-C2).
#[derive(Debug, Default)]
struct VerifiedHeaderQcs {
    by_bytes: std::collections::HashMap<B256, QuorumCertificate>,
    order: std::collections::VecDeque<B256>,
}

impl VerifiedHeaderQcs {
    /// QCs kept: a few epochs' worth of commits a lagging header may name.
    const CAPACITY: usize = 64;

    fn get(&self, key: &B256) -> Option<QuorumCertificate> {
        self.by_bytes.get(key).cloned()
    }

    fn insert(&mut self, key: B256, qc: QuorumCertificate) {
        if self.by_bytes.insert(key, qc).is_none() {
            self.order.push_back(key);
            if self.order.len() > Self::CAPACITY
                && let Some(oldest) = self.order.pop_front()
            {
                self.by_bytes.remove(&oldest);
            }
        }
    }
}

/// The first block this node serves a peer (CP1 section 7): the execution
/// layer's lowest available block, H+1 on one initialised from a snapshot at
/// H, whose blocks below are placeholders (dummy headers, empty bodies). 0
/// when the layer cannot say, which serves as before.
async fn serve_floor<E: ExecutionLayer>(el: &E) -> u64 {
    el.lowest_available_block().await.unwrap_or_else(|err| {
        debug!(target: "n42.h2.node", %err, "execution layer could not give its lowest available block");
        0
    })
}

/// Whether block `number` is below the serve floor: answered as unknown. The
/// genesis is stored for real and always served.
const fn below_serve_floor(number: u64, floor: u64) -> bool {
    number != 0 && number < floor
}

/// The block RLP one bulk range read asks the execution layer for at most:
/// the answer travels hex-encoded in JSON, so 32 MiB of blocks is a 64 MB
/// response, well inside the auth server's limit.
const BULK_RANGE_READ_BYTES: usize = 32 << 20;

/// Whether a range reply holding `blocks` blocks of `bytes` takes one more
/// of `next` bytes: always the first, then while the total stays within
/// [`n42_h2_net::MAX_RANGE_REPLY_BYTES`].
const fn range_reply_takes(blocks: usize, bytes: usize, next: usize) -> bool {
    blocks == 0 || bytes.saturating_add(next) <= n42_h2_net::MAX_RANGE_REPLY_BYTES
}

/// A block by hash as gov5 block RLP, from the execution layer.
async fn block_from_execution_layer<E: ExecutionLayer>(el: &E, hash: B256) -> Option<alloy_primitives::Bytes> {
    match el.block_by_hash(hash).await {
        Ok(Some(block)) if below_serve_floor(block.header.number, serve_floor(el).await) => None,
        Ok(Some(block)) => Some(alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(
            &block.header,
            &block.transactions,
            &withdrawals_to_rewards(block.withdrawals.as_deref().unwrap_or(&[])),
            None,
        ))),
        Ok(None) => None,
        Err(err) => {
            debug!(target: "n42.h2.node", ?hash, %err, "execution layer could not serve a block");
            None
        }
    }
}

/// Named transactions of a block, from the execution layer, and the bytes of
/// all the transactions read for them.
async fn txns_from_execution_layer<E: ExecutionLayer>(
    el: &E,
    request: &n42_h2_net::BlockTxnsRequest,
) -> (n42_h2_net::BlockTxnsReply, usize) {
    let mut read = 0;
    let reply = match el.block_by_hash(request.hash).await {
        Ok(Some(block)) if below_serve_floor(block.header.number, serve_floor(el).await) => {
            Err(format!("block {} is not here", request.hash))
        }
        Ok(Some(block)) => {
            read = transaction_bytes(&block);
            named_txns(&block.transactions, request)
        }
        Ok(None) => Err(format!("block {} is not here", request.hash)),
        Err(err) => Err(err.to_string()),
    };
    debug!(
        target: "n42.h2.node",
        hash = ?request.hash,
        wanted = request.indices.len(),
        served = reply.as_ref().map(Vec::len).unwrap_or(0),
        "peer asked for named transactions; execution layer consulted"
    );
    (reply, read)
}

/// `N42_H2_TRACE_MSGS=1`: one info line per consensus message sent or
/// received, with its kind and view, so a round's hops can be timed across
/// the fleet's logs (all on one clock when the fleet is on one box).
/// `N42_VOTE_AGGREGATE_VERIFY=1`: batched vote verification on a leader.
fn vote_aggregate_from_env() -> bool {
    vote_aggregate_default(n42_h2_consensus::VoteRules::TODAY)
}

/// `N42_VOTE_AGGREGATE_VERIFY` under `rules`: off by default, on by default
/// on a profile-1 chain (gate 5 of the standard needs batched vote
/// verification before 100 validators).
fn vote_aggregate_default(rules: n42_h2_consensus::VoteRules) -> bool {
    n42_env::flag("N42_VOTE_AGGREGATE_VERIFY", rules.profile1)
}

fn trace_messages() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_H2_TRACE_MSGS").is_ok_and(|v| v == "1"))
}

const fn message_kind(message: &n42_h2_primitives::consensus::ConsensusMessage) -> &'static str {
    use n42_h2_primitives::consensus::ConsensusMessage as M;
    match message {
        M::Proposal(_) => "proposal",
        M::Vote(_) => "vote",
        M::CommitVote(_) => "commit_vote",
        M::PrepareQC(_) => "prepare_qc",
        M::Timeout(_) => "timeout",
        M::NewView(_) => "new_view",
        M::Decide(_) => "decide",
    }
}

const fn transport_event_kind(event: &TransportEvent) -> &'static str {
    match event {
        TransportEvent::Envelope { .. } => "envelope",
        TransportEvent::Native { .. } => "native",
        TransportEvent::DirectVote { .. } => "direct_vote",
        TransportEvent::Rejected { .. } => "rejected",
        TransportEvent::Transactions { .. } => "transactions",
        TransportEvent::Block { .. } | TransportEvent::BodyChecked { .. } | TransportEvent::BodyRefused { .. } => "block",
        TransportEvent::BodyDropped { .. } => "body_dropped",
        TransportEvent::RangeRequest { .. } => "range_request",
        TransportEvent::RangeV2Request { .. } => "range_v2_request",
        TransportEvent::CommitQcRequest { .. } => "commit_qc_request",
        TransportEvent::ConsensusMsgRequest { .. } => "consensus_msg_request",
        TransportEvent::ConsensusMsgSent { .. } => "consensus_msg_sent",
        _ => "other",
    }
}

/// Whether a peer refused a range because it is over a quota of its own:
/// "server busy" over `/1`, `RATE_LIMITED` (0x04) over `/2`.
fn says_busy(reason: &str) -> bool {
    reason.contains("busy") || reason.starts_with("remote returned code 0x04")
}

/// `N42_BODY_REQUEST_GRACE_MS`: how long a follower waits for a proposal's
/// body to arrive on its own (the leader's push, the block topic) before
/// asking peers for it. Default 120 ms; 0 asks at once, as before.
fn body_request_grace() -> Duration {
    static MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    Duration::from_millis(*MS.get_or_init(|| {
        n42_env::parse("N42_BODY_REQUEST_GRACE_MS", 120)
    }))
}

/// The committed height when a build on a parent at `parent_number` would
/// fork below it, `None` when the parent is at or above it (or nothing is
/// committed yet).
fn stale_build_parent(parent_number: u64, committed: Option<u64>) -> Option<u64> {
    committed.filter(|&committed| parent_number < committed)
}

#[cfg(test)]
mod tests {
    /// mxv2: rs2 (no payload builder) led VIEW 112 and logged
    /// `proposed=false` with "proposed; the votes did not arrive"; rs1 led
    /// VIEW 360 at its floor, sent nothing, and logged `proposed=true`. The
    /// reason now follows the flag: only a broadcast proposal blames the
    /// votes.
    #[test]
    fn the_view_timeout_reason_follows_whether_a_proposal_went_out() {
        use super::view_timeout_reason as reason;
        assert_eq!(reason(true, true, None, true, true), "proposed; the votes did not arrive");
        assert_eq!(reason(true, false, None, false, true), "led this view; this node does not propose (no payload builder)");
        assert_eq!(
            reason(true, false, None, true, false),
            "led this view; the engine would not propose (vote floor, halt or a vote already cast)"
        );
        assert_eq!(reason(true, false, Some("the attribute builder declined"), true, true), "the attribute builder declined");
        assert_eq!(reason(true, false, None, true, true), "led this view; no proposal was sent");
        assert_eq!(reason(false, false, None, true, true), "not this node's view to lead");
    }

    #[test]
    fn a_pulled_head_in_the_unproven_tail_is_not_committed() {
        assert!(super::pulled_head_proven(None, 40), "nothing unproven");
        assert!(super::pulled_head_proven(Some(41), 40), "below the unproven tail");
        assert!(!super::pulled_head_proven(Some(41), 41), "the tail's first block");
        assert!(!super::pulled_head_proven(Some(30), 40), "above the proven height");
    }

    #[test]
    fn a_build_ahead_below_the_committed_height_is_stale() {
        use super::stale_build_parent;
        assert_eq!(stale_build_parent(1020, Some(1023)), Some(1023), "loop351 X9j's handover");
        assert_eq!(stale_build_parent(1023, Some(1023)), None, "the committed block is the parent");
        assert_eq!(stale_build_parent(1024, Some(1023)), None, "an own block above it");
        assert_eq!(stale_build_parent(5, None), None, "nothing committed yet");
    }

    #[test]
    fn serve_slots_hold_each_peer_and_the_total_to_their_share() {
        use super::{slots_taken, ServeSlot, ServeSlots};
        let slots = ServeSlots::shared(2, 3);
        let one = super::PeerId::random();
        let first = ServeSlot::take(&slots, one).expect("within the share");
        let second = ServeSlot::take(&slots, one).expect("within the share");
        assert!(ServeSlot::take(&slots, one).is_none(), "a peer past its share is refused");
        drop(first);
        let again = ServeSlot::take(&slots, one).expect("a slot given back is usable again");
        let other = ServeSlot::take(&slots, super::PeerId::random()).expect("another peer");
        assert!(ServeSlot::take(&slots, super::PeerId::random()).is_none(), "the total is capped");
        assert_eq!(slots_taken(&slots), 3);
        drop((second, again, other));
        assert_eq!(slots_taken(&slots), 0);
        assert!(slots.lock().unwrap().per_peer.is_empty());
    }

    #[test]
    fn a_range_reply_is_capped_by_bytes_but_always_carries_a_block() {
        use super::range_reply_takes as takes;
        let cap = n42_h2_net::MAX_RANGE_REPLY_BYTES;
        assert!(takes(0, 0, cap * 2), "the first block always goes");
        assert!(takes(1, cap / 2, cap / 2));
        assert!(!takes(1, cap / 2, cap / 2 + 1));
        assert!(!takes(3, usize::MAX, 1));
    }

    #[test]
    fn catch_up_target_is_capped_near_the_tip() {
        use super::capped_catch_up_target as cap;
        assert_eq!(cap(u64::MAX, 100, 1), 108);
        assert_eq!(cap(1_000_000_000_000, 100, 2), 116);
        assert_eq!(cap(103, 100, 1), 103);
        assert_eq!(cap(u64::MAX, u64::MAX - 1, 8), u64::MAX);
    }

    #[test]
    fn far_ahead_blocks_parse() {
        use super::{far_ahead_blocks_from as f, FAR_AHEAD_BLOCKS};
        assert_eq!(f(None), FAR_AHEAD_BLOCKS);
        assert_eq!(f(Some("2")), 2);
        assert_eq!(f(Some("8")), 8);
        assert_eq!(f(Some("0")), FAR_AHEAD_BLOCKS);
        assert_eq!(f(Some("9")), FAR_AHEAD_BLOCKS);
        assert_eq!(f(Some("x")), FAR_AHEAD_BLOCKS);
    }

    use super::*;

    /// Defect 18's bound: three rounds are asked, a fourth fetches the whole
    /// body, and a report naming a position already supplied does at once.
    #[test]
    fn fill_rounds_are_bounded_and_a_resupply_falls_back_at_once() {
        let mut rounds = FillRounds::default();
        assert_eq!(rounds.next(&[1, 2, 3], 3), FillStep::Ask { round: 1 });
        rounds.supplied.extend([1, 2, 3]);
        assert_eq!(rounds.next(&[7], 3), FillStep::Ask { round: 2 });
        rounds.supplied.insert(7);
        assert_eq!(rounds.next(&[8], 3), FillStep::Ask { round: 3 });
        rounds.supplied.insert(8);
        assert_eq!(rounds.next(&[9], 3), FillStep::WholeBody { resupplied: 0 });
        assert_eq!((rounds.wanted_first, rounds.wanted_last), (3, 1));

        let mut churn = FillRounds::default();
        assert_eq!(churn.next(&[10, 11], 3), FillStep::Ask { round: 1 });
        churn.supplied.extend([10, 11]);
        assert_eq!(churn.next(&[5], 3), FillStep::Ask { round: 2 });
        churn.supplied.insert(5);
        // loop249's alternation: round one's positions asked again.
        assert_eq!(churn.next(&[10, 11], 3), FillStep::WholeBody { resupplied: 2 });
    }

    /// After a restart this node remembers no block, so the head's stamp has
    /// to come from the header the execution layer served -- never from the
    /// wall clock, which on this chain runs behind the timestamps.
    /// Defect 12's arithmetic, with the numbers loop190 Y1a node5 had: its
    /// own last block was 382 and the driver's head stayed at 381, because
    /// that block's commit was answered SYNCING and nothing ran it again.
    /// The next leader's block is 383 -- two past a tip of 381 -- so it was
    /// held, and so was every block after it, for the rest of the leg.
    #[test]
    fn a_head_one_behind_this_nodes_own_last_block_holds_everything_after_it() {
        assert!(runs_far_ahead(383, 381), "the shape of the stall");
        // With the head where it belongs, nothing is held.
        assert!(!runs_far_ahead(383, 382));
        // And the slack deferred execution needs stays: the next block
        // arrives while its parent is still executing.
        assert!(!runs_far_ahead(383, 382), "one block of slack");
        assert!(runs_far_ahead(384, 382), "two is not");
    }

    /// The layer's own height counts: head 0, layer 5 is a tip of 5, and a
    /// block 2 is no longer far ahead (E=1, the silent key).
    #[test]
    fn the_layer_height_lifts_the_tip_of_a_driver_at_genesis() {
        assert_eq!(tip_of(Some(0), None, Some(5)), Some(5));
        assert!(!runs_far_ahead(2, 5));
        assert_eq!(tip_of(Some(0), None, None), Some(0), "without the read it is far ahead");
        assert!(runs_far_ahead(2, 0));
        assert_eq!(tip_of(Some(7), Some(8), Some(5)), Some(8), "a lagging layer lowers nothing");
        assert_eq!(tip_of(None, None, Some(5)), Some(5));
    }

    /// A key silent for 16 views is named once; a vote ends the episode.
    #[test]
    fn a_silent_key_is_named_once_per_episode() {
        let mut keys = SilentKeys::default();
        let seen = |voter: u32| if voter == 4 { None } else { Some(100) };
        // The first look starts the clock; nothing is silent yet.
        assert!(keys.observe(3, 7, 0, seen).is_empty());
        assert!(keys.observe(3 + SILENT_KEY_VIEWS - 1, 7, 0, seen).is_empty());
        assert_eq!(keys.observe(3 + SILENT_KEY_VIEWS, 7, 0, seen), vec![(4, SILENT_KEY_VIEWS)]);
        assert!(keys.observe(3 + SILENT_KEY_VIEWS + 1, 7, 0, seen).is_empty(), "once");
        // It votes at view 40: the episode ends, and a new silence is named again.
        let back = |voter: u32| if voter == 4 { Some(40) } else { Some(100) };
        assert!(keys.observe(41, 7, 0, back).is_empty());
        assert!(keys.warned.is_empty());
        let gone = |voter: u32| if voter == 4 { Some(40) } else { Some(100) };
        assert_eq!(keys.observe(40 + SILENT_KEY_VIEWS, 7, 0, gone), vec![(4, SILENT_KEY_VIEWS)]);
    }

    /// A key whose votes go to the leader only (gov5) but that signs the
    /// certificates this node verifies is not silent; a key in no vote and
    /// no certificate still is.
    #[test]
    fn a_certificate_signer_is_not_named_silent() {
        let mut keys = SilentKeys::default();
        let votes = |voter: u32| (voter < 4).then_some(100);
        let certificates = |voter: u32| (voter == 4).then_some(100);
        let seen = |voter: u32| last_participation(votes(voter), certificates(voter));
        assert!(keys.observe(90, 7, 0, seen).is_empty());
        assert_eq!(
            keys.observe(90 + SILENT_KEY_VIEWS, 7, 0, seen),
            vec![(5, SILENT_KEY_VIEWS), (6, SILENT_KEY_VIEWS)],
            "only the keys absent from every vote and certificate"
        );
        assert_eq!(last_participation(Some(3), Some(9)), Some(9));
        assert_eq!(last_participation(Some(3), None), Some(3));
        assert_eq!(last_participation(None, None), None);
    }

    /// The tip is the higher of the head and the imports in flight, and
    /// exists as soon as either does.
    #[test]
    fn the_tip_is_the_furthest_of_what_the_node_knows() {
        assert_eq!(tip_of(Some(381), None, None), Some(381));
        assert_eq!(tip_of(Some(381), Some(382), None), Some(382), "an import in flight counts");
        assert_eq!(tip_of(Some(383), Some(382), None), Some(383));
        assert_eq!(tip_of(None, Some(382), None), Some(382));
        assert_eq!(tip_of(None, None, None), None, "nothing known: nothing is far ahead");
    }

    #[test]
    fn the_heads_stamp_falls_back_to_its_header() {
        let header: Header = alloy_consensus::Header { timestamp: 1_700_000_042, ..Default::default() }.into();
        assert_eq!(head_stamp(Some(1_700_000_000), Some(&header)), Some(1_700_000_000), "what the node saw wins");
        assert_eq!(head_stamp(None, Some(&header)), Some(1_700_000_042), "a restart reads the header");
        assert_eq!(head_stamp(None, None), None, "genesis, which has no parent at all");
    }

    /// The "proposal sent" line's build start: signed against the previous
    /// send (a chained build starts before it), its trigger named, and
    /// zero / "other" when nothing is known.
    #[test]
    fn the_build_start_is_measured_from_the_previous_send() {
        use n42_h2_execution::{BuildStart, BuildTrigger};
        let sent = std::time::Instant::now();
        let later = sent + std::time::Duration::from_millis(80);
        let at_send = BuildStart { at: later, trigger: BuildTrigger::Send };
        assert_eq!(build_start_fields(Some(at_send), Some(sent)), (80_000, "send"));
        let at_seal = BuildStart { at: sent, trigger: BuildTrigger::Seal };
        assert_eq!(build_start_fields(Some(at_seal), Some(later)), (-80_000, "seal"));
        let on_the_path = BuildStart { at: later, trigger: BuildTrigger::Commit };
        assert_eq!(build_start_fields(Some(on_the_path), None), (0, "commit"));
        assert_eq!(build_start_fields(None, Some(sent)), (0, "other"));
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod service_tests;

#[path = "service_checks.rs"]
mod checks;

#[path = "service_committed_head.rs"]
mod committed_head;
pub use committed_head::StartRecord;
use committed_head::NOT_ON_PLACED_CHAIN;

#[path = "service_entry_lock.rs"]
mod entry_lock;

#[path = "service_execution_halt.rs"]
mod execution_halt;

#[path = "service_taken_halt.rs"]
mod taken_halt;

#[path = "service_handover.rs"]
mod handover;

#[path = "service_lock_fetch.rs"]
mod lock_fetch;

#[path = "service_unnamed.rs"]
mod unnamed;

#[path = "service_bodies.rs"]
mod bodies;

#[path = "service_range_room.rs"]
mod range_room;
use range_room::Unserved;

#[path = "service_void_views.rs"]
mod void_views;
pub use void_views::VOID_VIEWS_WRONG;

#[path = "service_vote_floor.rs"]
mod vote_floor;

/// Whether a build that came back as a JSON `getPayload` envelope (no
/// header: the execution layer does not answer `n42Engine_getPayloadRaw`)
/// may be sealed. Not on a profile-1 chain (AM25): the header's requests hash
/// is the parent's, and an envelope's `executionRequests` are the block's
/// own, so the sealed header would carry the wrong one and every follower
/// would refuse it. The node does not propose rather than propose that.
fn envelope_seal_allowed(profile1: bool) -> Result<(), String> {
    if profile1 {
        tracing::error!(
            target: "n42.h2.node",
            "refusing to seal a profile-1 block from a JSON getPayload envelope: the execution layer does not answer \
             n42Engine_getPayloadRaw, and an envelope's requests are the block's own, not the parent's its header must carry"
        );
        return Err("profile 1: a JSON getPayload envelope cannot carry the parent's requests hash; not proposing".into());
    }
    Ok(())
}

#[cfg(test)]
mod envelope_seal_tests {
    #[test]
    fn a_profile1_block_is_never_sealed_from_a_json_envelope() {
        assert!(super::envelope_seal_allowed(true).is_err());
        assert!(super::envelope_seal_allowed(false).is_ok());
    }
}
