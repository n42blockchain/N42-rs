use alloy_primitives::B256;
use n42_h2_primitives::{
    BlsSecretKey,
    consensus::{ConsensusMessage, EntryCertificate, H2V4ChainIdentity, PrepareQC, QcDomain, QuorumCertificate, ViewNumber},
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

use super::adoption::QcCarrier;
use super::bounded_fifo::BoundedFifoMap;
use super::view_cert::CarriedQc;
use super::pacemaker::Pacemaker;
use super::quorum::{ConsensusSigningProfile, TimeoutCollector, VoteCollector};
#[cfg(test)]
use super::quorum::{commit_signing_message, signing_message, timeout_signing_message};
use super::round::{Phase, RoundState};
use super::timeout::SenderSignature;
use crate::error::{ConsensusError, ConsensusResult};
use crate::validator::{EpochManager, LeaderSelector, ValidatorSet};
use crate::vote_log::{NoopVoteLog, VoteLogWriter};

/// Per-view timing tracker for diagnosing consensus commit latency.
/// How many recent views `ConsensusEngine::voters_seen` remembers.
pub const VOTERS_SEEN_WINDOW: usize = 8;

#[derive(Debug, Clone)]
pub struct ViewTiming {
    /// When this view started (advance_to_view or engine creation).
    pub view_start: Instant,
    /// Leader: when proposal was broadcast.
    pub proposal_sent: Option<Instant>,
    /// Follower: when proposal was received.
    pub proposal_received: Option<Instant>,
    /// Follower: when vote was sent to leader.
    pub vote_sent: Option<Instant>,
    /// Leader: when PrepareQC was formed (Round 1 quorum reached).
    pub prepare_qc_formed: Option<Instant>,
    /// Follower: when PrepareQC was received and CommitVote sent.
    pub commit_vote_sent: Option<Instant>,
    /// Leader: when CommitQC was formed (Round 2 quorum reached = commit).
    pub commit_qc_formed: Option<Instant>,
    /// Number of Round 1 votes collected when PrepareQC formed.
    pub prepare_vote_count: u32,
    /// Number of Round 2 votes collected when CommitQC formed.
    pub commit_vote_count: u32,
    /// Leader: microseconds spent verifying vote signatures in this view
    /// (Round 1, Round 2, late and progress votes).
    pub verify_us: u64,
    /// Leader: signatures verified in this view (each batch member counts).
    pub verify_n: u32,
    /// Leader: same-message batch checks run (`N42_VOTE_AGGREGATE_VERIFY`).
    pub verify_batches: u32,
    /// Leader: batches that failed and fell back to one-by-one checks.
    pub verify_fallbacks: u32,
    /// The deepest the transport's inbound queue got in this view (only
    /// with the swarm off the loop, `N42_GOSSIP_OFF_LOOP`; else 0).
    pub inbound_queue_max: u32,
    /// Microseconds spent polling the libp2p swarm in this view: on the
    /// loop's transport drains when inline, on the transport's own task when
    /// off the loop.
    pub gossip_poll_us: u64,
}

impl ViewTiming {
    fn new() -> Self {
        Self {
            view_start: Instant::now(),
            proposal_sent: None,
            proposal_received: None,
            vote_sent: None,
            prepare_qc_formed: None,
            commit_vote_sent: None,
            commit_qc_formed: None,
            prepare_vote_count: 0,
            commit_vote_count: 0,
            verify_us: 0,
            verify_n: 0,
            verify_batches: 0,
            verify_fallbacks: 0,
            inbound_queue_max: 0,
            gossip_poll_us: 0,
        }
    }

    /// Adds one verification episode to this view's counters.
    pub(super) fn note_verify(&mut self, started: Instant, signatures: usize, batch: bool, fell_back: bool) {
        self.verify_us = self
            .verify_us
            .saturating_add(started.elapsed().as_micros() as u64);
        self.verify_n = self.verify_n.saturating_add(signatures as u32);
        self.verify_batches += u32::from(batch);
        self.verify_fallbacks += u32::from(fell_back);
    }

    /// Returns a human-readable summary of the timing breakdown.
    pub fn summary(&self) -> String {
        let ms = |opt: Option<Instant>| -> String {
            opt.map(|t| format!("{}ms", t.duration_since(self.view_start).as_millis()))
                .unwrap_or_else(|| "-".to_string())
        };

        // Calculate inter-stage deltas
        let prepare_delta = self.prepare_qc_formed.and_then(|pqc| {
            self.proposal_sent
                .map(|p| pqc.duration_since(p).as_millis())
        });
        let commit_delta = self.commit_qc_formed.and_then(|cqc| {
            self.prepare_qc_formed
                .map(|pqc| cqc.duration_since(pqc).as_millis())
        });
        let vote_delta = self.vote_sent.and_then(|v| {
            self.proposal_received
                .map(|p| v.duration_since(p).as_millis())
        });
        let total = self
            .commit_qc_formed
            .map(|t| t.duration_since(self.view_start).as_millis());

        let d = |opt: Option<u128>| -> String {
            opt.map(|v| format!("{v}ms"))
                .unwrap_or_else(|| "-".to_string())
        };

        if self.proposal_sent.is_some() {
            // Leader view
            format!(
                "leader proposal=@{} R1_collect={} R2_collect={} total={} votes={}+{} verify_us={} verify_n={} verify_batches={} verify_fallbacks={} inbound_queue_max={} gossip_poll_us={}",
                ms(self.proposal_sent),
                d(prepare_delta),
                d(commit_delta),
                d(total),
                self.prepare_vote_count,
                self.commit_vote_count,
                self.verify_us,
                self.verify_n,
                self.verify_batches,
                self.verify_fallbacks,
                self.inbound_queue_max,
                self.gossip_poll_us,
            )
        } else {
            // Follower view
            format!(
                "follower proposal=@{} vote_delay={} commit_vote=@{} total=@{} inbound_queue_max={} gossip_poll_us={}",
                ms(self.proposal_received),
                d(vote_delta),
                ms(self.commit_vote_sent),
                ms(self.commit_qc_formed),
                self.inbound_queue_max,
                self.gossip_poll_us,
            )
        }
    }
}

/// Maximum number of views ahead a future message can be to be buffered.
/// Messages beyond this window trigger a QC-based view jump attempt.
///
/// Exposed at the crate root so the orchestrator can rate-limit messages
/// that would force the engine into the view-jump path (which performs an
/// expensive BLS aggregate verification per message).
pub const FUTURE_VIEW_WINDOW: u64 = 50;

/// Maximum consecutive timeouts preserved across a restart (from the
/// checkpoint or the view-entry journal), so a damaged or hostile journal
/// cannot arm an absurdly long backoff. gov5 caps its journalled
/// `ConsecutiveTimeouts` at the same value.
pub const MAX_RECOVERED_CONSECUTIVE_TIMEOUTS: u32 = 128;

/// Maximum number of buffered future-view messages.
/// When exceeded, the highest-view message is evicted: the lowest views are
/// the ones the node is about to enter and needs most.
const MAX_FUTURE_MESSAGES: usize = 256;

/// Maximum number of buffered future-view messages attributed to one sender.
const MAX_FUTURE_MESSAGES_PER_SENDER: usize = 8;

/// Maximum number of buffered future-view messages for one view, at the
/// smallest. A view's share grows with its validator set (see
/// [`future_view_cap`]): 64 is below one quorum from 63 validators up.
const MAX_FUTURE_MESSAGES_PER_VIEW: usize = 64;

/// The future-buffer caps for a view whose set has `validators` members:
/// `(per view, total)`. One view holds a signature-checked message from each
/// member plus the unchecked class (`validators + 2`), so a genuine quorum of
/// either kind fits; the total holds two such views. Never below the fixed
/// floors the seven-member fleet was sized for.
const fn future_view_cap(validators: usize) -> (usize, usize) {
    let per_view = 2 * validators + 2;
    let per_view = if per_view > MAX_FUTURE_MESSAGES_PER_VIEW { per_view } else { MAX_FUTURE_MESSAGES_PER_VIEW };
    let total = 2 * per_view;
    let total = if total > MAX_FUTURE_MESSAGES { total } else { MAX_FUTURE_MESSAGES };
    (per_view, total)
}

/// Minimum number of buffered future-view messages per view that were taken
/// without a signature check (CommitVote, PrepareQC, Decide). These name a
/// sender nobody has verified, so they do not count against that sender's
/// cap; they share their own per-view class instead, FIFO within it. The
/// class grows with the view's validator set so a genuine commit quorum
/// still fits.
const MIN_FUTURE_UNCHECKED_PER_VIEW: usize = 8;

/// Events fed into the consensus engine.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // Message is the dominant hot-path variant; boxing adds unnecessary allocation
pub enum ConsensusEvent {
    /// A consensus message received from the network.
    Message(ConsensusMessage),
    /// A block has been executed and is ready for proposal (leader path).
    /// Tuple: (block_hash, tx_root_hash).
    BlockReady(B256, Option<B256>),
    /// Block data has been imported into the execution layer (follower path).
    /// Triggers the deferred vote for the pending proposal.
    BlockImported(B256),
    /// Under deferred execution (docs/PHASE_D_DEFERRED_EXECUTION.md) the
    /// execution layer has *checked* the block -- its header's execution
    /// fields equal this node's result for the parent, its transactions are
    /// includable on the parent's post-state -- and is executing it. That is
    /// what the vote attests from the fork on, so this releases the pending
    /// vote exactly as [`Self::BlockImported`] does; the import itself
    /// follows, and moves the execution layer's head.
    BlockChecked(B256),
    /// A block the execution layer refused after this node had taken it as
    /// checked (deferred execution: the vote went out on the check): its
    /// import evidence is withdrawn, so a later proposal of the same hash
    /// is checked again rather than voted for at once.
    BlockRejected(B256),
    /// AM35: the block's data, and every ancestor's, is durable on this
    /// node (answers [`EngineOutput::DurabilityWanted`]). Releases a commit
    /// vote held for it.
    BlockDurable(B256),
    /// Profile 1: the execution layer executed the block (VALID: import
    /// evidence, the CommitVote may go) but its includability check refused
    /// it, or could not say (docs/P1_INCLUDABILITY_DRAFT.md 3.1): no Round-1
    /// vote for it.
    BlockNotIncludable(B256),
    /// This node's own execution layer answered for a block this node
    /// proposed: VALID or INVALID, never the absence of an answer. Under
    /// `leader_commit_needs_own_verdict` VALID releases the leader's commit
    /// vote and INVALID ends every vote on the block and proposal on it;
    /// nothing else changes on either.
    OwnBlockVerdict {
        /// The proposed block.
        block_hash: B256,
        /// Whether the execution layer called it VALID.
        valid: bool,
    },
}

/// A vote message whose single-validator BLS signature was verified by the
/// engine's randomized batch verifier.
///
/// Fields are private so callers cannot detach the authentication result from
/// the exact message that was verified. The orchestrator may inspect the signer
/// for peer promotion, then must hand the token back to
/// [`ConsensusEngine::process_authenticated_message`].
#[derive(Debug)]
pub struct AuthenticatedConsensusMessage {
    message: ConsensusMessage,
    proof: AuthenticatedVoteProof,
}

impl AuthenticatedConsensusMessage {
    pub fn signer(&self) -> u32 {
        self.proof.signer()
    }
}

/// Exact signature domain authenticated by the batch verifier.
///
/// A CommitVote is bound to the validator-changes hash observed during batch
/// verification. Processing may mutate the proposal cache before the token is
/// consumed, so the engine must only skip individual verification while that
/// domain is still canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthenticatedVoteProof {
    Vote {
        signer: u32,
    },
    CommitVote {
        signer: u32,
        validator_changes_hash: B256,
    },
}

impl AuthenticatedVoteProof {
    fn signer(self) -> u32 {
        match self {
            Self::Vote { signer } | Self::CommitVote { signer, .. } => signer,
        }
    }
}

/// What the sync importer may make of a QC embedded in a pulled header
/// ([`ConsensusEngine::verify_sync_anchor_qc`], sync standard §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncQcVerdict {
    /// A commit-domain QC that verified against the set of its exact view:
    /// its block hash is a verified anchor.
    Anchor(Box<QuorumCertificate>),
    /// The view-0 genesis sentinel: certifies nothing. Not a fault.
    Genesis,
    /// Verifies only in the prepare (vote) domain: not an anchor, not a fault.
    PrepareDomain,
    /// No validator set is known for the QC's view: fails closed (not an
    /// anchor), without blaming the peer that served it.
    UnknownSet,
    /// Of a view inside `--consensus.void-views`: no anchor, whatever it
    /// says, and not a fault of the peer that served it.
    Void,
    /// Decodes but does not verify against a known set (bitmap length,
    /// quorum, signature in either domain): a provable fault of its server.
    Invalid(String),
}

/// A sync anchor QC's check with the engine's part done
/// ([`ConsensusEngine::sync_anchor_qc_job`]): either its verdict, or the
/// BLS checks still to run against the set of its view.
#[derive(Debug)]
pub enum SyncQcJob<'a> {
    /// Settled without a signature check.
    Done(SyncQcVerdict),
    /// The commit-domain check, and the prepare-domain one if it fails.
    Verify {
        /// The decoded QC.
        qc: Box<QuorumCertificate>,
        /// The validator set of its view.
        set: &'a ValidatorSet,
        /// The signing domain profile.
        profile: ConsensusSigningProfile,
    },
}

impl SyncQcJob<'_> {
    /// The verdict: the BLS checks, when any are left.
    pub fn verify(self) -> SyncQcVerdict {
        match self {
            Self::Done(verdict) => verdict,
            Self::Verify { qc, set, profile } => {
                match super::quorum::verify_commit_qc_with_profile(&qc, set, &B256::ZERO, profile) {
                    Ok(()) => SyncQcVerdict::Anchor(qc),
                    Err(commit_err) => {
                        if super::quorum::verify_qc_with_profile(&qc, set, profile).is_ok() {
                            SyncQcVerdict::PrepareDomain
                        } else {
                            SyncQcVerdict::Invalid(commit_err.to_string())
                        }
                    }
                }
            }
        }
    }
}

/// Actions the consensus engine requests from the outer node.
#[derive(Debug)]
pub enum EngineOutput {
    /// Broadcast a consensus message to the network.
    BroadcastMessage(ConsensusMessage),
    /// Send a message to a specific validator (e.g., vote to leader).
    SendToValidator(u32, ConsensusMessage),
    /// Request block execution for a proposed block hash.
    ExecuteBlock(B256),
    /// A block has been committed at the given view.
    BlockCommitted {
        view: ViewNumber,
        block_hash: B256,
        commit_qc: QuorumCertificate,
        /// Validator changes committed with this block (if any).
        validator_changes: Option<Vec<n42_h2_primitives::consensus::ValidatorChange>>,
    },
    /// A late Proposal recovered validator changes for an already-committed block.
    /// The orchestrator must patch any cached sync metadata for that block.
    CommittedBlockValidatorChangesRecovered {
        view: ViewNumber,
        block_hash: B256,
        validator_changes: Vec<n42_h2_primitives::consensus::ValidatorChange>,
    },
    /// View change occurred; new view started.
    ViewChanged { new_view: ViewNumber },
    /// Node is behind: detected a view gap larger than threshold.
    /// The orchestrator should initiate state sync to catch up.
    SyncRequired {
        local_view: ViewNumber,
        target_view: ViewNumber,
    },
    /// Equivocation detected after authenticating two conflicting signed
    /// consensus values from the same validator in one view.
    EquivocationDetected {
        view: ViewNumber,
        validator: u32,
        hash1: B256,
        hash2: B256,
        /// The two signed messages (E15), to be persisted by the node.
        evidence: Box<super::equivocation::EquivocationEvidence>,
    },
    /// An epoch transition has occurred. The validator set may have changed.
    EpochTransition {
        new_epoch: u64,
        validator_count: u32,
    },
    /// AM35: a commit vote for this block is held until the block's data
    /// (and every ancestor's) is durable here. The node makes it so and
    /// answers with [`ConsensusEvent::BlockDurable`]. May be emitted more
    /// than once for one block.
    DurabilityWanted(B256),
}

/// How many block header views [`ConsensusEngine::remember_header_view`]
/// keeps (FIFO): far more than the blocks in flight around one proposal.
const HEADER_VIEWS_KEPT: usize = 4096;

/// Pending proposal state. Gov5-compatible H2 participants retain this until
/// the execution layer confirms the matching block is valid.
#[derive(Debug, Clone)]
pub(super) struct PendingProposal {
    pub(super) view: ViewNumber,
    pub(super) block_hash: B256,
    /// The block the proposal's `justify_qc` certifies; the proposal has to
    /// extend it (gov5's `extendsJustify`), which is checked once the
    /// block's parent is known.
    pub(super) justify_block: B256,
    /// The view of the proposal's `justify_qc`: the lower bound (exclusive)
    /// of the block header's view (AM38 item 6).
    pub(super) justify_view: ViewNumber,
    /// P2P-OPEN row 3 (n42-52): every verified justify taken for this
    /// `(view, block)` as `(justify view, justify block)`, at most
    /// [`MAX_JUSTIFIES_PER_PROPOSAL`]. The proposer's signature does not
    /// cover the justify, so a relayed copy may carry another genuine QC;
    /// Round 1 is cast with the one whose block is the block's parent.
    /// `justify_view` / `justify_block` are the highest view kept, ties
    /// going to the latest copy (review N2); the vote reads `justifies`,
    /// and those two only stand in when it is empty (never after `new`).
    pub(super) justifies: Vec<(ViewNumber, B256)>,
}

/// P2P-OPEN row 3: verified justifies kept per pending `(view, block)`, and
/// buffered copies of one future proposal per `(view, proposer, block)`.
pub(super) const MAX_JUSTIFIES_PER_PROPOSAL: usize = 4;

/// P2P-OPEN row 3 (review N1): buffered copies of one future proposal
/// whose justify QC could not be verified (its set unknown here), per
/// `(view, proposer, block)`; within [`MAX_JUSTIFIES_PER_PROPOSAL`].
pub(super) const MAX_UNVERIFIED_COPIES_PER_PROPOSAL: usize = 2;

impl PendingProposal {
    /// A pending proposal taken with its first justify.
    pub(super) fn new(view: ViewNumber, block_hash: B256, justify_view: ViewNumber, justify_block: B256) -> Self {
        Self { view, block_hash, justify_block, justify_view, justifies: vec![(justify_view, justify_block)] }
    }

    /// The justifies to try at cast time, highest view first.
    pub(super) fn candidates(&self) -> Vec<(ViewNumber, B256)> {
        let mut all = if self.justifies.is_empty() {
            vec![(self.justify_view, self.justify_block)]
        } else {
            self.justifies.clone()
        };
        all.sort_by_key(|a| std::cmp::Reverse(a.0));
        all
    }

    /// Keeps another verified justify for this `(view, block)`. A copy
    /// already kept changes nothing; with the bound reached the lowest view
    /// makes room for a higher one, and a justify at or below every kept
    /// view is dropped: a tie never displaces a kept justify (the ruling's
    /// "evict the lowest justify view", review N3). Returns whether it was
    /// kept.
    pub(super) fn add_justify(&mut self, justify_view: ViewNumber, justify_block: B256) -> bool {
        if self.justifies.is_empty() {
            self.justifies.push((self.justify_view, self.justify_block));
        }
        if self.justifies.contains(&(justify_view, justify_block)) {
            return false;
        }
        if self.justifies.len() >= MAX_JUSTIFIES_PER_PROPOSAL {
            let Some((lowest_at, lowest)) =
                self.justifies.iter().enumerate().min_by_key(|(_, (view, _))| *view).map(|(i, j)| (i, *j))
            else {
                return false;
            };
            if justify_view <= lowest.0 {
                return false;
            }
            self.justifies.remove(lowest_at);
        }
        self.justifies.push((justify_view, justify_block));
        if let Some(&(view, block)) = self.justifies.iter().max_by_key(|(view, _)| *view) {
            self.justify_view = view;
            self.justify_block = block;
        }
        true
    }
}

/// Leader work a failed vote-log write left undone (audit 2026-10 R2-C7).
#[derive(Debug, Clone)]
pub(super) enum VoteLogRetry {
    /// The proposal of this node's own block, aborted before anything went out.
    OwnBlock { view: ViewNumber, block_hash: B256, tx_root_hash: Option<B256> },
    /// The leader's own commit vote for the PrepareQC it formed.
    LeaderCommitVote { view: ViewNumber, block_hash: B256 },
    /// A follower's Round-1 vote whose hold (check, import, header) was
    /// released but whose log write failed (v1.3.1, gov5 7fd0e31f's class):
    /// the release event does not come again, so the vote is retried here.
    Round1Vote { view: ViewNumber, block_hash: B256 },
    /// A follower's commit vote for this PrepareQC, likewise.
    CommitVote(Box<n42_h2_primitives::consensus::PrepareQC>),
}

/// The HotStuff-2 consensus engine.
///
/// An event-driven state machine that processes consensus messages and produces
/// output actions. The outer node drives it via `process_event()` and `on_timeout()`.
///
/// ## Protocol Flow
///
/// ### Optimistic path (2 rounds):
/// 1. **Propose**: Leader broadcasts `Proposal{view, block_hash, justify_qc}`
/// 2. **Vote (Round 1)**: Validators verify and send `Vote` to leader
/// 3. **PreCommit**: Leader forms QC, broadcasts `PrepareQC`
/// 4. **CommitVote (Round 2)**: Validators send `CommitVote` to leader
/// 5. **Commit**: Leader forms CommitQC, broadcasts `Decide`, advances view
///
/// ### Timeout recovery (Round 3):
/// 1. Timer expires → validator broadcasts `Timeout{view, high_qc}`
/// 2. New leader collects n-f timeouts → forms TC
/// 3. New leader broadcasts `NewView{view+1, TC}` → back to Propose
pub struct ConsensusEngine {
    pub(super) my_index: u32,
    pub(super) secret_key: BlsSecretKey,
    /// Cached public key derived from `secret_key` to avoid repeated BLS scalar
    /// multiplications in `local_validator_index_for_view` (called on every message).
    pub(super) local_public_key: n42_h2_primitives::BlsPublicKey,
    pub(super) epoch_manager: EpochManager,
    /// Consecutive views one validator leads; the chain's
    /// `hotstuff.leaderTenure`. 1 is round-robin. Every leader decision in
    /// the engine goes through [`Self::leader_index_for_view`] so that this
    /// is applied in exactly one place.
    pub(super) leader_tenure: u64,
    /// The rotate-on-timeout activation (`hotstuff.rotateOnTimeoutView`):
    /// `Some(a)` moves a TC for a view `>= a` to the next tenure window
    /// ([`LeaderSelector::view_after_timeout`]); `None` is the classic
    /// `view + 1`. Chain configuration, like the tenure: never persisted,
    /// set once before the engine runs.
    pub(super) rotate_on_timeout_from: Option<u64>,
    /// The chain's genesis `epochLength` (views; 0 = none) the rotated view
    /// is clamped to. Explicit rather than read from `epoch_manager`, whose
    /// length a node may run at 0 while gov5 runs the genesis value: the
    /// view sequence must be the same on every client either way.
    pub(super) rotate_epoch_length: u64,
    /// Explicitly selected signing domain. Native is the safe default; H2-v4
    /// is enabled only for gov5 participant mode.
    pub(super) signing_profile: ConsensusSigningProfile,
    /// **Bench only, unsafe.** Under the H2-v4 profile vote on a proposal the
    /// moment it is verified, before the block is executed, as the native
    /// profile does -- an R1 vote then no longer attests execution. Bounds
    /// what deferred execution (`docs/PHASE_D_DEFERRED_EXECUTION.md`) would
    /// give the cycle before any header changes.
    pub(super) vote_before_import: bool,
    /// gov5's `hotstuff.twoPhaseVoteGate`: a PrepareQC no longer proves its
    /// voters executed the block, so this node's commit vote waits for the
    /// block's import (audit 2026-10 R2-C9). Round 1 stays import-gated
    /// here, which is stricter than gov5's two-phase Round 1.
    pub(super) two_phase_vote_gate: bool,
    /// The profile-1 vote rules ([`crate::VoteRules`]); the default is
    /// today's behaviour.
    pub(super) vote_rules: crate::VoteRules,
    /// Blocks this node's execution layer has imported (executed), as opposed
    /// to only checked: what the profile-1 CommitVote waits for. Bounded with
    /// `imported_blocks`, of which it is a subset.
    pub(super) executed_blocks: HashSet<B256>,
    /// Profile 1: blocks executed here whose includability check refused
    /// them (`BlockNotIncludable`); never voted for in Round 1.
    pub(super) not_includable_blocks: HashSet<B256>,
    /// The PrepareQC whose commit vote the two-phase gate holds.
    pub(super) held_prepare_qc: Option<PrepareQC>,
    /// AM35: blocks whose data (and every ancestor's) the node reported
    /// durable ([`ConsensusEvent::BlockDurable`]); bounded by
    /// `durable_fifo`.
    pub(super) durable_blocks: HashSet<B256>,
    /// Insertion order of `durable_blocks`, for its bound.
    pub(super) durable_fifo: VecDeque<B256>,
    /// AM35: the leader's own commit vote, held until its block is durable:
    /// (view, block hash).
    pub(super) held_leader_commit: Option<(ViewNumber, B256)>,
    /// The own execution layer's verdicts on this node's own blocks.
    pub(super) own_verdicts: super::own_verdict::OwnVerdicts,
    /// AM35: the highest lock seen whose block was durable here (or the
    /// lock this node restarted with): what the vote log and the checkpoint
    /// write while the current lock names a block not durable here.
    pub(super) durable_lock: QuorumCertificate,
    /// Outputs `emit` could not put in a full output channel, in order. The
    /// channel's consumer is the task that runs this engine, so waiting for
    /// it to drain cannot work; nothing is dropped instead, and the consumer
    /// moves these on with [`Self::release_outputs`] as it drains.
    output_overflow: std::sync::Mutex<VecDeque<EngineOutput>>,
    /// The restored `last_committed_qc` when the node found at load that it
    /// does not verify (a corrupt checkpoint): no shortcut trusts it as
    /// already verified. `None`: the committed QC is trusted as before.
    unverified_committed_qc: Option<QuorumCertificate>,
    pub(super) round_state: RoundState,
    pub(super) pacemaker: Pacemaker,
    pub(super) vote_collector: Option<VoteCollector>,
    pub(super) commit_collector: Option<VoteCollector>,
    pub(super) timeout_collector: Option<TimeoutCollector>,
    /// Verified timeout votes for future views, keyed by their exact view.
    /// These may produce a TC only when the validator set for that view is
    /// known without epoch fallback and this node is the next-view leader.
    pub(super) future_timeout_collectors: HashMap<ViewNumber, TimeoutCollector>,
    /// Each sender's highest verified future-view timeout: the weak
    /// synchronizer joins the (f+1)-th highest of these views (gov5's
    /// `futureTimeouts`). Keyed by validator index, so bounded by the set.
    pub(super) future_timeout_views: HashMap<u32, ViewNumber>,
    /// QC formed from Round 1 votes (used to broadcast PrepareQC).
    pub(super) prepare_qc: Option<QuorumCertificate>,
    /// Saved PrepareQC piggybacked into the next Proposal (chained mode).
    pub(super) previous_prepare_qc: Option<QuorumCertificate>,
    pub(super) output_tx: mpsc::Sender<EngineOutput>,
    /// Pending proposal awaiting block data import (follower path).
    pub(super) pending_proposal: Option<PendingProposal>,
    /// Block hashes imported before their matching proposal arrived.
    pub(super) imported_blocks: HashSet<B256>,
    /// Insertion order for bounded imported-block eviction. H2 import evidence
    /// survives view changes because a new leader can repropose the same block.
    pub(super) imported_block_fifo: VecDeque<B256>,
    /// Parent hash of every imported block still in `imported_blocks`, as the
    /// orchestrator reported it; what the extends rule reads.
    pub(super) imported_parents: HashMap<B256, B256>,
    /// The genesis block's hash: the block the genesis QC certifies, which
    /// the extends rule reads under profile 1 (zero: not known, see
    /// [`Self::set_genesis_block`]).
    pub(super) genesis_block: B256,
    /// A signature or certificate in the message being processed that did
    /// not verify where the message is dropped quietly; reported as
    /// [`ConsensusError::Unauthenticated`] once the message is done.
    pub(super) unauthenticated: Option<(ViewNumber, &'static str)>,
    /// Tracks which block hash each validator voted for (equivocation detection).
    /// Tracks R1 (Vote) per validator per view for equivocation detection.
    /// Keyed by the voted block hash; the value keeps the first signed vote as
    /// evidence (E15).
    pub(super) equivocation_tracker: super::equivocation::EquivocationTracker,
    /// Tracks R2 (CommitVote) per validator per view for equivocation detection.
    pub(super) commit_equivocation_tracker: super::equivocation::EquivocationTracker,
    /// Round-1 votes of closed views this node led, for the conflicts that
    /// arrive after the view (E15; [`super::equivocation::LateTracker`]).
    pub(super) late_votes: super::equivocation::LateTracker,
    /// Commit votes of closed views, for the conflicts that arrive after the
    /// CommitQC (E15).
    pub(super) late_commit_votes: super::equivocation::LateTracker,
    /// Proposals of closed views, for a second proposal that arrives after
    /// the view (E15).
    pub(super) late_proposals: super::equivocation::LateTracker,
    /// Member-wide vote and commit-vote evidence for views this node does
    /// not lead (RULING-flood-phase2 section 7;
    /// [`super::member_equivocation`]).
    pub(super) member_equivocation: super::member_equivocation::MemberEquivocation,
    /// Tracks the signed-message commitment per proposer in the current view,
    /// with the first signed proposal as evidence. The commitment includes
    /// validator changes, so reusing a block hash with a different
    /// reconfiguration payload is still detected.
    pub(super) proposal_equivocation_tracker: super::equivocation::EquivocationTracker,
    /// The signed-message commitment of the proposal this view has taken;
    /// a repeat of it (any peer can replay the leader's) is dropped.
    pub(super) processed_proposal: Option<B256>,
    /// Leader work a failed vote-log write left undone, retried before the
    /// next event (audit 2026-10 R2-C7).
    pub(super) vote_log_retry: Option<VoteLogRetry>,
    /// The committed-head vote rule (Profile 1; [`super::committed_head`]).
    pub(super) committed_head: super::committed_head::CommittedHeadRule,
    /// Set while [`Self::retry_vote_log_work`] runs: its failures do not
    /// lengthen the run that halts voting.
    pub(super) vote_log_retrying: bool,
    /// Buffer for messages arriving for future views (within FUTURE_VIEW_WINDOW).
    pub(super) future_msg_buffer: Vec<(ViewNumber, ConsensusMessage)>,
    /// P2P-OPEN row 3 (review N1): digests of buffered future proposals
    /// whose justify QC could not be verified on arrival (its set is not
    /// known here). Such a copy never evicts a verified one.
    pub(super) future_unverified_proposals: HashSet<B256>,
    /// Which validators' Round 1 votes this node, as leader, has verified,
    /// per recent view -- including votes that arrive after the view's QC
    /// formed and after the view advanced, which the protocol otherwise
    /// discards. A leader reads it to see whether the followers outside the
    /// quorum are keeping up (see `voters_seen`); nothing in the protocol's
    /// safety depends on it.
    pub(super) voters_seen: HashMap<ViewNumber, HashSet<u32>>,
    /// The highest certificate view in which each validator index (of the
    /// current set) signed a QC or TC this node verified. A gov5 member sends
    /// its votes only to the leader, so a node that is not that leader sees
    /// them only as certificate signers; the silent-key diagnostic reads this
    /// beside `voters_seen`. Diagnostic only; nothing in safety reads it.
    pub(super) cert_signers_seen: HashMap<u32, ViewNumber>,
    /// Proposals this node received but had not imported when their view
    /// passed, so never voted for. When the import completes a *progress
    /// vote* goes to that view's leader (see `progress_vote_message`), if
    /// `progress_votes` is on. Bounded to the last few views.
    pub(super) withheld_votes: VecDeque<PendingProposal>,
    /// Whether to send progress votes; set by a node running the stragglers'
    /// grace, off otherwise (a gov5 peer would only log the failed signature).
    pub(super) progress_votes: bool,
    /// `N42_VOTE_AGGREGATE_VERIFY`: a leader verifies Round 1 and Round 2
    /// votes in same-message batches at the orchestrator's drain boundary
    /// (`queue_vote` / `flush_votes`) instead of one pairing per vote.
    pub(super) vote_aggregate: bool,
    /// Votes for the current view waiting for their batch (`vote_aggregate`).
    pub(super) vote_queue: Vec<ConsensusMessage>,
    /// Round 1 votes that arrived after their view's PrepareQC or after the
    /// view passed, kept *unverified* for the voters ledger
    /// (`vote_aggregate`); verified only when the straggler rule asks
    /// (`settle_voters_seen`). Bounded per view and to the ledger's window.
    pub(super) parked_votes: HashMap<ViewNumber, Vec<super::vote_batch::ParkedVote>>,
    /// Per-view timing for commit latency diagnosis.
    pub(super) view_timing: ViewTiming,
    /// The Round 1 vote this node last sent, sent again with each repeated
    /// timeout of its view (gov5 `timeout.go`; audit 2026-10 round 3, R3-C3).
    pub(super) last_vote: Option<n42_h2_primitives::consensus::Vote>,
    /// Timing from the last committed view (preserved across advance_to_view).
    last_committed_timing: Option<ViewTiming>,
    /// `validator_changes_hash` per pending proposal, captured at process_proposal
    /// (or on_block_ready for the leader). Looked up at R2 commit-vote signing
    /// time so the same `changes_hash` enters the BLS message that
    /// `verify_commit_qc` will check on the receiving side.
    pub(super) pending_changes_hashes: BoundedFifoMap<B256, B256>,
    /// AM38 item 6: the view each known block header carries (gov5's
    /// `N42H` extra data), recorded by the service with
    /// [`ConsensusEngine::remember_header_view`].
    pub(super) header_views: BoundedFifoMap<B256, ViewNumber>,
    /// AM46: the header time (s) of each known block, recorded by the
    /// service with [`ConsensusEngine::remember_block_time`]; the view timer
    /// reads the one the highQC certifies (`P`).
    pub(super) block_times: BoundedFifoMap<B256, u64>,
    /// Durable last-voted-view sink, fsync'd before every R1 vote (HotStuff-2
    /// safety invariant — see `crate::vote_log`). Defaults to `NoopVoteLog`
    /// for tests / single-validator dev mode; production builds inject a
    /// file-backed implementation from the orchestrator.
    pub(super) vote_log: Arc<dyn VoteLogWriter>,
    /// Consecutive vote-log failures after which the engine returns
    /// [`ConsensusError::Fatal`] and halts its voting; `0` never does. See
    /// [`Self::set_vote_log_fatal_after`].
    vote_log_fatal_after: u32,
    /// Vote-log failures since the last write that succeeded.
    vote_log_failures_in_a_row: u32,
    /// Vote-log failures since start.
    vote_log_failures_total: u64,
    /// Timeout certificates this node formed from a timeout quorum since start.
    pub(super) tcs_formed_total: u64,
    /// Why this node no longer votes, proposes or times out, if it does not
    /// (see [`Self::halt_voting`]). It keeps following.
    voting_halted: Option<&'static str>,
    /// Set by another thread that ends the process ([`Self::stop_signing_on`]).
    signing_stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The view this leader's self-vote was recorded in ahead of its own
    /// block's seal ([`Self::reserve_proposal`]); `on_block_ready` then
    /// proposes in it without recording it again.
    /// With the view of the lock recorded beside it.
    pub(super) reserved_proposal: Option<(ViewNumber, ViewNumber)>,
    /// The view and block of the last proposal this leader emitted
    /// ([`Self::own_block_taken`]).
    pub(super) own_proposal: Option<(ViewNumber, B256)>,
    /// The highest timeout certificate this node formed or verified (its own
    /// TC, a NewView's, a piggybacked one). The service attaches it to this
    /// node's outgoing Timeouts (gov5's SyncInfo), so a peer behind it jumps
    /// in one message (AM42 item 1).
    pub(super) high_tc: Option<n42_h2_primitives::consensus::TimeoutCertificate>,
    /// The view of the last Timeout this node signed, kept so a lagging
    /// sender's stale Timeout can be answered with it (AM42 item 1).
    pub(super) last_own_timeout_view: Option<ViewNumber>,
    /// The (sender, view this node was in) pairs a stale Timeout was already
    /// answered for: one answer per pair. Views below the current one are
    /// pruned on every answer, so it holds at most one entry per validator.
    pub(super) stale_timeout_answered: std::collections::HashSet<(u32, ViewNumber)>,
    /// v1.4 V14-1: the entry-certificate journal state (see `entry_cert`).
    pub(super) entry: super::entry_cert::EntryState,
    /// The blocks consensus messages have named (see `named_blocks`).
    pub(super) names: std::sync::Mutex<super::named_blocks::NamedBlocks>,
    /// `--consensus.void-views` (see `void_views`); `None` without it.
    pub(super) void_views: Option<Arc<super::void_views::VoidGate>>,
}

/// Consecutive vote-log failures that make the engine stop, by default.
pub const DEFAULT_VOTE_LOG_FATAL_AFTER: u32 = 3;

impl ConsensusEngine {
    /// Creates a new consensus engine.
    pub fn new(
        my_index: u32,
        secret_key: BlsSecretKey,
        validator_set: ValidatorSet,
        base_timeout_ms: u64,
        max_timeout_ms: u64,
        output_tx: mpsc::Sender<EngineOutput>,
    ) -> Self {
        Self::with_epoch_manager(
            my_index,
            secret_key,
            EpochManager::new(validator_set),
            base_timeout_ms,
            max_timeout_ms,
            output_tx,
        )
    }

    /// Creates a new consensus engine with an EpochManager for dynamic validator sets.
    pub fn with_epoch_manager(
        my_index: u32,
        secret_key: BlsSecretKey,
        epoch_manager: EpochManager,
        base_timeout_ms: u64,
        max_timeout_ms: u64,
        output_tx: mpsc::Sender<EngineOutput>,
    ) -> Self {
        Self::with_epoch_manager_and_vote_log(
            my_index,
            secret_key,
            epoch_manager,
            base_timeout_ms,
            max_timeout_ms,
            output_tx,
            Arc::new(NoopVoteLog),
        )
    }

    /// Like [`Self::with_epoch_manager`] but with an explicit vote-log writer.
    /// Production builds inject a file-backed `FileVoteLog` from the orchestrator
    /// so every R1 vote is fsync'd before the signature is broadcast.
    pub fn with_epoch_manager_and_vote_log(
        my_index: u32,
        secret_key: BlsSecretKey,
        epoch_manager: EpochManager,
        base_timeout_ms: u64,
        max_timeout_ms: u64,
        output_tx: mpsc::Sender<EngineOutput>,
        vote_log: Arc<dyn VoteLogWriter>,
    ) -> Self {
        let local_public_key = secret_key.public_key();
        let committee_size = epoch_manager.current_validator_set().len() as usize;
        Self {
            my_index,
            secret_key,
            local_public_key,
            epoch_manager,
            leader_tenure: 1,
            rotate_on_timeout_from: None,
            rotate_epoch_length: 0,
            signing_profile: ConsensusSigningProfile::Native,
            vote_before_import: false,
            two_phase_vote_gate: false,
            vote_rules: crate::VoteRules::TODAY,
            genesis_block: B256::ZERO,
            executed_blocks: HashSet::new(),
            not_includable_blocks: HashSet::new(),
            held_prepare_qc: None,
            durable_blocks: HashSet::new(),
            durable_fifo: VecDeque::new(),
            held_leader_commit: None,
            own_verdicts: Default::default(),
            durable_lock: QuorumCertificate::genesis(),
            output_overflow: std::sync::Mutex::new(VecDeque::new()),
            unverified_committed_qc: None,
            round_state: RoundState::new(),
            pacemaker: Pacemaker::with_committee_size(base_timeout_ms, max_timeout_ms, committee_size),
            vote_collector: None,
            commit_collector: None,
            timeout_collector: None,
            future_timeout_collectors: HashMap::new(),
            future_timeout_views: HashMap::new(),
            prepare_qc: None,
            previous_prepare_qc: None,
            output_tx,
            pending_proposal: None,
            imported_blocks: HashSet::new(),
            imported_block_fifo: VecDeque::new(),
            imported_parents: HashMap::new(),
            unauthenticated: None,
            equivocation_tracker: HashMap::new(),
            commit_equivocation_tracker: HashMap::new(),
            late_votes: Default::default(),
            late_commit_votes: Default::default(),
            late_proposals: Default::default(),
            member_equivocation: Default::default(),
            proposal_equivocation_tracker: HashMap::new(),
            processed_proposal: None,
            vote_log_retry: None,
            committed_head: Default::default(),
            vote_log_retrying: false,
            future_msg_buffer: Vec::new(),
            future_unverified_proposals: HashSet::new(),
            voters_seen: HashMap::new(),
            cert_signers_seen: HashMap::new(),
            withheld_votes: VecDeque::new(),
            progress_votes: false,
            vote_aggregate: false,
            vote_queue: Vec::new(),
            parked_votes: HashMap::new(),
            view_timing: ViewTiming::new(),
            last_vote: None,
            last_committed_timing: None,
            pending_changes_hashes: BoundedFifoMap::new(64),
            header_views: BoundedFifoMap::new(HEADER_VIEWS_KEPT),
            block_times: BoundedFifoMap::new(HEADER_VIEWS_KEPT),
            vote_log,
            vote_log_fatal_after: DEFAULT_VOTE_LOG_FATAL_AFTER,
            vote_log_failures_in_a_row: 0,
            vote_log_failures_total: 0,
            tcs_formed_total: 0,
            voting_halted: None,
            signing_stop: None,
            reserved_proposal: None,
            own_proposal: None,
            high_tc: None,
            last_own_timeout_view: None,
            stale_timeout_answered: std::collections::HashSet::new(),
            entry: Default::default(),
            names: Default::default(),
            void_views: None,
        }
    }

    /// Creates a consensus engine with recovered state from a persisted snapshot.
    ///
    /// Restores safety invariants (locked_qc, last_committed_qc) so the node
    /// resumes with its previous locking commitments intact. Uses a `NoopVoteLog`
    /// — production callers should use [`Self::with_recovered_state_and_vote_log`].
    #[allow(clippy::too_many_arguments)] // recovery needs all safety-critical fields
    pub fn with_recovered_state(
        my_index: u32,
        secret_key: BlsSecretKey,
        epoch_manager: EpochManager,
        base_timeout_ms: u64,
        max_timeout_ms: u64,
        output_tx: mpsc::Sender<EngineOutput>,
        recovered_view: ViewNumber,
        locked_qc: QuorumCertificate,
        last_committed_qc: QuorumCertificate,
        consecutive_timeouts: u32,
        last_voted_view: ViewNumber,
    ) -> Self {
        Self::with_recovered_state_and_vote_log(
            my_index,
            secret_key,
            epoch_manager,
            base_timeout_ms,
            max_timeout_ms,
            output_tx,
            recovered_view,
            locked_qc,
            last_committed_qc,
            consecutive_timeouts,
            last_voted_view,
            // Legacy callers do not supply an R2 view. Conservatively treating
            // the last R1 view as already commit-voted can suppress one vote
            // after upgrade but cannot create a double signature.
            last_voted_view,
            Arc::new(NoopVoteLog),
        )
    }

    /// Like [`Self::with_recovered_state`] but with an explicit vote-log writer.
    #[allow(clippy::too_many_arguments)]
    pub fn with_recovered_state_and_vote_log(
        my_index: u32,
        secret_key: BlsSecretKey,
        epoch_manager: EpochManager,
        base_timeout_ms: u64,
        max_timeout_ms: u64,
        output_tx: mpsc::Sender<EngineOutput>,
        recovered_view: ViewNumber,
        locked_qc: QuorumCertificate,
        last_committed_qc: QuorumCertificate,
        consecutive_timeouts: u32,
        last_voted_view: ViewNumber,
        last_commit_voted_view: ViewNumber,
        vote_log: Arc<dyn VoteLogWriter>,
    ) -> Self {
        let safe_consecutive_timeouts =
            consecutive_timeouts.min(MAX_RECOVERED_CONSECUTIVE_TIMEOUTS);
        if safe_consecutive_timeouts != consecutive_timeouts {
            tracing::warn!(target: "n42::cl::engine",
                original = consecutive_timeouts,
                capped = safe_consecutive_timeouts,
                "recovered consecutive_timeouts exceeded sanity limit, capping"
            );
        }
        let local_public_key = secret_key.public_key();
        let committee_size = epoch_manager.current_validator_set().len() as usize;
        Self {
            my_index,
            secret_key,
            local_public_key,
            epoch_manager,
            leader_tenure: 1,
            rotate_on_timeout_from: None,
            rotate_epoch_length: 0,
            signing_profile: ConsensusSigningProfile::Native,
            vote_before_import: false,
            two_phase_vote_gate: false,
            vote_rules: crate::VoteRules::TODAY,
            genesis_block: B256::ZERO,
            executed_blocks: HashSet::new(),
            not_includable_blocks: HashSet::new(),
            held_prepare_qc: None,
            durable_blocks: HashSet::new(),
            durable_fifo: VecDeque::new(),
            held_leader_commit: None,
            own_verdicts: Default::default(),
            durable_lock: locked_qc.clone(),
            output_overflow: std::sync::Mutex::new(VecDeque::new()),
            unverified_committed_qc: None,
            round_state: RoundState::from_snapshot(
                recovered_view,
                locked_qc,
                last_committed_qc,
                safe_consecutive_timeouts,
                last_voted_view,
                last_commit_voted_view,
            ),
            pacemaker: Pacemaker::with_committee_size(base_timeout_ms, max_timeout_ms, committee_size),
            vote_collector: None,
            commit_collector: None,
            timeout_collector: None,
            future_timeout_collectors: HashMap::new(),
            future_timeout_views: HashMap::new(),
            prepare_qc: None,
            previous_prepare_qc: None,
            output_tx,
            pending_proposal: None,
            imported_blocks: HashSet::new(),
            imported_block_fifo: VecDeque::new(),
            imported_parents: HashMap::new(),
            unauthenticated: None,
            equivocation_tracker: HashMap::new(),
            commit_equivocation_tracker: HashMap::new(),
            late_votes: Default::default(),
            late_commit_votes: Default::default(),
            late_proposals: Default::default(),
            member_equivocation: Default::default(),
            proposal_equivocation_tracker: HashMap::new(),
            processed_proposal: None,
            vote_log_retry: None,
            committed_head: Default::default(),
            vote_log_retrying: false,
            future_msg_buffer: Vec::new(),
            future_unverified_proposals: HashSet::new(),
            voters_seen: HashMap::new(),
            cert_signers_seen: HashMap::new(),
            withheld_votes: VecDeque::new(),
            progress_votes: false,
            vote_aggregate: false,
            vote_queue: Vec::new(),
            parked_votes: HashMap::new(),
            view_timing: ViewTiming::new(),
            last_vote: None,
            last_committed_timing: None,
            pending_changes_hashes: BoundedFifoMap::new(64),
            header_views: BoundedFifoMap::new(HEADER_VIEWS_KEPT),
            block_times: BoundedFifoMap::new(HEADER_VIEWS_KEPT),
            vote_log,
            vote_log_fatal_after: DEFAULT_VOTE_LOG_FATAL_AFTER,
            vote_log_failures_in_a_row: 0,
            vote_log_failures_total: 0,
            tcs_formed_total: 0,
            voting_halted: None,
            signing_stop: None,
            reserved_proposal: None,
            own_proposal: None,
            high_tc: None,
            last_own_timeout_view: None,
            stale_timeout_answered: std::collections::HashSet::new(),
            entry: Default::default(),
            names: Default::default(),
            void_views: None,
        }
    }

    // ── Public accessors ──

    /// Enables gov5-compatible, chain-bound H2-v4 signatures. This does not
    /// change wire routing by itself, so observer and native nodes remain
    /// unaffected unless the participant bridge is also explicitly enabled.
    pub fn enable_h2_v4_signing(&mut self, identity: H2V4ChainIdentity) {
        self.signing_profile = ConsensusSigningProfile::H2V4(identity);
    }

    pub fn enable_gov5_legacy_signing(&mut self) {
        self.signing_profile = ConsensusSigningProfile::Gov5Legacy;
    }

    pub fn signing_profile(&self) -> ConsensusSigningProfile {
        self.signing_profile
    }

    pub fn current_view(&self) -> ViewNumber {
        self.round_state.current_view()
    }

    pub fn current_phase(&self) -> Phase {
        self.round_state.phase()
    }

    pub fn pacemaker(&self) -> &Pacemaker {
        &self.pacemaker
    }

    /// Returns a mutable reference to the pacemaker.
    ///
    /// Used by the orchestrator to extend the deadline at startup,
    /// allowing time for GossipSub mesh formation before the first proposal.
    pub fn pacemaker_mut(&mut self) -> &mut Pacemaker {
        &mut self.pacemaker
    }

    /// The public key this node signs with.
    pub const fn local_public_key(&self) -> &n42_h2_primitives::BlsPublicKey {
        &self.local_public_key
    }

    /// Returns this node's validator index.
    pub fn my_index(&self) -> u32 {
        self.my_index
    }

    pub fn validator_count(&self) -> u32 {
        self.validator_set().len()
    }

    pub fn quorum_size(&self) -> usize {
        self.validator_set().quorum_size()
    }

    /// Returns the validator index if the message carries a valid single-validator
    /// BLS signature under the validator set for that message's view.
    ///
    /// This is intentionally narrower than full consensus acceptance: it only answers
    /// "does this peer control the validator key for this message's view?" so outer layers can bind a
    /// `PeerId` to a validator identity without reusing weaker transport metadata.
    pub fn authenticated_signer(&self, msg: &ConsensusMessage) -> Option<u32> {
        match msg {
            ConsensusMessage::Proposal(proposal) => {
                let pk = self
                    .validator_set_for_view(proposal.view)
                    .get_public_key(proposal.proposer)
                    .ok()?;
                let sig_msg = self.signing_profile.proposal_message(
                    proposal.view,
                    proposal.block_hash,
                    &proposal.validator_changes,
                );
                if !self
                    .signing_profile
                    .verify_single(pk, &sig_msg, &proposal.signature)
                {
                    tracing::debug!(target: "n42::consensus", view = proposal.view, proposer = proposal.proposer, "proposal signature verification failed");
                    return None;
                }
                Some(proposal.proposer)
            }
            ConsensusMessage::Vote(vote) => {
                let pk = self
                    .validator_set_for_view(vote.view)
                    .get_public_key(vote.voter)
                    .ok()?;
                let sig_msg = self
                    .signing_profile
                    .vote_message(vote.view, vote.block_hash);
                if !self
                    .signing_profile
                    .verify_single(pk, &sig_msg, &vote.signature)
                {
                    tracing::debug!(target: "n42::consensus", view = vote.view, voter = vote.voter, "vote signature verification failed");
                    return None;
                }
                Some(vote.voter)
            }
            ConsensusMessage::CommitVote(commit_vote) => {
                let pk = self
                    .validator_set_for_view(commit_vote.view)
                    .get_public_key(commit_vote.voter)
                    .ok()?;
                // authenticated_signer is invoked from the orchestrator before
                // the engine's main message handler runs, so the proposal may
                // not be cached yet. The canonical verification re-runs in
                // process_commit_vote with the same fallback semantics.
                let changes_hash = self.cached_changes_hash(&commit_vote.block_hash);
                let sig_msg = self.signing_profile.commit_message(
                    commit_vote.view,
                    commit_vote.block_hash,
                    changes_hash,
                );
                if !self
                    .signing_profile
                    .verify_single(pk, &sig_msg, &commit_vote.signature)
                {
                    tracing::debug!(target: "n42::consensus", view = commit_vote.view, voter = commit_vote.voter, "commit_vote signature verification failed");
                    return None;
                }
                Some(commit_vote.voter)
            }
            ConsensusMessage::Timeout(timeout) => {
                let pk = self
                    .validator_set_for_view(timeout.view)
                    .get_public_key(timeout.sender)
                    .ok()?;
                let sig_msg = self.signing_profile.timeout_message(timeout.view);
                if !self
                    .signing_profile
                    .verify_single(pk, &sig_msg, &timeout.signature)
                {
                    tracing::debug!(target: "n42::consensus", view = timeout.view, sender = timeout.sender, "timeout signature verification failed");
                    return None;
                }
                Some(timeout.sender)
            }
            ConsensusMessage::NewView(new_view) => {
                let pk = self
                    .validator_set_for_view(new_view.view)
                    .get_public_key(new_view.leader)
                    .ok()?;
                let sig_msg = self.signing_profile.new_view_message(new_view.view);
                if !self
                    .signing_profile
                    .verify_single(pk, &sig_msg, &new_view.signature)
                {
                    tracing::debug!(target: "n42::consensus", view = new_view.view, leader = new_view.leader, "new_view signature verification failed");
                    return None;
                }
                Some(new_view.leader)
            }
            ConsensusMessage::PrepareQC(_) | ConsensusMessage::Decide(_) => None,
        }
    }

    /// Batch-authenticates Round 1 and Round 2 vote messages.
    ///
    /// The returned vector is position-aligned with `messages`. A `None` entry
    /// means the message was not a Vote/CommitVote, names an unknown validator,
    /// or has an invalid signature. Verification uses randomized coefficients
    /// and falls back to individual checks only to identify invalid entries.
    pub fn authenticate_vote_batch(
        &self,
        messages: Vec<ConsensusMessage>,
    ) -> Vec<Option<AuthenticatedConsensusMessage>> {
        let mut candidates = Vec::with_capacity(messages.len());
        for (position, message) in messages.iter().enumerate() {
            match message {
                ConsensusMessage::Vote(vote) => {
                    let Ok(public_key) = self
                        .validator_set_for_view(vote.view)
                        .get_public_key(vote.voter)
                    else {
                        continue;
                    };
                    candidates.push((
                        position,
                        AuthenticatedVoteProof::Vote { signer: vote.voter },
                        self.signing_profile
                            .vote_message(vote.view, vote.block_hash),
                        &vote.signature,
                        public_key,
                    ));
                }
                ConsensusMessage::CommitVote(commit_vote) => {
                    let Ok(public_key) = self
                        .validator_set_for_view(commit_vote.view)
                        .get_public_key(commit_vote.voter)
                    else {
                        continue;
                    };
                    let changes_hash = self.cached_changes_hash(&commit_vote.block_hash);
                    candidates.push((
                        position,
                        AuthenticatedVoteProof::CommitVote {
                            signer: commit_vote.voter,
                            validator_changes_hash: changes_hash,
                        },
                        self.signing_profile.commit_message(
                            commit_vote.view,
                            commit_vote.block_hash,
                            changes_hash,
                        ),
                        &commit_vote.signature,
                        public_key,
                    ));
                }
                _ => {}
            }
        }

        let signing_messages = candidates
            .iter()
            .map(|(_, _, message, _, _)| message.as_slice())
            .collect::<Vec<_>>();
        let signatures = candidates
            .iter()
            .map(|(_, _, _, signature, _)| *signature)
            .collect::<Vec<_>>();
        let public_keys = candidates
            .iter()
            .map(|(_, _, _, _, public_key)| *public_key)
            .collect::<Vec<_>>();
        let bad = self
            .signing_profile
            .batch_verify(&signing_messages, &signatures, &public_keys)
            .err()
            .unwrap_or_default()
            .into_iter()
            .collect::<HashSet<_>>();

        let mut verified_proofs = vec![None; messages.len()];
        for (candidate_position, (message_position, proof, ..)) in candidates.iter().enumerate() {
            if !bad.contains(&candidate_position) {
                verified_proofs[*message_position] = Some(*proof);
            }
        }

        messages
            .into_iter()
            .zip(verified_proofs)
            .map(|(message, proof)| {
                proof.map(|proof| AuthenticatedConsensusMessage { message, proof })
            })
            .collect()
    }

    pub fn epoch_manager(&self) -> &EpochManager {
        &self.epoch_manager
    }

    pub fn epoch_manager_mut(&mut self) -> &mut EpochManager {
        &mut self.epoch_manager
    }

    /// Re-derives `my_index` from the current validator set after an external
    /// epoch advance (e.g. during block sync).  Returns the new index, or `None`
    /// if this node is not in the current set.
    pub fn sync_local_validator_index(&mut self) -> Option<u32> {
        let new_index = self
            .epoch_manager
            .current_validator_set()
            .index_of_public_key(&self.local_public_key);
        if let Some(idx) = new_index {
            if idx != self.my_index {
                tracing::info!(
                    target: "n42::cl::engine",
                    old_index = self.my_index,
                    new_index = idx,
                    "updated my_index after epoch advance (sync)"
                );
                self.my_index = idx;
            }
        } else {
            tracing::warn!(
                target: "n42::cl::engine",
                "local key not in current validator set (sync)"
            );
        }
        new_index
    }

    /// Returns true iff `self.local_public_key` is a validator in this view's set.
    /// Used to gate consensus broadcasts so observers (or nodes whose `my_index`
    /// has not yet been re-derived after an epoch transition) do not sign messages
    /// under a foreign sender index, which would fail BLS verification on every
    /// receiver and stall the network.
    pub(super) fn is_local_validator_active_for_view(&self, view: ViewNumber) -> bool {
        self.local_validator_index_for_view(view).is_some()
    }

    /// Proposes adding a new validator, to be committed at the next CommitQC.
    ///
    /// See [`EpochManager::propose_add_validator`] for safety constraints.
    pub fn propose_add_validator(
        &mut self,
        info: crate::ValidatorInfo,
    ) -> crate::error::ConsensusResult<()> {
        self.epoch_manager.propose_add_validator(info)
    }

    /// Proposes removing a validator, to be committed at the next CommitQC.
    ///
    /// See [`EpochManager::propose_remove_validator`] for safety constraints.
    pub fn propose_remove_validator(
        &mut self,
        addr: alloy_primitives::Address,
    ) -> crate::error::ConsensusResult<()> {
        self.epoch_manager.propose_remove_validator(addr)
    }

    /// Adds one transport drain's numbers to this view's timing: the deepest
    /// inbound queue seen and the swarm poll time (see `ViewTiming`).
    pub fn note_transport(&mut self, inbound_queue_max: usize, gossip_poll_us: u64) {
        let timing = &mut self.view_timing;
        timing.inbound_queue_max = timing
            .inbound_queue_max
            .max(u32::try_from(inbound_queue_max).unwrap_or(u32::MAX));
        timing.gossip_poll_us = timing.gossip_poll_us.saturating_add(gossip_poll_us);
    }

    /// Returns the timing from the last committed view.
    pub fn last_committed_view_timing(&self) -> Option<&ViewTiming> {
        self.last_committed_timing.as_ref()
    }

    /// How many validators' Round 1 votes this node has verified for `view`,
    /// late ones included (see `voters_seen`). Zero for a view this node did
    /// not lead or that has left the window.
    pub fn voters_seen(&self, view: ViewNumber) -> usize {
        self.voters_seen.get(&view).map_or(0, HashSet::len)
    }

    /// Turns progress votes on or off; see `withheld_votes`.
    /// Never on under profile 1 ([`crate::VoteRules::progress_votes_allowed`]).
    pub fn set_progress_votes(&mut self, on: bool) {
        self.progress_votes = on && self.vote_rules.progress_votes_allowed();
    }

    /// Sets the vote rules ([`crate::VoteRules`]); once, before the engine
    /// runs. Profile 1 turns progress votes off whatever was set before.
    pub fn set_vote_rules(&mut self, rules: crate::VoteRules) {
        self.vote_rules = rules;
        if !rules.progress_votes_allowed() {
            self.progress_votes = false;
            self.withheld_votes.clear();
        }
    }

    /// Names the genesis block, the block the genesis QC certifies: under
    /// profile 1 a proposal justified by the genesis QC has to be its child
    /// ([`crate::VoteRules::genesis_justify_extends_genesis`]).
    pub fn set_genesis_block(&mut self, genesis: B256) {
        self.genesis_block = genesis;
        self.committed_head.genesis = genesis;
    }

    /// The genesis block ([`Self::set_genesis_block`]); zero when not named.
    pub const fn genesis_block(&self) -> B256 {
        self.genesis_block
    }

    /// Turns the committed-head vote rule on ([`super::committed_head`];
    /// Profile 1 only, set by the service). C starts `Unavailable`: every
    /// endorsement waits until the service seeds C from a verified source
    /// ([`Self::note_verified_commit`]) or names the empty-store start
    /// ([`Self::set_committed_head_genesis`]).
    pub fn enable_committed_head_rule(&mut self) {
        self.committed_head.active = true;
    }

    /// Whether the committed-head vote rule is on.
    pub const fn committed_head_rule_active(&self) -> bool {
        self.committed_head.active
    }

    /// The committed head C (see [`super::committed_head::CommittedHead`]).
    pub const fn committed_head(&self) -> super::committed_head::CommittedHead {
        self.committed_head.head()
    }

    /// The verified CommitQC that placed C (none at genesis or unavailable):
    /// what the committed-head marker is written from.
    pub fn committed_head_qc(&self) -> Option<&QuorumCertificate> {
        self.committed_head.head_qc()
    }

    /// The verified commits the committed-head rule could not place yet
    /// (a link missing): the block and its height when known.
    pub fn committed_head_pending_commits(&self) -> Vec<(B256, Option<u64>)> {
        self.committed_head.pending_commits()
    }

    /// The number of pending commits (see
    /// [`Self::committed_head_pending_commits`]).
    pub fn committed_head_pending(&self) -> usize {
        self.committed_head.pending_len()
    }

    /// The commit this node carries out, its height and its certificate: the
    /// highest one shown to stand on every commit before it. The committed
    /// head ([`Self::committed_head`]) may be above it while headers between
    /// the two are missing.
    pub fn placed_commit(&self) -> Option<(B256, u64, &QuorumCertificate)> {
        self.committed_head.placed().map(|(hash, height, qc)| (*hash, *height, qc))
    }

    /// Whether `block` is on the chain of [`Self::placed_commit`], above or
    /// below it, by the header links held. `true` where the rule is off.
    pub fn on_placed_chain(&self, block: B256) -> bool {
        !self.committed_head.active || self.committed_head.on_placed_chain(block)
    }

    /// Whether `block` is the placed commit or, by links, below it: what this
    /// node may advertise and serve as committed. `true` where the rule is off.
    pub fn placed_covers(&self, block: B256) -> bool {
        !self.committed_head.active || self.committed_head.placed_covers(block)
    }

    /// Whether links show `block` on another chain than the placed commit's.
    pub fn beside_placed_chain(&self, block: B256) -> bool {
        self.committed_head.active && self.committed_head.beside_placed(block)
    }

    /// Takes the commit an earlier run had placed (its marker's), verified by
    /// the caller. Before any verified commit is noted.
    pub fn restore_placed_commit(&mut self, hash: B256, height: u64, qc: QuorumCertificate) {
        if self.committed_head.active {
            self.committed_head.restore_placed(hash, height, qc);
        }
    }

    /// The commit `hash` with its verified certificate becomes the placed one
    /// when links show it above that on its chain; on another chain it is the
    /// conflict ([`Self::committed_head_conflict`]).
    pub fn place_commit(&mut self, hash: B256, qc: &QuorumCertificate) {
        if self.committed_head.active {
            self.committed_head.place(hash, qc);
        }
    }

    /// Counts what can change where a commit stands: links and placed commits.
    pub const fn committed_head_changes(&self) -> u64 {
        self.committed_head.changes()
    }

    /// Two verified commits on different chains, if the rule found them:
    /// the service enters the safety halt on it.
    pub const fn committed_head_conflict(&self) -> Option<&super::committed_head::ChConflict> {
        self.committed_head.conflict()
    }

    /// The start before any commit: C = genesis, a commit of height 0.
    /// Ignored once any verified commit is known.
    pub fn set_committed_head_genesis(&mut self) -> ConsensusResult<()> {
        self.committed_head.set_genesis();
        self.recheck_committed_head_hold()
    }

    /// A header link (`hash` at `height`, child of `parent`) whose hash the
    /// caller checked against the header's bytes. Heights and ancestry the
    /// rule reads come only from these.
    pub fn note_header_link(&mut self, hash: B256, height: u64, parent: B256) -> ConsensusResult<()> {
        if !self.committed_head.active {
            return Ok(());
        }
        self.committed_head.note_link(hash, height, parent);
        self.judge_lock_against_committed_head();
        self.recheck_committed_head_hold()
    }

    /// A header looked for because the rule lacked it, as
    /// [`Self::note_header_link`]. One on a long way between a lock and the
    /// first commit after a start is followed and not kept.
    pub fn note_wanted_header(&mut self, hash: B256, height: u64, parent: B256) -> ConsensusResult<()> {
        if self.committed_head.only_followed(hash) && !self.committed_head_missing_links().0.contains(&hash) {
            self.committed_head.follow_ways(Some((hash, (height, parent))));
            return self.recheck_committed_head_hold();
        }
        self.note_header_link(hash, height, parent)
    }

    /// As [`Self::note_wanted_header`], for the headers of one answer, each
    /// with its height and parent.
    pub fn note_wanted_headers(&mut self, headers: &[(B256, u64, B256)]) -> ConsensusResult<()> {
        if self.committed_head.follows_a_long_way() {
            return headers.iter().try_for_each(|&(hash, height, parent)| self.note_wanted_header(hash, height, parent));
        }
        if !self.committed_head.active || headers.is_empty() {
            return Ok(());
        }
        self.committed_head.note_links(headers);
        self.judge_lock_against_committed_head();
        self.recheck_committed_head_hold()
    }

    /// A commit of `hash` verified on the commit domain by the caller
    /// (`qc` names `hash`, or a descendant hash-linked down to it).
    pub fn note_verified_commit(&mut self, hash: B256, qc: QuorumCertificate) -> ConsensusResult<()> {
        if !self.committed_head.active || hash == B256::ZERO || self.is_void_qc(&qc) {
            return Ok(());
        }
        self.note_commit(hash, qc);
        self.judge_lock_against_committed_head();
        self.recheck_committed_head_hold()
    }

    /// The start found no commit: from now on one has to agree with the lock
    /// to end the wait. `Err` with the lock
    /// when it does not verify here: then it never proves a conflict.
    pub fn await_first_commit(&mut self) -> Result<(), Box<QuorumCertificate>> {
        let lock = self.round_state.locked_qc().clone();
        let verified = lock.view == 0 || self.resolve_qc_domain(&lock).is_known();
        self.committed_head.wait_lock = Some(Box::new((lock.clone(), verified)));
        if verified { Ok(()) } else { Err(Box::new(lock)) }
    }

    /// Whether a commit is still waited for ([`Self::await_first_commit`]).
    pub const fn awaits_first_commit(&self) -> bool {
        self.committed_head.wait_lock.is_some()
    }

    /// The commits held that links do not join to the lock's block, with
    /// their heights, and that block: the caller asks the execution layer's
    /// chain and answers with [`Self::admit_first_commit`].
    pub fn first_commit_undecided(&self) -> Option<(Vec<(B256, u64)>, B256)> {
        self.committed_head.undecided_wait()
    }

    /// The execution layer's chain leads from the lock's block to the commit
    /// `hash`: the wait ends with it, and the two are compared by the headers
    /// between them as those come. Votes on the lock's chain do not wait for
    /// them; headers that show two chains are the conflict.
    pub fn admit_first_commit(&mut self, hash: B256) -> ConsensusResult<()> {
        self.committed_head.admit(hash);
        self.recheck_committed_head_hold()
    }

    /// The first commit after a start and the locks compared with it, while the
    /// headers between them have not decided.
    pub fn compared_first_commit(&self) -> Option<super::committed_head::ComparedCommit> {
        self.committed_head.compared_first_commit()
    }

    /// Goes on with [`Self::compared_first_commit`] of an earlier run, whose
    /// certificates the caller verified.
    pub fn resume_first_commit(&mut self, compared: super::committed_head::ComparedCommit) {
        if self.committed_head.active {
            self.committed_head.resume_first_commit(compared);
            self.judge_lock_against_committed_head();
        }
    }

    /// Checks the lock against the committed head the start found: both
    /// verified and on two chains is a conflict. Where headers are missing,
    /// the two stay compared as these come, also when the lock moves.
    pub fn check_lock_against_committed_head(&mut self) {
        let lock = self.round_state.locked_qc().clone();
        if self.committed_head.active && lock.view > 0 && self.resolve_qc_domain(&lock).is_known() {
            self.committed_head.judge_lock(&lock, true);
            self.committed_head.follow_lock(&lock);
        }
    }

    /// [`Self::check_lock_against_committed_head`] while running: the lock is
    /// one more certificate the rule compares with every commit.
    pub(super) fn judge_lock_against_committed_head(&mut self) {
        let lock = self.round_state.locked_qc();
        if self.committed_head.way_wants(lock) {
            let lock = lock.clone();
            let verified = self.resolve_qc_domain(&lock).is_known();
            self.committed_head.note_way_lock(&lock, verified);
        }
        let lock = self.round_state.locked_qc();
        if self.committed_head.lock_unjudged(lock) {
            let lock = lock.clone();
            // Verified once. A wrong one in a file proves nothing.
            let verified = self.resolve_qc_domain(&lock).is_known();
            self.committed_head.judge_lock(&lock, verified);
        }
    }

    /// A verified commit whose header is missing and which the chain of the
    /// block this member would sign for next (the held one, or the lock's)
    /// does not hold although it leads down to the committed head, with the
    /// view of its certificate. Nothing on that chain is signed for until the
    /// commit's header decides.
    pub fn commit_not_on_the_locks_chain(&self) -> Option<(B256, ViewNumber)> {
        let block = self.committed_head_wanted_block()?;
        self.committed_head
            .unmet_commit(block, self.genesis_block, &self.imported_parents)
            .or_else(|| self.committed_head.holds_votes(block, &self.imported_parents))
    }

    /// A verified commit between the last placed one and the committed head
    /// that the headers do not show on the head's chain yet, with its view:
    /// votes wait until they decide.
    pub fn commit_passed_over(&self) -> Option<(B256, ViewNumber)> {
        self.committed_head.head_passes_over(&self.imported_parents)
    }

    /// At a start, once its sources are noted: a block is signed for only when
    /// the headers, or the execution layer's chain, show it on the placed
    /// commit, as in a node that was running all the time.
    pub fn show_placed_commit(&mut self) {
        self.committed_head.show_placed();
    }

    /// The block this member would sign for next (as in
    /// [`Self::commit_not_on_the_locks_chain`]) and the commits that hold it
    /// back, each with its height when known.
    pub fn commits_to_join(&self) -> Option<super::committed_head::HeldBack> {
        let block = self.committed_head_wanted_block()?;
        let commits = self.committed_head.held_by(block, &self.imported_parents);
        (self.committed_head.active && !commits.is_empty()).then_some((block, commits))
    }

    /// The execution layer's chain holds the commit `low` below `top`: a block
    /// that stands on `top` is not held back by it. The headers go on being
    /// compared.
    pub fn join_passed_commit(&mut self, top: B256, low: B256) -> ConsensusResult<()> {
        self.committed_head.join_rows(top, low);
        self.recheck_committed_head_hold()
    }

    /// Verified commits below the committed head that are not joined to it,
    /// each with its height when known.
    pub fn committed_head_aside(&self) -> Vec<(B256, Option<u64>)> {
        self.committed_head.aside_commits()
    }

    /// Settles one of [`Self::committed_head_aside`] by the execution
    /// layer's chain: on it below the committed head, it is done. Not on it
    /// proves nothing: votes wait until the headers from the committed head
    /// down to its height decide.
    pub fn settle_committed_head_aside(&mut self, hash: B256, on_chain: bool) -> ConsensusResult<()> {
        self.committed_head.settle_aside(hash, on_chain);
        self.recheck_committed_head_hold()
    }

    /// Whether votes wait for the headers that decide on a commit the
    /// execution layer's chain does not hold.
    pub fn committed_head_apart(&self) -> bool {
        self.committed_head.has_apart()
    }

    /// Hands the rule a verified commit. The lock written before the next
    /// signature is never below it: a committed block is final and every
    /// honest node can serve it.
    fn note_commit(&mut self, hash: B256, qc: QuorumCertificate) {
        if qc.view > self.durable_lock.view {
            self.durable_lock = qc.clone();
        }
        // A lock raised since the wait began counts.
        if let Some((lock, verified)) = self.committed_head.wait_lock.as_deref_mut()
            && self.round_state.locked_qc().view > lock.view
        {
            (*lock, *verified) = (self.round_state.locked_qc().clone(), true);
        }
        self.committed_head.note_commit(hash, qc);
    }

    /// A commit QC any road brought (a stale Decide, a `view_cert` answer, a
    /// fetched header) counts for the committed-head rule like the view's own.
    pub(super) fn note_carried_commit(&mut self, qc: &QuorumCertificate) {
        if matches!(self.qc_domain(qc), n42_h2_primitives::consensus::QcDomain::Commit(_)) {
            self.note_own_commit(qc);
        }
    }

    /// Whether the service's last marker write failed: while it did,
    /// every endorsement waits (fail closed).
    pub const fn committed_head_write_blocked(&self) -> bool {
        self.committed_head.write_blocked
    }

    /// Sets whether the last marker write failed (see
    /// [`Self::committed_head_write_blocked`]).
    pub fn set_committed_head_write_blocked(&mut self, blocked: bool) -> ConsensusResult<()> {
        self.committed_head.write_blocked = blocked;
        if blocked { Ok(()) } else { self.recheck_committed_head_hold() }
    }

    /// The rule's verdict for endorsing `block_hash` now. A chain on an own
    /// block that stands INVALID waits too, for the INVALID to be lifted.
    pub fn committed_head_verdict(&self, block_hash: B256) -> super::committed_head::ChVerdict {
        let verdict = self.committed_head.verdict(block_hash, self.genesis_block, &self.imported_parents, self.lock_above_waiting_commits());
        self.unless_own_chain_barred(verdict, block_hash)
    }

    /// The rule's verdict for a block still to be built on `parent`.
    pub fn committed_head_child_verdict(&self, parent: B256) -> super::committed_head::ChVerdict {
        let verdict = self.committed_head.child_verdict(parent, self.genesis_block, &self.imported_parents, self.lock_above_waiting_commits());
        self.unless_own_chain_barred(verdict, if parent == B256::ZERO { self.genesis_block } else { parent })
    }

    /// Whether a child of the lock's block waits because that block is not
    /// shown to stand on the committed head: links missing, or more of them
    /// than the rule follows.
    pub fn lock_not_joined_to_committed_head(&self) -> bool {
        use super::committed_head::ChVerdict;
        let lock = self.round_state.locked_qc().block_hash;
        lock != B256::ZERO
            && matches!(
                self.committed_head.child_verdict(lock, self.genesis_block, &self.imported_parents, self.lock_above_waiting_commits()),
                ChVerdict::Wait(_)
            )
    }

    /// The lock's block for the committed-head rule: zero while a verified
    /// commit without its header is above the lock (a pull's anchor above the
    /// view raises it only when the pull ends), so a block on the lock's says
    /// nothing about that commit.
    fn lock_above_waiting_commits(&self) -> B256 {
        let lock = self.round_state.locked_qc();
        if self.committed_head.highest_pending_view().is_some_and(|view| view > lock.view) { B256::ZERO } else { lock.block_hash }
    }

    fn unless_own_chain_barred(&self, verdict: super::committed_head::ChVerdict, block: B256) -> super::committed_head::ChVerdict {
        use super::committed_head::ChVerdict;
        match verdict {
            ChVerdict::Allow => self.own_chain_bar(block).map_or(ChVerdict::Allow, |bar| ChVerdict::Wait(bar.reason())),
            other => other,
        }
    }

    /// A block whose hash-checked header link the committed-head rule lacks
    /// to place a pending commit or to judge the held signature (the hold's
    /// block, or the lock's block a leader would build on): the service
    /// looks it up in the execution layer.
    pub fn committed_head_missing_link(&self) -> Option<B256> {
        self.committed_head.missing_link(self.committed_head_wanted_block(), &self.imported_parents)
    }

    /// Every such block, those votes wait for first and the headers of
    /// commits set aside apart: the service looks for them in turn.
    pub fn committed_head_missing_links(&self) -> (Vec<B256>, Vec<B256>) {
        self.committed_head.missing_links(self.committed_head_wanted_block(), &self.imported_parents)
    }

    /// The hold's block, or the lock's block a leader would build on.
    fn committed_head_wanted_block(&self) -> Option<B256> {
        use super::committed_head::ChHold;
        match self.committed_head.hold.as_ref() {
            Some(ChHold::Round1 { block_hash, .. } | ChHold::LeaderCommitVote { block_hash, .. } | ChHold::OwnBlock { block_hash, .. }) => {
                Some(*block_hash)
            }
            Some(ChHold::CommitVote(pqc)) => Some(pqc.block_hash),
            None => Some(self.round_state.locked_qc().block_hash).filter(|hash| *hash != B256::ZERO),
        }
    }

    /// This engine's own commit (a CommitQC it formed, a Decide it
    /// verified): C moves to it in memory at once, so no vote of this
    /// process is judged against an older head. The marker is the
    /// service's to write.
    pub(super) fn note_own_commit(&mut self, qc: &QuorumCertificate) {
        if self.committed_head.active && qc.view != 0 {
            self.note_commit(qc.block_hash, qc.clone());
        }
    }

    /// The committed-head gate before a block-endorsing signature (and its
    /// vote-log write): `true` lets it go; a Wait keeps `hold` in the rule's
    /// one slot (re-checked, dropped on a view change), a Refuse drops it.
    pub(super) fn committed_head_gate(
        &mut self,
        block_hash: B256,
        what: &'static str,
        hold: super::committed_head::ChHold,
    ) -> bool {
        use super::committed_head::ChVerdict;
        match self.committed_head_verdict(block_hash) {
            ChVerdict::Allow => true,
            ChVerdict::Refuse(reason) => {
                tracing::warn!(target: "n42::cl::committed_head", view = self.round_state.current_view(), %block_hash, what, reason,
                    head = ?self.committed_head.head(), "committed-head rule: REFUSED, not signed");
                false
            }
            ChVerdict::Wait(reason) => {
                if let Some(refused) = self.refused_own_ancestor(block_hash) {
                    tracing::error!(target: "n42::interop::h2v4", view = self.round_state.current_view(), %block_hash, %refused, what,
                        "not signed: the block descends from an own block this node's execution layer calls INVALID");
                }
                tracing::info!(target: "n42::cl::committed_head", view = self.round_state.current_view(), %block_hash, what, reason,
                    head = ?self.committed_head.head(), "committed-head rule: waiting, not signed yet");
                self.committed_head.hold = Some(hold);
                false
            }
        }
    }

    /// Re-runs the signature the committed-head rule holds when its view is
    /// still current and the verdict is now Allow; a Refuse drops it, a
    /// Wait keeps it.
    pub fn recheck_committed_head_hold(&mut self) -> ConsensusResult<()> {
        use super::committed_head::{ChHold, ChVerdict};
        let Some(hold) = self.committed_head.hold.as_ref() else {
            return Ok(());
        };
        // Nothing held outlives its view or a voting halt.
        if hold.view() != self.round_state.current_view() || self.signs_nothing() {
            self.committed_head.hold = None;
            return Ok(());
        }
        let block = match hold {
            ChHold::Round1 { block_hash, .. } | ChHold::LeaderCommitVote { block_hash, .. } | ChHold::OwnBlock { block_hash, .. } => *block_hash,
            ChHold::CommitVote(pqc) => pqc.block_hash,
        };
        match self.committed_head_verdict(block) {
            ChVerdict::Wait(_) => return Ok(()),
            ChVerdict::Refuse(reason) => {
                tracing::warn!(target: "n42::cl::committed_head", %block, reason, "held signature refused by the committed-head rule");
                self.committed_head.hold = None;
                return Ok(());
            }
            ChVerdict::Allow => {}
        }
        let Some(hold) = self.committed_head.hold.take() else {
            return Ok(());
        };
        let current_view = self.round_state.current_view();
        tracing::info!(target: "n42::cl::committed_head", view = current_view, %block, "committed-head rule: held signature released");
        match hold {
            // The same re-checks as the vote-log retry: E7a (no vote after
            // this node's Timeout), the floor, the cast-time extends rule; and
            // on profile 1 the own execution, withdrawn if the execution layer
            // refused the block since.
            ChHold::Round1 { view, block_hash }
                if self.round_state.phase() != Phase::TimedOut
                    && self.round_state.may_vote_in(view)
                    && self.round1_not_withdrawn(block_hash)
                    && self.extends_justify(block_hash) =>
            {
                self.send_vote(view, block_hash)
            }
            ChHold::CommitVote(pqc) if self.round_state.may_commit_vote_in(pqc.view) => self.process_prepare_qc(*pqc),
            ChHold::LeaderCommitVote { view, block_hash }
                if self.prepare_qc.as_ref().is_some_and(|qc| qc.block_hash == block_hash) =>
            {
                if self.cast_leader_commit_vote(view, block_hash)? {
                    self.try_form_commit_qc()
                } else {
                    Ok(())
                }
            }
            ChHold::OwnBlock { block_hash, tx_root_hash, .. } => self.on_block_ready(block_hash, tx_root_hash),
            _ => Ok(()),
        }
    }

    /// The vote rules in force; see [`Self::set_vote_rules`].
    pub const fn vote_rules(&self) -> crate::VoteRules {
        self.vote_rules
    }

    /// Records the signers of a verified QC or TC of `view` in
    /// `cert_signers_seen`. A bitmap whose length is not the current set's is
    /// read against another set and ignored: its indices name other keys.
    pub(super) fn note_certificate_signers(
        &mut self,
        view: ViewNumber,
        signers: &bitvec::slice::BitSlice<u8, bitvec::order::Msb0>,
    ) {
        if view == 0 || signers.len() != self.validator_set().len() as usize {
            return;
        }
        for index in signers.iter_ones() {
            let seen = self.cert_signers_seen.entry(index as u32).or_insert(view);
            *seen = (*seen).max(view);
        }
    }

    /// The highest view of a verified QC or TC that `voter` (an index in the
    /// current set) signed; `None` if it is in none this node verified.
    pub fn certificate_signer_last_seen(&self, voter: u32) -> Option<ViewNumber> {
        self.cert_signers_seen.get(&voter).copied()
    }

    /// Records a verified Round 1 vote in `voters_seen`, keeping the last
    /// [`VOTERS_SEEN_WINDOW`] views.
    pub(super) fn note_voter(&mut self, view: ViewNumber, voter: u32) {
        self.voters_seen.entry(view).or_default().insert(voter);
        if self.voters_seen.len() > VOTERS_SEEN_WINDOW {
            let oldest = view.saturating_sub(VOTERS_SEEN_WINDOW as u64);
            self.voters_seen.retain(|v, _| *v > oldest);
        }
    }

    /// Sets how many consecutive vote-log failures make the engine stop
    /// (`N42_VOTE_LOG_FATAL_AFTER` in the node; default
    /// [`DEFAULT_VOTE_LOG_FATAL_AFTER`]). `0` never does: every failure only
    /// aborts its vote, as before.
    pub fn set_vote_log_fatal_after(&mut self, failures: u32) {
        self.vote_log_fatal_after = failures;
    }

    /// Timeout certificates this node formed from a timeout quorum since start (J2).
    pub const fn tcs_formed_total(&self) -> u64 {
        self.tcs_formed_total
    }

    /// Vote-log failures since start.
    pub const fn vote_log_failures_total(&self) -> u64 {
        self.vote_log_failures_total
    }

    /// Vote-log failures since the last write that succeeded.
    pub const fn vote_log_failures_in_a_row(&self) -> u32 {
        self.vote_log_failures_in_a_row
    }

    /// Stops this node voting, proposing and broadcasting timeouts for the
    /// rest of the process, for `reason` (a stable label). It keeps
    /// processing proposals, certificates and commits, so it follows the
    /// chain as an observer. The first reason is kept.
    pub fn halt_voting(&mut self, reason: &'static str) {
        if self.voting_halted.is_none() {
            tracing::error!(target: "n42::cl", reason, "voting halted; this node now only follows");
            self.voting_halted = Some(reason);
        }
    }

    /// Nothing is signed any more once `stop` is set, by a thread that ends the
    /// process while a step may still run. A record under way then is the last
    /// one, and its signature stays unsent.
    pub fn stop_signing_on(&mut self, stop: Arc<std::sync::atomic::AtomicBool>) {
        self.signing_stop = Some(stop);
    }

    /// Why voting is halted, if it is (see [`Self::halt_voting`]).
    pub const fn voting_halted(&self) -> Option<&'static str> {
        self.voting_halted
    }

    /// Whether the committed-head rule holds two verified commits on
    /// different chains and voting is not halted yet: the time until the
    /// service has written its halt.
    pub(super) const fn stands_on_conflict(&self) -> bool {
        self.committed_head.conflict().is_some() && self.voting_halted.is_none()
    }

    /// Whether this node signs no vote, Timeout, proposal or `NewView`:
    /// voting is halted, two verified commits are on different chains, or the
    /// process is being ended.
    pub(super) fn signs_nothing(&self) -> bool {
        self.voting_halted.is_some() || self.committed_head.conflict().is_some() || self.is_being_ended()
    }

    fn is_being_ended(&self) -> bool {
        self.signing_stop.as_ref().is_some_and(|stop| stop.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Counts one vote-log write's outcome. A success resets the run of
    /// failures; the failure that makes the run `vote_log_fatal_after` long
    /// halts voting and turns into [`ConsensusError::Fatal`]: a validator
    /// that cannot record its votes must not keep voting, because after a
    /// restart it would not know what it signed.
    pub(super) fn note_vote_log(&mut self, logged: ConsensusResult<()>) -> ConsensusResult<()> {
        let Err(err) = logged else {
            self.vote_log_failures_in_a_row = 0;
            // The write may have taken long: asked again before the signature.
            if self.is_being_ended() {
                return Err(ConsensusError::VoteLogFsync("recorded, but the process is being ended: not signed".into()));
            }
            return Ok(());
        };
        self.vote_log_failures_total = self.vote_log_failures_total.saturating_add(1);
        if self.vote_log_retrying {
            // A retry runs before every event; counted, a few milliseconds
            // of disk trouble and two late votes halted voting (audit
            // 2026-10 round 3, R3-G3). The run grows by first attempts.
            return Err(err);
        }
        self.vote_log_failures_in_a_row = self.vote_log_failures_in_a_row.saturating_add(1);
        if self.vote_log_fatal_after != 0 && self.vote_log_failures_in_a_row >= self.vote_log_fatal_after {
            self.halt_voting("vote_log");
            return Err(ConsensusError::Fatal {
                reason: "vote_log",
                detail: format!(
                    "the vote log failed {} times in a row (last: {err})",
                    self.vote_log_failures_in_a_row
                ),
            });
        }
        Err(err)
    }

    pub fn is_current_leader(&self) -> bool {
        self.is_leader_for_view(self.round_state.current_view())
    }

    /// Whether this engine may sign a proposal in `view` as far as the view
    /// alone decides: voting not halted, the AM43 vote floor permits it, and
    /// no vote of this node's in it yet (a proposal carries the leader's
    /// self-vote). The same rules `on_block_ready` applies before it signs.
    /// The service asks it before it builds, seals, publishes or imports a
    /// block of its own for `view`: a sealed header is the validator key's
    /// signature at that view, and one the engine then refuses to propose
    /// must not exist.
    pub fn may_propose_in(&self, view: ViewNumber) -> bool {
        !self.signs_nothing() && self.round_state.may_vote_in(view)
    }

    /// Whether the engine took this leader's own `block_hash` as its proposal
    /// in `view`: it emitted the proposal, or holds it for a vote-log retry
    /// that will emit that same block. The service publishes an own block's
    /// body, imports it and builds on it only then: a block the engine did
    /// not take (refused, or AM38 item 6) never leaves the node, so a fresh
    /// block sealed in its place is the only seal of the view on the wire.
    pub fn own_block_taken(&self, view: ViewNumber, block_hash: B256) -> bool {
        self.own_proposal == Some((view, block_hash))
            || matches!(
                self.vote_log_retry,
                Some(VoteLogRetry::OwnBlock { view: retry_view, block_hash: retry_hash, .. })
                    if retry_view == view && retry_hash == block_hash
            )
    }

    /// Returns the validator index of the current leader.
    pub fn current_leader_index(&self) -> u32 {
        self.leader_index_for_view(self.round_state.current_view())
    }

    /// Sets how many consecutive views one validator leads (the chain's
    /// `hotstuff.leaderTenure`); 0 is read as 1. Every node of a fleet has to
    /// agree on this, because a proposal from anyone but the expected leader
    /// is refused.
    pub fn set_leader_tenure(&mut self, tenure: u64) {
        self.leader_tenure = tenure.max(1);
    }

    /// Sets the rotate-on-timeout activation (the chain's
    /// `hotstuff.rotateOnTimeoutView`; `None` = rule off) and the chain's
    /// genesis `epochLength` in views (0 = no epochs), which clamps the
    /// rotated view to the next epoch boundary as gov5 does with its
    /// engine's epoch length. Consensus-visible like the tenure: every
    /// member must agree. gov5's `SetRotateOnTimeout`.
    pub fn set_rotate_on_timeout(&mut self, from_view: Option<u64>, epoch_length: u64) {
        self.rotate_on_timeout_from = from_view;
        self.rotate_epoch_length = epoch_length;
    }

    /// The rotate-on-timeout activation; see [`Self::set_rotate_on_timeout`].
    pub const fn rotate_on_timeout(&self) -> Option<u64> {
        self.rotate_on_timeout_from
    }

    /// The view entered on a TC for `tc_view` under this chain's rule
    /// (gov5's engine `viewAfterTC`): `tc_view + 1`, or the next tenure
    /// window once rotate-on-timeout is active for `tc_view`. Every place
    /// that used `tc.view + 1` goes through here.
    pub fn view_after_tc(&self, tc_view: u64) -> u64 {
        let rotate = self
            .rotate_on_timeout_from
            .is_some_and(|from| tc_view >= from);
        if !rotate {
            // Bit for bit the pre-rule behaviour (saturating at u64::MAX).
            return tc_view.saturating_add(1);
        }
        match LeaderSelector::view_after_timeout(
            tc_view,
            self.leader_tenure,
            self.rotate_epoch_length,
            true,
        ) {
            // gov5 wraps to 0 at u64::MAX; the engine never moves backwards.
            0 => u64::MAX,
            view => view,
        }
    }

    /// **Bench only, unsafe**: vote on a verified proposal before executing
    /// it, under the H2-v4 profile too. See the field.
    pub fn set_vote_before_import(&mut self, on: bool) {
        self.vote_before_import = on;
    }

    /// gov5's `hotstuff.twoPhaseVoteGate`; see the field.
    pub fn set_two_phase_vote_gate(&mut self, on: bool) {
        self.two_phase_vote_gate = on;
    }

    /// Consecutive views one validator leads; see [`Self::set_leader_tenure`].
    pub const fn leader_tenure(&self) -> u64 {
        self.leader_tenure
    }

    /// Checks if this node is the leader for a specific view.
    pub fn is_leader_for_view(&self, view: u64) -> bool {
        self.local_validator_index_for_view(view)
            .is_some_and(|index| index == self.leader_index_for_view(view))
    }

    /// Records a block's parent ahead of its `BlockImported`, so the vote that
    /// import releases can check the proposal extends its justify QC's block.
    /// A block whose parent is unknown gets no vote from that check (audit
    /// 2026-10 A-2), so the service records the parent before every
    /// `BlockImported` / `BlockChecked`.
    pub fn remember_parent(&mut self, block_hash: B256, parent_hash: B256) {
        self.imported_parents.insert(block_hash, parent_hash);
    }

    /// AM38 item 6: the view `block_hash`'s header carries. A proposal of
    /// that block is voted for only when `justify.view < header view <=
    /// proposal view`: the header was built after its justify QC's view and
    /// claims no future view. An identical block re-proposed in a later view
    /// keeps its header (and hash), so equality is not required.
    pub fn remember_header_view(&mut self, block_hash: B256, view: ViewNumber) {
        self.header_views.insert(block_hash, view);
    }

    /// AM46: the header time (unix seconds) of `block_hash`, recorded by the
    /// service once it holds the header. The view timer anchors on the slot
    /// after the one of the block the highQC certifies; a block whose
    /// header is not held counts as `P = 0` and is never waited for.
    pub fn remember_block_time(&mut self, block_hash: B256, time: u64) {
        self.block_times.insert(block_hash, time);
    }

    /// AM46: the header time of the block the highQC (the lock, AM38)
    /// certifies, if this node holds that header.
    fn high_qc_block_time(&self) -> Option<u64> {
        self.block_times.get(&self.round_state.locked_qc().block_hash).copied()
    }

    /// AM46 item 2 as amended by `AM46a`, restart: arms the current view's
    /// timer at `max(now + base_eff, anchor + m(0))`, entry = now, whatever
    /// the restored count (which is kept for the later back-off arms). The
    /// service calls it once the view clock starts after a (re)start, and
    /// the AM42 announce on a start with a stored view does the same.
    pub fn arm_restart_timer(&mut self) {
        let view = self.round_state.current_view();
        let parent_time = self.high_qc_block_time();
        self.pacemaker.set_committee_size(self.validator_set().len() as usize);
        self.pacemaker.reset_anchored(view, 0, parent_time);
    }

    /// Test harness: records a block's header view and its parent together,
    /// as the service does once it holds the block's header
    /// (`remember_block`, then `remember_parent` on the import).
    #[cfg(test)]
    pub(crate) fn remember_test_block(&mut self, block_hash: B256, parent_hash: B256, header_view: ViewNumber) {
        self.remember_header_view(block_hash, header_view);
        self.remember_parent(block_hash, parent_hash);
    }

    /// The header view of `block_hash` when it is known and outside
    /// `(justify_view, proposal_view]` (AM38 item 6).
    pub(super) fn header_view_out_of_range(
        &self,
        block_hash: &B256,
        justify_view: ViewNumber,
        proposal_view: ViewNumber,
    ) -> Option<ViewNumber> {
        #[cfg(test)]
        if am38_item6_test_switch::is_off() {
            return None;
        }
        self.header_views
            .get(block_hash)
            .copied()
            .filter(|header_view| {
                !(justify_view < *header_view && *header_view <= proposal_view) || self.is_void_view(*header_view)
            })
    }

    /// AM38 item 6, proposer binding: when `block_hash`'s header view is
    /// known and its leader is not the leader of `proposal_view`, returns
    /// `(header view, leader of proposal_view, leader of the header view)`.
    /// Leaders are compared by key, so a header view in another epoch is
    /// judged against the set of its own view.
    pub(super) fn header_view_foreign_leader(
        &self,
        block_hash: &B256,
        proposal_view: ViewNumber,
    ) -> Option<(ViewNumber, u32, u32)> {
        #[cfg(test)]
        if am38_item6_test_switch::is_off() {
            return None;
        }
        let header_view = self.header_views.get(block_hash).copied()?;
        let expected = self.leader_index_for_view(proposal_view);
        let block_leader = self.leader_index_for_view(header_view);
        let expected_key = self.validator_set_for_view(proposal_view).get_public_key(expected).ok();
        let block_key = self.validator_set_for_view(header_view).get_public_key(block_leader).ok();
        let same = match (expected_key, block_key) {
            (Some(a), Some(b)) => a == b,
            _ => expected == block_leader,
        };
        (!same).then_some((header_view, expected, block_leader))
    }

    /// A block's header is known here (its parent recorded as by
    /// [`Self::remember_parent`]): under gov5's `twoPhaseVoteGate` this is
    /// what releases Round 1 for the pending proposal (gov5's
    /// `tryHeaderVote`, audit 2026-10 R2-C9); the commit vote still waits
    /// for the import. The caller has checked whatever the header must pass
    /// before this node votes for it.
    pub fn header_known(&mut self, block_hash: B256, parent_hash: B256) -> ConsensusResult<()> {
        self.remember_parent(block_hash, parent_hash);
        if self.pending_proposal.as_ref().is_some_and(|pending| pending.block_hash == block_hash) {
            self.try_header_vote()?;
        }
        Ok(())
    }

    /// Whether gov5's `twoPhaseVoteGate` is on; see the field.
    pub const fn two_phase_vote_gate(&self) -> bool {
        self.two_phase_vote_gate
    }

    /// Whether [`Self::remember_parent`] recorded `block_hash`'s parent.
    pub fn knows_parent(&self, block_hash: &B256) -> bool {
        self.imported_parents.contains_key(block_hash)
    }

    /// The block of this view's proposal that this node took but has not
    /// voted for, because its execution check is still outstanding (the
    /// import-gated vote). `None` once it voted or timed out of the view.
    /// The service re-drives the block's import when the proposal arrived
    /// while its parent was still being pulled (AM42 item 3); the vote it
    /// releases goes through every ordinary check.
    pub fn standing_proposal_block(&self) -> Option<B256> {
        self.pending_proposal
            .as_ref()
            .filter(|pending| {
                pending.view == self.round_state.current_view()
                    && self.round_state.phase() != Phase::TimedOut
                    && self.round_state.may_vote_in(pending.view)
            })
            .map(|pending| pending.block_hash)
    }

    /// The highest timeout certificate this node formed or verified.
    pub const fn high_tc(&self) -> Option<&n42_h2_primitives::consensus::TimeoutCertificate> {
        self.high_tc.as_ref()
    }

    pub fn locked_qc(&self) -> &QuorumCertificate {
        self.round_state.locked_qc()
    }

    /// AM35: the lock as it may reach disk (vote log, checkpoint). Off
    /// profile 1 the lock. On profile 1 the lock when its block is durable
    /// here, else the highest lock that was: a lock on disk names a block a
    /// restart can serve. Writing a lower lock is safe because this node
    /// commit-votes only for a durable block, and only a commit vote has to
    /// survive a restart with its lock (the vote log's reason to carry it).
    pub fn persistable_lock(&self) -> &QuorumCertificate {
        let lock = self.round_state.locked_qc();
        let committed = self.round_state.last_committed_qc();
        if !self.vote_rules.commit_vote_needs_durable_block() {
            return lock;
        }
        // Never below the committed QC, nor a commit learned without its
        // block: a committed block is final and every honest node can serve it.
        let kept = if committed.view > self.durable_lock.view { committed } else { &self.durable_lock };
        if lock.view == kept.view || (lock.view > kept.view && self.lock_is_durable(lock)) { lock } else { kept }
    }

    /// The view a block about to be journalled is certified in: the held
    /// `PrepareQC`'s, else the current one (the leader's own).
    pub fn certified_view(&self, block_hash: &B256) -> ViewNumber {
        let held = self.held_prepare_qc.as_ref().filter(|held| held.block_hash == *block_hash);
        held.map_or_else(|| self.current_view(), |held| held.qc.view)
    }

    /// Whether a commit vote held in this view waits for `block_hash`.
    pub fn holds_vote_for_durable(&self, block_hash: &B256) -> bool {
        self.held_prepare_qc.as_ref().is_some_and(|held| held.block_hash == *block_hash)
            || self.held_leader_commit.as_ref().is_some_and(|(_, held)| held == block_hash)
    }

    fn lock_is_durable(&self, lock: &QuorumCertificate) -> bool {
        !self.vote_rules.commit_vote_needs_durable_block()
            || lock.view == 0
            || self.durable_blocks.contains(&lock.block_hash)
    }

    /// Remembers the current lock as the durable one when its block is
    /// durable here (see [`Self::persistable_lock`]); returns the lock to
    /// write.
    pub(super) fn lock_for_log(&mut self) -> QuorumCertificate {
        let lock = self.round_state.locked_qc();
        if self.lock_is_durable(lock) && lock.view > self.durable_lock.view {
            self.durable_lock = lock.clone();
        }
        self.persistable_lock().clone()
    }

    /// Has the lock on the disk before a signature whose own record does not
    /// carry it, and at an orderly stop. Costs nothing when the lock there is as
    /// high already.
    pub fn write_lock(&mut self) -> ConsensusResult<()> {
        let lock = self.lock_for_log();
        // Only a failure counts: a lock that is there already is no write.
        self.vote_log.record_lock(&lock).or_else(|error| self.note_vote_log(Err(error)))
    }

    /// The block this node's next proposal has to extend: the block its
    /// highest QC -- the justify the proposal will carry, a TC's high QC
    /// included -- certifies (E6). The genesis QC certifies the genesis
    /// block ([`Self::set_genesis_block`]); zero when that is not named.
    /// Never the head of the execution layer: a block it imported without a
    /// QC is not certified, and a proposal on it does not extend its justify.
    pub fn proposal_parent(&self) -> B256 {
        let certified = self.round_state.locked_qc().block_hash;
        if certified == B256::ZERO { self.genesis_block } else { certified }
    }

    pub fn last_committed_qc(&self) -> &QuorumCertificate {
        self.round_state.last_committed_qc()
    }

    /// The commit a checkpoint names: the last one, or while the lock is that
    /// last one or a verified commit above it, the lowest that still waits for
    /// its place below the lock. So both are there after a restart, which takes
    /// the lock as the last commit again ([`Self::take_lock_as_last_commit`]).
    /// Never one below the last commit unless the lock is that.
    pub fn checkpoint_commit(&self) -> &QuorumCertificate {
        let (last, lock) = (self.round_state.last_committed_qc(), self.persistable_lock());
        let is_last = (lock.view, lock.block_hash) == (last.view, last.block_hash);
        if !self.committed_head.active || !(is_last || (lock.view > last.view && self.committed_head.is_commit(lock))) {
            return last;
        }
        self.committed_head.waiting_before(lock.view).filter(|waits| is_last || waits.view > last.view).unwrap_or(last)
    }

    /// After a restart: a lock that verifies as a commit above the restored one
    /// is the last commit, and the restored one waits for its place. `false`
    /// when the lock is no such commit.
    pub fn take_lock_as_last_commit(&mut self) -> bool {
        let Some(restored) = self.trusted_last_committed_qc().cloned() else { return false };
        let lock = self.round_state.locked_qc().clone();
        if lock.view <= restored.view || self.verify_commit_qc_strict(&lock).is_err() {
            return false;
        }
        if let Err(err) = self.note_verified_commit(restored.block_hash, restored) {
            tracing::error!(target: "n42::cl::engine", %err, "the restored commit could not be compared");
        }
        self.round_state.restore_last_commit(lock);
        true
    }

    /// Marks the restored `last_committed_qc` as one that failed the full
    /// commit-domain check at load: the shortcuts that take a QC equal to
    /// it as already verified stop doing so, and such a QC is checked like
    /// any other. Changes no state, no signing and no wire bytes.
    pub fn distrust_restored_commit(&mut self) {
        self.unverified_committed_qc = Some(self.round_state.last_committed_qc().clone());
    }

    /// The load check of the restored `last_committed_qc` (a checkpoint's):
    /// [`Self::verify_commit_qc_strict`]; one that fails is distrusted
    /// ([`Self::distrust_restored_commit`]) and treated as absent from then
    /// on. The genesis sentinel passes (it claims nothing). Call once after
    /// the engine is restored and its signing profile and validator set
    /// are configured, before anything else reads the committed QC.
    pub fn check_restored_commit(&mut self) -> Result<(), String> {
        let qc = self.round_state.last_committed_qc().clone();
        if qc.view == 0 {
            return Ok(());
        }
        let verdict = self.verify_commit_qc_strict(&qc);
        if verdict.is_err() {
            self.distrust_restored_commit();
        }
        verdict
    }

    /// Whether the restored `last_committed_qc` was found not to verify and
    /// is still the engine's last committed QC.
    pub fn restored_commit_distrusted(&self) -> bool {
        self.unverified_committed_qc.as_ref() == Some(self.round_state.last_committed_qc())
    }

    /// The last committed QC when it is one to rely on: `None` for the
    /// genesis sentinel and for a restored QC found not to verify
    /// ([`Self::distrust_restored_commit`]), which is treated as absent --
    /// never offered to a peer, never a committed height.
    pub fn trusted_last_committed_qc(&self) -> Option<&QuorumCertificate> {
        let qc = self.round_state.last_committed_qc();
        (qc.view > 0 && self.unverified_committed_qc.as_ref() != Some(qc)).then_some(qc)
    }

    /// Whether `qc` is this engine's last committed QC and that QC is
    /// trusted (not the restored one found not to verify).
    pub(super) fn is_trusted_committed_qc(&self, qc: &QuorumCertificate) -> bool {
        qc == self.round_state.last_committed_qc() && self.unverified_committed_qc.as_ref() != Some(qc)
    }

    pub fn consecutive_timeouts(&self) -> u32 {
        self.round_state.consecutive_timeouts()
    }

    pub fn last_voted_view(&self) -> u64 {
        self.round_state.last_voted_view()
    }

    pub fn last_commit_voted_view(&self) -> u64 {
        self.round_state.last_commit_voted_view()
    }

    // ── Event processing ──

    /// Retries the leader work a failed vote-log write left undone, if it is
    /// still this view's. Only a fatal error is returned: any other failure
    /// is kept for the next event, and the event at hand is still handled.
    fn retry_vote_log_work(&mut self) -> ConsensusResult<()> {
        let Some(retry) = self.vote_log_retry.take() else {
            return Ok(());
        };
        let current_view = self.round_state.current_view();
        self.vote_log_retrying = true;
        let retried = match retry {
            VoteLogRetry::OwnBlock { view, block_hash, tx_root_hash } if view == current_view => {
                self.on_block_ready(block_hash, tx_root_hash)
            }
            VoteLogRetry::LeaderCommitVote { view, block_hash }
                if view == current_view
                    && self.prepare_qc.as_ref().is_some_and(|qc| qc.block_hash == block_hash) =>
            {
                self.cast_leader_commit_vote(view, block_hash)
                    .and_then(|_| self.try_form_commit_qc())
            }
            // The vote rules are applied again: the view, E7a (no vote after
            // this node's Timeout), and, for a held proposal, the cast-time
            // re-check (AM44 item 3).
            VoteLogRetry::Round1Vote { view, block_hash }
                if view == current_view
                    && self.round_state.phase() != Phase::TimedOut
                    && self.round_state.may_vote_in(view)
                    && self.round1_not_withdrawn(block_hash)
                    && self.extends_justify(block_hash) =>
            {
                self.send_vote(view, block_hash)
            }
            VoteLogRetry::CommitVote(pqc)
                if pqc.view == current_view && self.round_state.may_commit_vote_in(pqc.view) =>
            {
                self.process_prepare_qc(*pqc)
            }
            _ => Ok(()),
        };
        self.vote_log_retrying = false;
        match retried {
            Err(error) if error.fatal_reason().is_some() => Err(error),
            Err(error) => {
                tracing::warn!(target: "n42::cl::engine", view = current_view, %error, "vote-log retry failed; trying again on the next event");
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// Processes a consensus event and generates outputs.
    pub fn process_event(&mut self, event: ConsensusEvent) -> ConsensusResult<()> {
        if self.offer_verified_commits() {
            return Ok(());
        }
        let done = self.process_event_inner(event);
        // A certificate this event only verified.
        self.offer_verified_commits();
        done
    }

    fn process_event_inner(&mut self, event: ConsensusEvent) -> ConsensusResult<()> {
        if self.vote_log_retry.is_some() {
            self.retry_vote_log_work()?;
        }
        self.recheck_committed_head_hold()?;
        let kind = match &event {
            ConsensusEvent::Message(_) => "message",
            ConsensusEvent::BlockReady(..) => "block_ready",
            ConsensusEvent::BlockImported(_) => "block_imported",
            ConsensusEvent::BlockChecked(_) => "block_checked",
            ConsensusEvent::BlockRejected(_) => "block_rejected",
            ConsensusEvent::BlockDurable(_) => "block_durable",
            ConsensusEvent::BlockNotIncludable(_) => "block_not_includable",
            ConsensusEvent::OwnBlockVerdict { .. } => "own_block_verdict",
        };
        let _span = tracing::info_span!(
            target: "n42.cl.consensus.event",
            "process_event",
            view = self.round_state.current_view(),
            kind = kind,
        )
        .entered();
        match event {
            ConsensusEvent::Message(msg) => self.process_message(msg),
            ConsensusEvent::BlockReady(block_hash, tx_root_hash) => {
                self.on_block_ready(block_hash, tx_root_hash)
            }
            ConsensusEvent::BlockImported(block_hash) => self.on_block_imported(block_hash, true),
            ConsensusEvent::BlockChecked(block_hash) => self.on_block_imported(block_hash, false),
            ConsensusEvent::BlockRejected(block_hash) => {
                self.on_block_rejected(block_hash);
                Ok(())
            }
            ConsensusEvent::BlockDurable(block_hash) => self.on_block_durable(block_hash),
            ConsensusEvent::BlockNotIncludable(block_hash) => {
                self.not_includable_blocks.insert(block_hash);
                self.on_block_imported(block_hash, true)
            }
            ConsensusEvent::OwnBlockVerdict { block_hash, valid } => self.on_own_block_verdict(block_hash, valid),
        }
    }

    /// Processes an exact Vote/CommitVote message authenticated by
    /// [`Self::authenticate_vote_batch`] without repeating its pairing.
    pub fn process_authenticated_message(
        &mut self,
        authenticated: AuthenticatedConsensusMessage,
    ) -> ConsensusResult<()> {
        if self.offer_verified_commits() {
            return Ok(());
        }
        if self.vote_log_retry.is_some() {
            self.retry_vote_log_work()?;
        }
        self.recheck_committed_head_hold()?;
        self.process_message_inner(authenticated.message, Some(authenticated.proof))
    }

    // ── Message dispatch ──

    fn process_message(&mut self, msg: ConsensusMessage) -> ConsensusResult<()> {
        self.process_message_inner(msg, None)
    }

    fn process_message_inner(
        &mut self,
        msg: ConsensusMessage,
        authenticated_proof: Option<AuthenticatedVoteProof>,
    ) -> ConsensusResult<()> {
        // The paths that drop a forged message keep doing so; the caller is
        // told afterwards, so it can count the sender (audit 2026-10 A-8).
        self.unauthenticated = None;
        self.process_message_checked(msg, authenticated_proof)?;
        match self.unauthenticated.take() {
            Some((view, what)) => Err(ConsensusError::Unauthenticated { view, what }),
            None => Ok(()),
        }
    }

    fn process_message_checked(
        &mut self,
        msg: ConsensusMessage,
        authenticated_proof: Option<AuthenticatedVoteProof>,
    ) -> ConsensusResult<()> {
        // Before anything of it is used or kept for later.
        if self.refuses_message(&msg) {
            return Ok(());
        }
        self.name_known_certificates(&msg);
        // AM36 item 5 (n42-52 ruling, 2026-12-09): a proposal whose justify
        // QC view is not below its view is refused here, before the future
        // path (QC view jump, buffering) and the stale path (QC adoption,
        // late-proposal record) are reached; its justify QC goes the
        // standalone-QC road (`hand_refused_proposal_qc_to_standalone_path`).
        if let ConsensusMessage::Proposal(ref proposal) = msg {
            self.refuse_justify_not_below_view(proposal)?;
        }
        let msg_view = Self::message_view(&msg);
        let current_view = self.round_state.current_view();

        // Buffer messages for future views (within window) instead of rejecting them.
        // Decide and NewView are always exempt — they carry quorum proofs and handle
        // their own view logic. A Timeout is deliberately NOT exempt: one validator's
        // signed timeout is not a quorum proof and therefore may only be buffered.
        if let Some(view) = msg_view {
            let is_exempt = matches!(
                msg,
                ConsensusMessage::Decide(_) | ConsensusMessage::NewView(_)
            );

            if view > current_view && !is_exempt {
                if view <= current_view + FUTURE_VIEW_WINDOW {
                    // edition-2021: N42-26 writes this as a let-chain.
                    if let ConsensusMessage::Timeout(ref timeout) = msg
                        && self.collect_future_timeout(timeout.clone())? {
                            return Ok(());
                        }
                    // A future message inside the buffering window may still
                    // carry a quorum-authenticated QC. Use that proof to catch
                    // up to exactly qc.view+1 before buffering. This preserves
                    // the S2 rule (the single sender's msg_view never controls
                    // the jump) and lets a lagging next leader reach the timeout
                    // view, request missing blocks, and form the recovery TC.
                    if self.try_qc_view_jump(&msg, view)? {
                        let new_current = self.round_state.current_view();
                        if view == new_current {
                            return self.dispatch_message(msg, authenticated_proof);
                        }
                        if view > new_current && view <= new_current + FUTURE_VIEW_WINDOW {
                            self.buffer_future_message(view, msg, authenticated_proof.is_some());
                        }
                        return Ok(());
                    }
                    // The jump found the carried QC forged: the message
                    // takes no buffer slot (audit 2026-10 R2-C2).
                    if self.unauthenticated.is_some() {
                        return Ok(());
                    }
                    let vote_key = Self::vote_drop_key(&msg);
                    if self.buffer_future_message(view, msg, authenticated_proof.is_some()) {
                        tracing::debug!(target: "n42::cl::engine",
                            current_view,
                            msg_view = view,
                            buffered = self.future_msg_buffer.len(),
                            "buffering future-view message"
                        );
                    } else if let Some((kind, voter, block_hash)) = vote_key {
                        tracing::debug!(target: "n42::cl::voting", view, current = current_view, voter, kind,
                            %block_hash, "vote dropped: future view, not buffered (duplicate, bad signature or buffer cap)");
                    }
                    return Ok(());
                }

                // Beyond FUTURE_VIEW_WINDOW: attempt QC-based view jump.
                if self.try_qc_view_jump(&msg, view)? {
                    let new_current = self.round_state.current_view();
                    if view == new_current {
                        return self.dispatch_message(msg, authenticated_proof);
                    } else if view > new_current && view <= new_current + FUTURE_VIEW_WINDOW {
                        self.buffer_future_message(view, msg, authenticated_proof.is_some());
                    }
                } else if let Some((kind, voter, block_hash)) = Self::vote_drop_key(&msg) {
                    tracing::debug!(target: "n42::cl::voting", view, current = current_view, voter, kind,
                        %block_hash, "vote dropped: beyond the future-view window");
                }
                return Ok(());
            }
        }

        // Silently discard stale messages (view < current_view).
        // With GossipSub multi-path delivery, messages may arrive via multiple mesh routes;
        // after the first copy advances our view, subsequent copies are dropped early.
        // Decide and NewView are exempt as they handle past-view logic internally.
        // edition-2021: N42-26 writes this as a let-chain.
        let stale_msg_view = msg_view.filter(|&view| {
            view < current_view
                && !matches!(
                    msg,
                    ConsensusMessage::Decide(_) | ConsensusMessage::NewView(_)
                )
        });
        if let Some(view) = stale_msg_view {
            // edition-2021: N42-26 writes this as a let-chain.
            // AM38 item 1 (v1.3.1 R4a): a late message's QCs still raise the
            // lock. Looked at only when a QC would act, so stale relays cost no
            // BLS work: the sender's signature first (nothing of a message
            // with a false one is used), then the QC. A PrepareQC has no
            // sender: it is its certificate.
            // AM48 1.2: a late carrier, so a QC at or below the view is
            // raised in place and one above it (a relay's newer QC) enters
            // the view after it.
            match msg {
                ConsensusMessage::PrepareQC(ref pqc) => {
                    self.adopt_qc_by(&pqc.qc, QcCarrier::AtOrBelowView)?;
                }
                ConsensusMessage::Proposal(ref proposal) => {
                    let acts = self.qc_would_act(&proposal.justify_qc, QcCarrier::AtOrBelowView)
                        || proposal.prepare_qc.as_ref().is_some_and(|qc| self.qc_would_act(qc, QcCarrier::AtOrBelowView));
                    if acts && self.sender_is_false(view, self.proposal_sender(proposal), "late proposal signature") {
                        return Ok(());
                    }
                    self.adopt_qc_by(&proposal.justify_qc, QcCarrier::AtOrBelowView)?;
                    if let Some(ref piggybacked) = proposal.prepare_qc {
                        self.adopt_qc_by(piggybacked, QcCarrier::AtOrBelowView)?;
                    }
                }
                _ => {}
            }
            if let ConsensusMessage::Proposal(ref proposal) = msg {
                self.name_late_proposal(proposal);
                // A second proposal of a closed view (E15), whatever else it is.
                self.note_late_proposal(proposal)?;
                if self.recover_late_committed_proposal(proposal)? {
                    return Ok(());
                }
            }
            // A late or progress vote for a view this node led: not for the
            // protocol, but for the voters ledger (the stragglers' grace).
            if let ConsensusMessage::Vote(ref vote) = msg {
                self.note_late_vote(vote)?;
            }
            // A commit vote of a view this node led, after its CommitQC:
            // checked for a conflict with the voter's other one (E15).
            if let ConsensusMessage::CommitVote(ref cv) = msg {
                self.note_late_commit_vote(cv)?;
            }
            // AM38 item 1: a late timeout still carries its sender's lock --
            // the hidden lock a TC formed without it did not.
            if let ConsensusMessage::Timeout(ref timeout) = msg {
                if !self.adopt_timeout_qc(timeout)? {
                    return Ok(());
                }
                self.answer_stale_timeout(timeout)?;
                self.note_view_behind(timeout)?;
            }
            tracing::trace!(target: "n42::cl::engine", current_view, msg_view = view, "discarding stale consensus message");
            return Ok(());
        }

        self.dispatch_message(msg, authenticated_proof)
    }

    fn dispatch_message(
        &mut self,
        msg: ConsensusMessage,
        authenticated_proof: Option<AuthenticatedVoteProof>,
    ) -> ConsensusResult<()> {
        match msg {
            ConsensusMessage::Proposal(p) => self.process_proposal(p),
            ConsensusMessage::Vote(v)
                if authenticated_proof
                    == Some(AuthenticatedVoteProof::Vote { signer: v.voter }) =>
            {
                self.process_verified_vote(v)
            }
            ConsensusMessage::Vote(v) => self.process_vote(v),
            ConsensusMessage::CommitVote(cv) => {
                let domain_is_current = matches!(
                    authenticated_proof,
                    Some(AuthenticatedVoteProof::CommitVote {
                        signer,
                        validator_changes_hash,
                    }) if signer == cv.voter
                        && validator_changes_hash == self.cached_changes_hash(&cv.block_hash)
                );
                if domain_is_current {
                    self.process_verified_commit_vote(cv)
                } else {
                    self.process_commit_vote(cv)
                }
            }
            ConsensusMessage::PrepareQC(pqc) => self.process_prepare_qc(pqc),
            ConsensusMessage::Timeout(t) => self.process_timeout(t),
            ConsensusMessage::NewView(nv) => self.process_new_view(nv),
            ConsensusMessage::Decide(d) => self.process_decide(d),
        }
    }

    /// Kind label, voter and block hash of a vote or commit vote, for the
    /// drop lines on the vote path; `None` for any other message.
    const fn vote_drop_key(msg: &ConsensusMessage) -> Option<(&'static str, u32, B256)> {
        match msg {
            ConsensusMessage::Vote(v) => Some(("vote", v.voter, v.block_hash)),
            ConsensusMessage::CommitVote(cv) => Some(("commit_vote", cv.voter, cv.block_hash)),
            _ => None,
        }
    }

    /// The sender a buffered future message is attributed to, and the hash
    /// that tells two messages of one kind, view and sender apart.
    fn future_message_key(msg: &ConsensusMessage) -> (u8, Option<u32>, B256) {
        match msg {
            ConsensusMessage::Proposal(p) => (0, Some(p.proposer), p.block_hash),
            ConsensusMessage::Vote(v) => (1, Some(v.voter), v.block_hash),
            ConsensusMessage::CommitVote(cv) => (2, Some(cv.voter), cv.block_hash),
            ConsensusMessage::PrepareQC(pqc) => (3, None, pqc.block_hash),
            ConsensusMessage::Timeout(t) => (4, Some(t.sender), B256::ZERO),
            ConsensusMessage::NewView(nv) => (5, Some(nv.leader), B256::ZERO),
            ConsensusMessage::Decide(d) => (6, None, d.block_hash),
        }
    }

    /// A digest of the whole message as encoded; `None` only if it does not
    /// encode, and such a message is never taken for a duplicate (the caps
    /// still bound it).
    fn future_message_digest(msg: &ConsensusMessage) -> Option<B256> {
        let encoded = bincode::serialize(msg).ok()?;
        Some(B256::from(*blake3::hash(&encoded).as_bytes()))
    }

    /// P2P-OPEN row 3: makes room among the buffered copies of
    /// `(view, proposer, block_hash)` for a new copy justified at
    /// `justify_view` (`verified`: its QC verified on arrival). Returns
    /// whether the new copy may be buffered. See `buffer_future_message`.
    fn make_room_for_proposal_copy(
        &mut self,
        view: ViewNumber,
        proposer: u32,
        block_hash: B256,
        justify_view: ViewNumber,
        verified: bool,
    ) -> bool {
        // Digests of buffered proposals that left the buffer by another road
        // (caps, replay) are forgotten here, so the set stays bounded.
        if self.future_unverified_proposals.len() > self.future_msg_buffer.len() {
            let present: HashSet<B256> =
                self.future_msg_buffer.iter().filter_map(|(_, m)| Self::future_message_digest(m)).collect();
            self.future_unverified_proposals.retain(|d| present.contains(d));
        }
        // (index, justify view, unverified) of every buffered copy.
        let copies: Vec<(usize, ViewNumber, bool)> = self
            .future_msg_buffer
            .iter()
            .enumerate()
            .filter_map(|(index, (buffered_view, buffered))| match buffered {
                ConsensusMessage::Proposal(b)
                    if *buffered_view == view && b.proposer == proposer && b.block_hash == block_hash =>
                {
                    let unverified = Self::future_message_digest(buffered)
                        .is_some_and(|d| self.future_unverified_proposals.contains(&d));
                    Some((index, b.justify_qc.view, unverified))
                }
                _ => None,
            })
            .collect();
        let lowest = |unverified_only: bool| {
            copies
                .iter()
                .filter(|(_, _, unverified)| !unverified_only || *unverified)
                .min_by_key(|(_, justify_view, _)| *justify_view)
                .copied()
        };
        let unverified_count = copies.iter().filter(|(_, _, unverified)| *unverified).count();
        let evict = if !verified && unverified_count >= MAX_UNVERIFIED_COPIES_PER_PROPOSAL {
            // An unverified copy competes with unverified copies only.
            match lowest(true) {
                Some((index, lowest_view, _)) if justify_view > lowest_view => Some(index),
                _ => return false,
            }
        } else if copies.len() >= MAX_JUSTIFIES_PER_PROPOSAL {
            match (verified, lowest(true), lowest(false)) {
                // A verified copy evicts an unverified one first, whatever
                // its view.
                (true, Some((index, ..)), _) => Some(index),
                (true, None, Some((index, lowest_view, _))) if justify_view > lowest_view => Some(index),
                (false, Some((index, lowest_view, _)), _) if justify_view > lowest_view => Some(index),
                _ => return false,
            }
        } else {
            None
        };
        if let Some(index) = evict {
            // `remove`, not `swap_remove`: the buffer keeps arrival order.
            let (_, removed) = self.future_msg_buffer.remove(index);
            if let Some(digest) = Self::future_message_digest(&removed) {
                self.future_unverified_proposals.remove(&digest);
            }
        }
        true
    }

    /// Buffers a message for a future view inside the window, bounded and
    /// deduplicated. Returns whether the message was buffered.
    ///
    /// - A copy with the same (kind, view, sender, hash) as a buffered one is
    ///   dropped (gossip multi-path delivery).
    /// - A single-signer Vote or Proposal is signature-checked first when
    ///   the view's validator set is known exactly and no transport proof
    ///   came with it, so junk cannot take a slot. A CommitVote is not (its
    ///   domain needs the proposal's changes hash); the caps bound it.
    /// - At most [`MAX_FUTURE_MESSAGES_PER_SENDER`] per sender and
    ///   [`future_view_cap`] per view (at least
    ///   [`MAX_FUTURE_MESSAGES_PER_VIEW`]). Messages taken without a
    ///   signature check (CommitVote, PrepareQC, Decide) do not count
    ///   against the sender they name: they share a per-view class of at
    ///   least [`MIN_FUTURE_UNCHECKED_PER_VIEW`], oldest out first. When a
    ///   sender cap or the total (at least [`MAX_FUTURE_MESSAGES`]) is
    ///   reached the highest view goes: a lower
    ///   view replaces it, a message at or above it is dropped.
    pub(super) fn buffer_future_message(
        &mut self,
        view: ViewNumber,
        msg: ConsensusMessage,
        authenticated: bool,
    ) -> bool {
        let (kind, sender, hash) = Self::future_message_key(&msg);
        // A copy is a duplicate only if it is the same message byte for
        // byte: an unchecked fake that names the right (kind, view, sender,
        // hash) must not take the genuine message's place. The digest is
        // computed only for the few entries the cheap key already matches.
        let digest = Self::future_message_digest(&msg);
        if self.future_msg_buffer.iter().any(|(buffered_view, buffered)| {
            *buffered_view == view
                && Self::future_message_key(buffered) == (kind, sender, hash)
                && digest.is_some()
                && Self::future_message_digest(buffered) == digest
        }) {
            return false;
        }

        // Not a CommitVote: its signing domain carries the block's changes
        // hash, known only once the proposal is cached, which a future
        // view's usually is not -- a valid vote for a block with validator
        // changes would be refused here. It is verified at replay.
        let single_signer = matches!(msg, ConsensusMessage::Vote(_) | ConsensusMessage::Proposal(_));
        if single_signer
            && !authenticated
            && self.epoch_manager.known_validator_set_for_view(view).is_some()
            && self.authenticated_signer(&msg) != sender
        {
            tracing::debug!(target: "n42::cl::engine",
                msg_view = view,
                ?sender,
                "dropping future-view message: signature does not verify"
            );
            self.unauthenticated = Some((view, "future-view message signature"));
            return false;
        }

        // A proposal's signature does not cover its justify QC: copies of
        // the leader's genuine proposal carrying forged QCs would pass the
        // check above and fill the leader's share, keeping the genuine one
        // out (audit 2026-10 R2-C2). The QC gets the check the replay will
        // give it; a set this node does not know is a gap in its history,
        // not a forgery, and such a proposal is still buffered. Cost: one
        // aggregate verification per buffered future proposal.
        if let ConsensusMessage::Proposal(proposal) = &msg {
            let qc = &proposal.justify_qc;
            // A QC whose view's set is known here but which does not resolve
            // against it (a signer bitmap of the wrong length) is malformed,
            // not unverifiable: dropped like a QC that does not verify
            // (review D1). So is a view-0 QC that is not the genesis QC (D2).
            // Only a QC whose set is truly unknown is buffered unverified.
            let set_known = self.epoch_manager.known_validator_set_for_view(qc.view).is_some();
            let malformed = if qc.view == 0 {
                !crate::wire_bridge::is_engine_genesis_qc(qc)
            } else {
                set_known && self.resolve_qc_validator_set(qc).is_err()
            };
            if malformed
                || (qc.view > 0
                    && self.resolve_qc_validator_set(qc).is_ok()
                    && self.verify_qc_any_domain_or_known(qc).is_err())
            {
                tracing::debug!(target: "n42::cl::engine",
                    msg_view = view,
                    qc_view = qc.view,
                    "dropping future-view proposal: its QC does not verify"
                );
                self.unauthenticated = Some((view, "future-view proposal QC"));
                return false;
            }
            // P2P-OPEN row 3: a copy justified below the lock could never be
            // voted on (its rank fails at replay); it is not kept.
            if qc.view < self.round_state.locked_qc().view {
                tracing::debug!(target: "n42::cl::engine", msg_view = view, qc_view = qc.view,
                    locked_view = self.round_state.locked_qc().view,
                    "dropping future-view proposal: its justify is below the lock");
                return false;
            }
            // At most MAX_JUSTIFIES_PER_PROPOSAL copies per (view, proposer,
            // block), each with another justify: the lowest justify view
            // makes room for a higher one; one at or below them all is
            // dropped (a tie never displaces a kept copy). Stale copies
            // cannot crowd out the genuine one. A copy whose QC could not be
            // verified (set unknown here) never evicts a verified copy, and
            // at most MAX_UNVERIFIED_COPIES_PER_PROPOSAL of them are kept;
            // a verified copy evicts an unverified one first (review N1).
            // Verified above: the genesis QC, or a QC whose set resolves.
            let verified = qc.view == 0 || self.resolve_qc_validator_set(qc).is_ok();
            let (proposer, block_hash, justify_view) = (proposal.proposer, proposal.block_hash, qc.view);
            if !self.make_room_for_proposal_copy(view, proposer, block_hash, justify_view, verified) {
                tracing::debug!(target: "n42::cl::engine", msg_view = view, qc_view = justify_view, verified,
                    "dropping future-view proposal copy: its block's copies are full with higher or verified justifies");
                return false;
            }
            // The digest follows this copy's status: a copy buffered
            // verified clears a leftover digest of the same bytes taken
            // unverified earlier (review D2).
            if let Some(digest) = digest {
                if verified {
                    self.future_unverified_proposals.remove(&digest);
                } else {
                    self.future_unverified_proposals.insert(digest);
                }
            }
        }

        // Per-view cap: the messages of one view are equals, so a full view
        // takes no more. It scales with the view's set so that a quorum of a
        // 100-member set fits (a fixed 64 did not).
        let (per_view_cap, total_cap) =
            future_view_cap(self.validator_set_for_view(view).len() as usize);
        let in_view = self
            .future_msg_buffer
            .iter()
            .filter(|(buffered_view, _)| *buffered_view == view)
            .count();
        if in_view >= per_view_cap {
            return false;
        }

        // A message taken without a signature check names a sender nobody
        // verified: it must not use up that sender's share (eight forged
        // CommitVotes naming a validator would otherwise keep its real
        // messages out). It goes into the view's unchecked class instead,
        // whose oldest entry makes room for a newer one.
        if Self::future_message_unchecked(&msg) {
            let class_cap = MIN_FUTURE_UNCHECKED_PER_VIEW
                .max(self.validator_set_for_view(view).len() as usize + 2);
            let in_class = |(buffered_view, buffered): &(ViewNumber, ConsensusMessage)| {
                *buffered_view == view && Self::future_message_unchecked(buffered)
            };
            let unchecked_in_view = self.future_msg_buffer.iter().filter(|&e| in_class(e)).count();
            if unchecked_in_view >= class_cap
                && let Some(index) = self.future_msg_buffer.iter().position(in_class) {
                    // `remove`, not `swap_remove`: the buffer keeps arrival
                    // order, which is what FIFO and the replay rely on.
                    self.future_msg_buffer.remove(index);
                }
        } else if let Some(sender) = sender {
            // Per-sender cap: evict the sender's highest view if the new
            // message is for a lower one.
            let from_sender = self
                .future_msg_buffer
                .iter()
                .filter(|(_, buffered)| Self::future_message_counts_for(buffered, sender))
                .count();
            if from_sender >= MAX_FUTURE_MESSAGES_PER_SENDER
                && !self.evict_highest_future_message(view, |buffered| {
                    Self::future_message_counts_for(buffered, sender)
                })
            {
                return false;
            }
        }
        // The total cap: evict the highest view if the new message is for a
        // lower one.
        if self.future_msg_buffer.len() >= total_cap
            && !self.evict_highest_future_message(view, |_| true)
        {
            return false;
        }

        // Kept, and its signature checked above: it names its block now, not
        // only when its view is entered.
        if let ConsensusMessage::Proposal(proposal) = &msg
            && !authenticated
            && self.epoch_manager.known_validator_set_for_view(view).is_some()
            && proposal.proposer == self.leader_index_for_view(view)
        {
            self.name_proposed(proposal);
        }
        self.future_msg_buffer.push((view, msg));
        true
    }

    /// Whether a buffered future message was taken without a signature
    /// check: a CommitVote (its domain needs the proposal's changes hash), a
    /// PrepareQC or a Decide (aggregates, verified at replay).
    const fn future_message_unchecked(msg: &ConsensusMessage) -> bool {
        matches!(
            msg,
            ConsensusMessage::CommitVote(_)
                | ConsensusMessage::PrepareQC(_)
                | ConsensusMessage::Decide(_)
        )
    }

    /// Whether a buffered future message counts against `sender`'s cap:
    /// it names that sender and is not in the unchecked class.
    fn future_message_counts_for(msg: &ConsensusMessage, sender: u32) -> bool {
        !Self::future_message_unchecked(msg) && Self::future_message_key(msg).1 == Some(sender)
    }

    /// Removes the highest-view buffered message matching `filter` if its
    /// view is above `view`. Returns whether one was removed.
    fn evict_highest_future_message(
        &mut self,
        view: ViewNumber,
        filter: impl Fn(&ConsensusMessage) -> bool,
    ) -> bool {
        let highest = self
            .future_msg_buffer
            .iter()
            .enumerate()
            .filter(|(_, (_, buffered))| filter(buffered))
            .max_by_key(|(_, (buffered_view, _))| *buffered_view)
            .map(|(index, (buffered_view, _))| (index, *buffered_view));
        match highest {
            Some((index, highest_view)) if highest_view > view => {
                self.future_msg_buffer.remove(index);
                true
            }
            _ => false,
        }
    }

    fn message_view(msg: &ConsensusMessage) -> Option<ViewNumber> {
        match msg {
            ConsensusMessage::Proposal(p) => Some(p.view),
            ConsensusMessage::Vote(v) => Some(v.view),
            ConsensusMessage::CommitVote(cv) => Some(cv.view),
            ConsensusMessage::PrepareQC(pqc) => Some(pqc.view),
            ConsensusMessage::Timeout(t) => Some(t.view),
            ConsensusMessage::NewView(nv) => Some(nv.view),
            ConsensusMessage::Decide(d) => Some(d.view),
        }
    }

    fn extract_qc_from_message(msg: &ConsensusMessage) -> Option<&QuorumCertificate> {
        match msg {
            ConsensusMessage::Proposal(p) => Some(&p.justify_qc),
            ConsensusMessage::Timeout(t) => Some(&t.high_qc),
            ConsensusMessage::Decide(d) => Some(&d.commit_qc),
            ConsensusMessage::PrepareQC(pqc) => Some(&pqc.qc),
            ConsensusMessage::NewView(nv) => Some(&nv.timeout_cert.high_qc),
            ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_) => None,
        }
    }

    /// Attempts a QC-based view jump when a far-future message arrives.
    ///
    /// Extracts and verifies the QC from the message. If valid, jumps to exactly
    /// `qc.view + 1`. `msg_view` is not quorum-authenticated and is used only by
    /// the caller to decide whether the enclosing message can be buffered.
    ///
    /// Safety: A valid QC proves ≥quorum validators reached that view, so
    /// jumping does not violate HotStuff-2 safety. locked_qc only advances.
    fn try_qc_view_jump(
        &mut self,
        msg: &ConsensusMessage,
        msg_view: ViewNumber,
    ) -> ConsensusResult<bool> {
        // Genesis QC (view 0) has no real signatures — skip it.
        let qc = match Self::extract_qc_from_message(msg) {
            Some(qc) if qc.view > 0 => qc.clone(),
            _ => return Ok(false),
        };
        // AM48 1.2: only an authenticated higher-view carrier takes the node
        // from V to V + 1 on QC(V). A PrepareQC carrier must name its own
        // QC's view; one that does not is adopted as from a carrier at or
        // below the view (QC(V) in place, a QC above the view still enters
        // after it). A Timeout's or Proposal's own signature is looked at
        // first: nothing of a message with a false one is used, and it takes
        // no buffer slot. Under a set not known yet QC(V) is taken in place
        // only (second review of a2665ad48, F1).
        let current = self.round_state.current_view();
        let sender = match msg {
            // A QC below the view moves nothing here: no signature to pay for.
            ConsensusMessage::Timeout(_) | ConsensusMessage::Proposal(_) if qc.view < current => return Ok(false),
            ConsensusMessage::Timeout(t) => self.timeout_sender(t),
            ConsensusMessage::Proposal(p) => self.proposal_sender(p),
            _ => SenderSignature::Good,
        };
        if self.sender_is_false(msg_view, sender, "signature of a message ahead of this node") {
            return Ok(false);
        }
        let mismatched_pqc = matches!(msg, ConsensusMessage::PrepareQC(pqc) if pqc.qc.view != pqc.view);
        if mismatched_pqc || (qc.view == current && sender == SenderSignature::UnknownSet) {
            return Ok(match self.adopt_qc_by(&qc, QcCarrier::AtOrBelowView)? {
                super::adoption::QcAdoption::Entered => true,
                super::adoption::QcAdoption::Unverified => {
                    // As `jump_by_carried_qc`: a forged QC of a known set is
                    // the sender's, and the message takes no buffer slot.
                    if self.resolve_qc_validator_set(&qc).is_ok() {
                        self.unauthenticated = Some((qc.view, "QC carried for a view jump"));
                    }
                    false
                }
                _ => false,
            });
        }
        // Proposal/Timeout/NewView can carry either a prepare QC or a commit QC as
        // their justify/high QC, so the view-jump path must accept both domains.
        // For Decide we know the exact changes_hash from the message; for others
        // we fall back to the cache (else ZERO) since the proposal is not yet
        // cached on this far-behind node (acceptable: the next regular proposal
        // will retry).
        let carried = match msg {
            ConsensusMessage::Decide(decide) => CarriedQc::Commit(decide.validator_changes_hash),
            ConsensusMessage::PrepareQC(_) => CarriedQc::Vote,
            ConsensusMessage::Proposal(_) | ConsensusMessage::Timeout(_) | ConsensusMessage::NewView(_) => {
                CarriedQc::AnyDomain
            }
            ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_) => return Ok(false),
        };
        Ok(self.jump_by_carried_qc(&qc, carried, msg_view, "QC carried for a view jump")?.entered())
    }

    /// The QC view jump for a QC carried by something that is not itself a
    /// quorum proof of its view (a future-view message, a `view_cert/1`
    /// reply): verified in `carried`'s domain against the set authorized
    /// for its exact view, then [`Self::enter_after_verified_qc`]. A QC
    /// that cannot move the view is refused before any pairing
    /// ([`super::view_cert::CertAdoption::NotAhead`]). A QC this node
    /// already holds as its lock or its last commit was verified before it
    /// got there: it still justifies the jump, only the pairing is skipped.
    /// One that does not verify is forged only when the set it names is
    /// known (an unknown set is a gap in this node's history, not the
    /// sender's fault): it is recorded as unauthenticated (`what`) for the
    /// caller to count. `msg_view` is logged only: the target is exactly
    /// `qc.view + 1`.
    pub(super) fn jump_by_carried_qc(
        &mut self,
        qc: &QuorumCertificate,
        carried: CarriedQc,
        msg_view: ViewNumber,
        what: &'static str,
    ) -> ConsensusResult<super::view_cert::CertAdoption> {
        use super::view_cert::CertAdoption;
        let current_view = self.round_state.current_view();
        if qc.view == 0 || qc.view.saturating_add(1) <= current_view {
            return Ok(CertAdoption::NotAhead);
        }
        if self.is_void_qc(qc) {
            return Ok(CertAdoption::Void);
        }

        let already_verified =
            qc == self.round_state.locked_qc() || self.is_trusted_committed_qc(qc);

        // Every arm resolves the set authorized for the QC's exact view and
        // refuses the jump when it is unknown, never a guessed set.
        let verify_result = if already_verified {
            Ok(())
        } else {
            match carried {
                CarriedQc::Commit(changes_hash) => self
                    .resolve_qc_validator_set(qc)
                    .and_then(|set| {
                        super::quorum::verify_commit_qc_with_profile(qc, set, &changes_hash, self.signing_profile)
                    })
                    .inspect(|()| self.note_qc_domain(qc, self.signing_profile.commit_domain(changes_hash))),
                CarriedQc::Vote => self
                    .resolve_qc_validator_set(qc)
                    .and_then(|set| super::quorum::verify_qc_with_profile(qc, set, self.signing_profile))
                    .inspect(|()| self.note_qc_domain(qc, QcDomain::Vote)),
                CarriedQc::AnyDomain => self.verify_qc_any_domain_or_known(qc),
            }
        };
        if let Err(error) = verify_result {
            tracing::debug!(target: "n42::cl::engine",
                current_view,
                msg_view,
                qc_view = qc.view,
                %error,
                what,
                "QC view jump failed: QC does not verify against its view's validator set"
            );
            if self.resolve_qc_validator_set(qc).is_ok() {
                self.unauthenticated = Some((qc.view, what));
                return Ok(CertAdoption::Forged(error.to_string()));
            }
            return Ok(CertAdoption::UnknownSet);
        }

        // A QC proves that a quorum reached qc.view, so its successor is the highest
        // view justified by it. The outer msg_view may have only one signer;
        // allowing it to influence the target lets one Byzantine validator drag peers
        // through arbitrary views by attaching a valid historical QC.
        let target_view = qc.view.saturating_add(1);
        tracing::info!(target: "n42::cl::engine",
            current_view,
            target_view,
            qc_view = qc.view,
            msg_view,
            what,
            "QC-based view jump: recovering node catching up to network"
        );

        Ok(if self.enter_after_verified_qc(qc)? { CertAdoption::Entered } else { CertAdoption::NotAhead })
    }

    /// The QC view jump shared by every road that holds a QC this engine
    /// verified (a carried QC, a counted view report, a QC fetched or pulled
    /// by catch-up): enters exactly `qc.view + 1` when that is above the
    /// current view. The entry is journalled with the QC (V14-1, through
    /// [`Self::advance_to_view_by`]), then the lock is raised and `c` reset
    /// (AM48 1.2, 1.6) before anything is done in the view; sync is asked
    /// for. A failed write raises nothing (F8). Entering is not signing:
    /// the vote floor and the watermarks still decide every vote and
    /// proposal. Returns whether the view moved.
    pub(super) fn enter_after_verified_qc(&mut self, qc: &QuorumCertificate) -> ConsensusResult<bool> {
        let current_view = self.round_state.current_view();
        let target_view = qc.view.saturating_add(1);
        if qc.view == 0 || target_view <= current_view {
            return Ok(false);
        }

        self.note_certificate_signers(qc.view, &qc.signers);
        self.emit(EngineOutput::SyncRequired {
            local_view: current_view,
            target_view,
        })?;
        // AM48 1.2 / 1.6: `c` resets and the lock is raised, both only with
        // the entry's journal write; a failed write leaves them as they were.
        self.advance_to_view_adopting(target_view, EntryCertificate::Qc(qc.clone()), Some(qc.clone()), true)?;

        // Use actual view after advance: buffered-message replay may push view beyond target_view.
        let actual_view = self.round_state.current_view();
        self.emit(EngineOutput::ViewChanged {
            new_view: actual_view,
        })?;

        Ok(true)
    }

    // ── Internal helpers ──

    pub(super) fn advance_to_view(&mut self, new_view: ViewNumber) -> ConsensusResult<()> {
        // v1.4 V14-1: the certificate this entry was reached by, if the
        // caller came through `advance_to_view_by`. Taken first, so it never
        // outlives this call (nor attaches to a nested replayed entry).
        let entry = self.take_pending_entry();
        // AM48 1.2: the lock this entry carries, raised only after the write.
        let entry_lock = self.entry.take_pending_lock();
        // Every entry comes through here: none while two verified commits are
        // on different chains and the service has not halted this node yet.
        if self.offer_verified_commits() {
            return Ok(());
        }
        // Monotonicity guard: never regress the view. This can happen when buffered-message
        // replay triggers a nested advance_to_view (e.g., a replayed Decide).
        if new_view <= self.round_state.current_view() {
            // Already at or past the view: the lock, when not above it, is
            // an in-place raise (AM48 1.2).
            let current = self.round_state.current_view();
            self.apply_entry_lock(entry_lock.filter(|lock| lock.view <= current), current);
            return Ok(());
        }
        let closing_view = self.round_state.current_view();

        // AM38 item 9: the view entered is durable before anything is done in
        // it (TC, QC jump, NewView, the f+1 join all come through here). A
        // failed write changes nothing: the node stays in the view it is in,
        // and the next certificate tries again. v1.4 V14-1: with the
        // certificate it was entered by, in the same write.
        let logged = self.journal_view_entry(new_view, entry);
        self.note_vote_log(logged)?;

        // Save current PrepareQC for piggybacking into the next Proposal (chained mode).
        self.previous_prepare_qc = self.prepare_qc.take();

        // Epoch numbers follow fixed view ranges even when validator membership
        // is unchanged. Advance every crossed boundary so live execution,
        // snapshot recovery, and strict future-TC verification agree. A staged
        // set is activated at the first boundary; otherwise the current set is
        // carried forward. A QC/Decide jump can cross more than one boundary,
        // hence the loop rather than a single `is_epoch_boundary(new_view)` test.
        let target_epoch = self.epoch_manager.epoch_for_view(new_view);
        while self.epoch_manager.epochs_enabled()
            && self.epoch_manager.current_epoch() < target_epoch
        {
            let local_in_next = self
                .epoch_manager
                .peek_next_set()
                .unwrap_or_else(|| self.epoch_manager.current_validator_set())
                .index_of_public_key(&self.local_public_key);
            let membership_changed = if self.epoch_manager.has_staged_next() {
                let advanced = self.epoch_manager.advance_epoch();
                debug_assert!(
                    advanced,
                    "advance_epoch must succeed when has_staged_next is true"
                );
                true
            } else {
                let advanced = self.epoch_manager.carry_epoch_forward();
                debug_assert!(
                    advanced,
                    "carry_epoch_forward must succeed without a staged set"
                );
                false
            };

            let new_epoch = self.epoch_manager.current_epoch();
            let validator_count = self.validator_set().len();

            if let Some(new_index) = local_in_next {
                if new_index != self.my_index {
                    tracing::info!(
                        target: "n42::cl::engine",
                        old_index = self.my_index,
                        new_index,
                        new_epoch,
                        "updated local validator index for new epoch"
                    );
                    self.my_index = new_index;
                }
            } else {
                tracing::error!(
                    target: "n42::cl::engine",
                    new_epoch,
                    validator_count,
                    "local validator NOT in new epoch's validator set — \
                     consensus participation disabled; node continues syncing blocks"
                );
            }

            tracing::info!(
                target: "n42::cl::engine",
                new_epoch,
                validator_count,
                membership_changed,
                view = new_view,
                "epoch transition at view boundary"
            );
            self.emit(EngineOutput::EpochTransition {
                new_epoch,
                validator_count,
            })?;
        }

        self.round_state.advance_view(new_view);
        // AM48 1.2 (F8): the entry is journalled and the view has moved, so
        // the lock it carries is raised now: after every step above that can
        // fail (the journal write, the epoch outputs), so no error leaves the
        // lock above the view, and before anything is done in the view (the
        // buffered replay below sees it).
        self.apply_entry_lock(entry_lock, new_view);
        self.arm_view_timer(new_view);
        self.vote_collector = None;
        self.commit_collector = None;
        self.timeout_collector = None;
        self.future_timeout_collectors.retain(|view, _| {
            *view > new_view && *view <= new_view.saturating_add(FUTURE_VIEW_WINDOW)
        });
        self.prepare_qc = None;
        // A proposal this node has not voted for because its block was still
        // importing: remembered, so the import can still tell the leader.
        if let Some(pending) = self.pending_proposal.take()
            && self.progress_votes && self.round_state.last_voted_view() < pending.view {
                if self.withheld_votes.len() >= VOTERS_SEEN_WINDOW {
                    self.withheld_votes.pop_front();
                }
                self.withheld_votes.push_back(pending);
            }
        // Gov5 keeps successful import evidence across view changes: a new
        // leader commonly reproposes the same uncommitted block, and reth will
        // not emit a second import completion for it. Native optimistic voting
        // does not need this cache beyond the view.
        if !self.signing_profile.is_gov5() && !self.vote_rules.round1_needs_check() {
            self.imported_blocks.clear();
            self.imported_block_fifo.clear();
            self.executed_blocks.clear();
            // The parents are kept beside the evidence and bounded by its
            // FIFO; with the evidence gone they would only accumulate.
            self.imported_parents.clear();
        }
        let closed = std::mem::take(&mut self.equivocation_tracker);
        self.late_votes.close_view(closing_view, closed);
        let closed = std::mem::take(&mut self.commit_equivocation_tracker);
        self.late_commit_votes.close_view(closing_view, closed);
        let closed = std::mem::take(&mut self.proposal_equivocation_tracker);
        self.late_proposals.close_view(closing_view, closed);
        self.processed_proposal = None;
        self.held_prepare_qc = None;
        self.held_leader_commit = None;
        // A signature the committed-head rule held never crosses a view.
        self.committed_head.hold = None;

        // Defense-in-depth: re-derive my_index from the current set on every view
        // advance. The epoch-boundary branch above only fires for live consensus
        // transitions; nodes that joined via block sync, snapshot recovery, or any
        // path that mutates epoch_manager outside of advance_to_view would otherwise
        // keep their stale `my_index = 0` observer default and fail BLS verification
        // on every signed message they emit.
        let _ = self.sync_local_validator_index();
        // Preserve timing from committed view for external reading.
        if self.view_timing.commit_qc_formed.is_some() {
            self.last_committed_timing = Some(self.view_timing.clone());
        }
        self.view_timing = ViewTiming::new();

        // Replay buffered messages for the new view; re-buffer those still in window.
        let drained: Vec<(ViewNumber, ConsensusMessage)> =
            std::mem::take(&mut self.future_msg_buffer);
        let mut to_replay = Vec::new();
        for (view, msg) in drained {
            if view == new_view {
                to_replay.push(msg);
            } else if view > new_view && view <= new_view + FUTURE_VIEW_WINDOW {
                self.future_msg_buffer.push((view, msg));
            }
            // else: expired — discard silently
        }

        if !to_replay.is_empty() {
            tracing::debug!(target: "n42::cl::engine", view = new_view, replaying = to_replay.len(), "replaying buffered future-view messages");
        }

        // A forgery the replay drops was sent by whoever sent that buffered
        // message, not by the sender of the message that moved the view
        // (audit 2026-10 R2-C8): what the replay flags is not reported.
        let triggering = self.unauthenticated.take();
        for msg in to_replay {
            if let Err(e) = self.dispatch_message(msg, None) {
                tracing::debug!(target: "n42::cl::engine", view = new_view, error = %e, "buffered message replay failed");
            }
        }
        self.unauthenticated = triggering;

        tracing::debug!(target: "n42::cl::engine", view = new_view, "advanced to new view");
        Ok(())
    }

    pub(super) fn validator_set(&self) -> &ValidatorSet {
        self.epoch_manager.current_validator_set()
    }

    /// Starts `view`'s timer at `timeout(c)` with `c` as it stands, the
    /// backoff group taken from the validator set held now (AM33), counted
    /// with `AM46a`'s margin after AM46's slot anchor
    /// (`max(entry + timeout(c), anchor + m(c))`, the anchor read from the
    /// highQC's block time): for a view entered by a QC or a TC.
    ///
    /// A view this node already sent its Timeout in (E7a put both vote
    /// watermarks at it, journalled; e.g. an engine restored below its
    /// journalled timeout view) is armed `now + base_eff`, not anchored,
    /// whatever `c` is (AM46 item 2, n42-52 ruling of 2026-12-08): the timer
    /// only paces the re-send, and the back-off governs the next views.
    /// Profile 1 only (a slot grid installed); other chains keep their
    /// pre-AM46 arm.
    pub(super) fn arm_view_timer(&mut self, view: ViewNumber) {
        if self.pacemaker.slot_grid().is_some()
            && self.round_state.last_voted_view() >= view
            && self.round_state.last_commit_voted_view() >= view
        {
            self.arm_rebroadcast_timer(view);
            return;
        }
        let parent_time = self.high_qc_block_time();
        self.pacemaker.set_committee_size(self.validator_set().len() as usize);
        self.pacemaker.reset_anchored(view, self.round_state.consecutive_timeouts(), parent_time);
    }

    /// `view`'s timer at `now + timeout(c)`, not anchored: a view this node
    /// has already timed out in (AM46 item 2 anchors only a view not timed
    /// out in).
    pub(super) fn arm_timed_out_view_timer(&mut self, view: ViewNumber) {
        self.pacemaker.set_committee_size(self.validator_set().len() as usize);
        self.pacemaker.reset_for_view(view, self.round_state.consecutive_timeouts());
    }

    /// AM42 item 2 (in force with AM46's timers): once this node has sent
    /// Timeout(`view`), the timer only paces its re-sends, every `base_eff`
    /// whatever the count is (gov5 `rearmBase`), at `now + base_eff`, never
    /// anchored on the slot (AM46 item 2). The count is left as it is
    /// (AM33), so the next view's timer still backs off.
    pub(super) fn arm_rebroadcast_timer(&mut self, view: ViewNumber) {
        self.pacemaker.set_committee_size(self.validator_set().len() as usize);
        self.pacemaker.reset_for_view(view, 0);
    }

    pub(super) fn validator_set_for_view(&self, view: ViewNumber) -> &ValidatorSet {
        self.epoch_manager.validator_set_for_view(view)
    }

    /// Resolves the validator set authorized for a QC's exact view.
    ///
    /// A valid BLS signature proves only that the selected keys signed the message;
    /// it does not prove that those keys were authorized for the claimed view. Never
    /// substitute another known set merely because its length matches the bitmap.
    pub(super) fn resolve_qc_validator_set(
        &self,
        qc: &n42_h2_primitives::consensus::QuorumCertificate,
    ) -> ConsensusResult<&ValidatorSet> {
        if self.is_void_qc(qc) {
            return Err(ConsensusError::InvalidQC { view: qc.view, reason: "its view is void on this chain".into() });
        }
        let Some(authorized) = self.epoch_manager.known_validator_set_for_view(qc.view) else {
            return Err(ConsensusError::InvalidQC {
                view: qc.view,
                reason: "validator set unavailable for certificate view".into(),
            });
        };
        if authorized.len() as usize != qc.signers.len() {
            return Err(ConsensusError::InvalidQC {
                view: qc.view,
                reason: format!(
                    "signer bitmap length {} does not match authorized validator set length {}",
                    qc.signers.len(),
                    authorized.len()
                ),
            });
        }
        Ok(authorized)
    }

    pub(super) fn leader_index_for_view(&self, view: ViewNumber) -> u32 {
        LeaderSelector::leader_for_view_with_tenure(
            view,
            self.leader_tenure,
            self.validator_set_for_view(view),
        )
    }

    pub(super) fn local_validator_index_for_view(&self, view: ViewNumber) -> Option<u32> {
        // A halted node is an observer: no vote, no commit vote, no timeout,
        // no proposal (every one of them is gated on this index).
        if self.signs_nothing() {
            return None;
        }
        self.validator_set_for_view(view)
            .index_of_public_key(&self.local_public_key)
    }

    /// Returns the cached `validator_changes_hash` for `block_hash`, or
    /// `B256::ZERO` (the canonical "no changes" sentinel from
    /// `EpochManager::hash_changes`) when the proposal isn't in the cache.
    /// Used by every R2 commit-vote signing/verification path.
    pub(super) fn cached_changes_hash(&self, block_hash: &B256) -> B256 {
        self.pending_changes_hashes
            .get(block_hash)
            .copied()
            .unwrap_or_default()
    }

    /// Verifies a QC that may use either the prepare or commit signing domain.
    ///
    /// An exact QC already held as the local lock/commit is trusted: it was
    /// verified before entering safety-critical state and is restored as such
    /// from the crash-safe snapshot. This matters for a CommitQC over a validator
    /// change, whose signing domain includes a non-zero changes hash that the
    /// bounded runtime cache intentionally does not persist. Requiring that
    /// ephemeral cache after restart would make every follower reject the first
    /// proposal extending its own persisted CommitQC.
    pub(super) fn verify_qc_any_domain_or_known(
        &self,
        qc: &QuorumCertificate,
    ) -> ConsensusResult<()> {
        self.verify_qc_any_domain_or_known_with(qc, None)
    }

    /// [`Self::verify_qc_any_domain_or_known`] with the Commit-domain
    /// changes hash a sender names for the QC (`None`: the cached one for
    /// its block, else zero).
    pub(super) fn verify_qc_any_domain_or_known_with(
        &self,
        qc: &QuorumCertificate,
        changes_hash: Option<B256>,
    ) -> ConsensusResult<()> {
        if qc == self.round_state.locked_qc() || self.is_trusted_committed_qc(qc) {
            return Ok(());
        }

        let changes_hash = changes_hash.unwrap_or_else(|| self.cached_changes_hash(&qc.block_hash));
        let domain = super::quorum::verify_qc_domain_with_profile(
            qc,
            self.resolve_qc_validator_set(qc)?,
            &changes_hash,
            self.signing_profile,
        )?;
        self.note_qc_domain(qc, domain);
        Ok(())
    }

    /// Verifies a quorum certificate carried outside a consensus message: the
    /// committed QC a gov5 leader embeds in a block header (`N42H ‖ view ‖ QC
    /// ‖ seal`), read off a block pulled by range.
    ///
    /// The same check a proposal's `justify_qc` gets: the set authorized for
    /// the certificate's exact view (none known is a refusal, never a guess),
    /// the bitmap read against that set's size, a quorum of signers, and the
    /// aggregate signature under either signing domain. A view-0 certificate
    /// is the genesis sentinel and certifies nothing, so it is not checked,
    /// as on the proposal path. Returns the certificate in the engine's form.
    ///
    /// `Ok(None)` when no validator set is known for the certificate's view
    /// (an epoch older than the history this engine keeps, or one it has not
    /// reached): the certificate is unchecked, not refused, as gov5's
    /// `verifyHeaderWithBatch` skips a QC whose set it cannot resolve. Every
    /// other failure is an error.
    /// The key of the leader for `view`, when the set authorized for that
    /// exact view is known: what a block's header seal is checked against.
    pub fn leader_public_key_for_view(&self, view: ViewNumber) -> Option<n42_h2_primitives::BlsPublicKey> {
        let set = self.epoch_manager.known_validator_set_for_view(view)?;
        let leader = LeaderSelector::leader_for_view_with_tenure(view, self.leader_tenure, set);
        set.get_public_key(leader).ok().cloned()
    }

    /// Whether an import (or, under deferred execution, a check) of
    /// `block_hash` has reached this engine: what its vote waits for.
    pub fn has_imported_block(&self, block_hash: &B256) -> bool {
        self.imported_blocks.contains(block_hash)
    }

    /// Whether a pending proposal of this block would get its Round-1 vote
    /// now (profile 1: executed here with a passed includability check).
    pub fn round1_released(&self, block_hash: &B256) -> bool {
        self.round1_ready(*block_hash)
    }

    pub fn verify_header_qc(
        &self,
        wire: &n42_h2_wire::h2_wire::H2QuorumCertificate,
    ) -> ConsensusResult<Option<QuorumCertificate>> {
        let invalid = |reason: String| ConsensusError::InvalidQC { view: wire.view, reason };
        if wire.view == 0 {
            return crate::wire_bridge::qc_to_engine(wire, 0, "header QC")
                .map(Some)
                .map_err(|err| invalid(err.to_string()));
        }
        if self.refuses_view(wire.view) {
            return Err(invalid("its view is void on this chain".to_owned()));
        }
        let Some(set) = self.epoch_manager.known_validator_set_for_view(wire.view) else {
            return Ok(None);
        };
        let qc = crate::wire_bridge::qc_to_engine(wire, set.len() as usize, "header QC")
            .map_err(|err| invalid(err.to_string()))?;
        self.verify_qc_any_domain_or_known(&qc)?;
        Ok(Some(qc))
    }

    /// Verifies a header-embedded QC for the sync importer (sync standard
    /// §3.3): is it a verified anchor?
    ///
    /// Stricter than [`Self::verify_header_qc`], which the live proposal path
    /// keeps:
    /// - the commit domain only, signed over a zero changes hash: a QC that
    ///   verifies only in the prepare domain is not an anchor (and not a
    ///   fault); one signed over a non-zero changes hash cannot be checked by
    ///   sync and is refused like any QC that does not verify;
    /// - the set authorized for the certificate's exact view, never another:
    ///   no set known is [`SyncQcVerdict::UnknownSet`], which fails closed;
    /// - no trust in the locked QC (it may be a prepare QC). The engine's own
    ///   last committed QC is trusted: it is commit-domain by construction.
    pub fn verify_sync_anchor_qc(&self, wire: &n42_h2_wire::h2_wire::H2QuorumCertificate) -> SyncQcVerdict {
        self.sync_anchor_qc_job(wire).verify()
    }

    /// [`Self::verify_sync_anchor_qc`] split in two: the lookups that need
    /// the engine (the set of the QC's view, the decode, the last committed
    /// QC), here; the BLS checks, in [`SyncQcJob::verify`], which needs only
    /// the job and can run on any thread -- so a caller can check a range's
    /// QCs in parallel.
    /// A CommitQC checked in full: the commit domain over the zero changes
    /// hash, the set of its exact view (the genesis set on profile 1), the
    /// BLS aggregate -- no shortcut for a QC this engine already holds.
    /// What every committed-head source passes (the start check of
    /// `committed-head.bin`, the checkpoint, the anchor, a header QC).
    pub fn verify_commit_qc_strict(&self, qc: &QuorumCertificate) -> Result<(), String> {
        if qc.view == 0 {
            return Err("the genesis QC commits nothing".to_owned());
        }
        if self.refuses_view(qc.view) {
            return Err(format!("view {} is void on this chain", qc.view));
        }
        let set = self
            .epoch_manager
            .known_validator_set_for_view(qc.view)
            .ok_or_else(|| format!("no validator set is known for view {}", qc.view))?;
        super::quorum::verify_commit_qc_with_profile(qc, set, &B256::ZERO, self.signing_profile).map_err(|err| err.to_string())
    }

    /// [`Self::verify_commit_qc_strict`] of a QC in gov5's H2 wire encoding.
    pub fn decode_commit_qc_strict(&self, bytes: &[u8]) -> Result<QuorumCertificate, String> {
        let wire = n42_h2_wire::h2_wire::decode_h2_qc(bytes).map_err(|err| format!("does not decode: {err}"))?;
        let set = self
            .epoch_manager
            .known_validator_set_for_view(wire.view)
            .ok_or_else(|| format!("no validator set is known for view {}", wire.view))?;
        let qc = crate::wire_bridge::qc_to_engine(&wire, set.len() as usize, "committed head QC").map_err(|err| err.to_string())?;
        self.verify_commit_qc_strict(&qc)?;
        Ok(qc)
    }

    pub fn sync_anchor_qc_job(&self, wire: &n42_h2_wire::h2_wire::H2QuorumCertificate) -> SyncQcJob<'_> {
        if wire.view == 0 {
            return SyncQcJob::Done(SyncQcVerdict::Genesis);
        }
        if self.refuses_view(wire.view) {
            return SyncQcJob::Done(SyncQcVerdict::Void);
        }
        let Some(set) = self.epoch_manager.known_validator_set_for_view(wire.view) else {
            return SyncQcJob::Done(SyncQcVerdict::UnknownSet);
        };
        let qc = match crate::wire_bridge::qc_to_engine(wire, set.len() as usize, "header QC") {
            Ok(qc) => qc,
            Err(err) => return SyncQcJob::Done(SyncQcVerdict::Invalid(err.to_string())),
        };
        if self.is_trusted_committed_qc(&qc) {
            return SyncQcJob::Done(SyncQcVerdict::Anchor(Box::new(qc)));
        }
        SyncQcJob::Verify { qc: Box::new(qc), set, profile: self.signing_profile }
    }

    pub(super) fn emit(&self, output: EngineOutput) -> ConsensusResult<()> {
        let mut overflow = self
            .output_overflow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Order is kept: while anything waits in the overflow, a new output
        // queues behind it.
        if !overflow.is_empty() {
            Self::move_overflow(&self.output_tx, &mut overflow)?;
            if !overflow.is_empty() {
                overflow.push_back(output);
                return Ok(());
            }
        }
        match self.output_tx.try_send(output) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(output)) => {
                tracing::error!(
                    target: "n42::cl::engine",
                    output = Self::output_kind(&output),
                    "consensus output channel closed"
                );
                Err(crate::error::ConsensusError::OutputChannelClosed)
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(output)) => {
                // The consumer is this engine's own task: it drains after
                // the event that is running now returns. Hold the output for
                // it rather than sleeping the worker or dropping a Decide or
                // a BlockCommitted.
                tracing::debug!(
                    target: "n42::cl::engine",
                    output = Self::output_kind(&output),
                    "consensus output channel full; holding the output in order"
                );
                overflow.push_back(output);
                Ok(())
            }
        }
    }

    /// Moves held outputs into the channel while it has room. Called by the
    /// channel's consumer as it drains (it is the one that makes room);
    /// returns how many are still held.
    pub fn release_outputs(&self) -> usize {
        let mut overflow = self
            .output_overflow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A closed channel has no consumer left to tell.
        let _ = Self::move_overflow(&self.output_tx, &mut overflow);
        overflow.len()
    }

    /// Outputs held because the channel was full.
    pub fn held_outputs(&self) -> usize {
        self.output_overflow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn move_overflow(
        tx: &mpsc::Sender<EngineOutput>,
        overflow: &mut VecDeque<EngineOutput>,
    ) -> ConsensusResult<()> {
        while let Some(output) = overflow.pop_front() {
            match tx.try_send(output) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(output)) => {
                    overflow.push_front(output);
                    return Ok(());
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(output)) => {
                    overflow.push_front(output);
                    return Err(crate::error::ConsensusError::OutputChannelClosed);
                }
            }
        }
        Ok(())
    }

    const fn output_kind(output: &EngineOutput) -> &'static str {
        match output {
            EngineOutput::BroadcastMessage(_) => "BroadcastMessage",
            EngineOutput::SendToValidator(_, _) => "SendToValidator",
            EngineOutput::ExecuteBlock(_) => "ExecuteBlock",
            EngineOutput::BlockCommitted { .. } => "BlockCommitted",
            EngineOutput::CommittedBlockValidatorChangesRecovered { .. } => {
                "CommittedBlockValidatorChangesRecovered"
            }
            EngineOutput::ViewChanged { .. } => "ViewChanged",
            EngineOutput::SyncRequired { .. } => "SyncRequired",
            EngineOutput::EquivocationDetected { .. } => "EquivocationDetected",
            EngineOutput::EpochTransition { .. } => "EpochTransition",
            EngineOutput::DurabilityWanted(_) => "DurabilityWanted",
        }
    }
}

impl std::fmt::Debug for ConsensusEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsensusEngine")
            .field("my_index", &self.my_index)
            .field("view", &self.round_state.current_view())
            .field("phase", &self.round_state.phase())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;
    use crate::ValidatorInfo;
    use n42_h2_primitives::consensus::{
        CommitVote, Decide, Proposal, TimeoutMessage, ValidatorChange, Vote,
    };

    fn test_key(seed: u8) -> n42_h2_primitives::BlsSecretKey {
        n42_h2_primitives::BlsSecretKey::key_gen(&[seed; 32])
            .expect("deterministic test key should be valid")
    }

    fn make_engine_with_output_capacity(
        n: usize,
        my_index: u32,
        output_capacity: usize,
    ) -> (
        ConsensusEngine,
        Vec<n42_h2_primitives::BlsSecretKey>,
        ValidatorSet,
        mpsc::Receiver<EngineOutput>,
    ) {
        let sks: Vec<_> = (0..n).map(|i| test_key(0x10 + i as u8)).collect();
        let infos: Vec<_> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let f = ((n as u32).saturating_sub(1)) / 3;
        let vs = ValidatorSet::new(&infos, f);

        let (output_tx, output_rx) = mpsc::channel(output_capacity);
        let engine = ConsensusEngine::new(
            my_index,
            sks[my_index as usize].clone(),
            vs.clone(),
            60000,
            120000,
            output_tx,
        );

        (engine, sks, vs, output_rx)
    }

    fn make_engine(
        n: usize,
        my_index: u32,
    ) -> (
        ConsensusEngine,
        Vec<n42_h2_primitives::BlsSecretKey>,
        ValidatorSet,
        mpsc::Receiver<EngineOutput>,
    ) {
        make_engine_with_output_capacity(n, my_index, 1024)
    }

    fn build_test_commit_qc(
        view: ViewNumber,
        block_hash: B256,
        sks: &[n42_h2_primitives::BlsSecretKey],
        vs: &ValidatorSet,
        signers: &[u32],
    ) -> QuorumCertificate {
        build_test_commit_qc_with_changes(view, block_hash, sks, vs, signers, &B256::ZERO)
    }

    fn build_test_commit_qc_with_changes(
        view: ViewNumber,
        block_hash: B256,
        sks: &[n42_h2_primitives::BlsSecretKey],
        vs: &ValidatorSet,
        signers: &[u32],
        changes_hash: &B256,
    ) -> QuorumCertificate {
        use crate::protocol::quorum::{VoteCollector, commit_signing_message};
        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for &i in signers {
            let msg = commit_signing_message(view, &block_hash, changes_hash);
            collector.add_vote(i, sks[i as usize].sign(&msg)).unwrap();
        }
        collector
            .build_qc_with_message(vs, &commit_signing_message(view, &block_hash, changes_hash))
            .unwrap()
    }

    fn build_test_prepare_qc(
        view: ViewNumber,
        block_hash: B256,
        sks: &[n42_h2_primitives::BlsSecretKey],
        vs: &ValidatorSet,
        signers: &[u32],
    ) -> QuorumCertificate {
        use crate::protocol::quorum::{VoteCollector, signing_message};
        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for &i in signers {
            let msg = signing_message(view, &block_hash);
            collector.add_vote(i, sks[i as usize].sign(&msg)).unwrap();
        }
        collector.build_qc(vs).unwrap()
    }

    fn signed_test_proposal(
        view: ViewNumber,
        block_hash: B256,
        proposer: u32,
        signer: &n42_h2_primitives::BlsSecretKey,
    ) -> Proposal {
        let msg = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer,
            signature: signer.sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        }
    }

    fn signed_h2_test_proposal(
        engine: &ConsensusEngine,
        view: ViewNumber,
        block_hash: B256,
        proposer: u32,
        signer: &n42_h2_primitives::BlsSecretKey,
    ) -> Proposal {
        let validator_changes = None;
        let message = engine
            .signing_profile
            .proposal_message(view, block_hash, &validator_changes);
        Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer,
            signature: engine.signing_profile.sign(signer, &message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes,
        }
    }

    fn enable_test_h2(engine: &mut ConsensusEngine) {
        engine.enable_h2_v4_signing(H2V4ChainIdentity {
            chain_id: 1143,
            genesis_hash: B256::repeat_byte(0x42),
        });
    }

    #[test]
    fn test_recovered_commit_qc_with_changes_can_justify_first_proposal() {
        let (fresh, sks, vs, _fresh_rx) = make_engine(4, 0);
        let committed_hash = B256::repeat_byte(0xC8);
        let changes_hash = B256::repeat_byte(0xA8);
        let commit_qc = build_test_commit_qc_with_changes(
            1,
            committed_hash,
            &sks,
            &vs,
            &[0, 1, 2],
            &changes_hash,
        );

        let (output_tx, _output_rx) = mpsc::channel(64);
        let mut recovered = ConsensusEngine::with_recovered_state(
            0,
            sks[0].clone(),
            fresh.epoch_manager,
            60_000,
            120_000,
            output_tx,
            2,
            commit_qc.clone(),
            commit_qc.clone(),
            0,
            1,
        );
        assert_eq!(
            recovered.cached_changes_hash(&committed_hash),
            B256::ZERO,
            "the bounded changes-hash cache is intentionally empty after restart"
        );

        let view = recovered.current_view();
        let proposer = recovered.leader_index_for_view(view);
        let block_hash = B256::repeat_byte(0xC9);
        let signing_message =
            crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        let proposal = Proposal {
            view,
            block_hash,
            justify_qc: commit_qc,
            proposer,
            signature: sks[proposer as usize].sign(&signing_message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        recovered
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("the first post-restart proposal must extend the persisted CommitQC");
    }

    #[test]
    fn test_epoch_transition_updates_local_validator_index() {
        let sks: Vec<_> = (0..4).map(|i| test_key(0x30 + i as u8)).collect();
        let infos_epoch_0: Vec<_> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let infos_epoch_1 = vec![
            infos_epoch_0[1].clone(),
            infos_epoch_0[2].clone(),
            infos_epoch_0[0].clone(),
            infos_epoch_0[3].clone(),
        ];

        let mut epoch_manager =
            EpochManager::with_epoch_length(ValidatorSet::new(&infos_epoch_0, 1), 2);
        epoch_manager
            .stage_next_epoch(&infos_epoch_1, 1)
            .expect("next epoch should stage");

        let (output_tx, mut output_rx) = mpsc::channel(16);
        let mut engine = ConsensusEngine::with_epoch_manager(
            0,
            sks[0].clone(),
            epoch_manager,
            60000,
            120000,
            output_tx,
        );

        engine
            .advance_to_view(3)
            .expect("epoch transition should succeed");

        assert_eq!(engine.epoch_manager.current_epoch(), 1);
        assert_eq!(engine.my_index, 2);
        assert!(matches!(
            output_rx.try_recv(),
            Ok(EngineOutput::EpochTransition {
                new_epoch: 1,
                validator_count: 4,
            })
        ));
    }

    /// A header QC whose view falls in an epoch this engine knows no set for
    /// is unchecked (`Ok(None)`), as gov5's `verifyHeaderWithBatch`; one in a
    /// known epoch that does not verify is still refused.
    #[test]
    fn a_header_qc_for_an_unknown_epoch_is_unchecked_and_a_known_bad_one_refused() {
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        engine.epoch_manager = EpochManager::with_epoch_length(vs.clone(), 10);
        let hash = B256::repeat_byte(0x31);
        let good = build_test_commit_qc(3, hash, &sks, &vs, &[0, 1, 2]);
        let wire = crate::wire_bridge::qc_to_wire(&good).unwrap();
        assert_eq!(engine.verify_header_qc(&wire).unwrap().map(|qc| qc.view), Some(3));

        let forged = n42_h2_wire::h2_wire::H2QuorumCertificate { block_hash: B256::repeat_byte(0x32), ..wire.clone() };
        assert!(engine.verify_header_qc(&forged).is_err(), "a known set and a bad signature");

        let unknown = n42_h2_wire::h2_wire::H2QuorumCertificate { view: 25, ..forged };
        assert!(engine.verify_header_qc(&unknown).unwrap().is_none(), "no set known for epoch 2");

        let sentinel = crate::wire_bridge::qc_to_wire(&QuorumCertificate::genesis()).unwrap();
        assert_eq!(engine.verify_header_qc(&sentinel).unwrap().map(|qc| qc.view), Some(0));
    }

    /// Sync standard §3.3: a sync anchor is a commit-domain QC under the set
    /// of its exact view. A prepare QC is not an anchor; an unknown set fails
    /// closed (the live-path check leaves it unchecked); a bad signature, a
    /// short quorum or a non-zero changes hash do not verify.
    #[test]
    fn a_sync_anchor_is_a_commit_domain_qc_under_a_known_set_only() {
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        engine.epoch_manager = EpochManager::with_epoch_length(vs.clone(), 10);
        let hash = B256::repeat_byte(0x41);
        let wire = |qc: &QuorumCertificate| crate::wire_bridge::qc_to_wire(qc).unwrap();

        let good = build_test_commit_qc(3, hash, &sks, &vs, &[0, 1, 2]);
        assert_eq!(engine.verify_sync_anchor_qc(&wire(&good)), SyncQcVerdict::Anchor(Box::new(good.clone())));

        let prepare = build_test_prepare_qc(3, hash, &sks, &vs, &[0, 1, 2]);
        assert_eq!(engine.verify_sync_anchor_qc(&wire(&prepare)), SyncQcVerdict::PrepareDomain);
        assert!(engine.verify_header_qc(&wire(&prepare)).unwrap().is_some(), "the live path still takes it");

        let forged = n42_h2_wire::h2_wire::H2QuorumCertificate { block_hash: B256::repeat_byte(0x42), ..wire(&good) };
        assert!(matches!(engine.verify_sync_anchor_qc(&forged), SyncQcVerdict::Invalid(_)), "bad signature");

        let mut short = good.clone();
        short.signers.set(2, false);
        assert!(matches!(engine.verify_sync_anchor_qc(&wire(&short)), SyncQcVerdict::Invalid(_)), "no quorum");

        let changes = build_test_commit_qc_with_changes(3, hash, &sks, &vs, &[0, 1, 2], &B256::repeat_byte(9));
        assert!(matches!(engine.verify_sync_anchor_qc(&wire(&changes)), SyncQcVerdict::Invalid(_)), "changes hash");

        // Epoch 2 (views 21..=30): no set known. A correctly signed commit QC
        // is still no anchor, where the live path leaves it unchecked.
        let unknown = build_test_commit_qc(25, hash, &sks, &vs, &[0, 1, 2]);
        assert_eq!(engine.verify_sync_anchor_qc(&wire(&unknown)), SyncQcVerdict::UnknownSet);
        assert!(engine.verify_header_qc(&wire(&unknown)).unwrap().is_none());

        let sentinel = wire(&QuorumCertificate::genesis());
        assert_eq!(engine.verify_sync_anchor_qc(&sentinel), SyncQcVerdict::Genesis);
    }

    /// gov5's 2026-11-24 finding, pinned for this engine: a node restarted in
    /// genesis epoch E (by the chain's `epochLength`) must anchor commit QCs
    /// of E+1, E+2, ... pulled by range, including views that jump over a
    /// boundary (timeouts) so that none lands on it. The node builds its
    /// `EpochManager` with `EpochManager::new` (`h2_validator`): epochs are
    /// disabled in the engine (the genesis `epochLength` only reaches the
    /// rotate-on-timeout rule), so the static set answers every view and no
    /// boundary has to be crossed for a set to be known. Checked both on a
    /// devnet-shaped chain (epochLength 20) and on profile 1 (fixed set,
    /// epochLength 10800).
    #[test]
    fn a_restarted_node_anchors_qcs_many_epochs_past_its_own_static_set() {
        for (epoch_length, fixed) in [(20u64, false), (10_800, true)] {
            let (_, sks, vs, _) = make_engine(4, 0);
            let (output_tx, _rx) = mpsc::channel(64);
            // Restart in epoch 2 (by the chain's epochLength), as h2_validator
            // does: EpochManager::new, then the recovered state.
            let restart_view = 2 * epoch_length + 5;
            let committed = build_test_commit_qc(restart_view - 1, B256::repeat_byte(0x50), &sks, &vs, &[0, 1, 2]);
            let mut engine = ConsensusEngine::with_recovered_state(
                0,
                sks[0].clone(),
                EpochManager::new(vs.clone()),
                1_000,
                8_000,
                output_tx,
                restart_view,
                committed.clone(),
                committed,
                0,
                restart_view - 1,
            );
            engine.set_rotate_on_timeout(Some(1), epoch_length);
            if fixed {
                engine.epoch_manager_mut().set_fixed_validator_set(true);
            }
            let anchor = |engine: &ConsensusEngine, view: u64| {
                let qc = build_test_commit_qc(view, B256::repeat_byte(view as u8), &sks, &vs, &[0, 1, 3]);
                let verdict = engine.verify_sync_anchor_qc(&crate::wire_bridge::qc_to_wire(&qc).unwrap());
                assert_eq!(verdict, SyncQcVerdict::Anchor(Box::new(qc)), "epochLength {epoch_length}: view {view}");
            };
            // Next epoch's first view, a view past a boundary no view landed
            // on, and views several epochs on.
            for view in [
                3 * epoch_length + 1,
                3 * epoch_length + 3,
                5 * epoch_length + 7,
                9 * epoch_length + 2,
                40 * epoch_length + 11,
            ] {
                anchor(&engine, view);
            }
            // A timeout jump over two boundaries, then QCs behind and ahead.
            engine.advance_to_view(6 * epoch_length + 3).expect("view jump");
            assert_eq!(engine.epoch_manager().current_epoch(), 0, "epochs are disabled in the engine");
            for view in [restart_view, 4 * epoch_length + 9, 6 * epoch_length + 3, 12 * epoch_length + 4] {
                anchor(&engine, view);
            }
            // A QC of another set still does not verify: the set is fixed,
            // not guessed.
            let other_sks: Vec<_> = (0..4).map(|i| test_key(0x60 + i as u8)).collect();
            let other_infos: Vec<_> = other_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| ValidatorInfo {
                    address: Address::with_last_byte(0x60 + i as u8),
                    bls_public_key: sk.public_key(),
                    p2p_peer_id: None,
                })
                .collect();
            let other_vs = ValidatorSet::new(&other_infos, 1);
            let foreign = build_test_commit_qc(7 * epoch_length + 1, B256::repeat_byte(0x51), &other_sks, &other_vs, &[0, 1, 2]);
            assert!(
                matches!(
                    engine.verify_sync_anchor_qc(&crate::wire_bridge::qc_to_wire(&foreign).unwrap()),
                    SyncQcVerdict::Invalid(_)
                ),
                "epochLength {epoch_length}: a foreign committee's QC"
            );
        }
    }

    #[test]
    fn test_epoch_boundaries_advance_without_membership_changes() {
        let (mut engine, _, vs, mut output_rx) = make_engine(4, 0);
        engine.epoch_manager = EpochManager::with_epoch_length(vs, 10);

        engine
            .advance_to_view(25)
            .expect("multi-boundary view advance should succeed");

        assert_eq!(engine.current_view(), 25);
        assert_eq!(engine.epoch_manager.current_epoch(), 2);
        assert_eq!(engine.epoch_manager.historical_epoch_count(), 2);
        assert!(
            engine
                .epoch_manager
                .known_validator_set_for_view(25)
                .is_some()
        );
        let transitions = std::iter::from_fn(|| output_rx.try_recv().ok())
            .filter(|output| matches!(output, EngineOutput::EpochTransition { .. }))
            .count();
        assert_eq!(transitions, 2);
    }

    #[test]
    fn test_qc_resolver_rejects_old_committee_for_future_view() {
        let (mut engine, old_keys, old_set, _output_rx) = make_engine(4, 0);
        engine.epoch_manager = EpochManager::with_epoch_length(old_set.clone(), 10);

        let mut next_infos = vec![ValidatorInfo {
            address: Address::with_last_byte(0),
            bls_public_key: old_keys[0].public_key(),
            p2p_peer_id: None,
        }];
        next_infos.extend((0..4).map(|i| {
            let key = test_key(0x90 + i);
            ValidatorInfo {
                address: Address::with_last_byte(0x90 + i),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            }
        }));
        engine
            .epoch_manager
            .stage_next_epoch(&next_infos, 1)
            .unwrap();
        engine.advance_to_view(11).unwrap();

        // The removed epoch-0 committee can produce a cryptographically valid
        // certificate over arbitrary future-view bytes. It is not authorized at
        // view 11, and its four-bit bitmap must not select it over the active
        // five-validator committee.
        let forged =
            build_test_commit_qc(11, B256::repeat_byte(0xA7), &old_keys, &old_set, &[0, 1, 2]);
        assert!(matches!(
            engine.resolve_qc_validator_set(&forged),
            Err(ConsensusError::InvalidQC { .. })
        ));
    }

    /// Tests that `sync_local_validator_index` correctly updates `my_index`
    /// after an external epoch advance (simulating the sync path).
    #[test]
    fn test_sync_local_validator_index_after_epoch_advance() {
        // Create 3 validators for epoch 0.
        let sks: Vec<_> = (0..4).map(|i| test_key(0x50 + i as u8)).collect();
        let infos_epoch_0: Vec<ValidatorInfo> = sks[..3]
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();

        // New validator #3 will be added in epoch 1.
        let new_validator_info = ValidatorInfo {
            address: Address::with_last_byte(3),
            bls_public_key: sks[3].public_key(),
            p2p_peer_id: None,
        };

        // Build engine for the NEW validator with my_index=0 (observer default,
        // simulating a node that started before being added to the set).
        let epoch_manager =
            EpochManager::with_epoch_length(ValidatorSet::new(&infos_epoch_0, 0), 5);
        let (output_tx, _rx) = mpsc::channel(16);
        let mut engine = ConsensusEngine::with_epoch_manager(
            0,              // wrong index — simulates observer default
            sks[3].clone(), // but uses validator #3's secret key
            epoch_manager,
            60000,
            120000,
            output_tx,
        );

        // Before epoch advance: sync_local_validator_index returns None
        // because validator #3 is not in the 3-validator set.
        assert_eq!(engine.sync_local_validator_index(), None);
        assert_eq!(engine.my_index(), 0); // still observer

        // Simulate sync path: stage next epoch with the new validator added.
        let mut infos_epoch_1 = infos_epoch_0.clone();
        infos_epoch_1.push(new_validator_info);
        engine
            .epoch_manager_mut()
            .stage_next_epoch(&infos_epoch_1, 1)
            .unwrap();
        engine.epoch_manager_mut().advance_epoch();

        // Now sync_local_validator_index should find our key and update my_index.
        let new_idx = engine.sync_local_validator_index();
        assert!(new_idx.is_some(), "validator #3 should be in the new set");
        assert_eq!(
            engine.my_index(),
            new_idx.unwrap(),
            "my_index should be updated to the correct position in the new set"
        );
        // Verify it's not still 0 (unless it actually IS index 0 in the new set).
        let actual_idx = engine
            .epoch_manager()
            .current_validator_set()
            .index_of_public_key(&sks[3].public_key())
            .unwrap();
        assert_eq!(engine.my_index(), actual_idx);
    }

    /// Tests that a newly-added validator's votes are accepted by the leader
    /// after epoch transition (validates the voting.rs fix).
    #[test]
    fn test_new_validator_votes_accepted_after_epoch() {
        // Start with 3 validators, epoch_length=5.
        let sks: Vec<_> = (0..4).map(|i| test_key(0x60 + i as u8)).collect();
        let infos_epoch_0: Vec<ValidatorInfo> = sks[..3]
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();

        let new_validator_info = ValidatorInfo {
            address: Address::with_last_byte(3),
            bls_public_key: sks[3].public_key(),
            p2p_peer_id: None,
        };

        let mut infos_epoch_1 = infos_epoch_0.clone();
        infos_epoch_1.push(new_validator_info);

        // Create 4 engines: 3 original + 1 new validator.
        let epoch_length = 5u64;
        let mut engines = Vec::new();
        let mut rxs = Vec::new();

        for i in 0..4usize {
            let my_index = if i < 3 { i as u32 } else { 0 }; // new validator starts as observer
            let epoch_manager =
                EpochManager::with_epoch_length(ValidatorSet::new(&infos_epoch_0, 0), epoch_length);
            let (tx, rx) = mpsc::channel(1024);
            let engine = ConsensusEngine::with_epoch_manager(
                my_index,
                sks[i].clone(),
                epoch_manager,
                60000,
                120000,
                tx,
            );
            engines.push(engine);
            rxs.push(rx);
        }

        // Stage next epoch on all engines: add validator #3.
        for engine in &mut engines {
            engine
                .epoch_manager_mut()
                .stage_next_epoch(&infos_epoch_1, 1)
                .unwrap();
        }

        // Advance all engines to view 6 (epoch boundary for epoch_length=5).
        // This triggers advance_epoch on the live consensus path.
        for engine in &mut engines {
            engine.advance_to_view(epoch_length + 1).unwrap();
        }
        // Drain EpochTransition outputs.
        for rx in &mut rxs {
            while rx.try_recv().is_ok() {}
        }

        // After epoch transition, the new validator (engine[3]) should have
        // its my_index updated to its correct position.
        let new_idx = engines[3]
            .epoch_manager()
            .current_validator_set()
            .index_of_public_key(&sks[3].public_key())
            .unwrap();
        assert_eq!(
            engines[3].my_index(),
            new_idx,
            "new validator my_index should be updated after epoch transition"
        );

        // Now test that the new validator can vote and the leader accepts it.
        let view = epoch_length + 1; // view 6
        let vs_epoch_1 = ValidatorSet::new(&infos_epoch_1, 1);
        let leader = LeaderSelector::leader_for_view(view, &vs_epoch_1);

        // Leader proposes a block.
        let block_hash = B256::repeat_byte(0xAB);
        engines[leader as usize]
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("leader BlockReady should succeed");

        // Get the proposal.
        let mut proposal = None;
        while let Ok(o) = rxs[leader as usize].try_recv() {
            if let EngineOutput::BroadcastMessage(msg @ ConsensusMessage::Proposal(_)) = o {
                proposal = Some(msg);
            }
        }
        let proposal = proposal.expect("leader should broadcast Proposal");

        // All non-leader validators process the proposal and vote.
        for i in 0..4 {
            if i as u32 != leader {
                engines[i]
                    .process_event(ConsensusEvent::Message(proposal.clone()))
                    .expect("should accept Proposal");
            }
        }

        // Collect votes from all non-leaders (including the new validator #3)
        // and send them to the leader.
        for i in 0..4 {
            if i as u32 != leader {
                while let Ok(o) = rxs[i].try_recv() {
                    if let EngineOutput::SendToValidator(target, msg) = o {
                        if target == leader {
                            engines[leader as usize]
                                .process_event(ConsensusEvent::Message(msg))
                                .expect("leader should accept vote from any validator including new one");
                        }
                    }
                }
            }
        }

        // Leader should have formed a PrepareQC (quorum reached with 4 validators).
        let mut has_prepare_qc = false;
        while let Ok(o) = rxs[leader as usize].try_recv() {
            if matches!(
                o,
                EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_))
            ) {
                has_prepare_qc = true;
            }
        }
        assert!(
            has_prepare_qc,
            "leader should form PrepareQC with votes from all 4 validators (including newly added)"
        );
    }

    /// Builds an observer engine: 3 validators in the active set, plus a 4th secret
    /// key used as the local key (not in the set). `my_index` defaults to 0, but the
    /// local key is at no valid index — exactly the post-join hazard the guard targets.
    fn make_observer_engine(seed_base: u8) -> (ConsensusEngine, mpsc::Receiver<EngineOutput>) {
        let sks: Vec<_> = (0..4).map(|i| test_key(seed_base + i as u8)).collect();
        let infos: Vec<ValidatorInfo> = sks[..3]
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();

        let (output_tx, output_rx) = mpsc::channel(64);
        let engine = ConsensusEngine::new(
            0,
            sks[3].clone(),
            ValidatorSet::new(&infos, 0),
            60_000,
            120_000,
            output_tx,
        );
        (engine, output_rx)
    }

    /// Regression: observer-mode node (local key not in the set) must not broadcast
    /// a timeout. Otherwise it signs with its own key under sender=0, every receiver
    /// fails BLS verification, and on_timeout's self-process call returns
    /// InvalidSignature, stalling the node.
    #[test]
    fn test_observer_does_not_broadcast_timeout() {
        let (mut engine, mut output_rx) = make_observer_engine(0x70);
        assert!(!engine.is_local_validator_active_for_view(engine.current_view()));

        engine
            .on_timeout()
            .expect("on_timeout must succeed for observer");

        let broadcast_count = std::iter::from_fn(|| output_rx.try_recv().ok())
            .filter(|o| {
                matches!(
                    o,
                    EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_))
                )
            })
            .count();
        assert_eq!(
            broadcast_count, 0,
            "observer must not broadcast Timeout messages"
        );
    }

    /// Regression: same observer guard for vote broadcast.
    #[test]
    fn test_observer_does_not_send_vote() {
        let (mut engine, mut output_rx) = make_observer_engine(0x80);

        engine
            .send_vote(engine.current_view(), B256::repeat_byte(0xCC))
            .expect("send_vote must succeed for observer (silent skip)");

        let vote_count = std::iter::from_fn(|| output_rx.try_recv().ok())
            .filter(|o| {
                matches!(
                    o,
                    EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
                )
            })
            .count();
        assert_eq!(vote_count, 0, "observer must not send Vote messages");
    }

    #[test]
    fn test_engine_creation() {
        let (engine, _, _, _rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);
        assert_eq!(engine.current_phase(), Phase::WaitingForProposal);
    }

    #[test]
    fn test_engine_is_leader() {
        let (engine, _, _, _rx) = make_engine(4, 1);
        assert!(
            engine.is_current_leader(),
            "validator 1 should be leader at view 1"
        );

        let (engine, _, _, _rx) = make_engine(4, 0);
        assert!(
            !engine.is_current_leader(),
            "validator 0 should NOT be leader at view 1"
        );
    }

    #[test]
    fn test_is_leader_for_view_uses_staged_next_epoch_index() {
        let sks: Vec<_> = (0..4).map(|i| test_key(0x40 + i as u8)).collect();
        let infos_epoch_0: Vec<_> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let infos_epoch_1 = vec![
            infos_epoch_0[1].clone(),
            infos_epoch_0[2].clone(),
            infos_epoch_0[0].clone(),
            infos_epoch_0[3].clone(),
        ];

        let mut epoch_manager =
            EpochManager::with_epoch_length(ValidatorSet::new(&infos_epoch_0, 1), 1);
        epoch_manager
            .stage_next_epoch(&infos_epoch_1, 1)
            .expect("next epoch should stage");

        let (output_tx, _output_rx) = mpsc::channel(16);
        let engine = ConsensusEngine::with_epoch_manager(
            0,
            sks[0].clone(),
            epoch_manager,
            60000,
            120000,
            output_tx,
        );

        assert!(
            !engine.is_current_leader(),
            "validator 0 should not be leader in current epoch view 1"
        );
        assert!(
            engine.is_leader_for_view(2),
            "staged next epoch should make validator 0 leader for view 2 after re-indexing"
        );
    }

    #[test]
    fn test_engine_debug() {
        let (engine, _, _, _rx) = make_engine(1, 0);
        let debug_str = format!("{:?}", engine);
        assert!(debug_str.contains("ConsensusEngine"));
        assert!(debug_str.contains("my_index"));
    }

    /// Outputs beyond a full channel are held in order, never dropped, and
    /// emit does not block: the consumer releases them as it drains.
    #[test]
    fn test_emit_holds_outputs_beyond_a_full_channel_in_order() {
        let (engine, _, _, mut rx) = make_engine_with_output_capacity(1, 0, 1);
        let started = std::time::Instant::now();
        for view in 0..5u64 {
            engine
                .emit(EngineOutput::ViewChanged { new_view: view })
                .expect("a full channel holds the output, it is not an error");
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(500), "emit must not sleep");
        assert_eq!(engine.held_outputs(), 4);

        let mut got = Vec::new();
        loop {
            engine.release_outputs();
            match rx.try_recv() {
                Ok(EngineOutput::ViewChanged { new_view }) => got.push(new_view),
                Ok(other) => panic!("unexpected output {other:?}"),
                Err(_) => break,
            }
        }
        assert_eq!(got, vec![0, 1, 2, 3, 4]);
        assert_eq!(engine.held_outputs(), 0);
    }

    /// One event that emits more than the channel holds loses nothing:
    /// the same timeout on a one-slot channel and on a roomy one yields the
    /// same outputs. A single validator forms the TC from its own timeout,
    /// so one `on_timeout` broadcasts the timeout, changes the view and
    /// proposes: several outputs from one event.
    #[test]
    fn test_one_event_emitting_past_the_channel_capacity_loses_nothing() {
        let collect = |capacity: usize| {
            let (mut engine, _, _, mut rx) = make_engine_with_output_capacity(1, 0, capacity);
            engine.on_timeout().expect("local timeout");
            let mut kinds = Vec::new();
            loop {
                engine.release_outputs();
                match rx.try_recv() {
                    Ok(output) => kinds.push(ConsensusEngine::output_kind(&output)),
                    Err(_) => break,
                }
            }
            kinds
        };
        let roomy = collect(1024);
        assert!(roomy.len() > 1, "the timeout emits several outputs: {roomy:?}");
        assert_eq!(collect(1), roomy);
    }

    /// A closed channel is still an error.
    #[test]
    fn test_emit_reports_a_closed_channel() {
        let (engine, _, _, rx) = make_engine_with_output_capacity(1, 0, 1);
        drop(rx);
        assert!(matches!(
            engine.emit(EngineOutput::ViewChanged { new_view: 1 }),
            Err(crate::error::ConsensusError::OutputChannelClosed)
        ));
    }

    #[test]
    fn test_try_form_tc_and_advance_uses_next_epoch_local_index_for_new_view() {
        use crate::protocol::quorum::TimeoutCollector;
        use crate::protocol::quorum::timeout_signing_message;

        let sks: Vec<_> = (0..4).map(|i| test_key(0x50 + i as u8)).collect();
        let infos_epoch_0: Vec<_> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let infos_epoch_1 = vec![
            infos_epoch_0[1].clone(),
            infos_epoch_0[2].clone(),
            infos_epoch_0[0].clone(),
            infos_epoch_0[3].clone(),
        ];

        let mut epoch_manager =
            EpochManager::with_epoch_length(ValidatorSet::new(&infos_epoch_0, 1), 1);
        epoch_manager
            .stage_next_epoch(&infos_epoch_1, 1)
            .expect("next epoch should stage");

        let (output_tx, mut output_rx) = mpsc::channel(16);
        let mut engine = ConsensusEngine::with_epoch_manager(
            0,
            sks[0].clone(),
            epoch_manager,
            60000,
            120000,
            output_tx,
        );

        let mut collector = TimeoutCollector::new(1, 4);
        let msg = timeout_signing_message(1);
        for signer in [0u32, 1, 2] {
            collector
                .add_verified_timeout(
                    signer,
                    sks[signer as usize].sign(&msg),
                    QuorumCertificate::genesis(),
                )
                .expect("timeout should add");
        }
        engine.timeout_collector = Some(collector);

        engine
            .try_form_tc_and_advance(1, 2)
            .expect("TC should form and advance");
        assert_eq!(engine.tcs_formed_total(), 1, "a TC formed here is counted (J2)");

        let outputs: Vec<_> = std::iter::from_fn(|| output_rx.try_recv().ok()).collect();
        let emitted_new_view = outputs.iter().find_map(|output| match output {
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(nv)) => Some(nv.clone()),
            _ => None,
        });

        assert_eq!(engine.epoch_manager.current_epoch(), 1);
        assert_eq!(engine.my_index, 2);
        assert!(matches!(
            emitted_new_view,
            Some(nv) if nv.view == 2 && nv.leader == 2
        ));
    }

    /// A vote log whose view record (AM38 item 9) can be made to fail.
    #[derive(Debug, Default)]
    struct ViewLog {
        fail_view: std::sync::atomic::AtomicBool,
        views: std::sync::Mutex<Vec<u64>>,
    }

    impl crate::vote_log::VoteLogWriter for ViewLog {
        fn record_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
            Ok(())
        }
        fn record_commit_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
            Ok(())
        }
        fn record_view(&self, view: u64) -> ConsensusResult<()> {
            if self.fail_view.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(ConsensusError::VoteLogFsync("disk full".into()));
            }
            self.views.lock().expect("views").push(view);
            Ok(())
        }
    }

    /// v1.3.1 R2 (AM38 item 9, AM44): the leader of the view a TC leads to
    /// sends its NewView only once that view is journalled. With the view
    /// write failing it stays where it is and sends nothing; when the write
    /// succeeds the NewView goes out and the journal holds the view.
    #[test]
    fn the_new_view_goes_out_only_after_the_view_is_journalled() {
        use crate::protocol::quorum::timeout_signing_message;
        let (probe, sks, vs, _) = make_engine(4, 0);
        let next = probe.view_after_tc(1);
        let me = probe.leader_index_for_view(next);
        let (tx, mut rx) = mpsc::channel(1024);
        let log = std::sync::Arc::new(ViewLog::default());
        let mut engine = ConsensusEngine::with_epoch_manager_and_vote_log(
            me,
            sks[me as usize].clone(),
            EpochManager::new(vs.clone()),
            60_000,
            120_000,
            tx,
            log.clone(),
        );
        let fill = |engine: &mut ConsensusEngine| {
            let mut collector = TimeoutCollector::new(1, 4);
            for signer in [0u32, 1, 2, 3] {
                collector
                    .add_verified_timeout(signer, sks[signer as usize].sign(&timeout_signing_message(1)), QuorumCertificate::genesis())
                    .expect("a timeout");
            }
            engine.timeout_collector = Some(collector);
        };
        let new_views = |rx: &mut mpsc::Receiver<EngineOutput>| {
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|o| matches!(o, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))))
                .count()
        };
        log.fail_view.store(true, std::sync::atomic::Ordering::Relaxed);
        fill(&mut engine);
        assert!(engine.try_form_tc_and_advance(1, next).is_err(), "the view write failed");
        assert_eq!(new_views(&mut rx), 0, "no NewView for a view that is not journalled");
        assert_eq!(engine.current_view(), 1, "and the node stays in its view");
        log.fail_view.store(false, std::sync::atomic::Ordering::Relaxed);
        fill(&mut engine);
        engine.try_form_tc_and_advance(1, next).expect("the TC advances");
        assert_eq!(new_views(&mut rx), 1, "the NewView goes out once the view is journalled");
        assert_eq!(log.views.lock().expect("views").last(), Some(&next));
        assert_eq!(engine.current_view(), next);
    }

    #[test]
    fn test_engine_block_ready_non_leader() {
        let (mut engine, _, _, _rx) = make_engine(4, 0);
        engine
            .process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xAA), None))
            .expect("non-leader block ready should succeed");
        assert_eq!(engine.current_phase(), Phase::WaitingForProposal);
    }

    /// The leader of view 1 in a four-member set, with its key and outputs.
    fn view1_leader() -> (
        ConsensusEngine,
        Vec<n42_h2_primitives::BlsSecretKey>,
        ValidatorSet,
        mpsc::Receiver<EngineOutput>,
    ) {
        (0..4)
            .map(|i| make_engine(4, i))
            .find(|(engine, ..)| engine.is_current_leader())
            .expect("a four-member set has a leader for view 1")
    }

    fn signed_proposals(rx: &mut mpsc::Receiver<EngineOutput>) -> Vec<Proposal> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|output| match output {
                EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) => Some(p),
                _ => None,
            })
            .collect()
    }

    /// F6: a leader that builds again on the same parent in the view it has
    /// already proposed in (a same-parent rebuild) signs no second proposal.
    #[test]
    fn f6_a_same_parent_rebuild_signs_no_second_proposal_in_the_view() {
        let (mut engine, _, _, mut rx) = view1_leader();
        engine
            .process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xA1), None))
            .expect("first block");
        engine
            .process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xA2), None))
            .expect("the rebuilt block is ignored, not an error");
        let proposals = signed_proposals(&mut rx);
        assert_eq!(proposals.len(), 1, "one signed proposal per (view, proposer)");
        assert_eq!(proposals[0].block_hash, B256::repeat_byte(0xA1));
        assert_eq!(engine.last_voted_view(), 1);
    }

    /// F6 across a restart: the vote-log watermark the leader's own proposal
    /// recorded keeps a restarted leader from signing another in that view.
    #[test]
    fn f6_a_restarted_leader_signs_no_second_proposal_in_the_view() {
        let (engine, sks, vs, _rx) = view1_leader();
        let (tx, mut rx) = mpsc::channel(64);
        let mut restarted = ConsensusEngine::with_recovered_state(
            engine.my_index,
            sks[engine.my_index as usize].clone(),
            crate::EpochManager::new(vs),
            60_000,
            120_000,
            tx,
            1,
            engine.locked_qc().clone(),
            engine.last_committed_qc().clone(),
            0,
            1,
        );
        assert!(restarted.is_current_leader());
        restarted
            .process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xB2), None))
            .expect("ignored, not an error");
        assert!(signed_proposals(&mut rx).is_empty());
    }

    #[test]
    fn test_engine_block_ready_as_leader() {
        let (mut engine, _, _, mut rx) = make_engine(1, 0);
        let block_hash = B256::repeat_byte(0xBB);

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("leader block ready should succeed");

        // Single-validator: consensus completes in one call, advancing to view 2.
        assert_eq!(engine.current_view(), 2);
        assert_eq!(engine.current_phase(), Phase::WaitingForProposal);

        let mut outputs = vec![];
        while let Ok(output) = rx.try_recv() {
            outputs.push(output);
        }

        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(_))
        )));
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_))
        )));
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::Decide(_))
        )));
        assert!(outputs.iter().any(
            |o| matches!(o, EngineOutput::BlockCommitted { block_hash: h, .. } if *h == block_hash)
        ));
    }

    #[test]
    fn test_engine_proposal_wrong_view() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        engine.advance_to_view(2).expect("view 2");
        while rx.try_recv().is_ok() {}

        // A valid view-1 proposal (genesis justify) received at view 2.
        let view = 1;
        let block_hash = B256::repeat_byte(0xCC);
        let proposer = engine.leader_index_for_view(view);
        let message = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer,
            signature: sks[proposer as usize].sign(&message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        // Stale proposals are silently discarded by the pre-filter.
        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
            proposal,
        )));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(engine.current_view(), 2);
        assert_eq!(engine.last_voted_view(), 0);
        assert!(std::iter::from_fn(|| rx.try_recv().ok()).all(|o| !matches!(
            o,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
                | EngineOutput::BroadcastMessage(ConsensusMessage::Vote(_))
        )));
    }

    #[test]
    fn test_engine_proposal_view_zero_is_refused() {
        let (mut engine, sks, _, _rx) = make_engine(4, 0);

        use crate::protocol::quorum::signing_message;
        let msg = signing_message(0, &B256::repeat_byte(0xCC));
        let sig = sks[1].sign(&msg);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: 0,
            block_hash: B256::repeat_byte(0xCC),
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sig,
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        // A view-0 proposal justified by the genesis QC (view 0) is not a
        // stale proposal but an invalid one: no real flow proposes at view
        // 0 (the first proposal is view 1). AM36 item 5 in the engine
        // (n42-52 ruling A, 2026-12-09) refuses it before the stale filter.
        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
            proposal,
        )));
        assert!(
            matches!(result, Err(ConsensusError::JustifyViewNotBelowProposal { view: 0, justify_view: 0 })),
            "{result:?}"
        );
    }

    #[test]
    fn test_engine_proposal_wrong_proposer() {
        use crate::protocol::quorum::signing_message;
        let (mut engine, sks, _, _rx) = make_engine(4, 0);

        let msg = signing_message(1, &B256::repeat_byte(0xDD));
        let sig = sks[0].sign(&msg);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: 1,
            block_hash: B256::repeat_byte(0xDD),
            justify_qc: QuorumCertificate::genesis(),
            proposer: 0,
            signature: sig,
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
            proposal,
        )));
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::ConsensusError::InvalidProposer {
                expected, actual, ..
            } => {
                assert_eq!(expected, 1);
                assert_eq!(actual, 0);
            }
            other => panic!("expected InvalidProposer, got: {:?}", other),
        }
    }

    #[test]
    fn test_engine_valid_proposal_votes_immediately() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);

        let block_hash = B256::repeat_byte(0xEE);
        let msg = crate::protocol::quorum::proposal_signing_message(1, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: 1,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("valid proposal should be accepted");

        assert_eq!(engine.current_phase(), Phase::Voting);

        let mut outputs = vec![];
        while let Ok(output) = rx.try_recv() {
            outputs.push(output);
        }

        // Optimistic Voting: vote is sent immediately with the Proposal, no BlockData wait.
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::ExecuteBlock(h) if *h == block_hash))
        );
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
        )));
    }

    #[test]
    fn test_signed_double_proposal_emits_evidence_in_both_arrival_orders() {
        let hash_a = B256::repeat_byte(0xA1);
        let hash_b = B256::repeat_byte(0xB2);

        for (first_hash, second_hash) in [(hash_a, hash_b), (hash_b, hash_a)] {
            let (mut engine, sks, _, mut rx) = make_engine(4, 0);

            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                    signed_test_proposal(1, first_hash, 1, &sks[1]),
                )))
                .expect("first signed proposal should be accepted");

            let mut first_outputs = Vec::new();
            while let Ok(output) = rx.try_recv() {
                first_outputs.push(output);
            }
            assert_eq!(
                first_outputs
                    .iter()
                    .filter(|output| matches!(
                        output,
                        EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
                    ))
                    .count(),
                1,
                "the first valid proposal must produce exactly one R1 vote"
            );
            assert!(
                !first_outputs
                    .iter()
                    .any(|output| matches!(output, EngineOutput::EquivocationDetected { .. }))
            );

            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                    signed_test_proposal(1, second_hash, 1, &sks[1]),
                )))
                .expect("second signed proposal should be recorded as equivocation");

            let mut second_outputs = Vec::new();
            while let Ok(output) = rx.try_recv() {
                second_outputs.push(output);
            }
            assert!(second_outputs.iter().any(|output| matches!(
                output,
                EngineOutput::EquivocationDetected {
                    view: 1,
                    validator: 1,
                    hash1,
                    hash2,
                    evidence,
                } if *hash1 == first_hash && *hash2 == second_hash
                    && evidence.kind == super::super::equivocation::EquivocationKind::Proposal
                    && evidence.verify(engine.signing_profile)
            )));
            assert!(
                !second_outputs.iter().any(|output| matches!(
                    output,
                    EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
                        | EngineOutput::ExecuteBlock(_)
                )),
                "an equivocating second proposal must not trigger execution or another vote"
            );
        }
    }

    #[test]
    fn test_same_block_different_validator_changes_is_proposal_equivocation() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xA5);
        let first_changes = Some(vec![ValidatorChange::Remove {
            address: Address::with_last_byte(2),
        }]);
        let second_changes = Some(vec![ValidatorChange::Remove {
            address: Address::with_last_byte(3),
        }]);
        let make_proposal = |changes: Option<Vec<ValidatorChange>>| {
            let message =
                crate::protocol::quorum::proposal_signing_message(1, &block_hash, &changes);
            Proposal {
                view: 1,
                block_hash,
                justify_qc: QuorumCertificate::genesis(),
                proposer: 1,
                signature: sks[1].sign(&message),
                prepare_qc: None,
                tx_root_hash: None,
                validator_changes: changes,
            }
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                make_proposal(first_changes),
            )))
            .expect("first signed proposal should be accepted");
        while rx.try_recv().is_ok() {}

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                make_proposal(second_changes),
            )))
            .expect("different signed changes for the same block are equivocation");

        let mut outputs = Vec::new();
        while let Ok(output) = rx.try_recv() {
            outputs.push(output);
        }
        assert!(outputs.iter().any(|output| matches!(
            output,
            EngineOutput::EquivocationDetected {
                view: 1,
                validator: 1,
                hash1,
                hash2,
                ..
            } if hash1 != hash2
        )));
        assert!(!outputs.iter().any(|output| matches!(
            output,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
                | EngineOutput::ExecuteBlock(_)
        )));
    }

    #[test]
    fn test_forged_proposal_is_rejected_without_poisoning_equivocation_tracker() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let forged_hash = B256::repeat_byte(0xF0);
        let valid_hash = B256::repeat_byte(0xA1);

        let forged = signed_test_proposal(1, forged_hash, 1, &sks[2]);
        assert!(matches!(
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(forged))),
            Err(crate::error::ConsensusError::InvalidSignature {
                view: 1,
                validator_index: 1,
            })
        ));
        assert!(
            rx.try_recv().is_err(),
            "a forged proposal must emit nothing"
        );

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                signed_test_proposal(1, valid_hash, 1, &sks[1]),
            )))
            .expect("a valid proposal after a forgery should still be accepted");

        let mut outputs = Vec::new();
        while let Ok(output) = rx.try_recv() {
            outputs.push(output);
        }
        assert!(outputs.iter().any(|output| matches!(
            output,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote))
                if vote.block_hash == valid_hash
        )));
        assert!(
            !outputs
                .iter()
                .any(|output| matches!(output, EngineOutput::EquivocationDetected { .. }))
        );
    }

    #[test]
    fn test_engine_block_imported_before_proposal() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xEE);

        engine
            .process_event(ConsensusEvent::BlockImported(block_hash))
            .expect("BlockImported before proposal should succeed");

        assert!(engine.imported_blocks.contains(&block_hash));

        let msg = crate::protocol::quorum::proposal_signing_message(1, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: 1,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("valid proposal should be accepted");

        let mut outputs = vec![];
        while let Ok(output) = rx.try_recv() {
            outputs.push(output);
        }

        // Optimistic Voting: vote sent immediately regardless of BlockData status.
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
        )));
    }

    #[test]
    fn test_h2_vote_refuses_a_proposal_that_does_not_extend_its_justify() {
        // A justify QC at view 1 certifies `certified`; view 2's proposal has
        // to be its child. A sibling (same parent as `certified`) is what a
        // leader proposes from a head that never imported `certified`.
        let genesis = B256::repeat_byte(0x42);
        let certified = B256::repeat_byte(0xA1);
        let vote_after = |block: B256, parent: Option<B256>| {
            let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
            enable_test_h2(&mut engine);
            let mut proposal = signed_h2_test_proposal(&engine, 2, block, 2, &sks[2]);
            // Signed under the H2 profile, as the fleet's QCs are.
            let mut collector =
                crate::protocol::quorum::VoteCollector::new(1, certified, vs.len());
            let message = engine.signing_profile.vote_message(1, certified);
            for i in [0u32, 1, 2] {
                collector
                    .add_vote(i, engine.signing_profile.sign(&sks[i as usize], &message))
                    .unwrap();
            }
            proposal.justify_qc = collector
                .build_qc_with_profile_message(&vs, &message, engine.signing_profile)
                .unwrap();
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                    proposal,
                )))
                .expect("the proposal itself is valid");
            assert_eq!(engine.current_view(), 2, "the justify QC carries the engine to view 2");
            if let Some(parent) = parent {
                engine.remember_parent(block, parent);
            }
            engine
                .process_event(ConsensusEvent::BlockImported(block))
                .expect("import is reported");
            std::iter::from_fn(|| rx.try_recv().ok()).any(|output| {
                matches!(
                    output,
                    EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
                )
            })
        };
        assert!(
            !vote_after(B256::repeat_byte(0xB2), Some(genesis)),
            "a sibling of the certified block must not get a vote"
        );
        assert!(
            vote_after(B256::repeat_byte(0xC3), Some(certified)),
            "a child of the certified block gets one"
        );
        // Audit 2026-10 A-2: a block whose parent this node never learnt
        // cannot be judged, so it gets no vote -- gov5 votes only on a known
        // parent (`tryHeaderVote` needs its `importedParents` entry).
        assert!(
            !vote_after(B256::repeat_byte(0xD4), None),
            "an unjudged parent is abstained on"
        );
    }

    /// Audit 2026-10 A-3: a repeat of the proposal this view took, arriving
    /// after this node timed out of the view -- any peer can replay the
    /// leader's signed one -- changes nothing: it used to put the view back
    /// into voting, so the next timeout counted as a first one again, and to
    /// re-arm the pending vote. (A repeat before a vote went out is still
    /// taken: that is how a vote whose log write failed is retried.)
    #[test]
    fn test_a_repeated_proposal_after_a_timeout_is_dropped() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        enable_test_h2(&mut engine);
        let block_hash = B256::repeat_byte(0xE7);
        let proposal = signed_h2_test_proposal(&engine, 1, block_hash, 1, &sks[1]);
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal.clone())))
            .expect("the proposal is accepted");
        engine.on_timeout().expect("timed out");
        let timeouts = engine.consecutive_timeouts();
        let _: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
            .expect("a repeat is not an error");
        let again: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(again.is_empty(), "a repeat produces nothing: {again:?}");
        engine.on_timeout().expect("still timed out");
        assert_eq!(engine.consecutive_timeouts(), timeouts, "the repeat timeout is not a new one");
    }

    /// v1.3.1 R1: a FIRST proposal (none taken before) that arrives after
    /// this node timed out of the view, and a PrepareQC after it, leave the
    /// view timed out. The next timer fire is a repeat: the AM33 timeout
    /// group is not counted again. The PrepareQC's QC still goes into the
    /// lock (AM38 item 1).
    #[test]
    fn a_late_first_proposal_or_prepare_qc_does_not_un_time_out_the_view() {
        use crate::protocol::quorum::{VoteCollector, signing_message};
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let view = 1u64;
        let block_hash = B256::repeat_byte(0xE9);
        engine.on_timeout().expect("timed out before any proposal");
        let timeouts = engine.consecutive_timeouts();
        assert_eq!(engine.current_phase(), Phase::TimedOut);
        let prop_msg = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&prop_msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
        assert_eq!(engine.current_phase(), Phase::TimedOut, "a late first proposal keeps the view timed out");
        let out: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(
            !out.iter().any(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_)))),
            "and no vote goes out (E7a): {out:?}"
        );
        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for i in 1..4u32 {
            collector.add_vote(i, sks[i as usize].sign(&signing_message(view, &block_hash))).unwrap();
        }
        let qc = collector.build_qc(&vs).unwrap();
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
            n42_h2_primitives::consensus::PrepareQC { view, block_hash, qc },
        )));
        assert_eq!(engine.current_phase(), Phase::TimedOut, "a late PrepareQC keeps it timed out too");
        assert_eq!(engine.locked_qc().view, view, "but its QC is adopted into the lock");
        engine.on_timeout().expect("the timer fires again");
        assert_eq!(engine.consecutive_timeouts(), timeouts, "a repeat, not a second first timeout");
    }

    /// Audit 2026-10 R2-C4: A-3 for the leader's own proposal. A peer that
    /// relays the leader's proposal back to it after the leader timed out of
    /// the view must change nothing, as for any other repeat.
    #[test]
    fn a_leader_given_back_its_own_proposal_after_a_timeout_drops_it() {
        let (probe, ..) = make_engine(4, 0);
        let view = probe.current_view();
        let me = probe.leader_index_for_view(view);
        let (mut engine, _sks, _, mut rx) = make_engine(4, me);
        engine
            .process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0xE8), None))
            .expect("the leader proposes");
        let proposal = std::iter::from_fn(|| rx.try_recv().ok())
            .find_map(|output| match output {
                EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(p)) => Some(p),
                _ => None,
            })
            .expect("the proposal is broadcast");
        engine.on_timeout().expect("timed out");
        let timeouts = engine.consecutive_timeouts();
        let _: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
        let again: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(again.is_empty(), "its own proposal given back produces nothing: {again:?}");
        assert_eq!(engine.current_phase(), Phase::TimedOut, "and the view stays timed out");
        engine.on_timeout().expect("still timed out");
        assert_eq!(engine.consecutive_timeouts(), timeouts, "the repeat timeout is not a new one");
    }

    /// A gov5 member votes to the leader only, so a follower sees its key
    /// only as a certificate signer: the signers of a verified Decide's
    /// CommitQC are recorded, a key outside it is not, and a bitmap read
    /// against another set's size names nobody.
    #[test]
    fn signers_of_a_verified_certificate_are_recorded() {
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        let view = engine.current_view();
        let block_hash = B256::repeat_byte(0xC5);
        assert_eq!(engine.certificate_signer_last_seen(1), None);
        let commit_qc = build_test_commit_qc(view, block_hash, &sks, &vs, &[1, 2, 3]);
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
            view,
            block_hash,
            commit_qc,
            validator_changes_hash: B256::ZERO,
        })));
        for signer in 1..4 {
            assert_eq!(engine.certificate_signer_last_seen(signer), Some(view), "signer {signer}");
        }
        assert_eq!(engine.certificate_signer_last_seen(0), None, "not a signer");
        assert_eq!(engine.voter_last_seen(1), None, "no vote was seen, only the certificate");

        let mut other_set = bitvec::bitvec![u8, bitvec::order::Msb0; 0; 7];
        other_set.set(0, true);
        engine.note_certificate_signers(view + 5, &other_set);
        assert_eq!(engine.certificate_signer_last_seen(0), None, "another set's bitmap is ignored");
    }

    /// Audit 2026-10 R2-C6: gov5's commit signatures do not cover the
    /// changes hash, so a relay can put any value in a Decide's envelope and
    /// its QC still verifies. gov5 chains carry no validator changes: a
    /// nonzero hash is refused instead of sending this node into a resync
    /// for changes that never existed.
    #[test]
    fn a_gov5_decide_naming_validator_changes_is_refused() {
        use crate::protocol::quorum::VoteCollector;
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        enable_test_h2(&mut engine);
        let view = engine.current_view();
        let block_hash = B256::repeat_byte(0xD6);
        let message = engine.signing_profile.commit_message(view, block_hash, B256::ZERO);
        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for i in 0..3u32 {
            collector
                .add_vote(i, engine.signing_profile.sign(&sks[i as usize], &message))
                .unwrap();
        }
        let commit_qc = collector
            .build_qc_with_profile_message(&vs, &message, engine.signing_profile)
            .unwrap();
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
            view,
            block_hash,
            commit_qc,
            validator_changes_hash: B256::repeat_byte(0x77),
        })));
        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(
            !outputs.iter().any(|o| matches!(o, EngineOutput::SyncRequired { .. })),
            "no resync for changes a gov5 chain cannot carry: {outputs:?}"
        );
        assert_eq!(engine.current_view(), view, "and nothing is committed on it");
    }

    /// Audit 2026-10 R2-C9: under gov5's `twoPhaseVoteGate` a PrepareQC no
    /// longer proves that its voters executed the block (gov5 votes Round 1
    /// before the import), so the commit vote is the execution attestation:
    /// it is held until the block is imported here, as gov5 holds it.
    #[test]
    fn under_the_two_phase_gate_the_commit_vote_waits_for_the_import() {
        use crate::protocol::quorum::VoteCollector;
        let (probe, ..) = make_engine(4, 0);
        let leader = probe.leader_index_for_view(1);
        let (mut engine, sks, vs, mut rx) = make_engine(4, (leader + 1) % 4);
        enable_test_h2(&mut engine);
        engine.set_two_phase_vote_gate(true);
        let view = engine.current_view();
        let block_hash = B256::repeat_byte(0xC9);
        let message = engine.signing_profile.vote_message(view, block_hash);
        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for i in (0..4u32).filter(|&i| i != engine.my_index).take(3) {
            collector
                .add_vote(i, engine.signing_profile.sign(&sks[i as usize], &message))
                .unwrap();
        }
        let qc = collector
            .build_qc_with_profile_message(&vs, &message, engine.signing_profile)
            .unwrap();
        let commit_votes = |rx: &mut mpsc::Receiver<EngineOutput>| {
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::CommitVote(_))))
                .count()
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
                n42_h2_primitives::consensus::PrepareQC { view, block_hash, qc },
            )))
            .expect("a valid PrepareQC");
        assert_eq!(commit_votes(&mut rx), 0, "no commit vote before the block is imported here");
        engine
            .process_event(ConsensusEvent::BlockImported(block_hash))
            .expect("the import");
        assert_eq!(commit_votes(&mut rx), 1, "the held commit vote goes out on the import");
        assert_eq!(engine.last_commit_voted_view(), view);
    }

    /// Audit 2026-10 R2-C9 (the remainder): under gov5's `twoPhaseVoteGate`
    /// gov5 casts Round 1 once the proposal's header is known and extends its
    /// justify QC's block (`tryHeaderVote`), the commit vote being the
    /// execution attestation; this node still waited for the import, a
    /// block's execution later than every gov5 member. The header now
    /// releases the vote under the gate (a zero parent is no parent), with
    /// the header first or the proposal first; without the gate the vote
    /// still waits for the import.
    #[test]
    fn under_the_two_phase_gate_the_vote_goes_out_on_the_header() {
        let votes = |rx: &mut mpsc::Receiver<EngineOutput>, block_hash: B256| {
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|o| matches!(o, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(v)) if v.block_hash == block_hash))
                .count()
        };
        let parent = B256::repeat_byte(0x11);
        for gate in [false, true] {
            let (mut engine, sks, _, mut rx) = make_engine(4, 0);
            enable_test_h2(&mut engine);
            engine.set_two_phase_vote_gate(gate);
            let block_hash = B256::repeat_byte(0xE2);
            let proposal = signed_h2_test_proposal(&engine, 1, block_hash, 1, &sks[1]);
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
                .expect("the proposal");
            assert_eq!(votes(&mut rx, block_hash), 0, "gate {gate}: nothing known yet");
            engine.header_known(block_hash, B256::ZERO).expect("a header");
            assert_eq!(votes(&mut rx, block_hash), 0, "gate {gate}: a zero parent is no parent");
            engine.header_known(block_hash, parent).expect("a header");
            assert_eq!(votes(&mut rx, block_hash), usize::from(gate), "gate {gate}: the header");
            engine.process_event(ConsensusEvent::BlockImported(block_hash)).expect("the import");
            assert_eq!(votes(&mut rx, block_hash), usize::from(!gate), "gate {gate}: the import");
        }
        // The header before the proposal: the vote goes out with it.
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        enable_test_h2(&mut engine);
        engine.set_two_phase_vote_gate(true);
        let block_hash = B256::repeat_byte(0xE3);
        engine.header_known(block_hash, parent).expect("a header");
        let proposal = signed_h2_test_proposal(&engine, 1, block_hash, 1, &sks[1]);
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
            .expect("the proposal");
        assert_eq!(votes(&mut rx, block_hash), 1, "voted on the proposal");
    }

    #[test]
    fn test_h2_vote_waits_for_execution_import() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        enable_test_h2(&mut engine);
        let block_hash = B256::repeat_byte(0xE1);
        let proposal = signed_h2_test_proposal(&engine, 1, block_hash, 1, &sks[1]);

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("H2 proposal should be accepted");

        let before_import: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(before_import.iter().any(
            |output| matches!(output, EngineOutput::ExecuteBlock(hash) if *hash == block_hash)
        ));
        assert!(!before_import.iter().any(|output| matches!(
            output,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_))
        )));

        engine
            .process_event(ConsensusEvent::BlockImported(block_hash))
            .expect("execution-valid import should release the H2 vote");
        let after_import: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(after_import.iter().any(|output| matches!(
            output,
            EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote))
                if vote.block_hash == block_hash && vote.view == 1
        )));
    }

    #[test]
    fn test_h2_import_before_proposal_votes_immediately() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        enable_test_h2(&mut engine);
        let block_hash = B256::repeat_byte(0xE2);
        engine
            .process_event(ConsensusEvent::BlockImported(block_hash))
            .expect("early execution-valid import should be cached");
        let proposal = signed_h2_test_proposal(&engine, 1, block_hash, 1, &sks[1]);

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("H2 proposal should use prior import evidence");

        assert!(
            std::iter::from_fn(|| rx.try_recv().ok()).any(|output| matches!(
                output,
                EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote))
                    if vote.block_hash == block_hash && vote.view == 1
            ))
        );
    }

    #[test]
    fn test_h2_import_evidence_survives_view_change() {
        let (mut engine, _, _, mut rx) = make_engine(4, 0);
        enable_test_h2(&mut engine);
        let block_hash = B256::repeat_byte(0xE3);
        engine
            .process_event(ConsensusEvent::BlockImported(block_hash))
            .expect("import should be cached");
        engine.advance_to_view(2).expect("view should advance");
        while rx.try_recv().is_ok() {}

        assert!(engine.imported_blocks.contains(&block_hash));
        assert_eq!(engine.imported_block_fifo.front(), Some(&block_hash));
    }

    #[test]
    fn test_engine_timeout_clears_state() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xEE);

        let msg = crate::protocol::quorum::proposal_signing_message(1, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: 1,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("proposal should succeed");
        while rx.try_recv().is_ok() {}

        // With optimistic voting, vote was already sent. Timeout still clears state.
        engine.on_timeout().expect("timeout should succeed");
        assert!(engine.pending_proposal.is_none());
        assert!(engine.imported_blocks.is_empty());
    }

    #[test]
    fn test_engine_timeout() {
        let (mut engine, _, _, mut rx) = make_engine(4, 0);

        engine.on_timeout().expect("timeout should succeed");

        assert_eq!(engine.current_phase(), Phase::TimedOut);
        let output = rx.try_recv().expect("should have timeout output");
        assert!(matches!(
            output,
            EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_))
        ));
    }

    #[test]
    fn test_engine_vote_non_leader_ignored() {
        use crate::protocol::quorum::signing_message;
        let (mut engine, sks, _, _rx) = make_engine(4, 0);

        let msg = signing_message(1, &B256::repeat_byte(0xAA));
        let vote = Vote {
            view: 1,
            block_hash: B256::repeat_byte(0xAA),
            voter: 1,
            signature: sks[1].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect("vote to non-leader should not error");
    }

    #[test]
    fn test_engine_pacemaker_accessible() {
        let (engine, _, _, _rx) = make_engine(1, 0);
        assert!(!engine.pacemaker().is_timed_out());
    }

    /// The voters ledger behind the stragglers' grace: the leader's own vote,
    /// the followers' on-time votes, and a progress vote that arrives after
    /// the view has moved on -- verified over the progress message, never
    /// the vote message -- all count; an unsigned one does not.
    #[test]
    fn voters_seen_counts_self_on_time_and_late_progress_votes() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _vs, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xF7);
        let view = 1u64;
        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready");
        assert_eq!(engine.voters_seen(view), 1, "the leader's own vote");
        while rx.try_recv().is_ok() {}

        for i in [0u32, 2] {
            let msg = signing_message(view, &block_hash);
            let vote = Vote { view, block_hash, voter: i, signature: sks[i as usize].sign(&msg) };
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote))).expect("vote");
        }
        assert_eq!(engine.voters_seen(view), 3, "two followers on time");
        while rx.try_recv().is_ok() {}

        // The view moves on; validator 3 imports late and sends a progress vote.
        engine.advance_to_view(2).expect("advance");
        assert_eq!(engine.current_view(), 2);
        let progress = engine.signing_profile.progress_vote_message(view, block_hash);
        let late = Vote { view, block_hash, voter: 3, signature: sks[3].sign(&progress) };
        // Whatever the protocol makes of a vote for a past view (it is not
        // counted towards any QC), the ledger notes the voter.
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(late)));
        assert_eq!(engine.voters_seen(view), 4, "the progress vote was noted");
        assert!(engine.vote_collector.is_none(), "no collector for the past view");

        // A forged late vote (wrong key) is not.
        let forged = Vote { view, block_hash, voter: 0, signature: sks[2].sign(&progress) };
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(forged)));
        assert_eq!(engine.voters_seen(view), 4);
    }

    #[test]
    fn test_full_consensus_4_validators() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let (mut engine, sks, _vs, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xF1);
        let view = 1u64;

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready should succeed");

        assert_eq!(engine.current_phase(), Phase::Voting);
        while rx.try_recv().is_ok() {}

        // Two more validators vote (leader already has 1 self-vote).
        for i in [0u32, 2] {
            let msg = signing_message(view, &block_hash);
            let vote = Vote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                .expect("vote should succeed");
        }

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_))
        )));

        // Two commit votes (leader already self-voted for Round 2).
        for i in [0u32, 2] {
            let msg = commit_signing_message(view, &block_hash, &alloy_primitives::B256::ZERO);
            let cv = CommitVote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(cv)))
                .expect("commit vote should succeed");
        }

        assert_eq!(engine.current_view(), 2);
        assert_eq!(engine.current_phase(), Phase::WaitingForProposal);

        outputs.clear();
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::Decide(_))
        )));
        assert!(outputs.iter().any(|o| matches!(o, EngineOutput::BlockCommitted { block_hash: h, view: v, .. } if *h == block_hash && *v == view)));
    }

    #[test]
    fn test_duplicate_commit_vote_ignored() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let (mut engine, sks, _vs, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xF4);
        let view = 1u64;

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready should succeed");
        while rx.try_recv().is_ok() {}

        for i in [0u32, 2] {
            let msg = signing_message(view, &block_hash);
            let vote = Vote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                .expect("vote should succeed");
        }
        while rx.try_recv().is_ok() {}

        let msg = commit_signing_message(view, &block_hash, &alloy_primitives::B256::ZERO);
        let dup_sig = sks[0].sign(&msg);
        let dup_commit_vote = CommitVote {
            view,
            block_hash,
            voter: 0,
            signature: dup_sig.clone(),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(
                dup_commit_vote.clone(),
            )))
            .expect("first commit vote should succeed");
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(
                dup_commit_vote,
            )))
            .expect("duplicate commit vote delivery should be ignored");

        let cv = CommitVote {
            view,
            block_hash,
            voter: 2,
            signature: sks[2].sign(&msg),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(cv)))
            .expect("distinct commit vote should succeed");

        assert_eq!(engine.current_view(), 2);
        assert_eq!(engine.current_phase(), Phase::WaitingForProposal);
    }

    #[test]
    fn test_validator_receives_prepare_qc() {
        use crate::protocol::quorum::{VoteCollector, signing_message};

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xF2);
        let view = 1u64;

        let prop_msg = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&prop_msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("proposal should succeed");
        engine
            .process_event(ConsensusEvent::BlockImported(block_hash))
            .expect("BlockImported should succeed");
        while rx.try_recv().is_ok() {}

        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for i in 0..3u32 {
            let msg = signing_message(view, &block_hash);
            collector.add_vote(i, sks[i as usize].sign(&msg)).unwrap();
        }
        let qc = collector.build_qc(&vs).unwrap();

        let prepare_qc = n42_h2_primitives::consensus::PrepareQC {
            view,
            block_hash,
            qc,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
                prepare_qc.clone(),
            )))
            .expect("PrepareQC should succeed");
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
                prepare_qc,
            )))
            .expect("duplicate PrepareQC should be safely suppressed");

        assert_eq!(engine.current_phase(), Phase::PreCommit);

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        let commit_vote_count = outputs
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    EngineOutput::SendToValidator(1, ConsensusMessage::CommitVote(cv))
                    if cv.view == view && cv.block_hash == block_hash
                )
            })
            .count();
        assert_eq!(
            commit_vote_count, 1,
            "validator must send at most one CommitVote in a view"
        );
    }

    #[test]
    fn test_recovered_r2_vote_guard_suppresses_same_view_commit_vote() {
        let (_fresh_engine, sks, vs, _fresh_rx) = make_engine(4, 0);
        let (output_tx, mut output_rx) = mpsc::channel(32);
        let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
            0,
            sks[0].clone(),
            EpochManager::new(vs.clone()),
            60_000,
            120_000,
            output_tx,
            1,
            QuorumCertificate::genesis(),
            QuorumCertificate::genesis(),
            0,
            0,
            1,
            Arc::new(NoopVoteLog),
        );
        let block_hash = B256::repeat_byte(0xC7);
        let prepare_qc = n42_h2_primitives::consensus::PrepareQC {
            view: 1,
            block_hash,
            qc: build_test_prepare_qc(1, block_hash, &sks, &vs, &[0, 1, 2]),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
                prepare_qc,
            )))
            .expect("valid PrepareQC should still update the recovered lock");

        assert_eq!(engine.last_commit_voted_view(), 1);
        assert!(
            output_rx.try_recv().is_err(),
            "restart must not emit a second CommitVote for the recovered view"
        );
    }

    #[test]
    fn test_prepare_qc_rejects_block_hash_mismatch_between_wrapper_and_qc() {
        use crate::protocol::quorum::{VoteCollector, signing_message};

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xF2);
        let wrong_hash = B256::repeat_byte(0xF3);
        let view = 1u64;

        let prop_msg = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&prop_msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("proposal should succeed");
        while rx.try_recv().is_ok() {}

        let mut collector = VoteCollector::new(view, block_hash, vs.len());
        for i in 0..3u32 {
            let msg = signing_message(view, &block_hash);
            collector.add_vote(i, sks[i as usize].sign(&msg)).unwrap();
        }
        let qc = collector.build_qc(&vs).unwrap();

        let prepare_qc = n42_h2_primitives::consensus::PrepareQC {
            view,
            block_hash: wrong_hash,
            qc,
        };
        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
            prepare_qc,
        )));

        assert!(matches!(
            result,
            Err(crate::error::ConsensusError::BlockHashMismatch {
                expected,
                got,
            }) if expected == wrong_hash && got == block_hash
        ));
        assert_eq!(engine.current_phase(), Phase::Voting);
        assert!(
            !matches!(
                rx.try_recv(),
                Ok(EngineOutput::SendToValidator(
                    _,
                    ConsensusMessage::CommitVote(_)
                ))
            ),
            "invalid PrepareQC must not trigger a CommitVote"
        );
    }

    #[test]
    fn test_prepare_qc_rejects_view_mismatch_between_wrapper_and_qc() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xF4);
        let view = 1u64;

        let prop_msg = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 1,
            signature: sks[1].sign(&prop_msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("proposal should succeed");
        while rx.try_recv().is_ok() {}

        let qc = build_test_prepare_qc(2, block_hash, &sks, &vs, &[0, 1, 2]);
        let prepare_qc = n42_h2_primitives::consensus::PrepareQC {
            view,
            block_hash,
            qc,
        };
        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
            prepare_qc,
        )));

        assert!(matches!(
            result,
            Err(crate::error::ConsensusError::ViewMismatch {
                current,
                received,
            }) if current == view && received == 2
        ));
        assert_eq!(engine.current_phase(), Phase::Voting);
    }

    #[test]
    fn test_process_vote_rejects_invalid_signature() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xA1);
        let view = 1u64;

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready should succeed");
        while rx.try_recv().is_ok() {}

        let wrong_msg = signing_message(99, &block_hash);
        let vote = Vote {
            view,
            block_hash,
            voter: 0,
            signature: sks[0].sign(&wrong_msg),
        };

        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)));
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::ConsensusError::InvalidSignature {
                view: v,
                validator_index,
            } => {
                assert_eq!(v, view);
                assert_eq!(validator_index, 0);
            }
            other => panic!("expected InvalidSignature, got: {:?}", other),
        }
    }

    #[test]
    fn test_authenticated_signer_accepts_valid_vote_signature() {
        use crate::protocol::quorum::signing_message;

        let (engine, sks, _, _) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xC1);
        let vote = Vote {
            view: 7,
            block_hash,
            voter: 2,
            signature: sks[2].sign(&signing_message(7, &block_hash)),
        };

        assert_eq!(
            engine.authenticated_signer(&ConsensusMessage::Vote(vote)),
            Some(2)
        );
    }

    #[test]
    fn test_authenticated_signer_rejects_invalid_vote_signature() {
        use crate::protocol::quorum::signing_message;

        let (engine, sks, _, _) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xC2);
        let vote = Vote {
            view: 7,
            block_hash,
            voter: 2,
            signature: sks[1].sign(&signing_message(7, &block_hash)),
        };

        assert_eq!(
            engine.authenticated_signer(&ConsensusMessage::Vote(vote)),
            None
        );
    }

    #[test]
    fn test_vote_batch_authentication_locates_invalid_signature() {
        let (engine, sks, _, _) = make_engine(4, 0);
        let view = 1;
        let block_hash = B256::repeat_byte(0xC3);
        let signing_message = signing_message(view, &block_hash);
        let messages = vec![
            ConsensusMessage::Vote(Vote {
                view,
                block_hash,
                voter: 0,
                signature: sks[0].sign(&signing_message),
            }),
            ConsensusMessage::Vote(Vote {
                view,
                block_hash,
                voter: 1,
                signature: sks[2].sign(&signing_message),
            }),
            ConsensusMessage::Vote(Vote {
                view,
                block_hash,
                voter: 2,
                signature: sks[2].sign(&signing_message),
            }),
        ];

        let authenticated = engine.authenticate_vote_batch(messages);
        assert_eq!(
            authenticated[0].as_ref().map(|message| message.signer()),
            Some(0)
        );
        assert!(
            authenticated[1].is_none(),
            "wrong-key signature must be isolated"
        );
        assert_eq!(
            authenticated[2].as_ref().map(|message| message.signer()),
            Some(2)
        );
    }

    #[test]
    fn test_authenticated_vote_batch_forms_qc_without_second_verification() {
        let (mut engine, sks, _, mut rx) = make_engine(4, 1);
        let view = 1;
        let block_hash = B256::repeat_byte(0xC4);
        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("leader should initialize its vote collector");
        while rx.try_recv().is_ok() {}

        let signing_message = signing_message(view, &block_hash);
        let messages = [0u32, 2]
            .into_iter()
            .map(|voter| {
                ConsensusMessage::Vote(Vote {
                    view,
                    block_hash,
                    voter,
                    signature: sks[voter as usize].sign(&signing_message),
                })
            })
            .collect();
        let authenticated = engine.authenticate_vote_batch(messages);
        for message in authenticated.into_iter().flatten() {
            engine
                .process_authenticated_message(message)
                .expect("batch-authenticated vote should process");
        }

        assert!(
            std::iter::from_fn(|| rx.try_recv().ok()).any(|output| matches!(
                output,
                EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_))
            ))
        );
    }

    #[test]
    fn test_authenticated_commit_vote_rechecks_changed_signature_domain() {
        let (mut engine, sks, _, _) = make_engine(4, 1);
        let view = 1;
        let block_hash = B256::repeat_byte(0xC5);

        // Batch authentication runs before the orchestrator processes earlier
        // messages in the same drain. Without a cached proposal this token is
        // authenticated in the canonical no-validator-changes domain.
        let stale_message = commit_signing_message(view, &block_hash, &B256::ZERO);
        let mut authenticated =
            engine.authenticate_vote_batch(vec![ConsensusMessage::CommitVote(CommitVote {
                view,
                block_hash,
                voter: 0,
                signature: sks[0].sign(&stale_message),
            })]);
        let authenticated = authenticated
            .pop()
            .flatten()
            .expect("the stale-domain signature is valid at batch time");

        // Simulate an earlier Proposal in the same drain establishing the
        // actual validator-changes hash before this CommitVote is dispatched.
        engine
            .pending_changes_hashes
            .insert(block_hash, B256::repeat_byte(0x5A));

        assert!(matches!(
            engine.process_authenticated_message(authenticated),
            Err(crate::error::ConsensusError::InvalidSignature {
                view: 1,
                validator_index: 0,
            })
        ));
    }

    #[test]
    fn test_batch_rejected_commit_vote_can_pass_after_domain_is_established() {
        let (mut engine, sks, _, _) = make_engine(4, 1);
        let view = 1;
        let block_hash = B256::repeat_byte(0xC6);
        let changes_hash = B256::repeat_byte(0x6A);
        let message = ConsensusMessage::CommitVote(CommitVote {
            view,
            block_hash,
            voter: 0,
            signature: sks[0].sign(&commit_signing_message(view, &block_hash, &changes_hash)),
        });

        let mut authenticated = engine.authenticate_vote_batch(vec![message.clone()]);
        assert!(
            authenticated.pop().flatten().is_none(),
            "the non-zero-domain vote cannot authenticate before its Proposal"
        );

        engine
            .pending_changes_hashes
            .insert(block_hash, changes_hash);
        engine
            .process_event(ConsensusEvent::Message(message))
            .expect("canonical fallback should accept the now-established signature domain");
    }

    #[test]
    fn test_process_vote_ignores_wrong_block() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xA2);
        let wrong_block = B256::repeat_byte(0xFF);
        let view = 1u64;

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready should succeed");
        while rx.try_recv().is_ok() {}

        let msg = signing_message(view, &wrong_block);
        let vote = Vote {
            view,
            block_hash: wrong_block,
            voter: 0,
            signature: sks[0].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect("vote for wrong block should be silently ignored");

        assert_eq!(engine.current_phase(), Phase::Voting);
    }

    /// In both rounds the leader counts a vote only with the others for the
    /// same block: with one vote missing, a valid vote for another block makes
    /// no certificate, and the missing vote then does.
    #[test]
    fn a_vote_for_another_block_never_completes_a_certificate() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let (block, other, view) = (B256::repeat_byte(0xA3), B256::repeat_byte(0xB3), 1u64);
        // The leader's own vote is the first of the three that are needed.
        let (mut engine, sks, _, mut rx) = make_engine(4, 1);
        engine.process_event(ConsensusEvent::BlockReady(block, None)).expect("the leader's block");
        let mut certified = |message: ConsensusMessage| -> Vec<B256> {
            engine.process_event(ConsensusEvent::Message(message)).expect("a valid vote is taken");
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter_map(|output| match output {
                    EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(pqc)) => Some(pqc.block_hash),
                    EngineOutput::BlockCommitted { block_hash, .. } => Some(block_hash),
                    _ => None,
                })
                .collect()
        };
        let vote = |voter: u32, block_hash: B256| {
            let signature = sks[voter as usize].sign(&signing_message(view, &block_hash));
            ConsensusMessage::Vote(Vote { view, block_hash, voter, signature })
        };
        let commit = |voter: u32, block_hash: B256| {
            let signature = sks[voter as usize].sign(&commit_signing_message(view, &block_hash, &B256::ZERO));
            ConsensusMessage::CommitVote(CommitVote { view, block_hash, voter, signature })
        };
        for (round, cast) in [("vote", &vote as &dyn Fn(u32, B256) -> ConsensusMessage), ("commit vote", &commit)] {
            assert!(certified(cast(0, block)).is_empty(), "{round}: one is missing");
            assert!(certified(cast(2, other)).is_empty(), "{round}: another block's does not stand in for it");
            assert_eq!(certified(cast(3, block)), [block], "{round}: the missing one completes it");
        }
    }

    #[test]
    fn test_r1_equivocation_evidence_is_arrival_order_independent() {
        use crate::protocol::quorum::signing_message;

        let expected_hash = B256::repeat_byte(0xA1);
        let sibling_hash = B256::repeat_byte(0xB2);
        let view = 1u64;

        for (first_hash, second_hash) in
            [(expected_hash, sibling_hash), (sibling_hash, expected_hash)]
        {
            let (mut engine, sks, _, mut rx) = make_engine(4, 1);
            engine
                .process_event(ConsensusEvent::BlockReady(expected_hash, None))
                .expect("leader should initialize the vote collector");
            while rx.try_recv().is_ok() {}

            for hash in [first_hash, second_hash] {
                let vote = Vote {
                    view,
                    block_hash: hash,
                    voter: 0,
                    signature: sks[0].sign(&signing_message(view, &hash)),
                };
                engine
                    .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                    .expect("both authenticated votes should be processed");
            }

            let mut outputs = Vec::new();
            while let Ok(output) = rx.try_recv() {
                outputs.push(output);
            }
            assert!(outputs.iter().any(|output| matches!(
                output,
                EngineOutput::EquivocationDetected {
                    view: 1,
                    validator: 0,
                    hash1,
                    hash2,
                    evidence,
                } if *hash1 == first_hash && *hash2 == second_hash
                    && evidence.kind == super::super::equivocation::EquivocationKind::Vote
                    && evidence.verify(engine.signing_profile)
            )));
        }
    }

    #[test]
    fn test_r2_equivocation_evidence_is_arrival_order_independent() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let expected_hash = B256::repeat_byte(0xC1);
        let sibling_hash = B256::repeat_byte(0xD2);
        let view = 1u64;

        for (first_hash, second_hash) in
            [(expected_hash, sibling_hash), (sibling_hash, expected_hash)]
        {
            let (mut engine, sks, _, mut rx) = make_engine(4, 1);
            engine
                .process_event(ConsensusEvent::BlockReady(expected_hash, None))
                .expect("leader should initialize both collectors");
            while rx.try_recv().is_ok() {}

            for voter in [0u32, 2] {
                let vote = Vote {
                    view,
                    block_hash: expected_hash,
                    voter,
                    signature: sks[voter as usize].sign(&signing_message(view, &expected_hash)),
                };
                engine
                    .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                    .expect("R1 vote should form PrepareQC");
            }
            while rx.try_recv().is_ok() {}

            for hash in [first_hash, second_hash] {
                let commit_vote = CommitVote {
                    view,
                    block_hash: hash,
                    voter: 0,
                    signature: sks[0].sign(&commit_signing_message(view, &hash, &B256::ZERO)),
                };
                engine
                    .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(
                        commit_vote,
                    )))
                    .expect("both authenticated commit votes should be processed");
            }

            let mut outputs = Vec::new();
            while let Ok(output) = rx.try_recv() {
                outputs.push(output);
            }
            assert!(outputs.iter().any(|output| matches!(
                output,
                EngineOutput::EquivocationDetected {
                    view: 1,
                    validator: 0,
                    hash1,
                    hash2,
                    evidence,
                } if *hash1 == first_hash && *hash2 == second_hash
                    && evidence.kind == super::super::equivocation::EquivocationKind::CommitVote
                    && evidence.verify(engine.signing_profile)
            )));
        }
    }

    #[test]
    fn test_process_commit_vote_rejects_invalid_signature() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let (mut engine, sks, _vs, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xA3);
        let view = 1u64;

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready");
        while rx.try_recv().is_ok() {}

        for i in [0u32, 2] {
            let msg = signing_message(view, &block_hash);
            let vote = Vote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                .expect("vote should succeed");
        }
        while rx.try_recv().is_ok() {}

        let wrong_msg = commit_signing_message(99, &block_hash, &alloy_primitives::B256::ZERO);
        let cv = CommitVote {
            view,
            block_hash,
            voter: 0,
            signature: sks[0].sign(&wrong_msg),
        };

        let result =
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(cv)));
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::ConsensusError::InvalidSignature {
                view: v,
                validator_index,
            } => {
                assert_eq!(v, view);
                assert_eq!(validator_index, 0);
            }
            other => panic!("expected InvalidSignature, got: {:?}", other),
        }
    }

    /// A view-0 QC naming an arbitrary block: the shape audit 2026-10 A-6
    /// says must never pass for the genesis QC.
    fn forged_view_zero_qc() -> QuorumCertificate {
        QuorumCertificate {
            block_hash: B256::repeat_byte(0xAB),
            ..QuorumCertificate::genesis()
        }
    }

    #[test]
    fn test_proposal_justified_by_a_non_genesis_view_zero_qc_is_refused() {
        let (probe, ..) = make_engine(4, 0);
        let leader = probe.leader_index_for_view(1);
        let (mut engine, sks, _vs, _rx) = make_engine(4, (leader + 1) % 4);
        let mut proposal =
            signed_test_proposal(1, B256::repeat_byte(0xC1), leader, &sks[leader as usize]);
        proposal.justify_qc = forged_view_zero_qc();
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
            .expect_err("a view-0 QC that is not genesis justifies nothing");
        assert!(matches!(err, crate::error::ConsensusError::InvalidQC { view: 0, .. }), "{err:?}");
    }

    /// Audit 2026-10 R2-C5: a validator whose highest QC is still genesis (a
    /// fresh or restarted member) times out with the genesis QC as its high
    /// QC. gov5 counts that timeout; refusing it once this node's lock moved
    /// kept such members out of every TC. The lock only moves up, so the
    /// genesis QC cannot lower it.
    #[test]
    fn a_timeout_with_the_genesis_high_qc_counts_after_the_lock_moved() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        for view in 1..=2u64 {
            let block_hash = B256::repeat_byte(0xB0 + view as u8);
            let commit_qc = build_test_commit_qc(view, block_hash, &sks, &vs, &[0, 1, 2]);
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                    view,
                    block_hash,
                    commit_qc,
                    validator_changes_hash: B256::ZERO,
                })))
                .expect("valid Decide");
        }
        let lock = engine.round_state.locked_qc().clone();
        assert!(lock.view > 0, "the lock moved past genesis");
        let view = engine.current_view();
        engine.on_timeout().expect("timed out");
        while rx.try_recv().is_ok() {}
        for sender in [1u32, 2] {
            let timeout = TimeoutMessage {
                view,
                high_qc: QuorumCertificate::genesis(),
                sender,
                signature: sks[sender as usize].sign(&timeout_signing_message(view)),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
                .expect("a genesis high QC is a valid high QC");
        }
        assert_eq!(engine.current_view(), view + 1, "the three timeouts formed a TC");
        assert_eq!(engine.round_state.locked_qc(), &lock, "and the lock did not move back");
    }

    #[test]
    fn test_timeout_carrying_a_non_genesis_view_zero_qc_is_refused() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let view = 1u64;
        engine.on_timeout().expect("timeout should succeed");
        while rx.try_recv().is_ok() {}

        let timeout = TimeoutMessage {
            view,
            high_qc: forged_view_zero_qc(),
            sender: 2,
            signature: sks[2].sign(&timeout_signing_message(view)),
        };
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect_err("a view-0 QC that is not genesis is no high QC");
        assert!(matches!(err, crate::error::ConsensusError::InvalidQC { view: 0, .. }), "{err:?}");
    }

    /// Audit 2026-10 A-8: a future-view vote whose signature does not verify
    /// is dropped, and the caller is told it was forged.
    #[test]
    fn test_forged_future_view_vote_is_reported_unauthenticated() {
        use crate::protocol::quorum::signing_message;
        let (mut engine, sks, _vs, _rx) = make_engine(4, 0);
        let view = engine.current_view() + 2;
        let block_hash = B256::repeat_byte(0xF1);
        let vote = Vote {
            view,
            block_hash,
            voter: 1,
            signature: sks[2].sign(&signing_message(view, &block_hash)),
        };
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect_err("a forged vote is reported");
        assert!(matches!(err, crate::error::ConsensusError::Unauthenticated { .. }), "{err:?}");
        assert!(engine.future_msg_buffer.is_empty(), "and still not buffered");
    }

    /// Audit 2026-10 A-8: a far-future message whose QC does not verify
    /// moves no view, and the caller is told the QC was forged.
    #[test]
    fn test_forged_view_jump_qc_is_reported_unauthenticated() {
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        let start = engine.current_view();
        let qc_view = start + FUTURE_VIEW_WINDOW + 10;
        let mut justify_qc = build_test_prepare_qc(qc_view, B256::repeat_byte(0xA1), &sks, &vs, &[0, 1, 2]);
        justify_qc.block_hash = B256::repeat_byte(0xA2);
        let view = qc_view + 1;
        let leader = engine.leader_index_for_view(view);
        let mut proposal =
            signed_test_proposal(view, B256::repeat_byte(0xA3), leader, &sks[leader as usize]);
        proposal.justify_qc = justify_qc;
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
            .expect_err("a forged QC is reported");
        assert!(matches!(err, crate::error::ConsensusError::Unauthenticated { .. }), "{err:?}");
        assert_eq!(engine.current_view(), start, "and moves no view");
    }

    /// Audit 2026-10 R2-C2: a proposal's signature does not cover its
    /// justify QC, so copies of the leader's genuine future proposal with
    /// forged QCs pass the signature check. They must not take the leader's
    /// future-buffer share: the genuine proposal that follows is buffered.
    /// Both a QC that would jump (view = current) and one below the jump
    /// threshold are refused.
    #[test]
    fn forged_qc_copies_of_a_future_proposal_do_not_crowd_out_the_genuine_one() {
        for qc_back in [0u64, 1] {
            let (mut engine, sks, vs, _rx) = make_engine(4, 0);
            for view in 1..=2u64 {
                let block_hash = B256::repeat_byte(0xC0 + view as u8);
                let commit_qc = build_test_commit_qc(view, block_hash, &sks, &vs, &[0, 1, 2]);
                engine
                    .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                        view,
                        block_hash,
                        commit_qc,
                        validator_changes_hash: B256::ZERO,
                    })))
                    .expect("valid Decide");
            }
            let current = engine.current_view();
            assert_eq!(current, 3);
            let view = current + 1;
            let leader = engine.leader_index_for_view(view);
            let block_hash = B256::repeat_byte(0xC7);
            let mut genuine = signed_test_proposal(view, block_hash, leader, &sks[leader as usize]);
            // Justified at the lock (P2P-OPEN row 3 drops a buffered copy
            // whose justify is below it).
            genuine.justify_qc = build_test_prepare_qc(current - 1, B256::repeat_byte(0xC2), &sks, &vs, &[0, 1, 2]);
            for i in 0..MAX_FUTURE_MESSAGES_PER_SENDER as u8 + 2 {
                let mut forged = genuine.clone();
                let mut qc =
                    build_test_prepare_qc(current - qc_back, B256::repeat_byte(0xA0), &sks, &vs, &[0, 1, 2]);
                qc.block_hash = B256::repeat_byte(0x10 + i);
                forged.justify_qc = qc;
                let err = engine
                    .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(forged)))
                    .expect_err("a forged QC is reported");
                assert!(matches!(err, crate::error::ConsensusError::Unauthenticated { .. }), "{err:?}");
            }
            assert!(engine.future_msg_buffer.is_empty(), "qc_back {qc_back}: no forged copy is buffered");
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(genuine)))
                .expect("the genuine proposal is taken");
            assert_eq!(engine.future_msg_buffer.len(), 1, "qc_back {qc_back}: the genuine one is buffered");
        }
    }

    /// Audit 2026-10 R2-C8: a buffered message replayed when the view moves
    /// is not the triggering message. A forged vote that the replay drops
    /// must not be reported as the fault of the Decide that moved the view.
    #[test]
    fn a_forged_message_found_at_replay_is_not_blamed_on_the_trigger() {
        use crate::protocol::quorum::signing_message;
        let (probe, ..) = make_engine(4, 0);
        let led = probe.current_view() + 1;
        let me = probe.leader_index_for_view(led);
        let (mut engine, sks, vs, _rx) = make_engine(4, me);
        assert_eq!(engine.current_view() + 1, led);
        // Buffered at `led`: a Decide that moves the view past it, then a
        // vote for it with a forged signature, which the replay sees late.
        let led_hash = B256::repeat_byte(0xE2);
        let led_qc = build_test_commit_qc(led, led_hash, &sks, &vs, &[0, 1, 2]);
        engine.future_msg_buffer.push((
            led,
            ConsensusMessage::Decide(Decide {
                view: led,
                block_hash: led_hash,
                commit_qc: led_qc,
                validator_changes_hash: B256::ZERO,
            }),
        ));
        let voter = (me + 1) % 4;
        engine.future_msg_buffer.push((
            led,
            ConsensusMessage::Vote(Vote {
                view: led,
                block_hash: led_hash,
                voter,
                signature: sks[((me + 2) % 4) as usize].sign(&signing_message(led, &led_hash)),
            }),
        ));
        let view = engine.current_view();
        let block_hash = B256::repeat_byte(0xE1);
        let commit_qc = build_test_commit_qc(view, block_hash, &sks, &vs, &[0, 1, 2]);
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                view,
                block_hash,
                commit_qc,
                validator_changes_hash: B256::ZERO,
            })))
            .expect("the genuine Decide is not reported for a replayed forgery");
        assert_eq!(engine.current_view(), led + 1, "the replay ran");
    }

    /// Audit 2026-10 A-8: a late vote for a view this node led whose
    /// signature verifies under neither domain is reported, not just ignored.
    #[test]
    fn test_forged_late_vote_is_reported_unauthenticated() {
        use crate::protocol::quorum::signing_message;
        let (probe, ..) = make_engine(4, 0);
        let led = probe.current_view();
        let leader = probe.leader_index_for_view(led);
        let (mut engine, sks, _vs, _rx) = make_engine(4, leader);
        engine.advance_to_view(led + 2).expect("advance");
        let voter = (leader + 1) % 4;
        let block_hash = B256::repeat_byte(0xB1);
        let vote = Vote {
            view: led,
            block_hash,
            voter,
            signature: sks[((voter + 1) % 4) as usize].sign(&signing_message(led, &block_hash)),
        };
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect_err("a forged late vote is reported");
        assert!(matches!(err, crate::error::ConsensusError::Unauthenticated { .. }), "{err:?}");
    }

    #[test]
    fn test_process_timeout_rejects_invalid_signature() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let view = 1u64;

        engine.on_timeout().expect("timeout should succeed");
        while rx.try_recv().is_ok() {}

        let wrong_msg = timeout_signing_message(999);
        let timeout = TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender: 2,
            signature: sks[2].sign(&wrong_msg),
        };

        let result =
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)));
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::ConsensusError::InvalidSignature {
                view: v,
                validator_index,
            } => {
                assert_eq!(v, view);
                assert_eq!(validator_index, 2);
            }
            other => panic!("expected InvalidSignature, got: {:?}", other),
        }
    }

    /// Audit 2026-10 round 3 (R3-N5): a current-view timeout was verified
    /// before the collector was asked whether its sender was counted, so
    /// every copy (two gossip topics, direct streams, relays) paid a BLS
    /// verification. A counted sender's copy is now dropped unverified.
    #[test]
    fn test_a_counted_senders_timeout_copy_is_not_verified_again() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        let view = 1u64;
        engine.on_timeout().expect("timeout should succeed");
        while rx.try_recv().is_ok() {}

        let counted = TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender: 2,
            signature: sks[2].sign(&timeout_signing_message(view)),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(counted)))
            .expect("the first copy is counted");
        // A copy whose signature would not verify shows whether it was checked.
        let copy = TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender: 2,
            signature: sks[2].sign(&timeout_signing_message(999)),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(copy)))
            .expect("a counted sender's copy is dropped before verification");
    }

    #[test]
    fn test_consensus_succeeds_despite_invalid_votes() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let (mut engine, sks, _vs, mut rx) = make_engine(4, 1);
        let block_hash = B256::repeat_byte(0xA5);
        let view = 1u64;

        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready");
        while rx.try_recv().is_ok() {}

        let msg = signing_message(view, &block_hash);
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(Vote {
                view,
                block_hash,
                voter: 0,
                signature: sks[0].sign(&msg),
            })))
            .expect("valid vote from 0");

        // Invalid vote from validator 3
        let bad_msg = signing_message(99, &block_hash);
        let result = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Vote(Vote {
            view,
            block_hash,
            voter: 3,
            signature: sks[3].sign(&bad_msg),
        })));
        assert!(result.is_err());

        // Valid vote from validator 2 → quorum (leader + 0 + 2 = 3)
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(Vote {
                view,
                block_hash,
                voter: 2,
                signature: sks[2].sign(&msg),
            })))
            .expect("valid vote from 2");

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(_))
        )));

        for i in [0u32, 2] {
            let msg = commit_signing_message(view, &block_hash, &alloy_primitives::B256::ZERO);
            let cv = CommitVote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(cv)))
                .expect("commit vote should succeed");
        }

        assert_eq!(engine.current_view(), 2);
        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::Decide(_))
        )));
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::BlockCommitted { .. }))
        );
    }

    #[test]
    fn test_decide_advances_follower() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xD1);
        let view = 1u64;

        let commit_qc = build_test_commit_qc(view, block_hash, &sks, &vs, &[0, 1, 2]);
        let decide = Decide {
            view,
            block_hash,
            commit_qc,
            validator_changes_hash: alloy_primitives::B256::ZERO,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)))
            .expect("valid Decide should succeed");

        assert_eq!(engine.current_view(), 2);
        assert_eq!(engine.current_phase(), Phase::WaitingForProposal);

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        let has_committed = outputs.iter().any(|o| {
            matches!(
                o,
                EngineOutput::BlockCommitted { block_hash: h, view: v, .. }
                if *h == block_hash && *v == view
            )
        });
        assert!(has_committed);
    }

    #[test]
    fn test_decide_missing_validator_changes_requests_resync_for_committed_view() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xD9);
        let view = 2u64;

        // The commit_qc must be signed under the same changes_hash that the
        // Decide carries (Plan #2: R2 signing message binds to changes_hash).
        let changes_hash = B256::repeat_byte(0x42);
        let commit_qc = build_test_commit_qc_with_changes(
            view,
            block_hash,
            &sks,
            &vs,
            &[0, 1, 2],
            &changes_hash,
        );
        let decide = Decide {
            view,
            block_hash,
            commit_qc,
            validator_changes_hash: changes_hash,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)))
            .expect("decide with missed validator changes should still commit");

        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SyncRequired {
                local_view: 1,
                target_view: 2,
            }
        )));
    }

    /// Audit 2026-10 A-5 (b): a Decide whose certified changes cannot be
    /// staged must fail before the commit is recorded, not after it (which
    /// left the block committed with no `BlockCommitted` and no view advance).
    #[test]
    fn test_decide_whose_changes_cannot_be_staged_records_no_commit() {
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        assert!(!engine.signing_profile().is_gov5());
        engine.epoch_manager = EpochManager::with_epoch_length(vs.clone(), 10);
        // Removing one of four leaves fewer than MIN_VALIDATOR_COUNT.
        let changes = vec![ValidatorChange::Remove {
            address: *vs.get_address(0).expect("member"),
        }];
        engine.epoch_manager.replace_pending_from_proposal(&changes);

        let view = 2u64;
        let block_hash = B256::repeat_byte(0xDB);
        let changes_hash = EpochManager::hash_changes(&changes);
        let decide = Decide {
            view,
            block_hash,
            commit_qc: build_test_commit_qc_with_changes(
                view,
                block_hash,
                &sks,
                &vs,
                &[0, 1, 2],
                &changes_hash,
            ),
            validator_changes_hash: changes_hash,
        };
        let committed_before = engine.last_committed_qc().view;
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)))
            .expect_err("the certified changes cannot be staged");
        assert_eq!(
            engine.last_committed_qc().view,
            committed_before,
            "a failed staging must leave the commit unrecorded"
        );
    }

    /// Audit 2026-10 A-5 (c): the Native profile drops its import evidence on
    /// every view advance; the parents recorded beside it go with it.
    #[test]
    fn test_native_view_advance_forgets_imported_parents() {
        let (mut engine, _sks, _vs, _rx) = make_engine(4, 0);
        assert!(!engine.signing_profile().is_gov5());
        engine.remember_parent(B256::repeat_byte(0x01), B256::repeat_byte(0x02));
        let next = engine.current_view() + 1;
        engine.advance_to_view(next).expect("advance");
        assert!(engine.imported_parents.is_empty());
    }

    #[test]
    fn test_decide_stages_local_pending_changes_only_when_they_are_the_certified_set() {
        let local = ValidatorInfo {
            address: Address::with_last_byte(0x50),
            bls_public_key: test_key(0x60).public_key(),
            p2p_peer_id: None,
        };
        let local_changes = vec![ValidatorChange::Add {
            address: local.address,
            bls_public_key: local.bls_public_key.clone(),
            p2p_peer_id: None,
        }];
        let other_changes = vec![ValidatorChange::Add {
            address: Address::with_last_byte(0x51),
            bls_public_key: test_key(0x61).public_key(),
            p2p_peer_id: None,
        }];

        for (certified, expect_staged) in [(other_changes, false), (local_changes, true)] {
            let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
            engine.epoch_manager = EpochManager::with_epoch_length(vs.clone(), 10);
            // A change queued locally (an RPC add) that the follower never
            // saw in a proposal.
            engine.propose_add_validator(local.clone()).expect("queued");

            let view = 2u64;
            let block_hash = B256::repeat_byte(0xDA);
            let changes_hash = EpochManager::hash_changes(&certified);
            let decide = Decide {
                view,
                block_hash,
                commit_qc: build_test_commit_qc_with_changes(
                    view,
                    block_hash,
                    &sks,
                    &vs,
                    &[0, 1, 2],
                    &changes_hash,
                ),
                validator_changes_hash: changes_hash,
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)))
                .expect("the decide commits");

            assert_eq!(engine.epoch_manager().has_staged_next(), expect_staged);
            let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
            let committed = outputs.iter().find_map(|output| match output {
                EngineOutput::BlockCommitted { view: 2, validator_changes, .. } => {
                    Some(validator_changes.clone())
                }
                _ => None,
            });
            let committed = committed.expect("the block is committed");
            assert_eq!(committed.is_some(), expect_staged);
            let resync = outputs.iter().any(|output| {
                matches!(output, EngineOutput::SyncRequired { local_view: 1, target_view: 2 })
            });
            assert_eq!(resync, !expect_staged, "a mismatch is treated as missed changes");
        }
    }

    #[test]
    fn test_leader_decide_carries_the_certified_changes_hash_not_later_pending_changes() {
        use crate::protocol::quorum::{commit_signing_message, signing_message};

        let (mut engine, sks, vs, mut rx) = make_engine(4, 1);
        engine.epoch_manager = EpochManager::with_epoch_length(vs, 10);
        let block_hash = B256::repeat_byte(0xF7);
        let view = 1u64;

        // The proposal carries no changes, so the CommitQC signs ZERO.
        engine
            .process_event(ConsensusEvent::BlockReady(block_hash, None))
            .expect("block ready");
        for i in [0u32, 2] {
            let vote = Vote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize].sign(&signing_message(view, &block_hash)),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                .expect("vote");
        }
        // A change queued between the proposal and the commit.
        engine
            .propose_add_validator(ValidatorInfo {
                address: Address::with_last_byte(0x52),
                bls_public_key: test_key(0x62).public_key(),
                p2p_peer_id: None,
            })
            .expect("queued");
        while rx.try_recv().is_ok() {}
        for i in [0u32, 2] {
            let cv = CommitVote {
                view,
                block_hash,
                voter: i,
                signature: sks[i as usize]
                    .sign(&commit_signing_message(view, &block_hash, &B256::ZERO)),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::CommitVote(cv)))
                .expect("commit vote");
        }
        assert_eq!(engine.current_view(), 2);

        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let decide = outputs
            .iter()
            .find_map(|output| match output {
                EngineOutput::BroadcastMessage(ConsensusMessage::Decide(decide)) => Some(decide),
                _ => None,
            })
            .expect("the leader broadcasts a Decide");
        assert_eq!(decide.validator_changes_hash, B256::ZERO, "the hash the CommitQC signed");
        assert!(outputs.iter().any(|output| matches!(
            output,
            EngineOutput::BlockCommitted { view: 1, validator_changes: None, .. }
        )));
        assert!(!engine.epoch_manager().has_staged_next(), "unvoted changes are not staged");
        assert!(engine.epoch_manager().has_pending_changes(), "they wait for the next proposal");
    }

    #[test]
    fn test_late_committed_proposal_recovers_validator_changes_before_boundary() {
        use crate::protocol::quorum::proposal_signing_message;
        use crate::validator::LeaderSelector;

        let sks: Vec<_> = (0..4).map(|i| test_key(0x30 + i as u8)).collect();
        let infos_epoch_0: Vec<_> = sks
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let vs_epoch_0 = ValidatorSet::new(&infos_epoch_0, 0);
        let epoch_manager = EpochManager::with_epoch_length(vs_epoch_0.clone(), 2);
        let (output_tx, mut output_rx) = mpsc::channel(128);
        let mut engine = ConsensusEngine::with_epoch_manager(
            1,
            sks[1].clone(),
            epoch_manager,
            60000,
            120000,
            output_tx,
        );

        let add_change = ValidatorChange::Add {
            address: Address::with_last_byte(3),
            bls_public_key: sks[3].public_key(),
            p2p_peer_id: None,
        };
        let changes = vec![add_change];
        let changes_hash = EpochManager::hash_changes(&changes);

        let block_hash_1 = B256::repeat_byte(0xE1);
        let decide_1 = Decide {
            view: 1,
            block_hash: block_hash_1,
            commit_qc: build_test_commit_qc_with_changes(
                1,
                block_hash_1,
                &sks,
                &vs_epoch_0,
                &[0, 1, 2],
                &changes_hash,
            ),
            validator_changes_hash: changes_hash,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide_1)))
            .expect("decide should succeed even when proposal changes were missed");

        assert_eq!(engine.current_view(), 2);
        assert!(!engine.epoch_manager().has_staged_next());

        let proposer = LeaderSelector::leader_for_view(1, &vs_epoch_0);
        let proposal = Proposal {
            view: 1,
            block_hash: block_hash_1,
            justify_qc: QuorumCertificate::genesis(),
            proposer,
            signature: sks[proposer as usize].sign(&proposal_signing_message(
                1,
                &block_hash_1,
                &Some(changes.clone()),
            )),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: Some(changes),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("late committed proposal should recover validator changes");

        assert!(engine.epoch_manager().has_staged_next());

        let block_hash_2 = B256::repeat_byte(0xE2);
        let decide_2 = Decide {
            view: 2,
            block_hash: block_hash_2,
            commit_qc: build_test_commit_qc(2, block_hash_2, &sks, &vs_epoch_0, &[0, 1, 2]),
            validator_changes_hash: B256::ZERO,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide_2)))
            .expect("next decide should cross the epoch boundary");

        assert_eq!(engine.epoch_manager().current_epoch(), 1);
        assert_eq!(engine.epoch_manager().current_validator_set().len(), 4);

        let outputs: Vec<_> = std::iter::from_fn(|| output_rx.try_recv().ok()).collect();
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::CommittedBlockValidatorChangesRecovered {
                view: 1,
                block_hash,
                validator_changes,
            } if *block_hash == block_hash_1 && validator_changes.len() == 1
        )));
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::EpochTransition {
                new_epoch: 1,
                validator_count: 4,
            }
        )));
    }

    #[test]
    fn test_decide_stale_ignored() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xD2);

        for v in 1u64..=4 {
            let bh = B256::repeat_byte(v as u8);
            let cqc = build_test_commit_qc(v, bh, &sks, &vs, &[0, 1, 2]);
            let _ =
                engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                    view: v,
                    block_hash: bh,
                    commit_qc: cqc,
                    validator_changes_hash: alloy_primitives::B256::ZERO,
                })));
            while rx.try_recv().is_ok() {}
        }
        assert_eq!(engine.current_view(), 5);

        let commit_qc = build_test_commit_qc(3, block_hash, &sks, &vs, &[0, 1, 2]);
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                view: 3,
                block_hash,
                commit_qc,
                validator_changes_hash: alloy_primitives::B256::ZERO,
            })))
            .expect("stale Decide should be ignored without error");

        assert_eq!(engine.current_view(), 5);
    }

    #[test]
    fn test_decide_invalid_qc_rejected() {
        use bitvec::prelude::*;

        let (mut engine, sks, _vs, _rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xD3);
        let view = 1u64;

        let mut signers = bitvec![u8, Msb0; 0; 4];
        signers.set(0, true);
        signers.set(1, true);

        let weak_qc = QuorumCertificate {
            view,
            block_hash,
            aggregate_signature: sks[0].sign(b"dummy"),
            signers,
        };

        let result =
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                view,
                block_hash,
                commit_qc: weak_qc,
                validator_changes_hash: alloy_primitives::B256::ZERO,
            })));
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::ConsensusError::InsufficientVotes { have, need, .. } => {
                assert_eq!(have, 2);
                assert_eq!(need, 3);
            }
            other => panic!("expected InsufficientVotes, got: {:?}", other),
        }
    }

    #[test]
    fn test_decide_rejects_forged_signature() {
        use crate::protocol::quorum::signing_message;
        use bitvec::prelude::*;

        let (mut engine, sks, _vs, _rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xD4);
        let view = 1u64;

        let wrong_msg = signing_message(view, &block_hash);
        let sigs: Vec<_> = (0..3u32)
            .map(|i| sks[i as usize].sign(&wrong_msg))
            .collect();
        let sig_refs: Vec<_> = sigs.iter().collect();
        let agg_sig = n42_h2_primitives::bls::AggregateSignature::aggregate(&sig_refs).unwrap();

        let mut signers = bitvec![u8, Msb0; 0; 4];
        signers.set(0, true);
        signers.set(1, true);
        signers.set(2, true);

        let forged_qc = QuorumCertificate {
            view,
            block_hash,
            aggregate_signature: agg_sig,
            signers,
        };
        let result =
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                view,
                block_hash,
                commit_qc: forged_qc,
                validator_changes_hash: alloy_primitives::B256::ZERO,
            })));
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::ConsensusError::InvalidQC { view: v, reason } => {
                assert_eq!(v, view);
                assert!(reason.contains("commit QC"), "got: {reason}");
            }
            other => panic!("expected InvalidQC, got: {:?}", other),
        }
    }

    /// Plan #2 regression: a Byzantine leader cannot attach a fake
    /// `validator_changes_hash` to a Decide whose CommitQC was signed under
    /// a different changes_hash. The R2 commit-vote signing message now
    /// binds the hash, so the BLS aggregate verify catches the mismatch.
    #[test]
    fn test_decide_rejects_forged_changes_hash() {
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0xCB);
        let view = 1u64;

        // Honest commit_qc — signed under ZERO (no validator changes).
        let honest_commit_qc = build_test_commit_qc(view, block_hash, &sks, &vs, &[0, 1, 2]);
        // Byzantine leader keeps the same commit_qc but swaps the
        // changes_hash to something nonzero, hoping followers will commit
        // their local pending changes.
        let forged_decide = Decide {
            view,
            block_hash,
            commit_qc: honest_commit_qc,
            validator_changes_hash: B256::repeat_byte(0xEE),
        };
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(
                forged_decide,
            )))
            .expect_err("forged changes_hash must fail commit_qc verification");
        match err {
            crate::error::ConsensusError::InvalidQC { reason, .. } => {
                assert!(reason.contains("commit QC"), "got: {reason}");
            }
            other => panic!("expected InvalidQC, got: {other:?}"),
        }
    }

    #[test]
    fn test_block_imported_caches_hash() {
        let (mut engine, _sks, _, _rx) = make_engine(4, 0);
        let hash = B256::repeat_byte(0xBB);

        engine
            .process_event(ConsensusEvent::BlockImported(hash))
            .expect("BlockImported should succeed");

        // With optimistic voting, on_block_imported simply tracks the hash.
        assert!(engine.imported_blocks.contains(&hash));
    }

    #[test]
    fn test_imported_blocks_capacity_bound() {
        let (mut engine, _sks, _, _rx) = make_engine(4, 0);

        for i in 0..64u8 {
            engine
                .process_event(ConsensusEvent::BlockImported(B256::repeat_byte(i)))
                .expect("BlockImported should succeed");
        }
        assert_eq!(engine.imported_blocks.len(), 64);

        engine
            .process_event(ConsensusEvent::BlockImported(B256::repeat_byte(0xFF)))
            .expect("BlockImported at capacity should succeed");
        assert_eq!(engine.imported_blocks.len(), 64);
        assert!(engine.imported_blocks.contains(&B256::repeat_byte(0xFF)));
        assert!(!engine.imported_blocks.contains(&B256::repeat_byte(0)));
    }

    /// A deferred H2 vote waits on one specific hash, and catching up imports
    /// enough blocks to evict it. The awaited entry must survive: the
    /// orchestrator never re-emits `BlockImported` for a hash reth already
    /// executed, so evicting it would strand the vote for the whole view.
    #[test]
    fn imported_block_eviction_keeps_the_hash_a_deferred_vote_waits_on() {
        let (mut engine, _sks, _, _rx) = make_engine(4, 0);
        let awaited = B256::repeat_byte(0x01);

        engine
            .process_event(ConsensusEvent::BlockImported(awaited))
            .expect("BlockImported should succeed");
        engine.pending_proposal = Some(PendingProposal::new(engine.current_view(), awaited, 0, B256::ZERO));

        for index in 0..128u64 {
            let mut bytes = [0x7f; 32];
            bytes[24..].copy_from_slice(&index.to_be_bytes());
            engine
                .process_event(ConsensusEvent::BlockImported(B256::from(bytes)))
                .expect("BlockImported should succeed");
        }

        assert!(
            engine.imported_blocks.contains(&awaited),
            "the awaited hash must not be evicted while a vote is deferred on it"
        );
        assert!(
            engine.imported_blocks.len() <= 65,
            "keeping the live hash must not unbound the cache: {}",
            engine.imported_blocks.len()
        );
        assert_eq!(
            engine.imported_blocks.len(),
            engine.imported_block_fifo.len()
        );
    }

    #[test]
    fn test_far_future_proposal_triggers_view_jump() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xF0);
        let justify_qc = build_test_prepare_qc(99, B256::repeat_byte(0xEF), &sks, &vs, &[0, 1, 2]);

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("far-future proposal with valid QC should trigger view jump");

        assert_eq!(engine.current_view(), far_view);

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SyncRequired {
                local_view: 1,
                target_view: 100
            }
        )));
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::ViewChanged { new_view: 100 }))
        );
    }

    #[test]
    fn test_view_jump_skips_qcs_that_cannot_move_the_view() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        let justify_qc = build_test_prepare_qc(99, B256::repeat_byte(0xEF), &sks, &vs, &[0, 1, 2]);
        let far_proposal = |view: u64, justify_qc: QuorumCertificate| {
            let block_hash = B256::repeat_byte(view as u8);
            let msg = crate::protocol::quorum::proposal_signing_message(view, &block_hash, &None);
            ConsensusMessage::Proposal(Proposal {
                view,
                block_hash,
                justify_qc,
                proposer: 0,
                signature: sks[0].sign(&msg),
                prepare_qc: None,
                tx_root_hash: None,
                validator_changes: None,
            })
        };

        engine
            .process_event(ConsensusEvent::Message(far_proposal(100, justify_qc.clone())))
            .expect("first jump");
        assert_eq!(engine.current_view(), 100);
        while rx.try_recv().is_ok() {}

        // The same certificate replayed under a fresh outer view cannot move
        // the view: it is refused before verification and nothing changes.
        engine
            .process_event(ConsensusEvent::Message(far_proposal(200, justify_qc)))
            .expect("replayed QC is ignored");
        assert_eq!(engine.current_view(), 100);
        assert!(!std::iter::from_fn(|| rx.try_recv().ok())
            .any(|output| matches!(output, EngineOutput::SyncRequired { .. })));
    }

    #[test]
    fn test_next_view_proposal_on_the_own_lock_jumps_before_the_decide() {
        // A follower locked on view 1's prepare QC (it processed the
        // PrepareQC) is still in view 1, waiting for Decide(1). The next
        // leader's proposal for view 2 carries that very QC as its justify
        // and arrives first: it must move the follower to view 2 and be
        // dispatched, not wait in the buffer for the Decide.
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);
        let lock = build_test_prepare_qc(1, B256::repeat_byte(0x31), &sks, &vs, &[0, 1, 2]);
        engine.round_state.update_locked_qc(&lock);
        while rx.try_recv().is_ok() {}

        let block_hash = B256::repeat_byte(0x32);
        let message = engine.signing_profile.proposal_message(2, block_hash, &None);
        let proposal = Proposal {
            view: 2,
            block_hash,
            justify_qc: lock,
            proposer: 2,
            signature: engine.signing_profile.sign(&sks[2], &message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        // What the proposal itself leads to (an execute request, a vote) is
        // not the point; the view is.
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)));
        assert_eq!(engine.current_view(), 2, "the own lock justifies the jump");
        assert!(
            !engine.future_msg_buffer.iter().any(|(view, _)| *view == 2),
            "the proposal was dispatched, not buffered"
        );
    }

    #[test]
    fn test_far_future_proposal_with_commit_qc_triggers_view_jump() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xF5);
        let justify_qc = build_test_commit_qc(99, B256::repeat_byte(0xF4), &sks, &vs, &[0, 1, 2]);

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("far-future proposal with commit QC should trigger view jump");

        assert_eq!(engine.current_view(), far_view);

        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SyncRequired {
                local_view: 1,
                target_view: 100
            }
        )));
    }

    #[test]
    fn test_message_view_cannot_jump_past_qc_successor() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let qc_view = 99u64;
        let forged_message_view = qc_view + 1_000;
        let leader = engine.leader_index_for_view(forged_message_view);
        let block_hash = B256::repeat_byte(0xF6);
        let justify_qc =
            build_test_prepare_qc(qc_view, B256::repeat_byte(0xF7), &sks, &vs, &[0, 1, 2]);
        let msg = crate::protocol::quorum::proposal_signing_message(
            forged_message_view,
            &block_hash,
            &None,
        );
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: forged_message_view,
            block_hash,
            justify_qc,
            proposer: leader,
            signature: sks[leader as usize].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("valid QC should justify only its successor view");

        assert_eq!(engine.current_view(), qc_view + 1);
        assert!(engine.future_msg_buffer.is_empty());
        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SyncRequired {
                local_view: 1,
                target_view: 100
            }
        )));
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::ViewChanged { new_view: 100 }))
        );
    }

    #[test]
    fn test_far_future_timeout_jumps_only_to_prepare_qc_successor() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 200u64;
        let high_qc = build_test_prepare_qc(190, B256::repeat_byte(0xBE), &sks, &vs, &[0, 1, 2]);

        let msg = timeout_signing_message(far_view);
        let timeout = TimeoutMessage {
            view: far_view,
            high_qc,
            sender: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("far-future timeout with valid QC should trigger view jump");

        assert_eq!(engine.current_view(), 191);
        assert_eq!(engine.future_msg_buffer.len(), 1);
        assert_eq!(engine.future_msg_buffer[0].0, far_view);
        while rx.try_recv().is_ok() {}
    }

    #[test]
    fn test_far_future_timeout_jumps_only_to_commit_qc_successor() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 200u64;
        let high_qc = build_test_commit_qc(190, B256::repeat_byte(0xBD), &sks, &vs, &[0, 1, 2]);

        let msg = timeout_signing_message(far_view);
        let timeout = TimeoutMessage {
            view: far_view,
            high_qc,
            sender: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("far-future timeout with commit QC should trigger view jump");

        assert_eq!(engine.current_view(), 191);
        assert_eq!(engine.future_msg_buffer.len(), 1);
        assert_eq!(engine.future_msg_buffer[0].0, far_view);
        while rx.try_recv().is_ok() {}
    }

    #[test]
    fn test_far_future_vote_without_qc_is_dropped() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xAA);
        let msg = signing_message(far_view, &block_hash);
        let vote = Vote {
            view: far_view,
            block_hash,
            voter: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect("far-future vote should be silently dropped");

        assert_eq!(engine.current_view(), 1);
    }

    #[test]
    fn test_far_future_invalid_qc_is_dropped() {
        use crate::protocol::quorum::signing_message;
        use bitvec::prelude::*;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xBB);

        let wrong_msg = signing_message(99, &B256::repeat_byte(0xFF));
        let sigs: Vec<_> = (0..3u32)
            .map(|i| sks[i as usize].sign(&wrong_msg))
            .collect();
        let sig_refs: Vec<_> = sigs.iter().collect();
        let agg_sig = n42_h2_primitives::bls::AggregateSignature::aggregate(&sig_refs).unwrap();

        let mut signers = bitvec![u8, Msb0; 0; 4];
        signers.set(0, true);
        signers.set(1, true);
        signers.set(2, true);

        let forged_qc = QuorumCertificate {
            view: 99,
            block_hash: B256::repeat_byte(0xEE),
            aggregate_signature: agg_sig,
            signers,
        };

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc: forged_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect_err("far-future proposal with invalid QC is dropped and reported");
        assert!(matches!(err, crate::error::ConsensusError::Unauthenticated { .. }), "{err:?}");

        assert_eq!(engine.current_view(), 1);
    }

    #[test]
    fn test_far_future_genesis_qc_is_dropped() {
        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xCC);

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("far-future proposal with genesis QC should be silently dropped");

        assert_eq!(engine.current_view(), 1);
    }

    #[test]
    fn test_view_jump_resets_consecutive_timeouts() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);

        engine.on_timeout().expect("timeout");
        while rx.try_recv().is_ok() {}
        assert!(engine.consecutive_timeouts() >= 1);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xDD);
        let justify_qc = build_test_prepare_qc(99, B256::repeat_byte(0xDE), &sks, &vs, &[0, 1, 2]);

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("should trigger view jump");

        assert_eq!(engine.current_view(), 100);
        assert_eq!(engine.consecutive_timeouts(), 0);
    }

    #[test]
    fn test_view_jump_updates_locked_qc() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.locked_qc().view, 0);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xEE);
        let justify_qc = build_test_prepare_qc(95, B256::repeat_byte(0x95), &sks, &vs, &[0, 1, 2]);

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("should trigger view jump");

        while rx.try_recv().is_ok() {}
        assert_eq!(engine.locked_qc().view, 95);
    }

    #[test]
    fn test_view_jump_does_not_downgrade_locked_qc() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);

        let commit_qc = build_test_commit_qc(1, B256::repeat_byte(0x01), &sks, &vs, &[0, 1, 2]);
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
            view: 1,
            block_hash: B256::repeat_byte(0x01),
            commit_qc,
            validator_changes_hash: alloy_primitives::B256::ZERO,
        })));
        while rx.try_recv().is_ok() {}

        let commit_qc2 = build_test_commit_qc(2, B256::repeat_byte(0x02), &sks, &vs, &[0, 1, 2]);
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
            view: 2,
            block_hash: B256::repeat_byte(0x02),
            commit_qc: commit_qc2,
            validator_changes_hash: alloy_primitives::B256::ZERO,
        })));
        while rx.try_recv().is_ok() {}

        let high_qc = build_test_prepare_qc(50, B256::repeat_byte(0x50), &sks, &vs, &[0, 1, 2]);
        engine.round_state.update_locked_qc(&high_qc);
        assert_eq!(engine.locked_qc().view, 50);

        let far_view = 200u64;
        let low_qc = build_test_prepare_qc(30, B256::repeat_byte(0x30), &sks, &vs, &[0, 1, 2]);
        let msg = timeout_signing_message(far_view);
        let timeout = TimeoutMessage {
            view: far_view,
            high_qc: low_qc,
            sender: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("should trigger view jump via timeout");

        while rx.try_recv().is_ok() {}
        assert_eq!(engine.current_view(), 31);
        assert_eq!(
            engine.locked_qc().view,
            50,
            "locked_qc should NOT downgrade from 50 to 30"
        );
    }

    #[test]
    fn test_increased_future_view_window_buffers_50() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let view = 51u64;
        let block_hash = B256::repeat_byte(0xFF);
        let msg = signing_message(view, &block_hash);
        let vote = Vote {
            view,
            block_hash,
            voter: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect("vote at view 51 should be buffered");

        assert_eq!(engine.future_msg_buffer.len(), 1);
        assert_eq!(engine.future_msg_buffer[0].0, 51);
    }

    #[test]
    fn test_decide_bypasses_view_jump_path() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 100u64;
        let block_hash = B256::repeat_byte(0xAB);
        let commit_qc = build_test_commit_qc(far_view, block_hash, &sks, &vs, &[0, 1, 2]);
        let decide = Decide {
            view: far_view,
            block_hash,
            commit_qc,
            validator_changes_hash: alloy_primitives::B256::ZERO,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Decide(decide)))
            .expect("Decide should use direct bypass path");

        assert_eq!(engine.current_view(), 101);

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::SyncRequired { .. }))
        );
        assert!(
            outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::BlockCommitted { .. }))
        );
    }

    #[test]
    fn test_on_timeout_repeat_rebroadcasts() {
        // Repeat on_timeout() calls intentionally re-broadcast the Timeout message so
        // validators who missed the first message (network jitter, late join) can still
        // collect our vote for TC formation. The consecutive_timeouts counter must NOT
        // increment on repeats (pacemaker backoff should not compound).
        let (mut engine, _, _, mut rx) = make_engine(4, 0);

        engine.on_timeout().expect("first timeout");
        let t1 = engine.consecutive_timeouts();
        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        let broadcast_count_1 = outputs
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_))
                )
            })
            .count();
        assert_eq!(broadcast_count_1, 1);

        engine.on_timeout().expect("repeat timeout");
        // consecutive_timeouts must not increment on repeat (no double backoff).
        assert_eq!(engine.consecutive_timeouts(), t1);
        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        let broadcast_count_2 = outputs
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_))
                )
            })
            .count();
        // Repeat timeout re-broadcasts to help late/slow validators collect our vote.
        assert_eq!(broadcast_count_2, 1);
    }

    /// Audit 2026-10 round 3 (R3-C3): a vote is sent once, so a leader that
    /// missed it never formed the view's QC. gov5 sends it again with every
    /// repeated timeout of the view (`timeout.go`), as a follower; a
    /// duplicate is a no-op in the leader's collector.
    #[test]
    fn test_a_repeated_timeout_resends_this_views_vote() {
        let (mut engine, _, _, mut rx) = make_engine(4, 3);
        let view = engine.current_view();
        let leader = engine.leader_index_for_view(view);
        assert_ne!(leader, 3, "a follower in this view");
        let hash = B256::repeat_byte(9);
        engine.send_vote(view, hash).expect("vote");
        engine.on_timeout().expect("first timeout");
        while rx.try_recv().is_ok() {}
        engine.on_timeout().expect("repeat timeout");
        let mut resent = Vec::new();
        while let Ok(output) = rx.try_recv() {
            if let EngineOutput::SendToValidator(to, ConsensusMessage::Vote(vote)) = output {
                resent.push((to, vote.view, vote.block_hash, vote.voter));
            }
        }
        assert_eq!(resent, vec![(leader, view, hash, 3)]);
    }

    #[test]
    fn test_verified_repeat_timeout_is_relayed_to_next_leader_once() {
        // View 1's next leader is validator 2 in a four-validator set. Validator 0
        // has already timed out and receives validator 1's vote. The first verified
        // copy is relayed, while redundant H2-v4 transport copies must not be fanned
        // out again or they form a positive feedback loop.
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        engine.on_timeout().expect("local timeout");
        while rx.try_recv().is_ok() {}

        let timeout = TimeoutMessage {
            view: 1,
            high_qc: QuorumCertificate::genesis(),
            sender: 1,
            signature: sks[1].sign(&timeout_signing_message(1)),
        };

        for expected_relays in [1, 0] {
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(
                    timeout.clone(),
                )))
                .expect("verified timeout should be accepted or deduplicated");

            let relays = std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|output| {
                    matches!(
                        output,
                        EngineOutput::SendToValidator(
                            2,
                            ConsensusMessage::Timeout(relayed)
                        ) if relayed.sender == 1 && relayed.view == 1
                    )
                })
                .count();
            assert_eq!(
                relays, expected_relays,
                "only the first verified timeout copy may be relayed"
            );
        }
    }

    #[test]
    fn test_verified_repeat_future_timeout_is_relayed_to_next_leader_once() {
        // The future-view twin of the test above: validator 1's timeout for
        // view 2 (local view 1) is verified, counted and relayed to view 3's
        // leader once. A second copy is handled as a duplicate: no relay and
        // no second entry in the future buffer.
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);
        while rx.try_recv().is_ok() {}

        let timeout = TimeoutMessage {
            view: 2,
            high_qc: QuorumCertificate::genesis(),
            sender: 1,
            signature: sks[1].sign(&timeout_signing_message(2)),
        };

        for expected_relays in [1, 0] {
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(
                    timeout.clone(),
                )))
                .expect("verified future timeout should be accepted or deduplicated");

            let relays = std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|output| {
                    matches!(
                        output,
                        EngineOutput::SendToValidator(
                            _,
                            ConsensusMessage::Timeout(relayed)
                        ) if relayed.sender == 1 && relayed.view == 2
                    )
                })
                .count();
            assert_eq!(
                relays, expected_relays,
                "only the first verified future timeout copy may be relayed"
            );
        }
        assert_eq!(engine.current_view(), 1);
        assert!(
            engine.future_msg_buffer.len() <= 1,
            "a duplicate future timeout must not be buffered again"
        );
    }

    #[test]
    fn test_a_counted_future_timeout_the_buffer_refused_is_buffered_by_a_later_copy() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        // Validator 1's per-sender share is full of lower-view votes, so its
        // view-10 timeout is counted but refused by the buffer.
        for n in 0..MAX_FUTURE_MESSAGES_PER_SENDER as u8 {
            let block_hash = B256::repeat_byte(n.wrapping_add(0x40));
            let vote = Vote {
                view: 3,
                block_hash,
                voter: 1,
                signature: sks[1].sign(&signing_message(3, &block_hash)),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                .expect("future vote");
        }
        let timeout = TimeoutMessage {
            view: 10,
            high_qc: QuorumCertificate::genesis(),
            sender: 1,
            signature: sks[1].sign(&timeout_signing_message(10)),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout.clone())))
            .expect("counted, not buffered");
        let buffered = |engine: &ConsensusEngine| {
            engine
                .future_msg_buffer
                .iter()
                .any(|(view, msg)| *view == 10 && matches!(msg, ConsensusMessage::Timeout(t) if t.sender == 1))
        };
        assert!(!buffered(&engine), "the full share refused it");

        // Room again (the view-3 votes were replayed); a later copy of the
        // counted timeout is buffered, and not relayed a second time.
        engine.future_msg_buffer.retain(|(view, _)| *view != 3);
        while rx.try_recv().is_ok() {}
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("later copy");
        assert!(buffered(&engine), "the counted timeout reaches the buffer");
        assert!(!std::iter::from_fn(|| rx.try_recv().ok()).any(|output| matches!(
            output,
            EngineOutput::SendToValidator(_, ConsensusMessage::Timeout(_))
        )));
    }

    #[test]
    fn test_single_timeout_at_window_boundary_is_buffered() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, _, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let boundary_view = 1 + FUTURE_VIEW_WINDOW;
        let msg = timeout_signing_message(boundary_view);
        let timeout = TimeoutMessage {
            view: boundary_view,
            high_qc: QuorumCertificate::genesis(),
            sender: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("timeout at window boundary should be buffered");

        assert_eq!(engine.current_view(), 1);
        assert_eq!(engine.future_msg_buffer.len(), 1);
        assert_eq!(engine.future_msg_buffer[0].0, boundary_view);
        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(
            !outputs
                .iter()
                .any(|o| matches!(o, EngineOutput::SyncRequired { .. })),
            "genesis high_qc should not trigger sync"
        );
    }

    #[test]
    fn test_observer_buffers_single_future_timeout_without_rebroadcast() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let sks: Vec<_> = (0..4).map(|i| test_key(0x90 + i as u8)).collect();
        let infos: Vec<ValidatorInfo> = sks[..3]
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo {
                address: Address::with_last_byte(i as u8),
                bls_public_key: sk.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let vs = ValidatorSet::new(&infos, 0);
        let (output_tx, mut rx) = mpsc::channel(64);
        let mut engine =
            ConsensusEngine::new(3, sks[3].clone(), vs.clone(), 60_000, 120_000, output_tx);

        let timeout_view = 31u64;
        let high_qc = build_test_prepare_qc(29, B256::repeat_byte(0xAC), &sks, &vs, &[0, 1, 2]);
        let timeout = TimeoutMessage {
            view: timeout_view,
            high_qc,
            sender: 1,
            signature: sks[1].sign(&timeout_signing_message(timeout_view)),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("observer should buffer a future timeout");

        assert_eq!(engine.current_view(), 30);
        assert_eq!(engine.future_msg_buffer.len(), 1);
        assert_eq!(engine.future_msg_buffer[0].0, timeout_view);

        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::SyncRequired {
                local_view: 1,
                target_view: 30,
            }
        )));
        assert!(
            !outputs.iter().any(|o| matches!(
                o,
                EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_))
            )),
            "observer must not rebroadcast timeout with a stale/provisional index"
        );
    }

    #[test]
    fn future_timeout_high_qc_recovers_lagging_cross_epoch_leader() {
        use crate::protocol::quorum::timeout_signing_message;

        let (fresh, sks, vs, _) = make_engine(4, 3);
        let (output_tx, mut output_rx) = mpsc::channel(64);
        let mut epoch_manager = EpochManager::from_epoch(vs.clone(), 30, 1);
        // Cross-epoch recovery is safe only when the target view's authority is
        // known exactly. A static schedule may explicitly stage the unchanged
        // committee; absence of a staged set must fail closed because the lagging
        // node cannot know whether remote governance rotated membership.
        epoch_manager
            .stage_next_epoch(&vs.validator_infos(), vs.fault_tolerance())
            .unwrap();
        let mut engine = ConsensusEngine::with_recovered_state(
            3,
            sks[3].clone(),
            epoch_manager,
            60_000,
            120_000,
            output_tx,
            59,
            fresh.locked_qc().clone(),
            fresh.last_committed_qc().clone(),
            0,
            0,
        );
        let timeout_view = 82;
        let high_qc = build_test_prepare_qc(81, B256::repeat_byte(0x82), &sks, &vs, &[0, 1, 2]);
        let timeout = TimeoutMessage {
            view: timeout_view,
            high_qc,
            sender: 0,
            signature: sks[0].sign(&timeout_signing_message(timeout_view)),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("the quorum-authenticated high QC should recover the lagging leader");

        assert_eq!(engine.current_view(), timeout_view);
        assert_eq!(engine.epoch_manager.current_epoch(), 2);
        assert_eq!(
            engine
                .timeout_collector
                .as_ref()
                .expect("the current-view timeout should be collected")
                .timeout_count(),
            1
        );
        let outputs: Vec<_> = std::iter::from_fn(|| output_rx.try_recv().ok()).collect();
        assert!(outputs.iter().any(|output| matches!(
            output,
            EngineOutput::SyncRequired {
                local_view: 59,
                target_view: 82,
            }
        )));
    }

    #[test]
    fn test_process_timeout_beyond_window_dropped() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let beyond_view = 1 + FUTURE_VIEW_WINDOW + 1;
        let msg = timeout_signing_message(beyond_view);
        let timeout = TimeoutMessage {
            view: beyond_view,
            high_qc: QuorumCertificate::genesis(),
            sender: 2,
            signature: sks[2].sign(&msg),
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
            .expect("timeout beyond window should be silently dropped");

        assert_eq!(engine.current_view(), 1);
    }

    /// Audit 2026-10 round 2 (R2-C1): validators restarted at scattered
    /// views. Seven validators (f = 2): this one at view 1, two at view 3, one
    /// at view 4. No future view has f+1 timeouts of its own, but f+1 senders
    /// report a view at or above 3, so one of them is honest and gov5's weak
    /// synchronizer joins view 3 -- the (f+1)-th highest report. Waiting for
    /// f+1 reports of one exact view left such a fleet stalled for good.
    #[test]
    fn scattered_future_timeouts_join_the_f_plus_first_highest_view() {
        use crate::protocol::quorum::timeout_signing_message;

        let (mut engine, sks, _, _rx) = make_engine(7, 0);
        assert_eq!(engine.current_view(), 1);
        let timeout = |sender: u32, view: u64| TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender,
            signature: sks[sender as usize].sign(&timeout_signing_message(view)),
        };
        for (sender, view) in [(1, 3), (2, 4)] {
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout(sender, view))))
                .expect("a future timeout");
            assert_eq!(engine.current_view(), 1, "f reports move nothing");
        }
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout(3, 3))))
            .expect("a future timeout");
        assert_eq!(engine.current_view(), 3, "f+1 reports at or above view 3");
    }

    #[test]
    fn future_timeout_quorum_advances_only_with_a_valid_tc() {
        use crate::protocol::quorum::timeout_signing_message;

        // For four validators, view 6's leader is validator 2. Start it far
        // behind at view 1 and deliver three distinct timeouts for view 5.
        let (mut engine, sks, _, mut rx) = make_engine(4, 2);
        let timeout_view = 5;
        let msg = timeout_signing_message(timeout_view);

        for sender in [0u32, 1] {
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(
                    TimeoutMessage {
                        view: timeout_view,
                        high_qc: QuorumCertificate::genesis(),
                        sender,
                        signature: sks[sender as usize].sign(&msg),
                    },
                )))
                .expect("valid future timeout should be collected");
            if sender == 0 {
                assert_eq!(engine.current_view(), 1, "one future report cannot synchronize");
            } else {
                // Two verified future reports plus our own timeout supply
                // all three signatures of this four-validator TC.
                assert_eq!(engine.current_view(), 6);
            }
        }

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(
                TimeoutMessage {
                    view: timeout_view,
                    high_qc: QuorumCertificate::genesis(),
                    sender: 2,
                    signature: sks[2].sign(&msg),
                },
            )))
            .expect("a verified future timeout quorum should form a TC");

        assert_eq!(engine.current_view(), 6);
        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let new_view = outputs.iter().find_map(|output| match output {
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(new_view)) => Some(new_view),
            _ => None,
        });
        let new_view = new_view.expect("the next-view leader must broadcast the TC proof");
        assert_eq!(new_view.view, 6);
        assert_eq!(new_view.timeout_cert.view, timeout_view);
        crate::protocol::quorum::verify_tc(&new_view.timeout_cert, engine.validator_set())
            .expect("future recovery must produce a cryptographically valid TC");
    }

    #[test]
    fn test_view_jump_and_new_view_tc_refuse_an_unknown_epoch_set() {
        use crate::protocol::quorum::TimeoutCollector;
        use n42_h2_primitives::consensus::{NewView, PrepareQC};

        // Epoch 1 begins at view 3 and no next set is staged. The current
        // set would verify these certificates by coincidence; the strict
        // resolver refuses them.
        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        engine.epoch_manager = EpochManager::with_epoch_length(vs.clone(), 2);

        let block_hash = B256::repeat_byte(0x3C);
        let qc = build_test_prepare_qc(3, block_hash, &sks, &vs, &[0, 1, 2]);
        let _ = engine.process_event(ConsensusEvent::Message(ConsensusMessage::PrepareQC(
            PrepareQC { view: 3, block_hash, qc },
        )));
        assert_eq!(engine.current_view(), 1, "no view jump on a QC of an unknown epoch");

        let profile = engine.signing_profile;
        let mut collector = TimeoutCollector::new(3, vs.len());
        for sender in [0u32, 1, 2] {
            collector
                .add_timeout(
                    sender,
                    profile.sign(&sks[sender as usize], &profile.timeout_message(3)),
                    QuorumCertificate::genesis(),
                )
                .expect("distinct senders");
        }
        let timeout_cert = collector.build_tc_with_profile(&vs, profile).expect("a valid TC");
        let leader = engine.leader_index_for_view(4);
        let new_view = NewView {
            view: 4,
            timeout_cert,
            leader,
            signature: profile.sign(&sks[leader as usize], &profile.new_view_message(4)),
        };
        let result =
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::NewView(new_view)));
        assert!(
            matches!(result, Err(ConsensusError::InvalidTC { view: 3, .. })),
            "{result:?}"
        );
        assert_eq!(engine.current_view(), 1, "no advance on a TC of an unknown epoch");
    }

    #[test]
    fn future_timeout_quorum_rejects_unknown_epoch_set_fallback() {
        use crate::protocol::quorum::timeout_signing_message;

        // Epoch 1 begins at view 3, but no next set has been staged. The legacy
        // resolver would fall back to epoch 0's set; the recovery path must not.
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        engine.epoch_manager = EpochManager::with_epoch_length(vs, 2);
        let timeout_view = 3;
        let msg = timeout_signing_message(timeout_view);

        for sender in [0u32, 1, 2] {
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(
                    TimeoutMessage {
                        view: timeout_view,
                        high_qc: QuorumCertificate::genesis(),
                        sender,
                        signature: sks[sender as usize].sign(&msg),
                    },
                )))
                .expect("unknown-epoch timeout should be buffered without aggregation");
        }

        assert_eq!(engine.current_view(), 1);
        assert!(engine.future_timeout_collectors.is_empty());
        assert_eq!(engine.future_msg_buffer.len(), 3);
        assert!(
            !std::iter::from_fn(|| rx.try_recv().ok()).any(|output| matches!(
                output,
                EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))
            ))
        );
    }

    #[test]
    fn test_tc_formation_from_external_timeouts() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        // View 1 leader = 1, next leader (view 2) = 2. Run on node 2.
        let (mut engine, sks, _, mut rx) = make_engine(4, 2);
        assert_eq!(engine.current_view(), 1);

        engine.on_timeout().expect("own timeout");
        while rx.try_recv().is_ok() {}

        let msg = timeout_signing_message(1);
        let timeout0 = TimeoutMessage {
            view: 1,
            high_qc: QuorumCertificate::genesis(),
            sender: 0,
            signature: sks[0].sign(&msg),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout0)))
            .expect("timeout from 0");

        let timeout1 = TimeoutMessage {
            view: 1,
            high_qc: QuorumCertificate::genesis(),
            sender: 1,
            signature: sks[1].sign(&msg),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout1)))
            .expect("timeout from 1 should form TC");

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))
        )));
        assert_eq!(engine.current_view(), 2);
    }

    #[test]
    fn test_duplicate_timeout_from_one_signer_cannot_form_tc() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        // Node 2 is the next leader and would form a TC if the duplicate were
        // incorrectly counted as the third distinct timeout.
        let (mut engine, sks, _, mut rx) = make_engine(4, 2);
        engine.on_timeout().expect("own timeout");
        while rx.try_recv().is_ok() {}

        let msg = timeout_signing_message(1);
        for _ in 0..2 {
            let duplicate = TimeoutMessage {
                view: 1,
                high_qc: QuorumCertificate::genesis(),
                sender: 0,
                signature: sks[0].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(
                    duplicate,
                )))
                .expect("duplicate delivery should be ignored");
        }

        let outputs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(!outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))
        )));
        assert_eq!(engine.current_view(), 1);
        assert_eq!(
            engine
                .timeout_collector
                .as_ref()
                .expect("collector should exist")
                .timeout_count(),
            2,
            "only the local signer and one external signer may be counted"
        );
    }

    #[test]
    fn future_reports_synchronize_without_replacing_quorum_or_finality() {
        let (mut engine, sks, _, mut rx) = make_engine(7, 0);
        let view = 5;
        for sender in 1..=3 {
            let message = engine.signing_profile.timeout_message(view);
            engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(TimeoutMessage {
                view,
                high_qc: QuorumCertificate::genesis(),
                sender,
                signature: engine.signing_profile.sign(&sks[sender as usize], &message),
            }))).unwrap();
            assert_eq!(engine.current_view(), if sender < 3 { 1 } else { view });
            assert_eq!(engine.round_state.locked_qc().view, 0);
            assert_eq!(engine.last_committed_qc().view, 0);
        }
        assert!(!std::iter::from_fn(|| rx.try_recv().ok()).any(|o| matches!(o,
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_)))));
        let message = engine.signing_profile.timeout_message(view);
        engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender: 4,
            signature: engine.signing_profile.sign(&sks[4], &message),
        }))).unwrap();
        assert_eq!(engine.current_view(), 6, "only the full five-signature TC advances to the successor");
        assert_eq!(engine.last_committed_qc().view, 0);
    }

    #[test]
    fn verified_five_of_seven_timeouts_skip_two_offline_leaders() {
        for mode in 0..3 {
            let (mut engine, sks, _, mut rx) = make_engine(7, 0);
            if mode == 1 {
                engine.enable_gov5_legacy_signing();
            } else if mode == 2 {
                engine.enable_h2_v4_signing(n42_h2_primitives::consensus::H2V4ChainIdentity {
                    chain_id: 94,
                    genesis_hash: B256::repeat_byte(0x11),
                });
            }
            engine.advance_to_view(4).unwrap();
            while rx.try_recv().is_ok() {}
            // Only validators 0..4 are online. Views 5 and 6 select dead leaders.
            for view in 4..=6 {
                engine.on_timeout().unwrap();
                for sender in 1..=4 {
                    if sender == 4 {
                        assert_eq!(engine.current_view(), view, "four signatures cannot advance");
                    }
                    let message = engine.signing_profile.timeout_message(view);
                    let timeout = TimeoutMessage {
                        view,
                        high_qc: QuorumCertificate::genesis(),
                        sender,
                        signature: engine.signing_profile.sign(&sks[sender as usize], &message),
                    };
                    engine.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout))).unwrap();
                }
                assert_eq!(engine.current_view(), view + 1);
                while let Ok(output) = rx.try_recv() {
                    if let EngineOutput::BroadcastMessage(ConsensusMessage::NewView(nv)) = output {
                        assert_eq!(nv.view, 7, "non-leaders cannot announce NewView");
                        assert_eq!(nv.leader, 0);
                    }
                }
            }
        }
    }

    #[test]
    fn test_tc_non_leader_no_newview() {
        use crate::protocol::quorum::timeout_signing_message;
        use n42_h2_primitives::consensus::TimeoutMessage;

        // Next leader (view 2) = 2. Run on node 0 — NOT the next leader.
        let (mut engine, sks, _, mut rx) = make_engine(4, 0);

        engine.on_timeout().expect("own timeout");
        while rx.try_recv().is_ok() {}

        let msg = timeout_signing_message(1);
        for &i in &[1u32, 2] {
            let timeout = TimeoutMessage {
                view: 1,
                high_qc: QuorumCertificate::genesis(),
                sender: i,
                signature: sks[i as usize].sign(&msg),
            };
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout)))
                .expect("timeout should succeed");
        }

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }
        assert!(!outputs.iter().any(|o| matches!(
            o,
            EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))
        )));
        assert_eq!(engine.current_view(), 2);
    }

    #[test]
    fn test_advance_to_view_replays_buffered() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let view5_hash = B256::repeat_byte(0x55);
        let msg = signing_message(5, &view5_hash);
        let vote = Vote {
            view: 5,
            block_hash: view5_hash,
            voter: 2,
            signature: sks[2].sign(&msg),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect("future Vote should be buffered");

        assert_eq!(engine.current_view(), 1);
        assert_eq!(engine.future_msg_buffer.len(), 1);
        assert_eq!(engine.future_msg_buffer[0].0, 5);

        for v in 1u64..=4 {
            let bh = B256::repeat_byte(v as u8);
            let cqc = build_test_commit_qc(v, bh, &sks, &vs, &[0, 1, 2]);
            let _ =
                engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                    view: v,
                    block_hash: bh,
                    commit_qc: cqc,
                    validator_changes_hash: alloy_primitives::B256::ZERO,
                })));
            while rx.try_recv().is_ok() {}
        }

        assert_eq!(engine.current_view(), 5);
        assert!(engine.future_msg_buffer.is_empty());
    }

    #[test]
    fn test_advance_to_view_monotonic() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);

        for v in 1u64..=9 {
            let bh = B256::repeat_byte(v as u8);
            let cqc = build_test_commit_qc(v, bh, &sks, &vs, &[0, 1, 2]);
            let _ =
                engine.process_event(ConsensusEvent::Message(ConsensusMessage::Decide(Decide {
                    view: v,
                    block_hash: bh,
                    commit_qc: cqc,
                    validator_changes_hash: alloy_primitives::B256::ZERO,
                })));
        }
        while rx.try_recv().is_ok() {}
        assert_eq!(engine.current_view(), 10);

        let _ = engine.advance_to_view(5);
        assert_eq!(engine.current_view(), 10);

        let _ = engine.advance_to_view(10);
        assert_eq!(engine.current_view(), 10);

        let _ = engine.advance_to_view(15);
        assert_eq!(engine.current_view(), 15);
    }

    #[test]
    fn test_future_buffer_keeps_next_view_proposal_when_full_of_far_views() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        // Every validator fills its per-sender quota with distinct votes for
        // the far edge of the window (view + 50).
        let far_view = 1 + FUTURE_VIEW_WINDOW;
        for voter in 0u32..4 {
            for n in 0u8..(MAX_FUTURE_MESSAGES_PER_SENDER as u8 + 2) {
                let block_hash = B256::repeat_byte(n.wrapping_add(1));
                let vote = Vote {
                    view: far_view,
                    block_hash,
                    voter,
                    signature: sks[voter as usize].sign(&signing_message(far_view, &block_hash)),
                };
                engine
                    .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
                    .expect("far future vote should be buffered or dropped");
            }
        }
        assert_eq!(
            engine.future_msg_buffer.len(),
            4 * MAX_FUTURE_MESSAGES_PER_SENDER,
            "each sender is capped"
        );

        // A proposal for the next view still finds room: the sender's
        // highest-view entry is evicted for it.
        let block_hash = B256::repeat_byte(0xC2);
        let message = engine.signing_profile.proposal_message(2, block_hash, &None);
        let proposal = Proposal {
            view: 2,
            block_hash,
            justify_qc: QuorumCertificate::genesis(),
            proposer: 2,
            signature: engine.signing_profile.sign(&sks[2], &message),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal)))
            .expect("next-view proposal should be buffered");
        assert!(
            engine.future_msg_buffer.iter().any(|(view, msg)| {
                *view == 2 && matches!(msg, ConsensusMessage::Proposal(p) if p.block_hash == block_hash)
            }),
            "the next view's proposal must be buffered"
        );
        assert_eq!(engine.future_msg_buffer.len(), 4 * MAX_FUTURE_MESSAGES_PER_SENDER);
    }

    #[test]
    fn test_future_buffer_dedup_tells_apart_copies_that_differ_in_their_signatures() {
        use n42_h2_primitives::consensus::PrepareQC;

        let (mut engine, sks, vs, _rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0x61);
        // Same kind, view and block hash; aggregate signatures over other
        // blocks. The QC names view 0, so no view jump checks it and the
        // message is buffered unchecked (one whose QC a jump found forged
        // is not buffered at all, audit 2026-10 R2-C2).
        let forged = |over: u8| {
            let other = build_test_prepare_qc(5, B256::repeat_byte(over), &sks, &vs, &[0, 1, 2]);
            ConsensusMessage::PrepareQC(PrepareQC {
                view: 5,
                block_hash,
                qc: QuorumCertificate { view: 0, block_hash, ..other },
            })
        };
        for message in [forged(0xA1), forged(0xA2), forged(0xA1)] {
            engine.process_event(ConsensusEvent::Message(message)).expect("buffered or deduplicated");
        }
        assert_eq!(engine.current_view(), 1);
        assert_eq!(
            engine.future_msg_buffer.len(),
            2,
            "a copy with other signature bytes is not the same message; an identical one is"
        );
    }

    #[test]
    fn test_future_buffer_drops_duplicates_and_bad_signatures() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        let block_hash = B256::repeat_byte(0x5A);
        let vote = Vote {
            view: 3,
            block_hash,
            voter: 1,
            signature: sks[1].sign(&signing_message(3, &block_hash)),
        };
        for _ in 0..3 {
            engine
                .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote.clone())))
                .expect("future vote");
        }
        assert_eq!(engine.future_msg_buffer.len(), 1, "copies are deduplicated");

        let forged = Vote {
            view: 3,
            block_hash: B256::repeat_byte(0x5B),
            voter: 1,
            signature: sks[2].sign(&signing_message(3, &B256::repeat_byte(0x5B))),
        };
        let err = engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(forged)))
            .expect_err("forged future vote is dropped and reported");
        assert!(matches!(err, crate::error::ConsensusError::Unauthenticated { .. }), "{err:?}");
        assert_eq!(engine.future_msg_buffer.len(), 1, "a bad signature takes no slot");
    }

    #[test]
    fn test_forged_future_commit_votes_do_not_use_up_the_named_senders_share() {
        use crate::protocol::quorum::signing_message;

        let (mut engine, sks, _, _rx) = make_engine(4, 0);
        let victim = 1u32;
        // Forged CommitVotes naming the victim: distinct blocks, signed by
        // another key. They are buffered unchecked (as 25d51b385 intends).
        let forged = |n: u8| {
            let block_hash = B256::repeat_byte(0x80 | n);
            ConsensusMessage::CommitVote(CommitVote {
                view: 3,
                block_hash,
                voter: victim,
                signature: sks[3].sign(&signing_message(3, &block_hash)),
            })
        };
        for n in 0..(MAX_FUTURE_MESSAGES_PER_SENDER as u8 + 4) {
            engine
                .process_event(ConsensusEvent::Message(forged(n)))
                .expect("a future commit vote is buffered or dropped");
        }
        let unchecked = |engine: &ConsensusEngine| {
            engine
                .future_msg_buffer
                .iter()
                .filter(|(view, msg)| *view == 3 && matches!(msg, ConsensusMessage::CommitVote(_)))
                .count()
        };
        assert_eq!(
            unchecked(&engine),
            MIN_FUTURE_UNCHECKED_PER_VIEW,
            "the unchecked class of a view is capped"
        );
        // The class is FIFO: the newest forgery is kept, the oldest is gone.
        let newest = forged(MAX_FUTURE_MESSAGES_PER_SENDER as u8 + 3);
        let oldest = forged(0);
        let held = |engine: &ConsensusEngine, wanted: &ConsensusMessage| {
            let ConsensusMessage::CommitVote(wanted) = wanted else {
                return false;
            };
            engine.future_msg_buffer.iter().any(|(_, msg)| {
                matches!(msg, ConsensusMessage::CommitVote(cv) if cv.block_hash == wanted.block_hash)
            })
        };
        assert!(held(&engine, &newest));
        assert!(!held(&engine, &oldest));

        // The victim's real Vote for the same view still finds room.
        let block_hash = B256::repeat_byte(0x33);
        let vote = Vote {
            view: 3,
            block_hash,
            voter: victim,
            signature: sks[victim as usize].sign(&signing_message(3, &block_hash)),
        };
        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Vote(vote)))
            .expect("the real vote is buffered");
        assert!(
            engine.future_msg_buffer.iter().any(|(view, msg)| {
                *view == 3
                    && matches!(msg, ConsensusMessage::Vote(v) if v.voter == victim && v.block_hash == block_hash)
            }),
            "forged commit votes must not crowd out the named sender's real vote"
        );
    }

    #[test]
    fn test_qc_jump_emits_sync_required() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let far_view = 80u64;
        let block_hash = B256::repeat_byte(0xAB);
        let justify_qc = build_test_prepare_qc(79, B256::repeat_byte(0x79), &sks, &vs, &[0, 1, 2]);

        let msg = crate::protocol::quorum::proposal_signing_message(far_view, &block_hash, &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: far_view,
            block_hash,
            justify_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("far-future proposal should trigger QC jump");

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }

        let sync = outputs.iter().find_map(|o| match o {
            EngineOutput::SyncRequired {
                local_view,
                target_view,
            } => Some((*local_view, *target_view)),
            _ => None,
        });
        assert!(sync.is_some());
        let (local, target) = sync.unwrap();
        assert_eq!(local, 1);
        assert_eq!(target, 80);
    }

    #[test]
    fn test_stale_view_changed_prevented() {
        let (mut engine, sks, vs, mut rx) = make_engine(4, 0);
        assert_eq!(engine.current_view(), 1);

        let justify_qc = build_test_prepare_qc(79, B256::repeat_byte(0x79), &sks, &vs, &[0, 1, 2]);
        let msg =
            crate::protocol::quorum::proposal_signing_message(80, &B256::repeat_byte(0xAB), &None);
        let proposal = n42_h2_primitives::consensus::Proposal {
            view: 80,
            block_hash: B256::repeat_byte(0xAB),
            justify_qc,
            proposer: 0,
            signature: sks[0].sign(&msg),
            prepare_qc: None,
            tx_root_hash: None,
            validator_changes: None,
        };

        engine
            .process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(
                proposal,
            )))
            .expect("should trigger QC jump to view 80");

        let actual_view = engine.current_view();
        assert!(actual_view >= 80);

        let mut outputs = vec![];
        while let Ok(o) = rx.try_recv() {
            outputs.push(o);
        }

        let view_changed_values: Vec<ViewNumber> = outputs
            .iter()
            .filter_map(|o| match o {
                EngineOutput::ViewChanged { new_view } => Some(*new_view),
                _ => None,
            })
            .collect();

        assert!(!view_changed_values.is_empty());

        let last_vc = *view_changed_values.last().unwrap();
        assert_eq!(
            last_vc, actual_view,
            "ViewChanged should report actual current_view ({}), got {}",
            actual_view, last_vc
        );
    }
}

#[cfg(test)]
#[path = "state_machine_gap_tests.rs"]
mod gap_tests;

#[cfg(test)]
#[path = "state_machine_vote_retry_tests.rs"]
mod vote_retry_tests;

#[cfg(test)]
#[path = "state_machine_rotate_tests.rs"]
mod rotate_tests;

#[cfg(test)]
#[path = "state_machine_scale_tests.rs"]
mod scale_tests;

#[cfg(test)]
#[path = "state_machine_profile1_tests.rs"]
mod profile1_tests;

#[cfg(test)]
#[path = "state_machine_own_verdict_tests.rs"]
mod own_verdict_tests;

#[cfg(test)]
#[path = "state_machine_am38_tests.rs"]
mod am38_tests;

#[cfg(test)]
#[path = "state_machine_am43_tests.rs"]
mod am43_tests;

#[cfg(test)]
#[path = "state_machine_own_key_tests.rs"]
mod own_key_tests;

#[cfg(test)]
#[path = "state_machine_am48_tests.rs"]
mod am48_tests;

#[cfg(test)]
#[path = "state_machine_am42_tests.rs"]
mod am42_tests;

#[cfg(test)]
#[path = "state_machine_v14_1_tests.rs"]
mod v14_1_tests;

#[cfg(test)]
#[path = "state_machine_v14_wire_tests.rs"]
mod v14_wire_tests;

#[cfg(test)]
#[path = "state_machine_p1_base_timeout_tests.rs"]
mod p1_base_timeout_tests;
#[cfg(test)]
#[path = "state_machine_p1_effective_timer_tests.rs"]
mod p1_effective_timer_tests;
#[cfg(test)]
#[path = "state_machine_rebroadcast_tests.rs"]
mod rebroadcast_tests;

#[cfg(test)]
#[path = "state_machine_void_views_tests.rs"]
mod void_views_tests;

#[cfg(test)]
#[path = "state_machine_message_check_tests.rs"]
mod message_check_tests;
#[cfg(test)]
#[path = "state_machine_am46_tests.rs"]
mod am46_tests;

#[cfg(test)]
#[path = "state_machine_withheld_entry_tests.rs"]
mod withheld_entry_tests;

#[cfg(test)]
#[path = "state_machine_withheld_vector_tests.rs"]
mod withheld_vector_tests;

#[cfg(test)]
#[path = "state_machine_view_cert_tests.rs"]
mod view_cert_tests;

/// Test-only mutation of the AM38 item 6 header-view gate (range check,
/// proposer binding and the fail-closed "header view unknown" refusal), per
/// test thread: lets a
/// test show that another check refuses a proposal on its own. Compiled out
/// of every non-test build.
#[cfg(test)]
pub(super) mod am38_item6_test_switch {
    use std::cell::Cell;

    thread_local! {
        static OFF: Cell<bool> = const { Cell::new(false) };
    }

    /// Whether the gate is switched off on this thread.
    pub(in crate::protocol) fn is_off() -> bool {
        OFF.with(Cell::get)
    }

    /// Switches the gate off on this thread until the guard drops.
    pub(in crate::protocol) fn switch_off() -> Guard {
        OFF.with(|off| off.set(true));
        Guard
    }

    /// Restores the gate when dropped.
    #[derive(Debug)]
    pub(in crate::protocol) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            OFF.with(|off| off.set(false));
        }
    }
}

#[cfg(test)]
#[path = "state_machine_justify_view_bound_tests.rs"]
mod justify_view_bound_tests;

#[cfg(test)]
#[path = "state_machine_committed_head_tests.rs"]
mod committed_head_tests;

#[cfg(test)]
#[path = "state_machine_timeout_copy_tests.rs"]
mod timeout_copy_tests;

#[cfg(test)]
#[path = "state_machine_timeout_record_tests.rs"]
mod timeout_record_tests;

#[cfg(test)]
#[path = "state_machine_found_conflict_tests.rs"]
mod found_conflict_tests;
