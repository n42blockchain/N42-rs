use alloy_primitives::{Bytes, B256};
use n42_h2_primitives::consensus::{CommitVote, ConsensusMessage, PrepareQC, Vote, ViewNumber};

use super::equivocation::{check_equivocation, EquivocationEvidence, EquivocationKind, LateCheck, SignedValue};
use super::member_equivocation::{side_verification_budget, Arrival, CopyCheck};
use super::state_machine::{ConsensusEngine, EngineOutput};
use crate::error::{ConsensusError, ConsensusResult};

/// How long a leader whose voters sync every body waits, from the quorum on,
/// for the commit votes of the others: a sync slower than the fifth is still
/// a full vote. Below every view timeout, so a missing voter costs a pause.
const COMMIT_QUORUM_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

impl ConsensusEngine {
    /// Emits the evidence of two conflicting signed messages by `validator`
    /// in `view` (E15). Both were authenticated before they were tracked.
    pub(super) fn emit_equivocation(
        &mut self,
        kind: EquivocationKind,
        view: ViewNumber,
        validator: u32,
        (first, second): (SignedValue, SignedValue),
        (hash1, hash2): (B256, B256),
    ) -> ConsensusResult<()> {
        let public_key = self
            .validator_set_for_view(view)
            .get_public_key(validator)
            .map(|key| Bytes::copy_from_slice(&key.to_bytes()))
            .unwrap_or_default();
        tracing::warn!(target: "n42::cl::voting", view, validator, kind = kind.label(),
            %hash1, %hash2, "equivocation detected");
        self.emit(EngineOutput::EquivocationDetected {
            view,
            validator,
            hash1,
            hash2,
            evidence: Box::new(EquivocationEvidence { kind, view, validator, public_key, first, second }),
        })
    }

    /// RULING-flood-phase2 section 7: a vote or commit vote for a view this
    /// node does not lead, current or up to [`super::state_machine::VOTERS_SEEN_WINDOW`]
    /// views back, checked for a second signing root of its voter
    /// ([`super::member_equivocation`]). Never counted toward anything; a
    /// proven pair is emitted exactly as the leader emits one. A copy of a
    /// view this node leads is left to the leader path.
    ///
    /// Best effort (amendment 1): side verifications are bounded by one
    /// budget per view, 4n + 8. A forger who saturates it stops non-leaders
    /// from recording evidence in that view; the leader path is unchanged,
    /// so this is never worse than leader-only recording.
    /// [`Self::member_vote_evidence`] on a drop path that returned `Ok(())`
    /// before it existed: a failure to emit (the output channel closed) is
    /// logged and the copy dropped, as main does, never propagated.
    pub(super) fn note_member_vote_evidence(
        &mut self,
        kind: EquivocationKind,
        view: ViewNumber,
        voter: u32,
        block_hash: B256,
        signature: &n42_h2_primitives::BlsSignature,
        verified: bool,
    ) {
        if let Err(err) = self.member_vote_evidence(kind, view, voter, block_hash, signature, verified) {
            tracing::debug!(target: "n42::cl::voting", %err, view, voter, kind = kind.label(),
                "member equivocation evidence not emitted");
        }
    }

    pub(super) fn member_vote_evidence(
        &mut self,
        kind: EquivocationKind,
        view: ViewNumber,
        voter: u32,
        block_hash: B256,
        signature: &n42_h2_primitives::BlsSignature,
        verified: bool,
    ) -> ConsensusResult<()> {
        let current = self.round_state.current_view();
        let window = super::state_machine::VOTERS_SEEN_WINDOW as u64;
        self.member_equivocation.prune(current, window);
        if view > current || current - view > window || self.is_leader_for_view(view) {
            return Ok(());
        }
        let Ok(pk) = self.validator_set_for_view(view).get_public_key(voter).cloned() else { return Ok(()) };
        let profile = self.signing_profile;
        let progress_allowed = self.vote_rules.progress_votes_allowed();
        let changes_hash = match kind {
            EquivocationKind::CommitVote => self.cached_changes_hash(&block_hash),
            EquivocationKind::Vote => B256::ZERO,
            EquivocationKind::Proposal => return Ok(()),
        };
        let make = || {
            let message = match kind {
                EquivocationKind::CommitVote => profile.commit_message(view, block_hash, changes_hash),
                _ => profile.vote_message(view, block_hash),
            };
            SignedValue::new(block_hash, message, signature)
        };
        let check = |signed: &SignedValue| {
            if signed.verify(profile, &pk) {
                return CopyCheck::Valid;
            }
            // A progress vote is not a forgery, nor a Round-1 vote.
            let progress = kind == EquivocationKind::Vote
                && progress_allowed
                && <[u8; 96]>::try_from(signed.signature.as_ref())
                    .ok()
                    .and_then(|bytes| n42_h2_primitives::BlsSignature::from_bytes(&bytes).ok())
                    .is_some_and(|sig| {
                        profile.verify_single(&pk, &profile.progress_vote_message(view, signed.block_hash), &sig)
                    });
            if progress { CopyCheck::Neutral } else { CopyCheck::Forged }
        };
        let signature_bytes = signature.to_bytes();
        let arrival = Arrival {
            kind,
            view,
            voter,
            root: block_hash,
            signature: &signature_bytes,
            verified,
            budget: side_verification_budget(self.validator_set_for_view(view).len() as usize),
        };
        let Some(pair) = self.member_equivocation.observe(arrival, make, check) else { return Ok(()) };
        tracing::debug!(target: "n42::cl::voting", view, voter, kind = kind.label(), current,
            "equivocation proven by a member that does not lead the view");
        let hashes = (pair.0.block_hash, pair.1.block_hash);
        self.emit_equivocation(kind, view, voter, pair, hashes)
    }

    /// A vote for a view this node led recently and has left: no longer part
    /// of the protocol, but a leader wants to know that the voter is keeping
    /// up (see `voters_seen`). A real vote that was merely slow or a progress
    /// vote (`progress_vote_message`) both say the voter has imported the
    /// block; verified before it is noted, so a peer cannot vouch for
    /// another's progress. Anything else is ignored. A real vote (not a
    /// progress vote) is also checked against the voter's other vote of that
    /// view (E15), with the signature already verified here.
    pub(super) fn note_late_vote(&mut self, vote: &Vote) -> ConsensusResult<()> {
        let view = self.round_state.current_view();
        if !(vote.view < view
            && view - vote.view <= super::state_machine::VOTERS_SEEN_WINDOW as u64
            && self.is_leader_for_view(vote.view))
        {
            self.note_member_vote_evidence(EquivocationKind::Vote, vote.view, vote.voter, vote.block_hash, &vote.signature, false);
            tracing::debug!(target: "n42::cl::voting", view = vote.view, current = view,
                voter = vote.voter, kind = "vote", block_hash = %vote.block_hash,
                led = self.is_leader_for_view(vote.view),
                "vote dropped: stale, outside the late window or for a view this node did not lead");
            return Ok(());
        }
        let view_set = self.validator_set_for_view(vote.view);
        let Ok(pk) = view_set.get_public_key(vote.voter) else {
            tracing::debug!(target: "n42::cl::voting", view = vote.view, current = view,
                voter = vote.voter, kind = "vote", block_hash = %vote.block_hash,
                "vote dropped: stale, voter not in the view's validator set");
            return Ok(());
        };
        let late = self.signing_profile.vote_message(vote.view, vote.block_hash);
        let progress = self.signing_profile.progress_vote_message(vote.view, vote.block_hash);
        let started = std::time::Instant::now();
        // Profile 1 has no progress votes: one is not read (E9).
        let progress_ok = self.vote_rules.progress_votes_allowed()
            && self.signing_profile.verify_single(pk, &progress, &vote.signature);
        let ok = progress_ok || self.signing_profile.verify_single(pk, &late, &vote.signature);
        self.view_timing
            .note_verify(started, if progress_ok { 1 } else { 2 }, false, false);
        if !ok {
            self.unauthenticated = Some((vote.view, "late vote signature"));
            return Ok(());
        }
        self.note_voter(vote.view, vote.voter);
        // A vote for a view this node led, arriving after the view moved on
        // (typically the 4th vote after the QC): recorded as seen, never
        // tallied. Logged so a slow voter is not mistaken for a silent one.
        tracing::debug!(target: "n42::cl::voting", view = vote.view, current = view,
            voter = vote.voter, progress = progress_ok, "late vote (after the view moved on); seen, not tallied");
        if progress_ok || vote.view + super::equivocation::LATE_WINDOW < view {
            return Ok(());
        }
        let make = || SignedValue::new(vote.block_hash, late.clone(), &vote.signature);
        if let LateCheck::Conflict { first, verified } =
            self.late_votes.check(vote.view, vote.voter, vote.block_hash, true, make)
        {
            let second = SignedValue::new(vote.block_hash, late, &vote.signature);
            self.settle_late_conflict(EquivocationKind::Vote, vote.view, vote.voter, (first, verified), (second, true))?;
        }
        Ok(())
    }

    /// A late Round-1 vote held for the batch verifier (unverified): checked
    /// for a conflict first, by lookups; true when it was settled here as
    /// the second of a proven pair and need not be parked (a vote that did
    /// not prove one is parked as before: it may be a progress vote).
    pub(super) fn late_vote_conflict(&mut self, vote: &Vote) -> ConsensusResult<bool> {
        let view = self.round_state.current_view();
        if !(vote.view < view
            && view - vote.view <= super::equivocation::LATE_WINDOW
            && self.is_leader_for_view(vote.view))
        {
            return Ok(false);
        }
        let profile = self.signing_profile;
        let make = || SignedValue::new(vote.block_hash, profile.vote_message(vote.view, vote.block_hash), &vote.signature);
        match self.late_votes.check(vote.view, vote.voter, vote.block_hash, false, make) {
            LateCheck::Conflict { first, verified } => {
                let second = make();
                self.settle_late_conflict(EquivocationKind::Vote, vote.view, vote.voter, (first, verified), (second, false))
            }
            LateCheck::Repeat | LateCheck::Kept => Ok(false),
        }
    }

    /// A vote or commit vote of the current view held for the batch
    /// verifier (`N42_VOTE_AGGREGATE_VERIFY`, on by default on profile 1),
    /// unverified: checked against the voter's verified message of the view,
    /// or the first one queued (kept unverified in the late tracker, which
    /// carries it on when the view closes). True when it proved a pair and
    /// is not to be queued.
    pub(super) fn queued_conflict(
        &mut self,
        kind: EquivocationKind,
        view: ViewNumber,
        voter: u32,
        block_hash: B256,
        make: impl Fn() -> SignedValue,
    ) -> ConsensusResult<bool> {
        let (verified, late) = match kind {
            EquivocationKind::Vote => (&self.equivocation_tracker, &mut self.late_votes),
            EquivocationKind::CommitVote => (&self.commit_equivocation_tracker, &mut self.late_commit_votes),
            EquivocationKind::Proposal => return Ok(false),
        };
        let first = match verified.get(&voter) {
            Some((hash, _)) if *hash == block_hash => return Ok(false),
            Some((_, signed)) => (signed.clone(), true),
            None => match late.check(view, voter, block_hash, false, &make) {
                LateCheck::Conflict { first, verified } => (first, verified),
                LateCheck::Repeat | LateCheck::Kept => return Ok(false),
            },
        };
        self.settle_late_conflict(kind, view, voter, first, (make(), false))
    }

    /// A commit vote of a closed view this node led: checked against the
    /// verified commit vote of the same voter kept from that view, or the
    /// late one kept before it (E15). Signatures are verified only when two
    /// conflict; an honest late commit vote is kept and nothing else.
    pub(super) fn note_late_commit_vote(&mut self, cv: &CommitVote) -> ConsensusResult<()> {
        let view = self.round_state.current_view();
        if !(cv.view < view
            && view - cv.view <= super::equivocation::LATE_WINDOW
            && self.is_leader_for_view(cv.view))
        {
            self.note_member_vote_evidence(EquivocationKind::CommitVote, cv.view, cv.voter, cv.block_hash, &cv.signature, false);
            tracing::debug!(target: "n42::cl::voting", view = cv.view, current = view,
                voter = cv.voter, kind = "commit_vote", block_hash = %cv.block_hash,
                led = self.is_leader_for_view(cv.view),
                "commit vote dropped: stale, outside the late window or for a view this node did not lead");
            return Ok(());
        }
        let profile = self.signing_profile;
        let changes_hash = self.cached_changes_hash(&cv.block_hash);
        let make = || SignedValue::new(cv.block_hash, profile.commit_message(cv.view, cv.block_hash, changes_hash), &cv.signature);
        match self.late_commit_votes.check(cv.view, cv.voter, cv.block_hash, false, make) {
            LateCheck::Conflict { first, verified } => {
                let second = make();
                self.settle_late_conflict(EquivocationKind::CommitVote, cv.view, cv.voter, (first, verified), (second, false))?;
                Ok(())
            }
            LateCheck::Repeat | LateCheck::Kept => Ok(()),
        }
    }

    /// A conflict found in a closed view: the signatures not yet checked are
    /// checked now (a first that fails gives its slot to the second), then
    /// the pair is emitted as evidence (E15). True when it was.
    pub(super) fn settle_late_conflict(
        &mut self,
        kind: EquivocationKind,
        view: ViewNumber,
        validator: u32,
        (first, first_verified): (SignedValue, bool),
        (second, second_verified): (SignedValue, bool),
    ) -> ConsensusResult<bool> {
        let profile = self.signing_profile;
        let Ok(pk) = self.validator_set_for_view(view).get_public_key(validator).cloned() else { return Ok(false) };
        let commitment = |signed: &SignedValue| match kind {
            EquivocationKind::Proposal => B256::from(*blake3::hash(&signed.message).as_bytes()),
            EquivocationKind::Vote | EquivocationKind::CommitVote => signed.block_hash,
        };
        if !first_verified && !first.verify(profile, &pk) {
            // A forged (or, before batching, a progress-vote) first: the
            // slot goes to the second, as unverified as it is.
            let tracker = match kind {
                EquivocationKind::Vote => &mut self.late_votes,
                EquivocationKind::CommitVote => &mut self.late_commit_votes,
                EquivocationKind::Proposal => &mut self.late_proposals,
            };
            tracker.replace(view, validator, commitment(&second), second, second_verified);
            return Ok(false);
        }
        if !second_verified && !second.verify(profile, &pk) {
            tracing::debug!(target: "n42::cl::voting", view, validator, kind = kind.label(),
                "late conflicting message does not verify; ignored");
            return Ok(false);
        }
        // Two proposals of one block that differ only in signed validator
        // changes name the two message commitments, as in the view.
        let hashes = if first.block_hash == second.block_hash {
            (commitment(&first), commitment(&second))
        } else {
            (first.block_hash, second.block_hash)
        };
        self.emit_equivocation(kind, view, validator, (first, second), hashes)?;
        Ok(true)
    }

    /// Processes a Round 1 (Prepare) vote from a validator.
    pub(super) fn process_vote(&mut self, vote: Vote) -> ConsensusResult<()> {
        self.process_vote_inner(vote, false)
    }

    /// Processes a vote whose exact message was authenticated by the engine's
    /// randomized batch verifier.
    pub(super) fn process_verified_vote(&mut self, vote: Vote) -> ConsensusResult<()> {
        self.process_vote_inner(vote, true)
    }

    fn process_vote_inner(&mut self, vote: Vote, signature_verified: bool) -> ConsensusResult<()> {
        let view = self.round_state.current_view();

        if vote.view != view {
            self.note_late_vote(&vote)?;
            return Err(ConsensusError::ViewMismatch {
                current: view,
                received: vote.view,
            });
        }

        // Votes are addressed to the leader (SendToValidator). Followers that receive
        // multi-path duplicates (or anything a Byzantine peer relays directly) drop
        // here, mirroring the R2 design. Aside from saving work, this prevents an
        // unauthenticated peer from poisoning equivocation_tracker with forged
        // (voter, hash) pairs and starving the real voter's later vote.
        if !self.is_current_leader() {
            // Every member checks for a second root first (section 7); the
            // vote itself is not counted.
            self.note_member_vote_evidence(EquivocationKind::Vote, view, vote.voter, vote.block_hash, &vote.signature, signature_verified);
            tracing::debug!(target: "n42::cl::voting", view, voter = vote.voter, kind = "vote",
                block_hash = %vote.block_hash, "vote dropped: not the leader for this view");
            return Ok(());
        }

        if !signature_verified {
            let view_set = self.validator_set_for_view(view);
            let pk = view_set.get_public_key(vote.voter)?;
            let msg = self.signing_profile.vote_message(view, vote.block_hash);
            let started = std::time::Instant::now();
            let ok = self
                .signing_profile
                .verify_single(pk, &msg, &vote.signature);
            self.view_timing.note_verify(started, 1, false, false);
            if !ok {
                return Err(ConsensusError::InvalidSignature {
                    view,
                    validator_index: vote.voter,
                });
            }
        }

        // Equivocation check is gated on a verified signature so that an unauthenticated
        // peer cannot poison the tracker against a real voter.
        let profile = self.signing_profile;
        if let Some(pair) = check_equivocation(&mut self.equivocation_tracker, vote.voter, vote.block_hash, || {
            SignedValue::new(vote.block_hash, profile.vote_message(view, vote.block_hash), &vote.signature)
        }) {
            let hashes = (pair.0.block_hash, pair.1.block_hash);
            self.emit_equivocation(EquivocationKind::Vote, view, vote.voter, pair, hashes)?;
            return Ok(());
        }

        // Compare with the collector only after signature verification and
        // equivocation tracking. Otherwise a Byzantine validator's vote for a
        // sibling hash is discarded before it can become evidence, making
        // detection depend on which vote arrived first.
        let expected_hash = match self.vote_collector.as_ref() {
            Some(c) => c.block_hash(),
            None => {
                tracing::debug!(target: "n42::cl::voting", view, voter = vote.voter, kind = "vote",
                    block_hash = %vote.block_hash, "vote dropped: no collector for this view (this leader has not proposed)");
                return Ok(());
            }
        };
        if vote.block_hash != expected_hash {
            tracing::debug!(target: "n42::cl::voting", view, voter = vote.voter,
                "ignoring verified vote for non-proposed block after equivocation tracking");
            return Ok(());
        }
        self.note_voter(view, vote.voter);

        let collector = match self.vote_collector.as_mut() {
            Some(c) => c,
            None => {
                tracing::warn!(target: "n42::cl::voting", view, "vote_collector not initialized, ignoring vote");
                return Ok(());
            }
        };
        match collector.add_verified_vote(vote.voter, vote.signature) {
            Ok(()) => {}
            Err(ConsensusError::DuplicateVote { .. }) => {
                tracing::debug!(
                    target: "n42::cl::voting",
                    view,
                    voter = vote.voter,
                    "ignoring duplicate vote (dual-path delivery)"
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        }

        tracing::debug!(target: "n42::cl::voting",
            view,
            voter = vote.voter,
            count = collector.vote_count(),
            "received vote"
        );

        self.try_form_prepare_qc()
    }

    /// Attempts to form a PrepareQC from collected Round 1 votes.
    ///
    /// When quorum is reached, broadcasts the QC, transitions to PreCommit,
    /// and self-votes for CommitVote (Round 2).
    pub(super) fn try_form_prepare_qc(&mut self) -> ConsensusResult<()> {
        let view = self.round_state.current_view();
        let view_set = self.validator_set_for_view(view);

        let has_quorum = self
            .vote_collector
            .as_ref()
            .is_some_and(|c| c.has_quorum(view_set.quorum_size()));

        if !has_quorum || self.prepare_qc.is_some() {
            return Ok(());
        }

        let collector = match self.vote_collector.as_ref() {
            Some(c) => c,
            None => {
                tracing::warn!(target: "n42::cl::voting", view, "vote_collector not initialized in try_form_prepare_qc");
                return Ok(());
            }
        };
        let vote_message = self
            .signing_profile
            .vote_message(view, collector.block_hash());
        let qc = collector.build_qc_with_profile_message(
            view_set,
            &vote_message,
            self.signing_profile,
        )?;

        tracing::debug!(target: "n42::cl::voting", view, signers = qc.signer_count(), "QC formed, entering pre-commit");

        self.view_timing.prepare_qc_formed = Some(std::time::Instant::now());
        self.view_timing.prepare_vote_count = collector.vote_count() as u32;
        self.note_qc_domain(&qc, n42_h2_primitives::consensus::QcDomain::Vote);
        self.prepare_qc = Some(qc.clone());
        self.round_state.enter_pre_commit();
        self.round_state.update_locked_qc(&qc);
        self.note_certificate_signers(qc.view, &qc.signers);

        let block_hash = qc.block_hash;
        let prepare_qc_msg = PrepareQC {
            view,
            block_hash,
            qc,
        };
        self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::PrepareQC(
            prepare_qc_msg,
        )))?;

        // AM35 (profile 1): the leader's own commit vote waits for its
        // block's durable write too.
        if !self.block_durable_for_commit(&block_hash) {
            tracing::info!(target: "n42::interop::h2v4", view, %block_hash, "durable commit vote: holding the leader's commit vote until its block is durable");
            self.held_leader_commit = Some((view, block_hash));
            return self.emit(EngineOutput::DurabilityWanted(block_hash));
        }
        if !self.cast_leader_commit_vote(view, block_hash)? {
            return Ok(());
        }
        self.try_form_commit_qc()
    }

    /// The leader's own commit vote (Round 2) for the PrepareQC it formed;
    /// false when it was cast before. Bound to the same changes_hash
    /// on_block_ready cached, so it signs the same domain as every
    /// follower's commit vote. A failed log write is retried on the next
    /// event (audit 2026-10 R2-C7).
    pub(super) fn cast_leader_commit_vote(&mut self, view: u64, block_hash: B256) -> ConsensusResult<bool> {
        if !self.round_state.may_commit_vote_in(view) {
            tracing::warn!(target: "n42::cl::voting", view,
                last_commit_voted = self.round_state.last_commit_voted_view(),
                "leader already cast a commit vote in this view; suppressing R2 self-vote");
            return Ok(false);
        }
        // The committed-head rule (Profile 1), before the record and the
        // signature.
        if !self.committed_head_gate(block_hash, "leader_commit_vote", super::committed_head::ChHold::LeaderCommitVote { view, block_hash }) {
            return Ok(false);
        }
        let previous = self.round_state.record_commit_vote(view);
        // A failed log write must not leave the watermark advanced: the
        // retry after the disk recovers would otherwise be refused.
        let lock = self.lock_for_log();
        let logged = self
            .vote_log
            .record_commit_vote(view, &lock)
            .inspect_err(|_| self.round_state.rollback_commit_vote(previous));
        if logged.is_err() {
            self.vote_log_retry =
                Some(super::state_machine::VoteLogRetry::LeaderCommitVote { view, block_hash });
        }
        let wrote = logged.is_ok();
        self.note_vote_log(logged)?;
        if wrote && self.vote_rules.commit_vote_needs_durable_block() {
            // AM35 E9 trigger T2 (fixed text, matched by the cross-client
            // timed-kill gate): the block is durable and the lock is written;
            // the commit vote is signed next.
            tracing::info!(target: "n42::am35", view, block_hash = %block_hash, role = "leader", "commit vote released after durable lock");
        }
        let changes_hash = self.cached_changes_hash(&block_hash);
        let commit_msg = self
            .signing_profile
            .commit_message(view, block_hash, changes_hash);
        let commit_sig = self.signing_profile.sign(&self.secret_key, &commit_msg);
        if let Some(ref mut collector) = self.commit_collector {
            collector.add_verified_vote(self.my_index, commit_sig)?;
        }
        Ok(true)
    }

    /// Processes a Round 2 (Commit) vote from a validator.
    pub(super) fn process_commit_vote(&mut self, cv: CommitVote) -> ConsensusResult<()> {
        self.process_commit_vote_inner(cv, false)
    }

    /// Processes a commit vote whose exact message was authenticated by the
    /// engine's randomized batch verifier.
    pub(super) fn process_verified_commit_vote(&mut self, cv: CommitVote) -> ConsensusResult<()> {
        self.process_commit_vote_inner(cv, true)
    }

    fn process_commit_vote_inner(
        &mut self,
        cv: CommitVote,
        signature_verified: bool,
    ) -> ConsensusResult<()> {
        let view = self.round_state.current_view();

        if cv.view != view {
            return Err(ConsensusError::ViewMismatch {
                current: view,
                received: cv.view,
            });
        }

        if !self.is_current_leader() {
            self.note_member_vote_evidence(EquivocationKind::CommitVote, view, cv.voter, cv.block_hash, &cv.signature, signature_verified);
            tracing::debug!(target: "n42::cl::voting", view, voter = cv.voter, kind = "commit_vote",
                block_hash = %cv.block_hash, "commit vote dropped: not the leader for this view");
            return Ok(());
        }

        if !signature_verified {
            let view_set = self.validator_set_for_view(view);
            let pk = view_set.get_public_key(cv.voter)?;
            let changes_hash = self.cached_changes_hash(&cv.block_hash);
            let msg = self
                .signing_profile
                .commit_message(view, cv.block_hash, changes_hash);
            let started = std::time::Instant::now();
            let ok = self.signing_profile.verify_single(pk, &msg, &cv.signature);
            self.view_timing.note_verify(started, 1, false, false);
            if !ok {
                return Err(ConsensusError::InvalidSignature {
                    view,
                    validator_index: cv.voter,
                });
            }
        }

        // R2 equivocation check — gated on verified signature, leader-only by design
        // (CommitVotes are sent directly to the leader, not broadcast).
        let profile = self.signing_profile;
        let changes_hash = self.cached_changes_hash(&cv.block_hash);
        if let Some(pair) = check_equivocation(&mut self.commit_equivocation_tracker, cv.voter, cv.block_hash, || {
            SignedValue::new(cv.block_hash, profile.commit_message(view, cv.block_hash, changes_hash), &cv.signature)
        }) {
            let hashes = (pair.0.block_hash, pair.1.block_hash);
            self.emit_equivocation(EquivocationKind::CommitVote, view, cv.voter, pair, hashes)?;
            return Ok(());
        }

        let expected_hash = match self.commit_collector.as_ref() {
            Some(c) => c.block_hash(),
            None => {
                tracing::debug!(target: "n42::cl::voting", view, voter = cv.voter, kind = "commit_vote",
                    block_hash = %cv.block_hash, "commit vote dropped: no collector for this view (this leader has not proposed)");
                return Ok(());
            }
        };
        if cv.block_hash != expected_hash {
            tracing::debug!(target: "n42::cl::voting", view, voter = cv.voter,
                "ignoring verified commit vote for non-proposed block after equivocation tracking");
            return Ok(());
        }

        let collector = match self.commit_collector.as_mut() {
            Some(c) => c,
            None => {
                tracing::warn!(target: "n42::cl::voting", view, "commit_collector not initialized, ignoring commit vote");
                return Ok(());
            }
        };
        match collector.add_verified_vote(cv.voter, cv.signature) {
            Ok(()) => {}
            Err(ConsensusError::DuplicateVote { .. }) => {
                tracing::debug!(
                    target: "n42::cl::voting",
                    view,
                    voter = cv.voter,
                    "ignoring duplicate commit vote (dual-path delivery)"
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        }

        tracing::debug!(target: "n42::cl::voting",
            view,
            voter = cv.voter,
            count = collector.vote_count(),
            "received commit vote"
        );

        self.try_form_commit_qc()
    }

    /// When the wait for the commit votes beyond the quorum ends, if this
    /// leader is in it (`VoteRules::durable_commit_vote`).
    pub fn commit_wait_until(&self) -> Option<std::time::Instant> {
        self.commit_quorum_at
            .filter(|(view, _)| *view == self.round_state.current_view())
            .map(|(_, reached)| reached + COMMIT_QUORUM_WAIT)
    }

    /// Commits with the votes at hand once that wait is over.
    pub fn end_commit_wait(&mut self) -> ConsensusResult<()> {
        let formed = self.try_form_commit_qc();
        // No certificate after all: the next vote or the view timeout goes on, not this timer.
        if self.commit_wait_until().is_some_and(|until| until <= std::time::Instant::now()) {
            self.commit_quorum_at = None;
        }
        formed
    }

    /// With the quorum there: whether to hold the certificate back for the
    /// votes still missing. The first call of a view starts the wait.
    fn waits_for_more_commit_votes(&mut self, view: ViewNumber) -> bool {
        let votes = self.commit_collector.as_ref().map_or(0, |c| c.vote_count());
        if !self.vote_rules.durable_commit_vote || votes >= self.validator_set_for_view(view).len() as usize {
            return false;
        }
        let now = std::time::Instant::now();
        if self.commit_quorum_at.is_none_or(|(waiting, _)| waiting != view) {
            self.commit_quorum_at = Some((view, now));
        }
        self.commit_wait_until().is_some_and(|until| now < until)
    }

    /// Attempts to form a Commit QC from collected Round 2 votes.
    ///
    /// When quorum is reached, commits the block, broadcasts Decide,
    /// and advances to the next view.
    pub(super) fn try_form_commit_qc(&mut self) -> ConsensusResult<()> {
        let view = self.round_state.current_view();
        let view_set = self.validator_set_for_view(view);

        let has_quorum = self
            .commit_collector
            .as_ref()
            .is_some_and(|c| c.has_quorum(view_set.quorum_size()));

        if !has_quorum || self.waits_for_more_commit_votes(view) {
            return Ok(());
        }
        let view_set = self.validator_set_for_view(view);
        let collector = match self.commit_collector.as_ref() {
            Some(c) => c,
            None => return Ok(()),
        };
        let block_hash = collector.block_hash();
        let changes_hash = self.cached_changes_hash(&block_hash);
        let commit_msg = self
            .signing_profile
            .commit_message(view, block_hash, changes_hash);
        let commit_qc =
            collector.build_qc_with_profile_message(view_set, &commit_msg, self.signing_profile)?;
        self.note_qc_domain(&commit_qc, self.signing_profile.commit_domain(changes_hash));

        self.view_timing.commit_qc_formed = Some(std::time::Instant::now());
        self.view_timing.commit_vote_count = collector.vote_count() as u32;

        tracing::info!(target: "n42::cl::voting", view, %block_hash,
            consensus_timing = %self.view_timing.summary(),
            "block committed!");

        // The Decide carries the changes hash the CommitQC signed (the one
        // cached with the proposal), not a hash of whatever is pending now: a
        // change queued between proposal and commit was never voted on, and
        // a Decide naming it would verify nowhere.
        //
        // Capture changes BEFORE commit clears pending (needed for
        // BlockCommitted), and stage them only when they are the certified
        // set (Commit-then-Activate).
        let committed_changes = if changes_hash == alloy_primitives::B256::ZERO {
            None
        } else {
            self.epoch_manager
                .pending_changes_for_proposal()
                .filter(|pending| crate::EpochManager::hash_changes(pending) == changes_hash)
        };
        if committed_changes.is_some() {
            self.epoch_manager.commit_pending_changes()?;
        } else if changes_hash != alloy_primitives::B256::ZERO {
            tracing::error!(
                target: "n42::cl::voting",
                view,
                %block_hash,
                certified_hash = %changes_hash,
                local_hash = %self.epoch_manager.pending_changes_hash(),
                "committed block certified validator changes this leader no longer holds; \
                 not staging local pending changes"
            );
        }
        // Recorded only once the changes are staged: a staging failure returns
        // before this, so the commit is not left recorded without its Decide,
        // `BlockCommitted` and view advance (audit 2026-10 A-5).
        self.round_state.commit(commit_qc.clone());
        self.note_own_commit(&commit_qc);

        let decide = n42_h2_primitives::consensus::Decide {
            view,
            block_hash,
            commit_qc: commit_qc.clone(),
            validator_changes_hash: changes_hash,
        };
        self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Decide(
            decide,
        )))?;
        // Clean up pending tx_root_hash for the committed block.
        self.pending_tx_roots.remove(&block_hash);

        self.emit(EngineOutput::BlockCommitted {
            view,
            block_hash,
            commit_qc,
            validator_changes: committed_changes,
        })?;

        let next_view = view.saturating_add(1);
        // v1.4 V14-1: entered by the commit QC, journalled with the view.
        let entry = n42_h2_primitives::consensus::EntryCertificate::Qc(self.round_state.last_committed_qc().clone());
        self.advance_to_view_by(next_view, entry)?;

        // Notify the orchestrator that the view has advanced so the next leader
        // can start building immediately instead of waiting for a pacemaker timeout.
        let actual_view = self.round_state.current_view();
        self.emit(EngineOutput::ViewChanged {
            new_view: actual_view,
        })
    }
}
