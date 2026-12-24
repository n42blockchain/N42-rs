use alloy_primitives::B256;
use n42_h2_primitives::consensus::{ConsensusMessage, PrepareQC, Proposal, QuorumCertificate, ViewNumber};

use super::own_key::OwnKind;
use super::round::Phase;
use super::state_machine::{ConsensusEngine, EngineOutput};
use crate::error::{ConsensusError, ConsensusResult};

const MAX_IMPORTED_BLOCKS: usize = 64;

impl ConsensusEngine {
    /// AM36 item 5 in the engine (n42-52 ruling A, 2026-12-09, every mode):
    /// a proposal whose justify QC view is not below its own view is
    /// invalid. Refused before any state change of its own -- no
    /// buffering, no equivocation record, no vote or commit-vote journal
    /// entry, no vote. Its justify QC, once verified, moves the node to
    /// `qc.view + 1` when `qc.view` is above the current view; at or below
    /// it, it raises the lock in place if above it, with no view move
    /// ([`Self::hand_refused_proposal_qc_to_standalone_path`]).
    /// AM38 item 6 stays the second barrier.
    ///
    /// The gossip validator (`n42_h2_net::validate::check_consensus_fields`)
    /// applies the stateless rule on ingress (dropping the whole message,
    /// QC included), but only on a profile-1 chain; a chain without
    /// `n42Profile` accepts a proposal at gossip once it decodes. This check
    /// is what holds there: every ingress (gossip v4 and native topics,
    /// `/rpc/consensus_msg/1`, direct streams, which refuse proposals
    /// anyway) reaches the engine through `process_message_checked`, which
    /// calls this first, and the future-buffer replay goes through
    /// `process_proposal`, which calls it again.
    pub(super) fn refuse_justify_not_below_view(&mut self, proposal: &Proposal) -> ConsensusResult<()> {
        if proposal.justify_qc.view < proposal.view {
            return Ok(());
        }
        tracing::debug!(target: "n42::cl::proposal", view = proposal.view, justify_view = proposal.justify_qc.view,
            proposer = proposal.proposer, "proposal refused: justify QC view not below the proposal view (AM36 item 5)");
        // A forged justify QC is reported the way the standalone path
        // reports one carried by a Timeout or NewView: as `Unauthenticated`
        // (audit 2026-10 A-8), so the caller can count the sender. Only what
        // this hand-off flagged is taken; any flag set before it is put back
        // unchanged (defensive: no caller sets one today).
        let earlier = self.unauthenticated.take();
        let handed = self.hand_refused_proposal_qc_to_standalone_path(proposal);
        let forged = std::mem::replace(&mut self.unauthenticated, earlier);
        handed?;
        if let Some((view, what)) = forged {
            return Err(ConsensusError::Unauthenticated { view, what });
        }
        Err(ConsensusError::JustifyViewNotBelowProposal {
            view: proposal.view,
            justify_view: proposal.justify_qc.view,
        })
    }

    /// The single place that decides what the justify QC of a proposal
    /// refused by [`Self::refuse_justify_not_below_view`] does (n42-52
    /// ruling A as amended, 2026-12-09), against the current view `V` and
    /// the lock `L`:
    /// - `qc.view > V`: the road a standalone QC carried by a message takes
    ///   (a Timeout's high QC or a NewView's at a future view) --
    ///   [`Self::jump_by_carried_qc`]: verified in either domain against the
    ///   set of its exact view, then the node enters `qc.view + 1` with the
    ///   lock raised and the entry journalled;
    /// - `qc.view <= V` and above `L`: the lock-only adoption a late
    ///   Timeout's high QC gets (`raise_lock_in_place`): verified the same
    ///   way and the lock raised in place -- no view move, no change to the
    ///   consecutive-timeout counter, no vote;
    /// - `qc.view <= L`: nothing, not even a verification.
    ///
    /// The proposer's signature is looked at first, when the QC would act: a
    /// proposal with a false one gives nothing and is flagged unauthenticated.
    ///
    /// Only this hand-off splits at `V`; `jump_by_carried_qc` keeps its
    /// `qc.view >= V` jump for its other callers. A QC checked on either
    /// road that does not verify is not adopted, and when its set is known
    /// it is flagged unauthenticated, which [`Self::refuse_justify_not_below_view`]
    /// returns as `ConsensusError::Unauthenticated` instead of the refusal.
    fn hand_refused_proposal_qc_to_standalone_path(&mut self, proposal: &Proposal) -> ConsensusResult<()> {
        const WHAT: &str = "justify QC of a proposal refused for its justify view";
        let qc = &proposal.justify_qc;
        if !self.qc_would_act(qc, super::adoption::QcCarrier::AtOrBelowView)
            || self.sender_is_false(proposal.view, self.proposal_sender(proposal), "signature of a refused proposal")
        {
            return Ok(());
        }
        if qc.view > self.round_state.current_view() {
            self.jump_by_carried_qc(qc, super::view_cert::CarriedQc::AnyDomain, proposal.view, WHAT)?;
            return Ok(());
        }
        match self.raise_lock_in_place(qc) {
            Ok(false) => {}
            Ok(true) => tracing::info!(target: "n42::cl::proposal", view = proposal.view, qc_view = qc.view,
                "the refused proposal's justify QC raised the lock in place"),
            Err(error) => {
                tracing::debug!(target: "n42::cl::proposal", view = proposal.view, qc_view = qc.view, %error,
                    "the refused proposal's justify QC does not verify; not adopted");
                if self.resolve_qc_validator_set(qc).is_ok() {
                    self.unauthenticated = Some((qc.view, WHAT));
                }
            }
        }
        Ok(())
    }
    /// Recovers validator changes from a late Proposal whose block has already
    /// been committed by a Decide. GossipSub does not guarantee ordering, so a
    /// follower can observe Decide first and Proposal second for the same view.
    /// Without this recovery path, the follower misses the leader's committed
    /// validator changes and diverges at the next epoch boundary.
    /// A proposal of a closed view: checked against the proposer's other
    /// proposal of that view, verified in the view or kept late (E15). Its
    /// signature is checked only on a conflict, so a repeat of the proposal
    /// the view took costs a hash and a lookup.
    pub(super) fn note_late_proposal(&mut self, proposal: &Proposal) -> ConsensusResult<()> {
        let view = self.round_state.current_view();
        if !(proposal.view < view && view - proposal.view <= super::equivocation::LATE_WINDOW)
            || proposal.proposer != self.leader_index_for_view(proposal.view)
        {
            return Ok(());
        }
        if self.signing_profile.is_gov5()
            && proposal.validator_changes.as_ref().is_some_and(|changes| !changes.is_empty())
        {
            return Ok(());
        }
        let message = self
            .signing_profile
            .proposal_message(proposal.view, proposal.block_hash, &proposal.validator_changes);
        let commitment = B256::from(*blake3::hash(&message).as_bytes());
        let make = || super::equivocation::SignedValue::new(proposal.block_hash, message.clone(), &proposal.signature);
        match self.late_proposals.check(proposal.view, proposal.proposer, commitment, false, make) {
            super::equivocation::LateCheck::Conflict { first, verified } => {
                let second = super::equivocation::SignedValue::new(proposal.block_hash, message, &proposal.signature);
                self.settle_late_conflict(
                    super::equivocation::EquivocationKind::Proposal,
                    proposal.view,
                    proposal.proposer,
                    (first, verified),
                    (second, false),
                )?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub(super) fn recover_late_committed_proposal(
        &mut self,
        proposal: &Proposal,
    ) -> ConsensusResult<bool> {
        let Some(changes) = proposal.validator_changes.as_ref() else {
            return Ok(false);
        };
        if changes.is_empty() {
            // `None` and `Some([])` have the same signed changes hash. Treat
            // both as no reconfiguration so unsigned representation details
            // cannot change consensus state.
            return Ok(false);
        }

        let current_view = self.round_state.current_view();
        if proposal.view >= current_view {
            return Ok(false);
        }

        let last_committed = self.round_state.last_committed_qc();
        if last_committed.view != proposal.view || last_committed.block_hash != proposal.block_hash
        {
            return Ok(false);
        }

        let expected_hash = self.cached_changes_hash(&proposal.block_hash);
        if expected_hash == B256::ZERO {
            return Ok(false);
        }

        let actual_hash = crate::EpochManager::hash_changes(changes);
        if actual_hash != expected_hash {
            tracing::warn!(
                target: "n42::cl::proposal",
                view = proposal.view,
                block_hash = %proposal.block_hash,
                expected_hash = %expected_hash,
                actual_hash = %actual_hash,
                "ignoring late committed proposal with mismatched validator_changes hash"
            );
            return Ok(false);
        }

        let proposal_epoch = self.epoch_manager.epoch_for_view(proposal.view);
        if self.epoch_manager.current_epoch() != proposal_epoch
            || self.epoch_manager.has_staged_next()
        {
            return Ok(false);
        }

        let view_set = self.validator_set_for_view(proposal.view);
        let expected_leader = self.leader_index_for_view(proposal.view);
        if proposal.proposer != expected_leader {
            tracing::warn!(
                target: "n42::cl::proposal",
                view = proposal.view,
                expected = expected_leader,
                actual = proposal.proposer,
                "ignoring late committed proposal from unexpected proposer"
            );
            return Ok(false);
        }

        let pk = match view_set.get_public_key(proposal.proposer) {
            Ok(pk) => pk,
            Err(error) => {
                tracing::warn!(
                    target: "n42::cl::proposal",
                    view = proposal.view,
                    proposer = proposal.proposer,
                    error = %error,
                    "ignoring late committed proposal with unknown proposer"
                );
                return Ok(false);
            }
        };
        let prop_msg = self.signing_profile.proposal_message(
            proposal.view,
            proposal.block_hash,
            &proposal.validator_changes,
        );
        if !self
            .signing_profile
            .verify_single(pk, &prop_msg, &proposal.signature)
        {
            tracing::warn!(
                target: "n42::cl::proposal",
                view = proposal.view,
                proposer = proposal.proposer,
                "ignoring late committed proposal with invalid signature"
            );
            return Ok(false);
        }

        self.epoch_manager.replace_pending_from_proposal(changes);
        self.epoch_manager.commit_pending_changes()?;
        self.emit(EngineOutput::CommittedBlockValidatorChangesRecovered {
            view: proposal.view,
            block_hash: proposal.block_hash,
            validator_changes: changes.clone(),
        })?;
        tracing::warn!(
            target: "n42::cl::proposal",
            view = proposal.view,
            block_hash = %proposal.block_hash,
            changes = ?changes,
            "recovered validator changes from late committed proposal"
        );
        Ok(true)
    }

    /// Records this leader's self-vote in the current view before its own
    /// block is built and sealed: the BLS seal on the header is this key's
    /// signature at the view, and like every signature it follows a durable
    /// record (AM38 item 9 for the watermark; with the view's entry already
    /// journalled when it was entered, E >= S holds for the seal too). The
    /// same gates as the proposal: leader of the view, voting not halted,
    /// the AM43 floor, and no vote in the view yet -- `Ok(false)` and
    /// nothing recorded when any refuses, so no block is sealed. Recorded
    /// once per view; `on_block_ready` then proposes without recording it
    /// again. A failed write changes nothing and is reported as the
    /// proposal's own write would be.
    pub fn reserve_proposal(&mut self) -> ConsensusResult<bool> {
        let view = self.round_state.current_view();
        if self.proposal_reserved(view) {
            return Ok(true);
        }
        if !self.is_current_leader() || !self.may_propose_in(view) {
            return Ok(false);
        }
        // The committed-head rule (Profile 1) on the block to be built: its
        // parent is the lock's block, so the child extends C only when that
        // block is C or extends it. Nothing is recorded or sealed otherwise.
        let parent = self.round_state.locked_qc().block_hash;
        match self.committed_head_child_verdict(parent) {
            super::committed_head::ChVerdict::Allow => {}
            verdict => {
                tracing::info!(target: "n42::cl::committed_head", view, %parent, ?verdict, "committed-head rule: no proposal on this parent");
                return Ok(false);
            }
        }
        let previous = self.round_state.record_vote(view);
        let lock = self.lock_for_log();
        let logged = self
            .vote_log
            .record_vote(view, &lock)
            .inspect_err(|_| self.round_state.rollback_vote(previous));
        let ok = logged.is_ok();
        self.note_vote_log(logged)?;
        if ok {
            self.reserved_proposal = Some((view, lock.view));
        }
        Ok(ok)
    }

    /// Whether this leader's self-vote in `view` was recorded ahead of its
    /// block's seal ([`Self::reserve_proposal`]) and not yet proposed. A
    /// floor set since then ends the reservation, and so does a halt:
    /// nothing is sealed in the view any more.
    pub fn proposal_reserved(&self, view: ViewNumber) -> bool {
        matches!(self.reserved_proposal, Some((reserved, _)) if reserved == view)
            && self.round_state.vote_floor().permits(view)
            && !self.signs_nothing()
    }

    /// Called when this node (as leader) has a block ready to propose.
    pub(super) fn on_block_ready(
        &mut self,
        block_hash: B256,
        tx_root_hash: Option<B256>,
    ) -> ConsensusResult<()> {
        let view = self.round_state.current_view();

        if !self.is_current_leader() {
            tracing::debug!(target: "n42::cl::proposal", view, "not leader, ignoring block ready");
            return Ok(());
        }

        if self.round_state.phase() != Phase::WaitingForProposal {
            tracing::debug!(target: "n42::cl::proposal", view, phase = ?self.round_state.phase(), "not in proposal phase");
            return Ok(());
        }

        // AM38 item 6 on the leader's own block: a header view outside
        // (justify view, view] would be refused by every voter. Not expected
        // (the build stamps the view it proposes in); reported, not proposed.
        // Checked against the justify this proposal sends, read here, in the
        // same synchronous step that signs and emits it: the lock can rise
        // between the build and this call (item 1 adopts a late Timeout's
        // high QC without a view change), so a check made when the block was
        // chosen would not be enough (item 6 as clarified 2026-11-29).
        let justify_qc = self.round_state.locked_qc().clone();
        if let Some(header_view) = self.header_view_out_of_range(&block_hash, justify_qc.view, view) {
            tracing::error!(target: "n42::cl::proposal", view, %block_hash, header_view,
                justify_view = justify_qc.view,
                "own block's header view is outside (justify view, view]; not proposing it (AM38 item 6)");
            return Err(ConsensusError::HeaderViewOutOfRange { view, header_view, justify_view: justify_qc.view });
        }
        // The extends rule on the leader's own block, against the same
        // justify: every voter refuses a block whose parent is not the
        // justify QC's block (`extends_justify`), so neither the proposal
        // nor the leader's own vote is signed for one. Fail closed: the
        // view is left to a rebuild or its timeout.
        if let Some(reason) = self.own_block_extends_justify_refusal(block_hash, &justify_qc) {
            tracing::warn!(target: "n42::cl::proposal", view, %block_hash,
                parent = ?self.imported_parents.get(&block_hash), justify_view = justify_qc.view,
                justify_block = %justify_qc.block_hash, reason,
                "own block does not extend the justify QC's block; not proposing it");
            return Ok(());
        }
        // The lock stays the only parent allowed (above), so a lock on an own
        // block the execution layer refused leaves this leader silent.
        if self.own_block_refused(&justify_qc.block_hash) || self.own_block_refused(&block_hash) {
            tracing::error!(target: "n42::cl::proposal", view, %block_hash, parent = %justify_qc.block_hash,
                "own execution layer called this block or its parent INVALID; not proposing it");
            return Ok(());
        }
        // The committed-head rule (Profile 1) on the leader's own block,
        // before its self-vote record and the proposal's signature.
        if !self.committed_head_gate(
            block_hash,
            "proposal",
            super::committed_head::ChHold::OwnBlock { view, block_hash, tx_root_hash },
        ) {
            return Ok(());
        }

        // Include any pending validator changes so all nodes apply the same
        // changes at CommitQC time (consensus-safe commit-then-activate).
        let validator_changes = self.epoch_manager.pending_changes_for_proposal();
        if self.signing_profile.is_gov5() && validator_changes
            .as_ref()
            .is_some_and(|changes| !changes.is_empty())
        {
            return Err(ConsensusError::H2V4ValidatorChangesUnsupported);
        }

        // Leader self-vote: GossipSub does not deliver messages back to the sender,
        // so the leader must add its own vote directly to the collector. Record the
        // vote in last_voted_view *before* signing — same crash-safety invariant as
        // send_vote(): we err on the side of not voting rather than double-voting.
        // AM43: no proposal while abstaining for want of a floor, nor (no self-vote being
        // possible) in a view at or below the vote floor.
        if !self.round_state.vote_floor().permits(view) {
            tracing::info!(target: "n42::cl::proposal", view, floor = ?self.round_state.vote_floor().floor(),
                "under the AM43 vote floor; not proposing");
            return Ok(());
        }
        // The self-vote may already be durable: recorded by
        // `reserve_proposal` before the block was sealed (the seal is this
        // key's signature at `view`, so it is journalled first, as every
        // signature is). Then it is not recorded twice.
        if let Some((_, recorded_lock)) = self.reserved_proposal.filter(|(reserved, _)| *reserved == view) {
            self.reserved_proposal = None;
            // The lock may have risen since (a late Timeout's high QC): the
            // record pairs the vote with the lock it is cast under.
            let lock = self.lock_for_log();
            if lock.view > recorded_lock {
                let logged = self.vote_log.record_vote(view, &lock);
                if logged.is_err() {
                    self.reserved_proposal = Some((view, recorded_lock));
                    self.vote_log_retry = Some(super::state_machine::VoteLogRetry::OwnBlock {
                        view,
                        block_hash,
                        tx_root_hash,
                    });
                }
                self.note_vote_log(logged)?;
            }
        } else {
            if !self.round_state.may_vote_in(view) {
                tracing::warn!(
                    target: "n42::cl::proposal",
                    view,
                    last_voted = self.round_state.last_voted_view(),
                    "leader already voted in this view; aborting proposal"
                );
                return Ok(());
            }
            let previous = self.round_state.record_vote(view);
            // Persist the leader self-vote with the same crash-safety contract as
            // send_vote(); a fsync failure aborts the proposal.
            // A failed log write must not leave the watermark advanced: the
            // retry after the disk recovers would otherwise be refused. It comes
            // before any other change, so the view is still waiting for this
            // proposal, which the next event retries (audit 2026-10 R2-C7).
            let lock = self.lock_for_log();
            let logged = self
                .vote_log
                .record_vote(view, &lock)
                .inspect_err(|_| self.round_state.rollback_vote(previous));
            if logged.is_err() {
                self.vote_log_retry = Some(super::state_machine::VoteLogRetry::OwnBlock {
                    view,
                    block_hash,
                    tx_root_hash,
                });
            }
            self.note_vote_log(logged)?;
        }

        // Nothing above moves the lock: `justify_qc` is still the lock.
        debug_assert_eq!(justify_qc.view, self.round_state.locked_qc().view);
        let piggybacked_qc = self.previous_prepare_qc.take();
        let chained = piggybacked_qc.is_some();

        let changes_hash = match validator_changes.as_ref() {
            Some(changes) => crate::EpochManager::hash_changes(changes),
            None => B256::ZERO,
        };
        // Cache for the leader's R2 commit-vote signing path. The
        // BoundedFifoMap caps the entries and evicts in real insertion order.
        self.pending_changes_hashes.insert(block_hash, changes_hash);

        // Signature covers changes_hash to prevent Byzantine relay from swapping changes.
        let prop_msg = self
            .signing_profile
            .proposal_message(view, block_hash, &validator_changes);
        let signature = self.signing_profile.sign(&self.secret_key, &prop_msg);
        self.note_own_signature(OwnKind::Proposal, view, block_hash);
        let vote_msg = self.signing_profile.vote_message(view, block_hash);

        // Use the epoch-aware index for the proposer field.  In the epoch-drift zone
        // (staging committed but epoch boundary not yet fired), validator_set_for_view
        // already returns the staged next_set for the current view, so followers compute
        // expected_leader and look up the proposer's public key using that set.
        // self.my_index is only updated at the epoch boundary; using it here would send
        // the OLD index, causing an InvalidProposer rejection whenever the new validator's
        // address sorts before this node's, shifting this node's position in the set.
        let proposer = self
            .local_validator_index_for_view(view)
            .unwrap_or(self.my_index);

        let proposal = Proposal {
            view,
            block_hash,
            justify_qc,
            proposer,
            signature,
            prepare_qc: piggybacked_qc,
            tx_root_hash,
            validator_changes,
        };

        if proposal.validator_changes.is_some() {
            tracing::info!(target: "n42::cl::proposal",
                view, %block_hash,
                changes = ?proposal.validator_changes,
                "proposing block with validator changes"
            );
        }

        tracing::debug!(target: "n42::cl::proposal",
            view, %block_hash,
            chained,
            "proposing block"
        );

        let view_set_len = self.validator_set_for_view(view).len();
        self.vote_collector = Some(crate::protocol::quorum::VoteCollector::new(
            view,
            block_hash,
            view_set_len,
        ));
        self.commit_collector = Some(crate::protocol::quorum::VoteCollector::new(
            view,
            block_hash,
            view_set_len,
        ));
        // The proposal this view took is this one: a peer relaying it back
        // is a repeat, dropped once the view is voted or timed out (audit
        // 2026-10 R2-C4, A-3 for the leader).
        self.processed_proposal = Some(B256::from(*blake3::hash(&prop_msg).as_bytes()));
        self.round_state.enter_voting();

        // Reuse the vote_msg computed above (same view + block_hash).
        // Not for a block its execution layer once called INVALID: proposed
        // again after a new execution accepted it, it needs the others' votes.
        if self.own_block_barred(&block_hash) {
            tracing::error!(target: "n42::interop::h2v4", view, %block_hash, "no Round-1 vote with this proposal: this node's execution layer once called its block INVALID");
        } else {
            let leader_vote_sig = self.signing_profile.sign(&self.secret_key, &vote_msg);
            self.note_own_signature(OwnKind::Vote, view, block_hash);
            if let Some(ref mut collector) = self.vote_collector {
                collector.add_verified_vote(self.my_index, leader_vote_sig)?;
            }
        }
        // The leader's own vote counts towards "every validator has voted"
        // (loop90: without it the ledger topped out one short and the
        // stragglers' grace ran its full length on every block).
        self.note_voter(view, self.my_index);

        self.view_timing.proposal_sent = Some(std::time::Instant::now());
        self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Proposal(
            proposal,
        )))?;
        self.own_proposal = Some((view, block_hash));
        self.name_proposed_block(view, block_hash);

        // Check if quorum already reached (single-validator scenario).
        self.try_form_prepare_qc()
    }

    /// Processes a proposal from the leader.
    pub(super) fn process_proposal(&mut self, proposal: Proposal) -> ConsensusResult<()> {
        // Before every other check and every effect (see the function).
        self.refuse_justify_not_below_view(&proposal)?;
        let view = self.round_state.current_view();

        if proposal.view != view {
            return Err(ConsensusError::ViewMismatch {
                current: view,
                received: proposal.view,
            });
        }

        let view_set = self.validator_set_for_view(view);
        let expected_leader = self.leader_index_for_view(view);
        if proposal.proposer != expected_leader {
            return Err(ConsensusError::InvalidProposer {
                view,
                expected: expected_leader,
                actual: proposal.proposer,
            });
        }

        let pk = view_set.get_public_key(proposal.proposer)?;
        if self.signing_profile.is_gov5() && proposal
            .validator_changes
            .as_ref()
            .is_some_and(|changes| !changes.is_empty())
        {
            return Err(ConsensusError::H2V4ValidatorChangesUnsupported);
        }
        // Verify proposal signature covers (view, block_hash, changes_hash).
        let prop_msg = self.signing_profile.proposal_message(
            view,
            proposal.block_hash,
            &proposal.validator_changes,
        );
        if !self
            .signing_profile
            .verify_single(pk, &prop_msg, &proposal.signature)
        {
            return Err(ConsensusError::InvalidSignature {
                view,
                validator_index: proposal.proposer,
            });
        }

        // Track the exact signed message rather than only block_hash: validator
        // changes are part of the signature domain and two different change
        // sets for the same block are also equivocation. Record only after BLS
        // verification so a forged first message cannot poison the tracker.
        let proposal_commitment = B256::from(*blake3::hash(&prop_msg).as_bytes());
        // A repeat of the proposal this view already took, once this node
        // has voted in the view or timed out of it, changes nothing:
        // processing it again put a timed-out view back into voting (the
        // next timeout then counted as a first one) and re-armed the pending
        // vote (audit 2026-10 A-3). Before that it is still taken: it is how
        // a vote whose log write failed is retried.
        if self.processed_proposal == Some(proposal_commitment)
            && (self.round_state.phase() == Phase::TimedOut || !self.round_state.may_vote_in(view))
        {
            tracing::debug!(target: "n42::cl::proposal", view, block_hash = %proposal.block_hash, "a repeat of the proposal already taken; dropped");
            // The justify is not under the signature: the copy taken first
            // may have carried an older one than the leader sent.
            self.adopt_qc_by(&proposal.justify_qc, super::adoption::QcCarrier::AtOrBelowView)?;
            return Ok(());
        }
        // edition-2021: N42-26 writes this as a let-chain; filtering the
        // Option keeps the guard and the body identical.
        let previous_commitment = self
            .proposal_equivocation_tracker
            .get(&proposal.proposer)
            .map(|(commitment, _)| *commitment);
        if let Some(pair) = super::equivocation::check_equivocation(
            &mut self.proposal_equivocation_tracker,
            proposal.proposer,
            proposal_commitment,
            || super::equivocation::SignedValue::new(proposal.block_hash, prop_msg.clone(), &proposal.signature),
        ) {
            // Preserve the existing block-hash evidence shape for ordinary
            // double proposals. If only the signed changes differ, emit the
            // two distinct signed-message commitments instead.
            let hashes = if pair.0.block_hash != pair.1.block_hash {
                (pair.0.block_hash, pair.1.block_hash)
            } else {
                (previous_commitment.unwrap_or_default(), proposal_commitment)
            };
            self.emit_equivocation(
                super::equivocation::EquivocationKind::Proposal,
                view,
                proposal.proposer,
                pair,
                hashes,
            )?;
            return Ok(());
        }
        // The first signed proposal of the view: it names its block, whatever
        // the checks of the justify below say.
        self.name_proposed(&proposal);

        // Verify the justify_qc's aggregate BLS signature to prevent a Byzantine leader
        // from injecting a forged QC that manipulates honest nodes' locked_qc.
        // The genesis QC (view 0) is exempt — it has no real aggregate
        // signature — and is the only QC allowed to name view 0.
        // Uses verify_qc_any_domain_or_known because justify_qc may be either a
        // prepare QC or commit QC. Exact locally persisted QCs remain usable after
        // restart even when their validator-changes signing-domain cache is empty.
        if proposal.justify_qc.view > 0 {
            self.verify_qc_any_domain_or_known(&proposal.justify_qc)
                .map_err(|e| {
                    tracing::warn!(target: "n42::cl::proposal",
                        view, proposer = proposal.proposer, qc_view = proposal.justify_qc.view,
                        "rejecting proposal with invalid justify_qc: {e}"
                    );
                    e
                })?;
            if self.offer_verified_commits() {
                return Ok(());
            }
            self.note_certificate_signers(proposal.justify_qc.view, &proposal.justify_qc.signers);
        } else if !crate::wire_bridge::is_engine_genesis_qc(&proposal.justify_qc) {
            return Err(ConsensusError::InvalidQC {
                view: 0,
                reason: "a view-0 justify QC that is not the genesis QC".to_string(),
            });
        }

        // AM38 item 1 (v1.3.1 R4a): the justify verified above raises the lock
        // even when item 6 refuses the proposal below. Raising first changes
        // no outcome of the safe-to-vote check: the lock only moves up to the
        // justify, and `justify >= max(lock, justify)` holds exactly when
        // `justify >= lock` did.
        self.round_state.update_locked_qc(&proposal.justify_qc);

        // AM38 item 6: the header (when known here) was built after the
        // justify QC's view and claims no future view.
        if let Some(header_view) =
            self.header_view_out_of_range(&proposal.block_hash, proposal.justify_qc.view, view)
        {
            tracing::warn!(target: "n42::cl::proposal", view, proposer = proposal.proposer, header_view,
                justify_view = proposal.justify_qc.view, "proposal refused: header view out of range (AM38 item 6)");
            return Err(ConsensusError::HeaderViewOutOfRange {
                view,
                header_view,
                justify_view: proposal.justify_qc.view,
            });
        }
        // AM38 item 6, proposer binding: the block is the proposer's own,
        // built in a view of its tenure (an F6 re-proposal keeps its header).
        if let Some((header_view, expected, block_leader)) =
            self.header_view_foreign_leader(&proposal.block_hash, view)
        {
            tracing::warn!(target: "n42::cl::proposal", view, proposer = proposal.proposer, header_view, block_leader,
                "proposal refused: not_proposer_block, the block's header view belongs to another leader (AM38 item 6)");
            return Err(ConsensusError::NotProposerBlock { view, header_view, expected, block_leader });
        }

        if !self.round_state.is_safe_to_vote(&proposal.justify_qc) {
            return Err(ConsensusError::SafetyViolation {
                qc_view: proposal.justify_qc.view,
                locked_view: self.round_state.locked_qc().view,
            });
        }

        self.round_state.update_locked_qc(&proposal.justify_qc);

        // Chained mode: process piggybacked PrepareQC if present.
        if let Some(ref piggybacked_qc) = proposal.prepare_qc {
            let verification = self
                .resolve_qc_validator_set(piggybacked_qc)
                .and_then(|set| {
                    super::quorum::verify_qc_with_profile(piggybacked_qc, set, self.signing_profile)
                });
            match verification {
                Ok(()) => {
                    tracing::debug!(target: "n42::cl::proposal",
                        view,
                        qc_view = piggybacked_qc.view,
                        "accepted piggybacked PrepareQC from proposal"
                    );
                    self.note_qc_domain(piggybacked_qc, n42_h2_primitives::consensus::QcDomain::Vote);
                    // AM48 1.2: a piggybacked prepare_qc on a current-view
                    // proposal is raised in place at or below the view; one
                    // above it (no honest leader sends one) enters the view
                    // after it, and this proposal's view is then left.
                    let adoption = self.adopt_verified_qc_by(piggybacked_qc, super::adoption::QcCarrier::AtOrBelowView)?;
                    if adoption == super::adoption::QcAdoption::Entered {
                        tracing::warn!(target: "n42::cl::proposal", view, qc_view = piggybacked_qc.view,
                            "a proposal's piggybacked PrepareQC is above its view: entered the view after it (AM48 1.2)");
                        return Ok(());
                    }
                }
                Err(e) => {
                    // Invalid piggybacked QC is not fatal — the proposal itself is valid.
                    tracing::warn!(target: "n42::cl::proposal", view, error = %e, "rejected invalid piggybacked PrepareQC, ignoring");
                }
            }
        }

        // Apply validator changes from the leader's Proposal.
        // `Some(changes)` → leader has changes, replace local pending.
        // `None` → leader has no changes. Do NOT clear local pending —
        // this node may have pending changes from RPC that haven't been
        // included in a Proposal yet (the node wasn't leader). They will
        // be included when this node next becomes leader.
        const MAX_CHANGES_PER_PROPOSAL: usize = 4;
        // edition-2021: N42-26 writes this as a let-chain. This one has an
        // `else`, so the filter must stay inside the same `if let` expression.
        let changes_hash = if let Some(changes) = proposal
            .validator_changes
            .as_ref()
            .filter(|changes| !changes.is_empty())
        {
            if changes.len() > MAX_CHANGES_PER_PROPOSAL {
                return Err(ConsensusError::TooManyValidatorChanges {
                    count: changes.len(),
                    max: MAX_CHANGES_PER_PROPOSAL,
                });
            }
            let hash = crate::EpochManager::hash_changes(changes);
            self.epoch_manager.replace_pending_from_proposal(changes);
            hash
        } else {
            B256::ZERO
        };
        // Cache the proposal's changes_hash so the R2 commit-vote signing
        // path can include it.
        self.pending_changes_hashes
            .insert(proposal.block_hash, changes_hash);

        self.processed_proposal = Some(proposal_commitment);
        self.round_state.enter_voting();
        self.view_timing.proposal_received = Some(std::time::Instant::now());

        // Trigger eager import in background (needed for finalization).
        self.emit(EngineOutput::ExecuteBlock(proposal.block_hash))?;

        // Gov5's H2 profile is import-gated: an R1 vote attests that this node
        // has executed and validated the proposed payload, not merely seen its
        // hash. Keep the native profile's established optimistic path intact.
        // Profile 1 (A13, AM19, E8) is always gated, whatever the signing
        // profile or the bench flag: a vote waits for the execution layer's
        // check (the deferred-execution proposal check on the imported
        // parent) or the import.
        if (self.signing_profile.is_gov5() && !self.vote_before_import)
            || self.vote_rules.round1_needs_check()
        {
            // P2P-OPEN row 3 (n42-52; replaces v1.3.1 R4d's "first justify
            // kept"): the proposer's signature fixes (view, block), not the
            // justify, so a relayed copy may carry another genuine QC. Every
            // copy that passed the whole proposal rule above (proposer and
            // signature, the justify verified against its view's set and
            // below the view, its rank against the lock) adds its justify,
            // up to MAX_JUSTIFIES_PER_PROPOSAL, and only before this node's
            // Round-1 vote in the view. The vote is cast with the justify
            // whose block is the block's parent (`extends_justify`), so a
            // stale copy relayed first no longer withholds it.
            let same_pending = self
                .pending_proposal
                .as_ref()
                .is_some_and(|pending| pending.view == view && pending.block_hash == proposal.block_hash);
            if same_pending {
                let before_vote = self.round_state.may_vote_in(view) && self.round_state.phase() != Phase::TimedOut;
                let kept = before_vote
                    && self.pending_proposal.as_mut().is_some_and(|pending| {
                        pending.add_justify(proposal.justify_qc.view, proposal.justify_qc.block_hash)
                    });
                tracing::debug!(target: "n42::cl::proposal", view, block_hash = %proposal.block_hash,
                    justify_view = proposal.justify_qc.view, kept, "a copy of the pending proposal with another justify");
            } else {
                self.pending_proposal = Some(super::state_machine::PendingProposal::new(
                    view,
                    proposal.block_hash,
                    proposal.justify_qc.view,
                    proposal.justify_qc.block_hash,
                ));
            }
            if self.round1_ready(proposal.block_hash) {
                if !self.extends_justify(proposal.block_hash) {
                    return Ok(());
                }
                tracing::info!(target: "n42::interop::h2v4", view, block_hash = %proposal.block_hash, "import-gated vote: block already execution-validated");
                self.send_vote(view, proposal.block_hash)?;
            } else if !self.try_header_vote()? {
                tracing::info!(target: "n42::interop::h2v4", view, block_hash = %proposal.block_hash, "import-gated vote: waiting for execution validation");
            }
            return Ok(());
        }

        // Optimistic Voting: vote immediately after Proposal validation.
        //
        // R1 vote signs (view, block_hash) — it does NOT commit to block validity.
        // The Proposal has already been fully verified: leader identity, BLS signature,
        // justify_qc aggregate signature, and HotStuff-2 safety rules.
        //
        // Block validity (EVM execution) is verified during finalization:
        //   - new_payload validates the block in reth's engine tree
        //   - FCU commits it to the canonical chain
        //   - If invalid: FCU fails → view change recovers
        //
        // This eliminates the ~300-500ms vote_delay caused by waiting for BlockData
        // arrival and new_payload completion before voting.
        tracing::info!(target: "n42::cl::proposal", view, block_hash = %proposal.block_hash, "optimistic vote: voting immediately after proposal validation");
        self.send_vote(view, proposal.block_hash)?;

        Ok(())
    }

    /// gov5's header vote (`tryHeaderVote`), under the two-phase gate only:
    /// Round 1 for the pending proposal once its header is known -- a real,
    /// non-zero parent recorded -- and extends its justify QC's block. The
    /// commit vote stays the execution attestation (held until the import,
    /// [`Self::process_prepare_qc`]). Returns whether it voted.
    ///
    /// Never under profile 1 (AM23): there Round 1 needs the deferred check
    /// and the parent's import, which a header alone does not show.
    pub(super) fn try_header_vote(&mut self) -> ConsensusResult<bool> {
        if !self.two_phase_vote_gate
            || !self.signing_profile.is_gov5()
            || self.vote_before_import
            || self.vote_rules.round1_needs_check()
        {
            return Ok(false);
        }
        let current = self.round_state.current_view();
        let Some((view, block_hash)) = self
            .pending_proposal
            .as_ref()
            .filter(|pending| pending.view == current && self.round_state.may_vote_in(pending.view))
            .map(|pending| (pending.view, pending.block_hash))
        else {
            return Ok(false);
        };
        if !self.imported_parents.get(&block_hash).is_some_and(|parent| *parent != B256::ZERO) {
            return Ok(false);
        }
        if !self.extends_justify(block_hash) {
            return Ok(false);
        }
        tracing::info!(target: "n42::interop::h2v4", view, %block_hash, "header vote: block header known and extends its justify QC's block, voting");
        self.send_vote(view, block_hash)?;
        Ok(true)
    }

    /// Processes a PrepareQC from the leader: validates the QC and sends a CommitVote.
    pub(super) fn process_prepare_qc(&mut self, pqc: PrepareQC) -> ConsensusResult<()> {
        let view = self.round_state.current_view();

        if pqc.view != view {
            return Err(ConsensusError::ViewMismatch {
                current: view,
                received: pqc.view,
            });
        }

        if pqc.qc.view != pqc.view {
            return Err(ConsensusError::ViewMismatch {
                current: pqc.view,
                received: pqc.qc.view,
            });
        }

        if pqc.qc.block_hash != pqc.block_hash {
            return Err(ConsensusError::BlockHashMismatch {
                expected: pqc.block_hash,
                got: pqc.qc.block_hash,
            });
        }

        let qc_set = self.resolve_qc_validator_set(&pqc.qc)?;
        super::quorum::verify_qc_with_profile(&pqc.qc, qc_set, self.signing_profile)?;
        self.note_qc_domain(&pqc.qc, n42_h2_primitives::consensus::QcDomain::Vote);
        // The committed-head rule before the lock, the record and the vote.
        if self.offer_verified_commits() {
            return Ok(());
        }
        self.note_certificate_signers(pqc.qc.view, &pqc.qc.signers);
        self.round_state.update_locked_qc(&pqc.qc);
        self.round_state.enter_pre_commit();

        if !self.is_local_validator_active_for_view(view) {
            tracing::debug!(
                target: "n42::cl::proposal",
                view,
                my_index = self.my_index,
                "observer (or stale my_index): skipping commit vote"
            );
            return Ok(());
        }

        tracing::debug!(target: "n42::cl::proposal", view, block_hash = %pqc.block_hash, "received valid PrepareQC, sending commit vote");

        if !self.round_state.may_commit_vote_in(view) {
            // Expected: a PrepareQC can arrive more than once (topic and
            // direct), and only the first copy yields a commit vote.
            tracing::debug!(target: "n42::cl::proposal", view,
                last_commit_voted = self.round_state.last_commit_voted_view(),
                "suppressed duplicate commit vote (already commit-voted in this view)");
            return Ok(());
        }
        if self.own_block_barred(&pqc.block_hash) {
            tracing::error!(target: "n42::interop::h2v4", view, block_hash = %pqc.block_hash, "no commit vote: this node built the block and its own execution layer called it INVALID");
            return Ok(());
        }
        // gov5's two-phase gate: the commit vote is the execution
        // attestation, held until the block is imported here (audit 2026-10
        // R2-C9). `on_block_imported` re-enters with the held PrepareQC.
        // Profile 1 (A13, AM19): held until this node's own import -- its
        // execution of the block -- whatever the gate; a check is not one.
        let held = if self.vote_rules.commit_vote_needs_own_import() {
            !self.executed_blocks.contains(&pqc.block_hash)
        } else {
            self.two_phase_vote_gate && !self.imported_blocks.contains(&pqc.block_hash)
        };
        if held {
            tracing::info!(target: "n42::interop::h2v4", view, block_hash = %pqc.block_hash, "two-phase vote: holding the commit vote until the block imports");
            // A proposal this node refused (its lock is on a sibling the set
            // never committed, AM37) asked for no import, and the held vote
            // would wait for one nobody starts. The PrepareQC certifies the
            // block: ask for its import here.
            let block_hash = pqc.block_hash;
            let asked = self.pending_changes_hashes.get(&block_hash).is_some();
            self.held_prepare_qc = Some(pqc);
            if !asked {
                tracing::info!(target: "n42::interop::h2v4", view, %block_hash, "certified block whose proposal was not taken: asking for its import");
                self.emit(EngineOutput::ExecuteBlock(block_hash))?;
            }
            return Ok(());
        }
        // AM35 (profile 1): and until the block's data is durable here, so
        // the commit QC this vote helps form names a block the voters can
        // serve after a crash. The lock is made durable below, with the vote.
        if !self.block_durable_for_commit(&pqc.block_hash) {
            let block_hash = pqc.block_hash;
            tracing::info!(target: "n42::interop::h2v4", view, %block_hash, "durable commit vote: holding the commit vote until the block is durable");
            self.held_prepare_qc = Some(pqc);
            return self.emit(EngineOutput::DurabilityWanted(block_hash));
        }
        // The committed-head rule (Profile 1), before the record and the
        // signature.
        if !self.committed_head_gate(pqc.block_hash, "commit_vote", super::committed_head::ChHold::CommitVote(Box::new(pqc.clone()))) {
            return Ok(());
        }
        // Persist before signing for the same crash-safety reason as R1.
        let previous = self.round_state.record_commit_vote(view);
        // A failed log write must not leave the watermark advanced: the
        // retry after the disk recovers would otherwise be refused.
        let lock = self.lock_for_log();
        let logged = self
            .vote_log
            .record_commit_vote(view, &lock)
            .inspect_err(|_| self.round_state.rollback_commit_vote(previous));
        let wrote = logged.is_ok();
        if !wrote {
            // The hold that released this vote is gone; retried before the
            // next event (v1.3.1).
            self.vote_log_retry = Some(super::state_machine::VoteLogRetry::CommitVote(Box::new(pqc.clone())));
        }
        self.note_vote_log(logged)?;
        if wrote && self.vote_rules.commit_vote_needs_durable_block() {
            // AM35 E9 trigger T2 (fixed text, matched by the cross-client
            // timed-kill gate): the block is durable and the lock is written;
            // the commit vote is signed next.
            tracing::info!(target: "n42::am35", view, block_hash = %pqc.block_hash, role = "follower", "commit vote released after durable lock");
        }

        // Bind this R2 commit-vote signature to the same changes_hash the
        // leader's proposal carried.
        let changes_hash = self.cached_changes_hash(&pqc.block_hash);
        let commit_msg = self
            .signing_profile
            .commit_message(view, pqc.block_hash, changes_hash);
        let commit_sig = self.signing_profile.sign(&self.secret_key, &commit_msg);
        self.note_own_signature(OwnKind::CommitVote, view, pqc.block_hash);
        let leader = self.leader_index_for_view(view);

        let commit_vote = n42_h2_primitives::consensus::CommitVote {
            view,
            block_hash: pqc.block_hash,
            voter: self.my_index,
            signature: commit_sig,
        };

        self.view_timing.commit_vote_sent = Some(std::time::Instant::now());
        self.emit(EngineOutput::SendToValidator(
            leader,
            ConsensusMessage::CommitVote(commit_vote),
        ))
    }

    /// Sends a Round 1 vote for the given view and block hash.
    ///
    /// Checks `last_voted_view` to prevent double-voting after crash recovery
    /// (fundamental BFT safety invariant).
    pub(super) fn send_vote(&mut self, view: ViewNumber, block_hash: B256) -> ConsensusResult<()> {
        if !self.is_local_validator_active_for_view(view) {
            tracing::debug!(
                target: "n42::cl::proposal",
                view,
                my_index = self.my_index,
                "observer (or stale my_index): skipping vote"
            );
            return Ok(());
        }
        if self.vote_floor().is_abstaining() {
            tracing::debug!(target: "n42::cl::proposal", view, floor = ?self.vote_floor().floor(), "abstaining: no vote");
            return Ok(());
        }
        if !self.round_state.may_vote_in(view) {
            tracing::warn!(
                target: "n42::cl::proposal",
                view,
                last_voted = self.round_state.last_voted_view(),
                vote_floor = ?self.round_state.vote_floor().floor(),
                "suppressed vote (already voted in this view, or under the AM43 vote floor)"
            );
            return Ok(());
        }
        if self.own_block_barred(&block_hash) {
            tracing::error!(target: "n42::interop::h2v4", view, %block_hash, "no Round-1 vote: this node built the block and its own execution layer called it INVALID");
            return Ok(());
        }
        // The committed-head rule (Profile 1): before the record and the
        // signature, so a refused or waiting vote leaves no trace.
        if !self.committed_head_gate(block_hash, "round1_vote", super::committed_head::ChHold::Round1 { view, block_hash }) {
            return Ok(());
        }
        // Record BEFORE signing/sending so a crash between record and send is safe
        // (we err on the side of not voting rather than double-voting). The
        // vote_log fsync MUST succeed before we sign — otherwise a crash after
        // signing but before record could let the recovered node re-vote.
        let previous = self.round_state.record_vote(view);
        // A failed log write must not leave the watermark advanced: the
        // retry after the disk recovers would otherwise be refused.
        let lock = self.lock_for_log();
        let logged = self
            .vote_log
            .record_vote(view, &lock)
            .inspect_err(|_| self.round_state.rollback_vote(previous));
        if logged.is_err() {
            // A deferred vote's release event does not come again; retried
            // before the next event (v1.3.1).
            self.vote_log_retry = Some(super::state_machine::VoteLogRetry::Round1Vote { view, block_hash });
        }
        self.note_vote_log(logged)?;

        let leader = self.leader_index_for_view(view);
        let vote_msg = self.signing_profile.vote_message(view, block_hash);
        let vote_sig = self.signing_profile.sign(&self.secret_key, &vote_msg);
        self.note_own_signature(OwnKind::Vote, view, block_hash);

        let vote = n42_h2_primitives::consensus::Vote {
            view,
            block_hash,
            voter: self.my_index,
            signature: vote_sig,
        };

        tracing::info!(target: "n42::cl::proposal", view, %block_hash, voter = self.my_index, target_leader = leader, "sending vote to leader");
        self.view_timing.vote_sent = Some(std::time::Instant::now());
        self.last_vote = Some(vote.clone());
        self.emit(EngineOutput::SendToValidator(
            leader,
            ConsensusMessage::Vote(vote),
        ))
    }

    /// Whether the AM35 gate lets a commit vote for `block_hash` go: off
    /// profile 1 always, on it once the node reported the block durable.
    pub(super) fn block_durable_for_commit(&self, block_hash: &B256) -> bool {
        !self.vote_rules.commit_vote_needs_durable_block() || self.durable_blocks.contains(block_hash)
    }

    /// AM35: the node reports `block_hash` durable (with its ancestors).
    /// Releases the follower's held commit vote (which still waits for the
    /// own import, if that has not landed) or the leader's own one.
    pub(super) fn on_block_durable(&mut self, block_hash: B256) -> ConsensusResult<()> {
        /// Durable blocks remembered; far more than the blocks in flight.
        const MAX_DURABLE_BLOCKS: usize = 256;
        if self.durable_blocks.insert(block_hash) {
            self.durable_fifo.push_back(block_hash);
            while self.durable_fifo.len() > MAX_DURABLE_BLOCKS {
                if let Some(oldest) = self.durable_fifo.pop_front() {
                    self.durable_blocks.remove(&oldest);
                }
            }
        }
        // The lock on this block may reach disk from now on.
        let _ = self.lock_for_log();
        let current = self.round_state.current_view();
        if self.held_prepare_qc.as_ref().is_some_and(|held| held.block_hash == block_hash)
            && let Some(held) = self.held_prepare_qc.take()
            && held.view == current
        {
            tracing::info!(target: "n42::interop::h2v4", view = held.view, %block_hash, "durable commit vote: block durable, casting the held commit vote");
            return self.process_prepare_qc(held);
        }
        self.release_leader_commit(block_hash, "own block durable")
    }

    /// Whether a block's Round-1 vote may go: on profile 1
    /// (`vote_gate_executed`) this node executed it and its includability
    /// check passed; otherwise it is imported or checked.
    pub(super) fn round1_ready(&self, block_hash: B256) -> bool {
        if self.vote_rules.round1_needs_own_execution() {
            self.executed_blocks.contains(&block_hash) && !self.not_includable_blocks.contains(&block_hash)
        } else {
            self.imported_blocks.contains(&block_hash)
        }
    }

    /// Whether a Round-1 vote that was released once and then held, or whose
    /// record failed, may still go: on profile 1 the execution layer may have
    /// refused the block, or found it not includable, since.
    pub(super) fn round1_not_withdrawn(&self, block_hash: B256) -> bool {
        !self.vote_rules.round1_needs_own_execution() || self.round1_ready(block_hash)
    }

    /// Withdraws a block's import evidence (see `ConsensusEvent::BlockRejected`).
    pub(super) fn on_block_rejected(&mut self, block_hash: B256) {
        self.executed_blocks.remove(&block_hash);
        if self.imported_blocks.remove(&block_hash) {
            self.imported_block_fifo.retain(|h| *h != block_hash);
            self.imported_parents.remove(&block_hash);
            tracing::warn!(target: "n42::interop::h2v4", %block_hash, "import evidence withdrawn: the execution layer refused a block this node had taken as checked");
        }
    }

    /// Handles the BlockImported event from the orchestrator (`executed`)
    /// and the BlockChecked one (not `executed`: checked, still executing).
    ///
    /// Native optimistic voting uses this as execution diagnostics. Gov5 H2
    /// participant mode also releases the matching deferred R1 vote here.
    pub(super) fn on_block_imported(&mut self, block_hash: B256, executed: bool) -> ConsensusResult<()> {
        if self.imported_blocks.insert(block_hash) {
            if self.imported_block_fifo.len() >= MAX_IMPORTED_BLOCKS {
                self.evict_oldest_imported_block();
            }
            self.imported_block_fifo.push_back(block_hash);
        }
        if executed {
            self.executed_blocks.insert(block_hash);
            self.release_leader_commit(block_hash, "own block imported")?;
        }

        // The commit vote the two-phase gate held for this block. Under
        // profile 1 only this node's own import releases it.
        let releases_commit = executed || !self.vote_rules.commit_vote_needs_own_import();
        if releases_commit
            && self.held_prepare_qc.as_ref().is_some_and(|held| held.block_hash == block_hash)
            && let Some(held) = self.held_prepare_qc.take()
                && held.view == self.round_state.current_view() {
                    tracing::info!(target: "n42::interop::h2v4", view = held.view, %block_hash, "two-phase vote: block imported, casting the held commit vote");
                    self.process_prepare_qc(held)?;
                }

        // edition-2021: N42-26 writes this as a let-chain. Resolving the
        // pending view first also ends the borrow of `self` before `send_vote`.
        let pending_vote_view = self
            .pending_proposal
            .as_ref()
            .filter(|pending| {
                pending.view == self.round_state.current_view()
                    && pending.block_hash == block_hash
                    && self.round_state.may_vote_in(pending.view)
            })
            .map(|pending| pending.view);
        let gated = self.signing_profile.is_gov5() || self.vote_rules.round1_needs_check();
        if self.vote_rules.round1_needs_own_execution() && !self.round1_ready(block_hash) {
            if pending_vote_view.is_some() {
                tracing::info!(target: "n42::interop::h2v4", %block_hash, executed, includable = !self.not_includable_blocks.contains(&block_hash), "profile 1: no Round-1 vote without this node's execution and a passed includability check");
            }
            return Ok(());
        }
        if let Some(view) = pending_vote_view.filter(|_| gated) {
            if !self.extends_justify(block_hash) {
                return Ok(());
            }
            tracing::info!(target: "n42::interop::h2v4", view, %block_hash, "import-gated vote: execution validated, sending vote");
            self.send_vote(view, block_hash)?;
            return Ok(());
        }
        // A block whose view has passed unvoted: a progress vote to that
        // view's leader, so its stragglers' grace can end (see
        // `withheld_votes`). Not a vote -- signed over another message -- and
        // nothing is recorded in the vote log.
        if let Some(at) = self.withheld_votes.iter().position(|w| w.block_hash == block_hash) {
            let withheld = self.withheld_votes.remove(at).expect("position just found");
            if self.is_local_validator_active_for_view(withheld.view) && !self.vote_floor().is_abstaining() {
                let leader = self.leader_index_for_view(withheld.view);
                let message = self.signing_profile.progress_vote_message(withheld.view, block_hash);
                let signature = self.signing_profile.sign(&self.secret_key, &message);
                tracing::debug!(target: "n42::cl::proposal", view = withheld.view, %block_hash, target_leader = leader, "imported after the view passed: progress vote to its leader");
                self.emit(EngineOutput::SendToValidator(
                    leader,
                    ConsensusMessage::Vote(n42_h2_primitives::consensus::Vote {
                        view: withheld.view,
                        block_hash,
                        voter: self.my_index,
                        signature,
                    }),
                ))?;
            }
        }
        Ok(())
    }

    /// The extends rule: a proposal's block has to be a child of the block its
    /// justify QC certifies. `is_safe_to_vote` compares views only, so without
    /// this a leader that never imported the certified block can propose a
    /// sibling of it from a stale head — and a quorum that votes on views
    /// alone commits that sibling next to a block it already committed. gov5
    /// refuses exactly this (`extendsJustify`); it wedges instead when a
    /// Rust quorum does not.
    ///
    /// A genesis justify (no block) certifies the genesis block: under
    /// profile 1 the proposal has to be its child (E6; gov5 refuses "block
    /// justified by the genesis QC does not extend genesis"), so a block on an
    /// uncertified block 1 -- one the fleet refused -- is not voted for. Off
    /// profile 1, or with the genesis block not named, it passes as before.
    /// An unknown parent abstains: gov5's
    /// rule passes it too, but gov5 only reaches the rule with the parent
    /// known (`tryHeaderVote` needs its `importedParents` entry), so neither
    /// client votes on a parent it cannot judge (audit 2026-10 A-2). The
    /// service records the parent of every block it imports or checks with a
    /// header, before the event that releases the vote.
    /// AM44 item 3's extends clause: `block_hash` extends the lock's block
    /// by hash links -- it is that block, its justify block is, or the lock's
    /// block is a known ancestor (parents recorded by `remember_parent`).
    /// Unknown ancestry is not an extension (the rank rule then decides);
    /// heights are never used.
    pub(super) fn extends_lock_block(&self, block_hash: B256, justify_block: B256) -> bool {
        /// Bounds the walk; the parents map holds far fewer entries.
        const MAX_ANCESTORS: usize = 1024;
        let lock_block = self.round_state.locked_qc().block_hash;
        if lock_block == B256::ZERO {
            return false;
        }
        let mut cursor = block_hash;
        for _ in 0..MAX_ANCESTORS {
            if cursor == lock_block || (cursor == block_hash && justify_block == lock_block) {
                return true;
            }
            match self.imported_parents.get(&cursor) {
                Some(parent) if *parent != B256::ZERO => cursor = *parent,
                _ => return false,
            }
        }
        false
    }

    /// The leader's side of the extends rule: why `block_hash` must not be
    /// proposed with `justify`, or `None` when it may. The justify's block
    /// is the genesis block for a genesis justify under profile 1 (as for
    /// the voters); with no block named the rule does not apply. A parent
    /// that is not recorded, or recorded as zero, refuses on profile 1 and
    /// passes elsewhere (as before); a recorded parent other than the
    /// justify's block refuses everywhere.
    pub(super) fn own_block_extends_justify_refusal(
        &self,
        block_hash: B256,
        justify: &QuorumCertificate,
    ) -> Option<&'static str> {
        let justify_block = if justify.block_hash != B256::ZERO {
            justify.block_hash
        } else if self.vote_rules.genesis_justify_extends_genesis() && self.genesis_block != B256::ZERO {
            self.genesis_block
        } else {
            return None;
        };
        match self.imported_parents.get(&block_hash).copied() {
            Some(parent) if parent != B256::ZERO => {
                (parent != justify_block).then_some("own_block_parent_not_justify_block")
            }
            Some(_) if self.vote_rules.round1_needs_check() => Some("own_block_parent_zero"),
            None if self.vote_rules.round1_needs_check() => Some("own_block_parent_unknown"),
            _ => None,
        }
    }

    pub(super) fn extends_justify(&self, block_hash: B256) -> bool {
        let Some(pending) = self.pending_proposal.as_ref() else {
            return true;
        };
        // P2P-OPEN row 3: each verified justify kept for this (view, block),
        // highest view first; the vote stands if one of them passes.
        pending
            .candidates()
            .into_iter()
            .any(|(justify_view, justify_block)| self.extends_one_justify(block_hash, pending, justify_view, justify_block))
    }

    /// [`Self::extends_justify`] for one kept justify of the pending
    /// proposal.
    fn extends_one_justify(
        &self,
        block_hash: B256,
        pending: &super::state_machine::PendingProposal,
        justify_view: ViewNumber,
        justify_block: B256,
    ) -> bool {
        // v1.3.1 R3 / AM44 item 3: the safe-to-vote rule is checked again
        // when the deferred vote is cast, not only when the proposal arrived:
        // the lock may have risen in between (a late QC adopted under AM38
        // item 1). At cast time the vote stands if the justify still ranks
        // (justify.view >= lock.view) or the block extends the lock's block
        // by hash links (HotStuff's safeNode clause): the block's own
        // PrepareQC arriving before its import moves the lock onto the very
        // block being voted (gov5 vector v6_round2_gate). Every deferred
        // Round-1 vote passes through here.
        if justify_view < self.round_state.locked_qc().view
            && !self.extends_lock_block(block_hash, justify_block)
        {
            tracing::warn!(target: "n42::interop::h2v4",
                view = pending.view, %block_hash, justify_view,
                locked_view = self.round_state.locked_qc().view,
                "deferred vote REFUSED: the justify QC is now below the lock (safe-to-vote re-check)"
            );
            return false;
        }
        // AM38 item 6. On profile 1 it is applied before the genesis-justify
        // shortcut, so no profile-1 vote skips it; elsewhere where it was.
        let profile1 = self.vote_rules.round1_needs_check();
        if profile1 && !self.header_view_admits_vote(block_hash, pending.view, justify_view, true) {
            return false;
        }
        let justify_block = if justify_block != B256::ZERO {
            justify_block
        } else if self.vote_rules.genesis_justify_extends_genesis() && self.genesis_block != B256::ZERO {
            self.genesis_block
        } else {
            return true;
        };
        if !profile1 && !self.header_view_admits_vote(block_hash, pending.view, justify_view, false) {
            return false;
        }
        let Some(parent) = self.imported_parents.get(&block_hash).copied() else {
            tracing::debug!(target: "n42::interop::h2v4",
                view = pending.view, %block_hash,
                "import-gated vote withheld: the block's parent is not known here"
            );
            return false;
        };
        // A zero parent is no parent: gov5 reads it as unknown, and so do
        // the harness's mock blocks.
        if parent == B256::ZERO {
            return true;
        }
        if parent != justify_block {
            tracing::warn!(target: "n42::interop::h2v4",
                view = pending.view, %block_hash, %parent, %justify_block,
                "import-gated vote REFUSED: proposal does not extend its justify QC's block"
            );
            return false;
        }
        true
    }

    /// AM38 item 6 at the vote: `justify.view < header.view <= view` and
    /// `leader(header.view) == leader(view)` for the pending proposal's
    /// block. With `fail_closed` (profile 1) a block whose header view is not
    /// recorded here gets no vote, as in gov5 (`profile1HeaderViewInRange`)
    /// and n42-26 (`check_vote_view`): the header may still arrive, and the
    /// vote is evaluated again on the block's next import event, the AM42
    /// entry or a vote-log retry. Without it (other profiles) an unknown
    /// header view passes, as before.
    fn header_view_admits_vote(
        &self,
        block_hash: B256,
        view: ViewNumber,
        justify_view: ViewNumber,
        fail_closed: bool,
    ) -> bool {
        #[cfg(test)]
        let fail_closed = fail_closed && !super::state_machine::am38_item6_test_switch::is_off();
        if fail_closed && self.header_views.get(&block_hash).is_none() {
            tracing::info!(target: "n42::interop::h2v4",
                view = view, %block_hash, justify_view,
                "import-gated vote withheld: the block's header view is not known here (AM38 item 6, profile 1)"
            );
            return false;
        }
        if let Some(header_view) = self.header_view_out_of_range(&block_hash, justify_view, view) {
            tracing::warn!(target: "n42::interop::h2v4",
                view = view, %block_hash, header_view, justify_view,
                "import-gated vote REFUSED: header view out of (justify view, proposal view] (AM38 item 6)"
            );
            return false;
        }
        if let Some((header_view, _, block_leader)) = self.header_view_foreign_leader(&block_hash, view) {
            tracing::warn!(target: "n42::interop::h2v4",
                view = view, %block_hash, header_view, block_leader,
                "import-gated vote REFUSED: not_proposer_block, the header view belongs to another leader (AM38 item 6)"
            );
            return false;
        }
        true
    }

    /// Drops the oldest import evidence, skipping the hash a deferred H2 vote is
    /// still waiting on.
    ///
    /// The block whose import releases the pending vote is not necessarily the
    /// most recent one imported: catching up delivers a burst of blocks, and 64
    /// of them are enough to push the awaited hash out. Losing that entry is
    /// terminal for the view rather than merely wasteful — the orchestrator
    /// deduplicates both block data and eager imports, so no second
    /// `BlockImported` ever arrives for a hash reth already executed, and the
    /// vote is never released. Rotating the live hash to the back keeps the
    /// cache bounded (by at most one extra entry) without stranding it.
    fn evict_oldest_imported_block(&mut self) {
        let live = self
            .pending_proposal
            .as_ref()
            .map(|pending| pending.block_hash);
        for _ in 0..self.imported_block_fifo.len() {
            let Some(oldest) = self.imported_block_fifo.pop_front() else {
                return;
            };
            if Some(oldest) == live {
                self.imported_block_fifo.push_back(oldest);
                continue;
            }
            self.imported_blocks.remove(&oldest);
            self.executed_blocks.remove(&oldest);
            self.not_includable_blocks.remove(&oldest);
            self.imported_parents.remove(&oldest);
            return;
        }
    }
}
