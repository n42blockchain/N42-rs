use n42_h2_primitives::consensus::{
    ConsensusMessage, EntryCertificate, JoinCertificate, NewView, Proposal, TimeoutCertificate, TimeoutMessage, ViewNumber,
};
use n42_h2_primitives::BlsSignature;

use alloy_primitives::B256;
use super::quorum::TimeoutCollector;
use super::round::Phase;
use super::adoption::{QcAdoption, QcCarrier};
use super::state_machine::{ConsensusEngine, EngineOutput};
use crate::validator::LeaderSelector;
use crate::error::{ConsensusError, ConsensusResult};

/// One Timeout's signature check, detached from the engine
/// ([`ConsensusEngine::timeout_signature_check`]).
#[derive(Clone)]
pub struct TimeoutSignatureCheck {
    profile: super::quorum::ConsensusSigningProfile,
    public_key: n42_h2_primitives::bls::BlsPublicKey,
    message: Vec<u8>,
    signature: n42_h2_primitives::bls::BlsSignature,
}

impl std::fmt::Debug for TimeoutSignatureCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimeoutSignatureCheck").field("profile", &self.profile).finish_non_exhaustive()
    }
}

impl TimeoutSignatureCheck {
    /// The BLS verification itself: a pairing, so run it off the event loop.
    pub fn verify(&self) -> bool {
        self.profile.verify_single(&self.public_key, &self.message, &self.signature)
    }
}

/// What a message's own signature says about the sender it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SenderSignature {
    /// It is the sender's.
    Good,
    /// It is not, or the sender is no member (for a proposal: not the leader)
    /// of the message's view.
    False,
    /// The validator set of the message's view is not known exactly.
    UnknownSet,
}

impl ConsensusEngine {
    /// The signature of a Timeout, against the set known exactly for its view.
    pub(super) fn timeout_sender(&self, timeout: &TimeoutMessage) -> SenderSignature {
        self.sender_signature(timeout.view, timeout.sender, &timeout.signature, || {
            self.signing_profile.timeout_message(timeout.view)
        })
    }

    /// The same for a NewView.
    pub(super) fn new_view_sender(&self, nv: &NewView) -> SenderSignature {
        self.sender_signature(nv.view, nv.leader, &nv.signature, || self.signing_profile.new_view_message(nv.view))
    }

    /// The same for a Proposal, whose proposer has to lead its view.
    pub(super) fn proposal_sender(&self, proposal: &Proposal) -> SenderSignature {
        let Some(set) = self.epoch_manager.known_validator_set_for_view(proposal.view) else {
            return SenderSignature::UnknownSet;
        };
        if proposal.proposer != LeaderSelector::leader_for_view_with_tenure(proposal.view, self.leader_tenure, set) {
            return SenderSignature::False;
        }
        self.sender_signature(proposal.view, proposal.proposer, &proposal.signature, || {
            self.signing_profile.proposal_message(proposal.view, proposal.block_hash, &proposal.validator_changes)
        })
    }

    fn sender_signature<M: AsRef<[u8]>>(
        &self,
        view: ViewNumber,
        sender: u32,
        signature: &BlsSignature,
        message: impl FnOnce() -> M,
    ) -> SenderSignature {
        let Some(set) = self.epoch_manager.known_validator_set_for_view(view) else {
            return SenderSignature::UnknownSet;
        };
        let good = set
            .get_public_key(sender)
            .is_ok_and(|key| self.signing_profile.verify_single(key, message().as_ref(), signature));
        if good { SenderSignature::Good } else { SenderSignature::False }
    }

    /// Whether `signature` is a false one; the message is then flagged
    /// unauthenticated (`what`), for the caller to count who brought it. A set
    /// not known yet is this node's gap, not the sender's fault: the message's
    /// certificate is then judged by itself.
    pub(super) fn sender_is_false(&mut self, view: ViewNumber, signature: SenderSignature, what: &'static str) -> bool {
        let is_false = signature == SenderSignature::False;
        if is_false {
            self.unauthenticated = Some((view, what));
        }
        is_false
    }

    /// Whether `timeout`'s own signature is its sender's over the timeout
    /// message of its view, under this engine's signing profile and the
    /// validator set for that view. Changes nothing: the AM42 transport's
    /// receiver (`/rpc/consensus_msg/1`) checks it before any state change.
    pub fn verify_timeout_signature(&self, timeout: &TimeoutMessage) -> bool {
        self.timeout_signature_check(timeout).is_some_and(|check| check.verify())
    }

    /// The inputs of [`Self::verify_timeout_signature`], owned, so the
    /// pairing can run off the thread that holds the engine. `None` when
    /// the sender is not in the validator set for the timeout's view.
    pub fn timeout_signature_check(&self, timeout: &TimeoutMessage) -> Option<TimeoutSignatureCheck> {
        let set = self.validator_set_for_view(timeout.view);
        let public_key = set.get_public_key(timeout.sender).ok()?.clone();
        Some(TimeoutSignatureCheck {
            profile: self.signing_profile,
            public_key,
            message: self.signing_profile.timeout_message(timeout.view),
            signature: timeout.signature.clone(),
        })
    }

    /// Verifies and collects a timeout vote for a bounded future view.
    ///
    /// A lone future timeout never changes the local view. Any receiver may aggregate a quorum of distinct, verified timeout
    /// signatures into a TC and advance. Validator-set lookup is strict so an
    /// unstaged future epoch can never be verified using the current set as a
    /// fallback.
    pub(super) fn collect_future_timeout(
        &mut self,
        timeout: TimeoutMessage,
    ) -> ConsensusResult<bool> {
        let current_view = self.round_state.current_view();
        if timeout.view <= current_view
            || timeout.view > current_view.saturating_add(super::state_machine::FUTURE_VIEW_WINDOW)
        {
            return Ok(false);
        }

        // A sender's timeout for this view that is already verified, counted
        // and in the future buffer (which is what fills the view's own
        // collector once the node enters it): every further copy (gossip
        // multi-path, direct stream) is handled here, before any pairing and
        // without another relay. Relaying each duplicate would rebuild the
        // relay storm the current-view path in `process_timeout` was fixed
        // for. A counted timeout the buffer refused or later evicted is not
        // handled here: the copy goes on, is not relayed again (the relay
        // follows a successful add) and is offered to the buffer.
        let counted = self
            .future_timeout_collectors
            .get(&timeout.view)
            .is_some_and(|collector| collector.has_timeout_from(timeout.sender));
        if counted && self.future_timeout_buffered(timeout.view, timeout.sender) {
            self.take_higher_timeout_qc(&timeout, QcCarrier::AboveView)?;
            return Ok(true);
        }

        let Some(view_set) = self
            .epoch_manager
            .known_validator_set_for_view(timeout.view)
            .cloned()
        else {
            tracing::debug!(target: "n42::cl::timeout",
                current_view,
                timeout_view = timeout.view,
                "buffering future timeout without aggregating: validator set is not known exactly"
            );
            return Ok(false);
        };
        // The view this timeout's TC leads to (rotate-on-timeout aware).
        let next_view = self.view_after_tc(timeout.view);
        let Some(next_view_set) = self
            .epoch_manager
            .known_validator_set_for_view(next_view)
            .cloned()
        else {
            tracing::debug!(target: "n42::cl::timeout",
                current_view,
                timeout_view = timeout.view,
                next_view,
                "buffering future timeout without aggregating: next-view validator set is not known exactly"
            );
            return Ok(false);
        };

        let pk = view_set.get_public_key(timeout.sender)?;
        let msg = self.signing_profile.timeout_message(timeout.view);
        if !self
            .signing_profile
            .verify_single(pk, &msg, &timeout.signature)
        {
            // Nothing of a message with a false signature is used, its
            // certificate neither.
            return Err(ConsensusError::InvalidSignature {
                view: timeout.view,
                validator_index: timeout.sender,
            });
        }
        self.verify_embedded_qc(&timeout.high_qc)?;
        if self.offer_verified_commits() {
            return Ok(true);
        }
        // AM38 item 1: a verified Timeout QC raises the lock (never lowers
        // it). AM48 1.2: in place only below the view; one at or above it
        // moves the view -- by the TC this Timeout completes (1.3), or by the
        // QC jump the caller takes when this returns `false`
        // (`try_qc_view_jump`), which also covers a weak-sync join the QC
        // would end above (1.7).
        let carried_qc = timeout.high_qc.clone();
        if carried_qc.view < current_view {
            self.round_state.update_locked_qc(&carried_qc);
        }

        // From the set this branch just established is known exactly, not
        // from the engine's fallback resolver; the tenure is the only thing
        // added to the original rule here.
        let next_leader = LeaderSelector::leader_for_view_with_tenure(
            next_view,
            self.leader_tenure,
            &next_view_set,
        );
        let local_timeout_index = view_set.index_of_public_key(&self.local_public_key);
        let local_next_index = next_view_set.index_of_public_key(&self.local_public_key);

        let recovery_timeout = timeout.clone();
        let latest = self.future_timeout_views.entry(timeout.sender).or_insert(timeout.view);
        *latest = (*latest).max(timeout.view);
        let collector = self
            .future_timeout_collectors
            .entry(timeout.view)
            .or_insert_with(|| TimeoutCollector::new(timeout.view, view_set.len()));
        match collector.add_verified_timeout(timeout.sender, timeout.signature, timeout.high_qc) {
            Ok(()) => {}
            // Counted already but missing from the buffer (see above): the
            // caller buffers this verified copy.
            Err(ConsensusError::DuplicateVote { .. }) => {
                collector.raise_high_qc(recovery_timeout.sender, &carried_qc);
                return Ok(false);
            }
            Err(error) => return Err(error),
        }

        // Relay only the first verified copy from this sender, after it is
        // counted, so a duplicate can never be fanned out again.
        if local_timeout_index != Some(recovery_timeout.sender)
            && local_next_index != Some(next_leader)
        {
            self.emit(EngineOutput::SendToValidator(
                next_leader,
                ConsensusMessage::Timeout(recovery_timeout.clone()),
            ))?;
        }
        let Some(collector) = self.future_timeout_collectors.get(&recovery_timeout.view) else {
            return Ok(true);
        };

        let quorum_size = view_set.quorum_size();
        if !collector.has_quorum(quorum_size) {
            // gov5's weak synchronizer (`handleFutureViewTimeout`): once f+1
            // distinct validators reported future views, at least one is
            // honest, and the (f+1)-th highest view has f+1 reports at or
            // above it. Join that bounded view; this installs no QC or TC
            // and commits nothing. Requiring f+1 reports of one exact view
            // left validators restarted at scattered views stalled for good
            // (audit 2026-10 round 2, R2-C1).
            let threshold = view_set.fault_tolerance() as usize + 1;
            if local_timeout_index.is_none() {
                return Ok(false);
            }
            let Some(target) = self.weak_sync_target(current_view, threshold) else {
                return Ok(false);
            };
            // AM48 1.7: a join this Timeout's QC would end above its target
            // (1.2: enter `hqc + 1`) is a QC entry: the caller's QC jump
            // enters `hqc + 1`, resets `c` and times nothing out at once.
            if carried_qc.view.saturating_add(1) > target {
                return Ok(false);
            }
            // v1.4 V14-1: the join is entered by the JC of the f + 1
            // Timeouts it joined on, journalled with the view before the
            // E7a Timeout record of the view. When a signature is no longer
            // held (pruned with its collector) the node joins as v1.3 does,
            // with the view alone: E does not rise, so once it signs in the
            // joined view it answers no view request (E < S) until a later
            // journalled entry. Liveness as before, never a false E.
            match self.join_certificate(target, threshold) {
                Some(jc) => self.advance_to_view_by(target, EntryCertificate::Jc(jc))?,
                None => {
                    tracing::warn!(target: "n42::cl::timeout", target,
                        "weak-sync join without its f+1 Timeout signatures; joining without a journalled JC");
                    self.advance_to_view(target)?;
                }
            }
            // AM48 1.2: the QC is below the joined view now, so in place.
            self.adopt_verified_qc_by(&carried_qc, QcCarrier::AboveView)?;
            // Buffered certificates may already have advanced beyond the
            // target. Do not time out that newer view on this older report.
            if self.current_view() != target {
                return Ok(target == recovery_timeout.view);
            }
            if target != recovery_timeout.view {
                // This report is for a later view: the caller buffers it.
                self.on_timeout()?;
                return Ok(false);
            }
            self.process_timeout(recovery_timeout)?;
            if self.current_view() == target {
                self.on_timeout()?;
            }
            return Ok(true);
        }

        let tc = collector.build_tc_with_profile(&view_set, self.signing_profile)?;
        self.future_timeout_collectors.remove(&timeout.view);
        tracing::info!(target: "n42::cl::timeout",
            local_view = current_view,
            timeout_view = timeout.view,
            next_view,
            "future timeout quorum formed a TC; recovering split-view validators"
        );
        self.advance_with_tc(tc, next_view)?;
        Ok(true)
    }

    /// The (f+1)-th highest future view reported by distinct senders, if
    /// `threshold` (f+1) senders reported one above `current_view`.
    fn weak_sync_target(&mut self, current_view: u64, threshold: usize) -> Option<u64> {
        self.future_timeout_views.retain(|_, view| *view > current_view);
        if threshold == 0 || self.future_timeout_views.len() < threshold {
            return None;
        }
        let mut views: Vec<u64> = self.future_timeout_views.values().copied().collect();
        views.sort_unstable_by(|a, b| b.cmp(a));
        Some(views[threshold - 1])
    }

    /// v1.4 V14-1: the join certificate of a weak-sync join to `target`:
    /// the top `threshold` (f + 1) senders by their highest future view,
    /// each with its Timeout signature at that view, aggregated. Their
    /// minimum view is `target` (the (f+1)-th highest), so the JC enters it.
    /// `None` when a signature is no longer held.
    pub(super) fn join_certificate(&self, target: u64, threshold: usize) -> Option<JoinCertificate> {
        let mut senders: Vec<(u64, u32)> = self
            .future_timeout_views
            .iter()
            .filter(|(_, view)| **view >= target)
            .map(|(sender, view)| (*view, *sender))
            .collect();
        senders.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        senders.truncate(threshold);
        if threshold == 0 || senders.len() < threshold || senders.iter().map(|entry| entry.0).min() != Some(target) {
            return None;
        }
        let mut signatures = Vec::with_capacity(senders.len());
        for &(view, sender) in &senders {
            signatures.push(self.future_timeout_collectors.get(&view)?.timeout_signature(sender)?);
        }
        let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&signatures).ok()?;
        Some(JoinCertificate::new(senders.into_iter().map(|(view, sender)| (sender, view)).collect(), aggregate))
    }

    /// Whether the future buffer holds a timeout from `sender` for `view`.
    fn future_timeout_buffered(&self, view: u64, sender: u32) -> bool {
        self.future_msg_buffer.iter().any(|(buffered_view, msg)| {
            *buffered_view == view
                && matches!(msg, ConsensusMessage::Timeout(t) if t.sender == sender)
        })
    }

    /// Verifies a QC embedded in a timeout or NewView message.
    /// The genesis QC (view 0, zero block hash, no signers) carries no
    /// signatures and is accepted as is; any other view-0 QC is refused. It
    /// never lowers the lock: `update_locked_qc` only moves to a higher view.
    ///
    /// The R2 commit-domain fallback in `verify_qc_any_domain_with_profile` reads the
    /// cached `changes_hash` for this QC's block; on cache miss it falls back
    /// to zero (acceptable: a TC's high_qc usually points at an already
    /// committed block whose proposal is no longer in the pending cache).
    pub(super) fn verify_embedded_qc(
        &self,
        qc: &n42_h2_primitives::consensus::QuorumCertificate,
    ) -> ConsensusResult<()> {
        self.verify_embedded_qc_with(qc, None)
    }

    /// [`Self::verify_embedded_qc`] with the Commit-domain changes hash the
    /// sender names (`None`: the local cache, else zero).
    pub(super) fn verify_embedded_qc_with(
        &self,
        qc: &n42_h2_primitives::consensus::QuorumCertificate,
        changes_hash: Option<B256>,
    ) -> ConsensusResult<()> {
        if qc.view == 0 {
            if !crate::wire_bridge::is_engine_genesis_qc(qc) {
                return Err(crate::error::ConsensusError::InvalidQC {
                    view: 0,
                    reason: "a view-0 QC that is not the genesis QC".to_string(),
                });
            }
            // The genesis QC is the high QC of a member that has seen no
            // other (fresh or restarted); gov5 counts its timeout. The lock
            // only moves to a higher view (`update_locked_qc`), so it cannot
            // move back to genesis (audit 2026-10 R2-C5).
            return Ok(());
        }
        self.verify_qc_any_domain_or_known_with(qc, changes_hash)
    }

    /// AM38 item 1 for a timeout of a past view: its high QC raises the lock
    /// when it is higher and verifies (E11); one that does not verify is
    /// ignored. Verified only when it would move the lock, so repeats and
    /// lower QCs cost no BLS check.
    ///
    /// The QC may be a PrepareQC or a CommitQC (the lock holds either:
    /// `RoundState::commit`, Decide), exactly as a TC's high QC may. Both
    /// are safe to lock on: a CommitQC of view v names the block of view v's
    /// PrepareQC (honest members commit-vote only for it), so it locks the
    /// same block at the same view. Raising the lock only narrows what this
    /// node votes for, so it can cost liveness at worst, never safety.
    ///
    /// AM48 1.2: the late Timeout is a message for a view below this one, so
    /// a QC at or below the view is raised in place and one above it enters
    /// `qc.view + 1` (a relay can attach a newer QC to an old Timeout).
    ///
    /// The sender's signature is looked at first, and only when the QC would
    /// act. Returns whether the message may be used further: `false` only
    /// when its signature is false, which is then flagged unauthenticated.
    pub(super) fn adopt_timeout_qc(&mut self, timeout: &TimeoutMessage) -> ConsensusResult<bool> {
        if self.qc_would_act(&timeout.high_qc, QcCarrier::AtOrBelowView)
            && self.sender_is_false(timeout.view, self.timeout_sender(timeout), "late timeout signature")
        {
            return Ok(false);
        }
        match self.adopt_qc_by(&timeout.high_qc, QcCarrier::AtOrBelowView)? {
            QcAdoption::Unchanged => {}
            QcAdoption::RaisedInPlace => tracing::info!(target: "n42::cl::timeout",
                timeout_view = timeout.view, sender = timeout.sender, qc_view = timeout.high_qc.view,
                "a late timeout carries a higher lock; adopted"),
            QcAdoption::Entered => tracing::info!(target: "n42::cl::timeout",
                timeout_view = timeout.view, sender = timeout.sender, qc_view = timeout.high_qc.view,
                "a late timeout carries a QC above the view; entered the view after it (AM48 1.2)"),
            QcAdoption::Unverified => tracing::debug!(target: "n42::cl::timeout",
                timeout_view = timeout.view, sender = timeout.sender, qc_view = timeout.high_qc.view,
                "a late timeout's QC does not verify; ignored"),
        }
        Ok(true)
    }

    /// A further copy of a Timeout already counted, for this view or a later
    /// one. Its sender signs the view alone, so the copy counted first may
    /// stand beside an older high QC than this one. A higher QC that verifies
    /// takes the place: in the collector, so that a TC names it, in the
    /// buffered copy the replay reads, and in the lock (AM38 item 1, AM48
    /// 1.2). The sender stays counted once and the copy is not relayed. A
    /// copy whose QC is not higher costs no BLS check and changes nothing.
    /// A copy under another signature is false and changes nothing either.
    ///
    /// On profile 1 the copy was checked beside the loop before it came here
    /// ([`super::message_check`]): who brought a false one paid there, and the
    /// QC's check is found in memory, not made again.
    fn take_higher_timeout_qc(&mut self, timeout: &TimeoutMessage, carrier: QcCarrier) -> ConsensusResult<()> {
        let current = timeout.view == self.round_state.current_view();
        let collector =
            if current { self.timeout_collector.as_ref() } else { self.future_timeout_collectors.get(&timeout.view) };
        if !collector.is_some_and(|c| c.has_lower_qc_than(timeout.sender, &timeout.signature, timeout.high_qc.view)) {
            return Ok(());
        }
        self.verify_embedded_qc(&timeout.high_qc)?;
        if self.offer_verified_commits() {
            return Ok(());
        }
        let collector = if current {
            self.timeout_collector.as_mut()
        } else {
            self.future_timeout_collectors.get_mut(&timeout.view)
        };
        if let Some(collector) = collector {
            collector.raise_high_qc(timeout.sender, &timeout.high_qc);
        }
        for (view, message) in &mut self.future_msg_buffer {
            if let ConsensusMessage::Timeout(buffered) = message
                && *view == timeout.view
                && buffered.sender == timeout.sender
                && buffered.high_qc.view < timeout.high_qc.view
            {
                buffered.high_qc = timeout.high_qc.clone();
            }
        }
        self.adopt_verified_qc_by(&timeout.high_qc, carrier)?;
        Ok(())
    }

    /// The lock-only adoption shared by a late Timeout's high QC
    /// ([`Self::adopt_timeout_qc`]) and the justify QC of a refused
    /// proposal at or below the current view
    /// (`hand_refused_proposal_qc_to_standalone_path`): a QC not above the
    /// lock is not verified and changes nothing (`Ok(false)`); one above it
    /// is verified ([`Self::verify_embedded_qc`], either domain against its
    /// view's set) and raises the lock (`Ok(true)`). Never moves the view,
    /// never touches the consecutive-timeout counter, never votes. A QC that
    /// does not verify is returned as the error, nothing changed.
    pub(super) fn raise_lock_in_place(
        &mut self,
        qc: &n42_h2_primitives::consensus::QuorumCertificate,
    ) -> ConsensusResult<bool> {
        // AM48 1.1: never above the view; a QC above it is an entry, not an
        // in-place raise (the callers route it to the QC jump).
        if qc.view <= self.round_state.locked_qc().view || qc.view > self.round_state.current_view() {
            return Ok(false);
        }
        self.verify_embedded_qc(qc)?;
        self.round_state.update_locked_qc(qc);
        Ok(true)
    }

    /// AM38 item 1 for a QC that arrived outside a consensus message (the
    /// committed QC in the header of a block fetched by hash or by range):
    /// raises the lock when it is higher and verifies under either domain
    /// against its view's set. Returns whether the lock moved. Never moves
    /// the view, commits nothing, and (AM35) a lock on a block not durable
    /// here is not what [`ConsensusEngine::persistable_lock`] writes.
    /// AM48 1.1: a QC above the current view is not adopted here (it would
    /// leave the lock above the view); it takes a road that enters the view
    /// after it ([`Self::adopt_qc_by`]).
    pub fn adopt_qc(&mut self, qc: &n42_h2_primitives::consensus::QuorumCertificate) -> bool {
        if qc.view == 0 || qc.view <= self.round_state.locked_qc().view || qc.view > self.round_state.current_view() {
            return false;
        }
        if let Err(err) = self.verify_qc_any_domain_or_known(qc) {
            tracing::debug!(target: "n42::cl::timeout", qc_view = qc.view, %err, "a carried QC does not verify; not adopted");
            return false;
        }
        self.note_certificate_signers(qc.view, &qc.signers);
        self.round_state.update_locked_qc(qc);
        true
    }

    /// [`Self::adopt_qc`] for a QC the caller verified with this engine
    /// ([`Self::verify_sync_anchor_qc`], [`Self::verify_header_qc`]): no
    /// second BLS check on the catch-up path (a range pull's QCs).
    ///
    /// AM48 1.2: a QC at or below the view raises the lock in place; one
    /// above it is held, not locked, until the pull ends and
    /// [`Self::enter_after_lock`] enters by the highest one held. Returns
    /// whether the QC was taken (raised the lock, or is now the highest
    /// held).
    pub fn adopt_verified_qc(&mut self, qc: &n42_h2_primitives::consensus::QuorumCertificate) -> bool {
        if self.is_void_qc(qc) {
            return false;
        }
        self.note_own_quorum(qc);
        if qc.view == 0 || qc.view <= self.round_state.locked_qc().view {
            return false;
        }
        if qc.view > self.round_state.current_view() {
            if self.entry.pulled_qc.as_ref().is_some_and(|held| held.view >= qc.view) {
                return false;
            }
            self.entry.pulled_qc = Some(qc.clone());
            return true;
        }
        self.note_certificate_signers(qc.view, &qc.signers);
        self.round_state.update_locked_qc(qc);
        true
    }

    /// Records `domain` as the domain `qc` verified in, when the caller's
    /// verification did not record one (a sync anchor, checked off the
    /// engine: the commit domain over the zero changes hash). A domain
    /// already recorded is kept. The V14-1 entry journal names it.
    pub fn note_verified_qc_domain(
        &self,
        qc: &n42_h2_primitives::consensus::QuorumCertificate,
        domain: n42_h2_primitives::consensus::QcDomain,
    ) {
        if self.qc_domain(qc).is_known() {
            // The record is kept; the certificate names its block again.
            self.name_certified(qc);
        } else {
            self.record_qc_domain(qc, domain);
        }
    }

    /// [`Self::adopt_verified_qc`] for a single QC fetched by catch-up (a
    /// `commit_qc/1` answer, a block fetched by hash), then the QC view
    /// jump: with the view at or below `qc.view` the engine enters
    /// `qc.view + 1`, exactly as for a QC carried by a future-view message
    /// (journalled with the QC before anything is done in the view; the vote
    /// floor still decides every vote and proposal). Without it a fleet
    /// whose members all start fresh on a snapshot sits at view 1 with the
    /// chain's lock, and only TCs move it. `domain`: see
    /// [`Self::note_verified_qc_domain`]. Returns whether the lock moved and
    /// whether the view moved.
    pub fn adopt_verified_qc_and_enter(
        &mut self,
        qc: &n42_h2_primitives::consensus::QuorumCertificate,
        domain: Option<n42_h2_primitives::consensus::QcDomain>,
    ) -> ConsensusResult<(bool, bool)> {
        if qc.view == 0 {
            return Ok((false, false));
        }
        if let Some(domain) = domain {
            self.note_verified_qc_domain(qc, domain);
        }
        // AM48 1.2: a commit-QC pull or the CP1 anchor -- a QC at the view
        // moves it, like one above; the lock follows the entry's write.
        let adoption = self.adopt_verified_qc_by(qc, QcCarrier::AboveView)?;
        Ok((adoption.lock_moved(), adoption == QcAdoption::Entered))
    }

    /// The QC view jump by the lock, for a pull that raised it block by
    /// block ([`Self::adopt_verified_qc`] on each pulled header's QC): enters
    /// `locked_qc.view + 1` when that is above the view, journalled with the
    /// lock. Every lock is a QC this engine verified or formed. Once per
    /// pull rather than once per pulled block: a journal write per block
    /// would slow the pull, and a view that moves every block keeps the
    /// service's step from yielding between batches. Returns whether the
    /// view moved.
    ///
    /// AM48 1.2: the pull's QCs above the view were held, not locked
    /// ([`Self::adopt_verified_qc`]); the highest held one (or the lock, when
    /// it is higher) is adopted here, entering the view after it with the
    /// lock raised only after the entry's write. A failed write keeps the
    /// held QC for the next try and changes nothing else.
    pub fn enter_after_lock(&mut self) -> ConsensusResult<bool> {
        let held = self.entry.pulled_qc.take();
        let lock = self.round_state.locked_qc().clone();
        let best = match held {
            Some(held) if held.view > lock.view => held,
            _ => lock,
        };
        match self.adopt_verified_qc_by(&best, QcCarrier::AboveView) {
            Ok(adoption) => Ok(adoption == QcAdoption::Entered),
            Err(err) => {
                if best.view >= self.round_state.current_view() && best != *self.round_state.locked_qc() {
                    self.entry.pulled_qc = Some(best);
                }
                Err(err)
            }
        }
    }

    /// Handles a view timeout triggered by the pacemaker.
    pub fn on_timeout(&mut self) -> ConsensusResult<()> {
        if self.offer_verified_commits() {
            return Ok(());
        }
        let view = self.round_state.current_view();

        // Observer guard: if our local key is not a validator for this view
        // (or my_index is stale and points at someone else's key), do not
        // broadcast a timeout. Sending one would carry our signature under
        // a foreign sender index, fail BLS verification on every receiver,
        // and stall the network.
        if !self.is_local_validator_active_for_view(view) {
            tracing::debug!(
                target: "n42::cl::timeout",
                view,
                my_index = self.my_index,
                "observer (or stale my_index): skipping timeout broadcast"
            );
            self.round_state.timeout();
            self.arm_timed_out_view_timer(view);
            return Ok(());
        }

        // An abstaining member signs nothing: its timer only looks again. The
        // view ends by a certificate of the others. Its lock goes on the disk
        // here, where another member's goes with what it signs.
        if self.vote_floor().is_abstaining() {
            let lock = self.lock_for_log();
            if let Err(error) = self.vote_log.record_lock(&lock) {
                tracing::warn!(target: "n42::cl::timeout", view, %error, "abstaining: the lock is not on the disk");
            }
            tracing::debug!(target: "n42::cl::timeout", view, "abstaining: no Timeout");
            self.arm_rebroadcast_timer(view);
            return Ok(());
        }

        if self.round_state.phase() == Phase::TimedOut {
            // Already timed out in this view: reset pacemaker and re-broadcast timeout.
            // Re-broadcasting ensures validators who missed the first message (network
            // jitter, late join) can still collect our vote for TC formation.
            tracing::warn!(target: "n42::cl::timeout", view, "view timed out (repeat, re-broadcasting timeout)");
            self.arm_rebroadcast_timer(view);

            let timeout_msg = self.sign_own_timeout(view)?;
            self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(
                timeout_msg,
            )))?;
            // The first Timeout may not have come this far (a failed write).
            self.time_out_views_behind()?;
            // This view's vote again: a vote is sent once, and a leader that
            // missed it forms no QC. Not to ourselves as the leader (gov5
            // `timeout.go`; audit 2026-10 round 3, R3-C3).
            let leader = self.leader_index_for_view(view);
            // Re-sent only while the committed-head rule still allows its
            // block (the Timeout above is never gated), and not for an own
            // block found INVALID since.
            if let Some(vote) = self.last_vote.as_ref().filter(|vote| {
                vote.view == view
                    && leader != self.my_index
                    && !self.own_block_barred(&vote.block_hash)
                    && self.committed_head_verdict(vote.block_hash) == super::committed_head::ChVerdict::Allow
            }) {
                let vote = vote.clone();
                self.emit(EngineOutput::SendToValidator(leader, ConsensusMessage::Vote(vote)))?;
            }

            // Check if quorum was reached while we were waiting (messages may have
            // arrived between repeats). A quorum can advance even without the next leader.
            let quorum_size = self.validator_set_for_view(view).quorum_size();
            let next_view = self.view_after_tc(view);
            // edition-2021: N42-26 writes this as a let-chain.
            let collector_has_quorum = self
                .timeout_collector
                .as_ref()
                .is_some_and(|collector| collector.has_quorum(quorum_size));
            if collector_has_quorum {
                self.try_form_tc_and_advance(view, next_view)?;
            }
            return Ok(());
        }

        tracing::warn!(target: "n42::cl::timeout", view, "view timed out");
        self.round_state.timeout();

        // Reset pacemaker BEFORE processing to prevent the select! loop from spinning
        // on a deadline that stays in the past. If process_timeout forms a TC and calls
        // advance_to_view, the pacemaker will be reset again — a harmless double reset.
        // From here the timer paces re-sends at the base rate (AM42 item 2).
        self.arm_rebroadcast_timer(view);

        // Clear pending block data: similar to Tendermint's "prevote nil".
        self.pending_proposal = None;
        if !self.signing_profile.is_gov5() && !self.vote_rules.round1_needs_check() {
            self.imported_blocks.clear();
            self.imported_block_fifo.clear();
            self.executed_blocks.clear();
        }

        // Preserve any timeouts already collected from validators who timed out before us.
        // Unconditional replacement would discard those votes, potentially preventing
        // quorum from ever being reached (permanent stall).
        let n_validators = self.validator_set_for_view(view).len();
        self.timeout_collector
            .get_or_insert_with(|| TimeoutCollector::new(view, n_validators));

        let timeout_msg = self.sign_own_timeout(view)?;

        self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(
            timeout_msg.clone(),
        )))?;

        self.process_timeout(timeout_msg)?;
        // The record of this Timeout covers the views behind as well.
        self.time_out_views_behind()
    }

    /// This node's Timeout for `view`, signed only after the vote log holds
    /// it (E7a): from here on it casts no Round-1 vote and no commit vote in
    /// `view`, across a restart too. A failed write raises nothing and sends
    /// nothing; the next firing of the timer tries again.
    fn sign_own_timeout(&mut self, view: u64) -> ConsensusResult<TimeoutMessage> {
        let previous = self.round_state.record_timeout(view);
        let lock = self.lock_for_log();
        let logged = self
            .vote_log
            .record_timeout(view, &lock)
            .inspect_err(|_| self.round_state.rollback_timeout(previous));
        self.note_vote_log(logged)?;
        // Said once: a repeat is the same signature.
        if self.last_own_timeout_view != Some(view) {
            super::own_key::log_own_signature("timeout", view, None);
        }
        self.last_own_timeout_view = Some(self.last_own_timeout_view.map_or(view, |at| at.max(view)));
        Ok(self.own_timeout_message(view))
    }

    pub(super) fn own_timeout_message(&self, view: u64) -> TimeoutMessage {
        let message = self.signing_profile.timeout_message(view);
        let signature = self.signing_profile.sign(&self.secret_key, &message);
        TimeoutMessage {
            view,
            high_qc: self.round_state.locked_qc().clone(),
            sender: self.my_index,
            signature,
        }
    }

    /// Keeps the highest TC this node formed or verified (AM42 item 1).
    pub(super) fn note_high_tc(&mut self, tc: &TimeoutCertificate) {
        if self.high_tc.as_ref().is_none_or(|known| tc.view > known.view) {
            self.high_tc = Some(tc.clone());
        }
    }

    /// AM42 item 1, the answer half: a Timeout for a view this node has left
    /// comes from a member behind it (restarted at a stored view, or just out
    /// of catch-up). It is answered, once per sender and view, with this
    /// node's last Timeout, which the service sends with the highest TC: the
    /// laggard jumps on the TC in one round trip instead of waiting for a
    /// re-broadcast. At most one answer per (sender, view this node is in);
    /// the record of views below the current one is pruned, so it holds at
    /// most one entry per validator. The answer is a signature this
    /// node already gave, so it commits to nothing new.
    pub(super) fn answer_stale_timeout(&mut self, timeout: &TimeoutMessage) -> ConsensusResult<()> {
        let Some(own) = self.last_own_timeout_view.filter(|_| !self.vote_floor().is_abstaining()) else {
            return Ok(());
        };
        let current = self.round_state.current_view();
        if timeout.sender == self.my_index
            || own <= timeout.view
            || u64::from(timeout.sender) >= self.validator_set_for_view(current).len() as u64
            || !self.is_local_validator_active_for_view(own)
        {
            return Ok(());
        }
        self.stale_timeout_answered.retain(|(_, view)| *view >= current);
        if self.stale_timeout_answered.contains(&(timeout.sender, current)) {
            return Ok(());
        }
        // One answer per member and view: a message that is not that
        // member's must not use it up.
        if self.sender_is_false(timeout.view, self.timeout_sender(timeout), "late timeout signature") {
            return Ok(());
        }
        // The lock may have become durable since this node's Timeout was
        // recorded: it is on the disk before it is named in another one.
        self.write_lock()?;
        if self.signs_nothing() {
            return Ok(());
        }
        self.stale_timeout_answered.insert((timeout.sender, current));
        tracing::info!(target: "n42::cl::timeout", sender = timeout.sender, sender_view = timeout.view, own_timeout_view = own,
            current_view = current, "AM42: a member behind this node; answering its stale timeout with ours");
        let answer = self.own_timeout_message(own);
        self.emit(EngineOutput::SendToValidator(timeout.sender, ConsensusMessage::Timeout(answer)))
    }

    /// AM42 item 1 (as adopted): on leaving catch-up for live operation, or
    /// on start with a stored view, for the current view `v`:
    /// (a) the view timer restarts at the base timeout;
    /// (b) a proposal for `v` this node holds and may still vote for is
    ///     evaluated under the ordinary rules and E7a -- voted for now if its
    ///     block is already validated, else left standing for the import the
    ///     service re-drives (item 3), with no Timeout that would forbid it;
    /// (c) only when no vote is cast or pending, Timeout(v) is broadcast
    ///     (the service attaches the highest TC). A view this node already
    ///     timed out (during the pull) waits for its TC: its own Timeout is
    ///     sent again, nothing new is signed.
    /// It enters a later view only on a certificate (a QC, or a TC -- the one
    /// a stale-Timeout answer carries included) or the f+1 future-Timeout
    /// rule, never on one peer's Timeout. Returns whether a Timeout was sent.
    ///
    /// This is the return from catch-up: (a) arms `now + base_eff`, not
    /// anchored on the slot (AM46 item 2). A start with a stored view uses
    /// [`Self::announce_view_after_restart`].
    pub fn announce_view(&mut self) -> ConsensusResult<bool> {
        self.announce_view_with(false)
    }

    /// [`Self::announce_view`] on a start with a stored view: (a) is AM46's
    /// restart arm (`AM46a`: `max(now + base_eff, anchor + m(0))`) with
    /// entry = now, unless the view is
    /// already timed out here (then the arm only paces the re-send, `now +
    /// base_eff`). A Timeout this sends re-arms `now + base_eff` as every
    /// first send does.
    pub fn announce_view_after_restart(&mut self) -> ConsensusResult<bool> {
        self.announce_view_with(true)
    }

    fn announce_view_with(&mut self, restart: bool) -> ConsensusResult<bool> {
        if self.offer_verified_commits() {
            return Ok(false);
        }
        let view = self.round_state.current_view();
        if !self.is_local_validator_active_for_view(view) {
            return Ok(false);
        }
        // (a)
        let timed_out = self.round_state.phase() == Phase::TimedOut;
        if restart && !timed_out {
            self.arm_restart_timer();
        } else {
            self.arm_rebroadcast_timer(view);
        }
        if self.vote_floor().is_abstaining() {
            return Ok(false);
        }
        if timed_out {
            tracing::info!(target: "n42::cl::timeout", view, "AM42: on entry, this view is already timed out; waiting for its TC");
            let timeout = self.sign_own_timeout(view)?;
            self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(timeout)))?;
            return Ok(true);
        }
        // A restart into a view this node already timed out: E7a put both
        // vote watermarks at it before the Timeout went out, and the restart
        // does not restore the phase. Its Timeout goes out again at once,
        // through the timeout path (the count becomes the entry count + 1,
        // and the re-sends run every base from this send; AM42 item 2, gov5
        // `TimedOutInView`).
        if self.round_state.last_voted_view() >= view && self.round_state.last_commit_voted_view() >= view {
            tracing::info!(target: "n42::cl::timeout", view, "AM42: on entry, this view was timed out before the restart; sending its Timeout");
            self.on_timeout()?;
            return Ok(true);
        }
        // (b)
        if let Some(block_hash) = self.standing_proposal_block() {
            // The same release rule as the import path (`round1_ready`): on
            // profile 1 this node's own execution with a passed
            // includability check, not import evidence alone (a check, or a
            // block refused as not includable, is import evidence too).
            if self.round1_ready(block_hash) && self.extends_justify(block_hash) {
                tracing::info!(target: "n42::cl::timeout", view, %block_hash, "AM42: on entry, voting for the standing proposal");
                self.send_vote(view, block_hash)?;
            } else {
                tracing::info!(target: "n42::cl::timeout", view, %block_hash, "AM42: on entry, a standing proposal awaits its check; no Timeout");
            }
            return Ok(false);
        }
        if !self.round_state.may_vote_in(view) {
            tracing::info!(target: "n42::cl::timeout", view, "AM42: on entry, already voted in this view; no Timeout");
            return Ok(false);
        }
        // (c)
        tracing::info!(target: "n42::cl::timeout", view, "AM42: announcing this node's view on entry");
        self.on_timeout()?;
        Ok(true)
    }

    /// Processes a timeout message for the current view.
    ///
    /// Future timeouts are buffered by `process_message`; a single validator's
    /// timeout is never sufficient evidence to advance the local view.
    pub(super) fn process_timeout(&mut self, timeout: TimeoutMessage) -> ConsensusResult<()> {
        let view = self.round_state.current_view();

        if timeout.view < view {
            // AM38 item 1: a timeout for a view this node has left (the TC
            // formed without it) still carries its sender's lock.
            self.adopt_timeout_qc(&timeout)?;
            return Ok(());
        }

        if timeout.view > view {
            tracing::debug!(target: "n42::cl::timeout",
                current_view = view,
                timeout_view = timeout.view,
                sender = timeout.sender,
                "ignoring directly-dispatched future timeout without a quorum TC"
            );
            return Ok(());
        }

        // A sender already counted for this view: every further copy (two
        // gossip topics, direct streams, relays) is dropped before any BLS
        // verification, as the future path above does (audit 2026-10 round 3,
        // R3-N5), unless it brings a higher high QC.
        if self
            .timeout_collector
            .as_ref()
            .is_some_and(|collector| collector.view() == view && collector.has_timeout_from(timeout.sender))
        {
            return self.take_higher_timeout_qc(&timeout, QcCarrier::AtOrBelowView);
        }

        // Current-view timeout processing.
        let view_set = self.validator_set_for_view(view);
        let pk = view_set.get_public_key(timeout.sender)?;
        let msg = self.signing_profile.timeout_message(view);
        if !self
            .signing_profile
            .verify_single(pk, &msg, &timeout.signature)
        {
            // Nothing of a message with a false signature is used, its
            // certificate neither.
            return Err(ConsensusError::InvalidSignature {
                view,
                validator_index: timeout.sender,
            });
        }

        // Verify the embedded high_qc to prevent Byzantine validators from injecting
        // forged QCs that could manipulate the locked_qc via TC formation.
        self.verify_embedded_qc(&timeout.high_qc).map_err(|e| {
            tracing::warn!(target: "n42::cl::timeout", view, sender = timeout.sender, qc_view = timeout.high_qc.view,
                "rejecting timeout with invalid high_qc: {e}");
            e
        })?;
        if self.offer_verified_commits() {
            return Ok(());
        }

        let view_set = self.validator_set_for_view(view);
        let n_validators = view_set.len();
        let quorum_size = view_set.quorum_size();
        let weak_sync_threshold = view_set.fault_tolerance() as usize + 1;
        // AM38 item 1: adopted at once, not only through a TC: a lock the
        // TC's 2f+1 timeouts did not carry still reaches this node. AM48
        // 1.2: in place at or below the view (a current-view carrier); a QC
        // above it moves the view below, after the Timeout is counted.
        let qc_above_view = (timeout.high_qc.view > view).then(|| timeout.high_qc.clone());
        if qc_above_view.is_none() {
            self.round_state.update_locked_qc(&timeout.high_qc);
        }
        // The view a TC for this one leads to, and so the leader that will
        // sign its NewView (rotate-on-timeout aware).
        let next_view = self.view_after_tc(view);
        let next_leader = self.leader_index_for_view(next_view);
        let relay_timeout = (timeout.sender != self.my_index && next_leader != self.my_index)
            .then(|| timeout.clone());

        let (has_quorum, timeout_count) = {
            let collector = self
                .timeout_collector
                .get_or_insert_with(|| TimeoutCollector::new(view, n_validators));

            match collector.add_verified_timeout(timeout.sender, timeout.signature, timeout.high_qc)
            {
                Ok(()) => {}
                Err(ConsensusError::DuplicateVote { .. }) => {
                    tracing::debug!(target: "n42::cl::timeout",
                        view,
                        sender = timeout.sender,
                        "ignoring duplicate timeout (GossipSub multi-path)"
                    );
                    return Ok(());
                }
                Err(e) => return Err(e),
            }

            (collector.has_quorum(quorum_size), collector.timeout_count())
        };

        // Only the next-view leader can form and sign NewView, so make a
        // non-leader receiver relay each newly observed timeout vote once.
        //
        // This must happen after collector deduplication. H2-v4 carries the same
        // timeout over two GossipSub topics plus validator direct streams, and
        // SendToValidator uses those same redundant transports. Relaying every
        // duplicate therefore creates a positive feedback loop: each copy is
        // fanned out again, eventually exhausting request-response stream
        // capacity and preventing missing-block recovery. The timeout originator
        // already periodically re-broadcasts while the view remains timed out,
        // so a reconnecting next leader still receives a fresh copy without
        // duplicate-triggered relay amplification.
        if let Some(timeout) = relay_timeout {
            self.emit(EngineOutput::SendToValidator(
                next_leader,
                ConsensusMessage::Timeout(timeout),
            ))?;
        }

        tracing::debug!(target: "n42::cl::timeout",
            view,
            sender = timeout.sender,
            count = timeout_count,
            "received timeout"
        );

        let should_form_tc = has_quorum;

        if should_form_tc {
            // The TC's HighQC is at least this Timeout's: 1.3 enters by it.
            self.try_form_tc_and_advance(view, next_view)?;
        } else if let Some(qc) = qc_above_view {
            // AM48 1.2: a verified QC above the view enters `qc.view + 1`.
            self.adopt_verified_qc_by(&qc, QcCarrier::AtOrBelowView)?;
        } else if timeout_count >= weak_sync_threshold
            && self.round_state.phase() != Phase::TimedOut
            && !self.vote_floor().is_abstaining()
            && self.is_local_validator_active_for_view(view)
        {
            // AM33 clarification (b): a member holding f+1 valid Timeouts for
            // its current view (at least one honest) times the view out at
            // once, however it entered it, instead of waiting for its own
            // timer. `on_timeout` counts it as a timer timeout would (c += 1),
            // and journals the Timeout first (E7a: no vote follows in this
            // view). An abstaining member signs none.
            tracing::info!(target: "n42::cl::timeout", view, count = timeout_count,
                "weak-sync: f+1 timeouts for current view, timing out view={view}");
            self.on_timeout()?;
        }

        Ok(())
    }

    /// Processes a NewView message from the new leader.
    pub(super) fn process_new_view(&mut self, nv: NewView) -> ConsensusResult<()> {
        let view = self.round_state.current_view();

        if nv.view <= view {
            // AM38 item 1 (v1.3.1 R4a): the TC's high QC is still adopted.
            // AM48 1.3: a stale TC moves no view by itself; its HighQC is a
            // 1.2 source (in place at or below the view, an entry above it).
            // The leader's signature first, when the QC would act.
            if self.qc_would_act(&nv.timeout_cert.high_qc, QcCarrier::AtOrBelowView)
                && self.sender_is_false(nv.view, self.new_view_sender(&nv), "late NewView signature")
            {
                return Ok(());
            }
            self.adopt_qc_by(&nv.timeout_cert.high_qc, QcCarrier::AtOrBelowView)?;
            return Ok(());
        }

        let new_view_set = self.validator_set_for_view(nv.view);
        let expected_leader = self.leader_index_for_view(nv.view);
        if nv.leader != expected_leader {
            return Err(ConsensusError::InvalidProposer {
                view: nv.view,
                expected: expected_leader,
                actual: nv.leader,
            });
        }

        // Verify leader's signature to prevent Byzantine nodes from forging NewView messages.
        let pk = new_view_set.get_public_key(nv.leader)?;
        let nv_msg = self.signing_profile.new_view_message(nv.view);
        if !self
            .signing_profile
            .verify_single(pk, &nv_msg, &nv.signature)
        {
            return Err(ConsensusError::InvalidSignature {
                view: nv.view,
                validator_index: nv.leader,
            });
        }

        // The TC must be for the view this NewView succeeds: nv.view - 1,
        // or, under rotate-on-timeout, the view whose successor is nv.view
        // (gov5 `processNewView`: `viewAfterTC(tc.View) != nv.View`).
        // `tc.view < nv.view` keeps the switch-off check exactly the old
        // `tc.view == nv.view - 1` (also at u64::MAX, where +1 saturates).
        if nv.timeout_cert.view >= nv.view || self.view_after_tc(nv.timeout_cert.view) != nv.view {
            return Err(ConsensusError::InvalidTC {
                view: nv.timeout_cert.view,
                reason: format!(
                    "TC view {} does not precede the NewView view {}",
                    nv.timeout_cert.view, nv.view
                ),
            });
        }
        // The TC is checked against the set authorized for its exact view,
        // never a guessed one: at an unstaged epoch boundary the current set
        // would accept or refuse it only by coincidence.
        let Some(tc_set) = self
            .epoch_manager
            .known_validator_set_for_view(nv.timeout_cert.view)
        else {
            return Err(ConsensusError::InvalidTC {
                view: nv.timeout_cert.view,
                reason: "validator set unavailable for certificate view".into(),
            });
        };
        super::quorum::verify_tc_with_profile(&nv.timeout_cert, tc_set, self.signing_profile)?;

        // Verify TC's high_qc signature to prevent injection of forged QCs.
        self.verify_embedded_qc(&nv.timeout_cert.high_qc)?;
        if self.offer_verified_commits() {
            return Ok(());
        }
        self.note_certificate_signers(nv.timeout_cert.view, &nv.timeout_cert.signers);
        self.note_certificate_signers(nv.timeout_cert.high_qc.view, &nv.timeout_cert.high_qc.signers);

        tracing::info!(target: "n42::cl::timeout", old_view = view, new_view = nv.view, "received NewView, advancing");

        // AM48 1.3: `max(VAT, hqc + 1)`, VAT = nv.view (checked above).
        self.enter_by_tc(&nv.timeout_cert)?;
        // Use actual view after advance: buffered-message replay may push view beyond nv.view.
        let actual_view = self.round_state.current_view();
        self.emit(EngineOutput::ViewChanged {
            new_view: actual_view,
        })
    }

    /// gov5's `processEmbeddedTC` (the `SyncInfo` rule): a TC piggybacked on a
    /// vote, commit vote or timeout is the fleet's proof that its view ended,
    /// so a node behind it locks on the TC's high QC and moves to the view
    /// after it without waiting for a NewView it may have missed (audit
    /// 2026-10 round 2, R2-C1). Only a TC that would move this node is
    /// verified -- against the set for its exact view, with its high QC --
    /// and one that does not verify is ignored, not an error: the message
    /// carrying it is judged on its own. `Ok(true)` when the node moved.
    ///
    /// AM48 1.3: a stale TC (`VAT <= V`) moves no view by itself; its HighQC
    /// is a 1.2 source, verified only when it would act. `Ok(true)` also
    /// when that HighQC moved the node.
    pub fn adopt_embedded_tc(&mut self, tc: &TimeoutCertificate) -> ConsensusResult<bool> {
        if self.refuses_view(tc.high_qc.view) {
            return Ok(false);
        }
        self.name_if_known(&tc.high_qc);
        match self.adopt_tc_certificate(tc, None, "piggybacked TC")? {
            super::view_cert::CertAdoption::Entered => Ok(true),
            super::view_cert::CertAdoption::NotAhead => {
                Ok(self.adopt_qc_by(&tc.high_qc, QcCarrier::AtOrBelowView)? == QcAdoption::Entered)
            }
            _ => Ok(false),
        }
    }

    /// The one road a TC received outside a NewView takes (gov5's
    /// `SyncInfo` piggyback, and a `view_cert/1` reply): only a TC that
    /// would move this node is verified -- against the set for its exact
    /// view, with its high QC -- then the lock is raised to its high QC, it
    /// is kept as the highest TC, and the node enters `VAT(tc.view)`,
    /// journalled with the TC. `changes_hash` is the Commit-domain changes
    /// hash the sender names for the high QC (a `view_cert/1` kind-3
    /// reply); `None` reads the local cache, as for a piggyback. A TC that
    /// cannot move the node is [`CertAdoption::NotAhead`], one whose set is
    /// unknown [`CertAdoption::UnknownSet`] (a gap in this node's history,
    /// not the sender's fault), one that does not verify
    /// [`CertAdoption::Forged`]: the piggyback ignores it, a view-cert
    /// reply counts it against its sender.
    pub(super) fn adopt_tc_certificate(
        &mut self,
        tc: &TimeoutCertificate,
        changes_hash: Option<B256>,
        source: &'static str,
    ) -> ConsensusResult<super::view_cert::CertAdoption> {
        use super::view_cert::CertAdoption;
        let current_view = self.round_state.current_view();
        let target_view = self.view_after_tc(tc.view);
        if tc.view == 0 || target_view <= current_view {
            return Ok(CertAdoption::NotAhead);
        }
        if self.is_void_qc(&tc.high_qc) {
            return Ok(CertAdoption::Void);
        }
        let Some(tc_set) = self.epoch_manager.known_validator_set_for_view(tc.view) else {
            tracing::debug!(target: "n42::cl::timeout", tc_view = tc.view, source, "TC for a view with no known set; ignored");
            return Ok(CertAdoption::UnknownSet);
        };
        if let Err(err) = super::quorum::verify_tc_with_profile(tc, tc_set, self.signing_profile) {
            tracing::debug!(target: "n42::cl::timeout", tc_view = tc.view, source, %err, "TC does not verify; ignored");
            return Ok(CertAdoption::Forged(format!("TC: {err}")));
        }
        // A HighQC of a view whose set this node does not know cannot be
        // checked yet: not the sender's fault (gossip treats it alike).
        if tc.high_qc.view != 0 && self.epoch_manager.known_validator_set_for_view(tc.high_qc.view).is_none() {
            tracing::debug!(target: "n42::cl::timeout", tc_view = tc.view, high_qc_view = tc.high_qc.view, source,
                "TC's high QC is of a view with no known set; ignored");
            return Ok(CertAdoption::UnknownSet);
        }
        if let Err(err) = self.verify_embedded_qc_with(&tc.high_qc, changes_hash) {
            tracing::debug!(target: "n42::cl::timeout", tc_view = tc.view, source, %err, "TC's high QC does not verify; ignored");
            return Ok(CertAdoption::Forged(format!("TC high QC: {err}")));
        }
        self.note_own_timeouts(tc);
        tracing::info!(target: "n42::cl::timeout", current_view, target_view, source, "TC ahead of this node: catching up to the fleet");
        // AM33: a TC never resets the consecutive-timeout count, one adopted
        // from a piggyback included (gov5 dropped its SyncInfo reset). AM48
        // 1.3 / 1.6: unless its HighQC wins the entry strictly.
        self.enter_by_tc(tc)?;
        let actual_view = self.round_state.current_view();
        self.emit(EngineOutput::ViewChanged { new_view: actual_view })?;
        Ok(CertAdoption::Entered)
    }

    /// Builds a TC from the current timeout_collector and broadcasts NewView.
    ///
    /// Centralises TC-formation logic so the actual-view ViewChanged fix is applied
    /// consistently across all callsites.
    pub(super) fn try_form_tc_and_advance(
        &mut self,
        current_view: u64,
        next_view: u64,
    ) -> ConsensusResult<()> {
        let tc = match self.timeout_collector.as_ref() {
            Some(c) => c.build_tc_with_profile(
                self.validator_set_for_view(current_view),
                self.signing_profile,
            )?,
            None => {
                tracing::warn!(target: "n42::cl::timeout", view = current_view, "timeout_collector disappeared during TC formation");
                return Ok(());
            }
        };

        self.advance_with_tc(tc, next_view)
    }

    fn advance_with_tc(&mut self, tc: TimeoutCertificate, next_view: u64) -> ConsensusResult<()> {
        self.tcs_formed_total += 1;
        tracing::info!(target: "n42::cl::timeout",
            view = tc.view,
            "TC formed, advancing to view {}", next_view
        );
        // A verified timeout quorum advances locally even if the next leader
        // is offline. Only that leader may sign and announce NewView.
        // AM38 item 9 / AM44: the NewView is a message of the new view, so it
        // goes out only after the view is journalled (advance_to_view writes
        // it first and returns an error, changing nothing, if the write
        // fails). It is signed before, since signing changes no state.
        // AM48 1.3: the node enters `T = max(VAT, hqc + 1)`; the leader of
        // VAT still signs and sends NewView(VAT), after T is journalled
        // (exempt from journal-before-sign: it signs no vote, F5).
        self.note_carried_commit(&tc.high_qc);
        if self.offer_verified_commits() {
            return Ok(());
        }
        let entered_tc = tc.clone();
        let new_view = if self.is_leader_for_view(next_view) && !self.vote_floor().is_abstaining() {
            let leader = self.local_validator_index_for_view(next_view).ok_or(
                ConsensusError::LocalValidatorNotInSet {
                    epoch: self.epoch_manager.current_epoch() + 1,
                },
            )?;
            let nv_message = self.signing_profile.new_view_message(next_view);
            let nv_sig = self.signing_profile.sign(&self.secret_key, &nv_message);

            Some(NewView {
                view: next_view,
                timeout_cert: tc,
                leader,
                signature: nv_sig,
            })
        } else {
            None
        };

        // v1.4 V14-1: the TC (or its winning HighQC) is journalled with the
        // view, and the NewView goes out only after that write.
        self.enter_by_tc(&entered_tc)?;
        // As is the lock, which a commit in the TC may have raised: without it
        // the view is entered and nothing announced.
        let mut written = Ok(());
        if let Some(new_view) = new_view.filter(|_| !self.signs_nothing()) {
            written = self.write_lock();
            if written.is_ok() && !self.signs_nothing() {
                super::own_key::log_own_signature("new_view", new_view.view, None);
                self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::NewView(
                    new_view,
                )))?;
            }
        }
        // Use actual view: advance_to_view may replay buffered messages pushing view further.
        let actual_view = self.round_state.current_view();
        self.emit(EngineOutput::ViewChanged {
            new_view: actual_view,
        })?;
        written
    }
}
