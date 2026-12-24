use n42_h2_primitives::consensus::Decide;

use super::state_machine::{ConsensusEngine, EngineOutput};
use crate::error::{ConsensusError, ConsensusResult};

impl ConsensusEngine {
    /// Records that the CommitQC of a Decide below the view is a commit
    /// certificate ([`Self::known_commits`]), after the checks a Decide of the
    /// view gets; nothing else is taken from it. One that fails a check is
    /// ignored. A QC whose domain is recorded is not verified again.
    fn note_stale_commit(&mut self, decide: &Decide) {
        let qc = &decide.commit_qc;
        if qc.view != decide.view
            || qc.block_hash != decide.block_hash
            || self.qc_domain(qc).is_known()
            || self.signing_profile.check_changes_hash(decide.validator_changes_hash).is_err()
        {
            return;
        }
        let verified = self.resolve_qc_validator_set(qc).and_then(|set| {
            super::quorum::verify_commit_qc_with_profile(qc, set, &decide.validator_changes_hash, self.signing_profile)
        });
        match verified {
            Ok(()) => self.note_qc_domain(qc, self.signing_profile.commit_domain(decide.validator_changes_hash)),
            Err(err) => {
                tracing::debug!(target: "n42::cl::decision", decide_view = decide.view, %err, "a stale Decide's CommitQC does not verify");
            }
        }
    }

    /// Processes a Decide message from the leader.
    ///
    /// Verifies the CommitQC and advances the follower to the next view.
    /// If the Decide's view is more than 3 views ahead, emits `SyncRequired`
    /// so the orchestrator can initiate block sync.
    pub(super) fn process_decide(&mut self, decide: Decide) -> ConsensusResult<()> {
        let current_view = self.round_state.current_view();

        if decide.view < current_view {
            // AM38 item 1 (v1.3.1 R4a): its CommitQC still raises the lock
            // (AM48 1.2: below the view, so in place).
            let adopted = self.adopt_qc_by(&decide.commit_qc, super::adoption::QcCarrier::AboveView);
            self.note_stale_commit(&decide);
            self.note_carried_commit(&decide.commit_qc);
            self.offer_verified_commits();
            adopted?;
            tracing::debug!(target: "n42::cl::decision", decide_view = decide.view, current_view, "ignoring stale Decide");
            return Ok(());
        }

        // gov5's commit signatures do not cover the changes hash, so on a
        // gov5 chain the envelope's value is unauthenticated, and such a
        // chain carries no validator changes: anything but zero is a relay's
        // edit (audit 2026-10 R2-C6).
        self.signing_profile.check_changes_hash(decide.validator_changes_hash)?;

        let commit_set = self.resolve_qc_validator_set(&decide.commit_qc)?;
        let quorum_size = commit_set.quorum_size();
        if decide.commit_qc.signer_count() < quorum_size {
            return Err(ConsensusError::InsufficientVotes {
                view: decide.view,
                have: decide.commit_qc.signer_count(),
                need: quorum_size,
            });
        }

        if decide.commit_qc.view != decide.view {
            return Err(ConsensusError::ViewMismatch {
                current: decide.view,
                received: decide.commit_qc.view,
            });
        }

        if decide.commit_qc.block_hash != decide.block_hash {
            return Err(ConsensusError::BlockHashMismatch {
                expected: decide.block_hash,
                got: decide.commit_qc.block_hash,
            });
        }

        // Verify CommitQC aggregate BLS signature. Without this, a Byzantine leader
        // could forge a Decide with a valid signer bitmap but invalid signature.
        // The `validator_changes_hash` is part of the signed message (Plan #2 in
        // the HotStuff-2 audit), so a Byzantine leader cannot substitute a
        // different changes_hash after collecting commit votes.
        super::quorum::verify_commit_qc_with_profile(
            &decide.commit_qc,
            commit_set,
            &decide.validator_changes_hash,
            self.signing_profile,
        )?;
        self.note_qc_domain(&decide.commit_qc, self.signing_profile.commit_domain(decide.validator_changes_hash));
        // The committed-head rule before anything else hears of the commit: on
        // another chain it moves nothing, the staged validator changes included.
        self.note_own_commit(&decide.commit_qc);
        if self.offer_verified_commits() {
            return Ok(());
        }
        self.note_certificate_signers(decide.commit_qc.view, &decide.commit_qc.signers);

        // Cache the committed block's changes hash so a late Proposal for the same
        // block can still recover validator_changes after this Decide advances the view.
        self.pending_changes_hashes
            .insert(decide.block_hash, decide.validator_changes_hash);

        const SYNC_GAP_THRESHOLD: u64 = 3;
        if decide.view > current_view + SYNC_GAP_THRESHOLD {
            tracing::warn!(target: "n42::cl::decision",
                current_view,
                decide_view = decide.view,
                gap = decide.view - current_view,
                "large view gap detected, requesting state sync"
            );
            self.emit(EngineOutput::SyncRequired {
                local_view: current_view,
                target_view: decide.view,
            })?;
        }

        tracing::info!(target: "n42::cl::decision", view = decide.view, %decide.block_hash, "received Decide, committing block");

        // Record the moment the follower learned the block is committed.
        // Without this, advance_to_view() skips saving view_timing (it requires
        // commit_qc_formed to be set), causing the orchestrator's consensus_timing
        // log to show stale data from this node's last leader view.
        self.view_timing.commit_qc_formed = Some(std::time::Instant::now());

        // Commit-then-Activate: only commit/stage validator changes when the decided
        // block actually carried them (hash != ZERO).  Gating on the Decide hash
        // prevents a node that has locally-queued pending_adds (from an RPC call)
        // from prematurely staging when *another* leader commits a block with no
        // changes — which would cause epoch divergence with nodes that never had
        // those pending_adds.
        let committed_changes = if decide.validator_changes_hash != alloy_primitives::B256::ZERO {
            // Capture changes before commit clears them. Only the change set
            // the CommitQC certified may be staged: local pending changes that
            // hash to anything else (an RPC-queued add, or a proposal this
            // follower never saw) were not voted on, and staging them would
            // diverge the next epoch's set.
            let changes = self
                .epoch_manager
                .pending_changes_for_proposal()
                .filter(|pending| {
                    crate::EpochManager::hash_changes(pending) == decide.validator_changes_hash
                });
            if changes.is_some() {
                self.epoch_manager.commit_pending_changes()?;
            } else {
                // The committed Proposal carried validator changes but this follower
                // missed it, or holds a different change set.  Log prominently so the
                // operator notices; the node will need to resync (or receive the
                // changes in a subsequent Proposal before the epoch boundary) to avoid
                // validator-set divergence.
                let local_hash = self.epoch_manager.pending_changes_hash();
                tracing::error!(
                    target: "n42::cl::decision",
                    view = decide.view,
                    expected_hash = %decide.validator_changes_hash,
                    %local_hash,
                    "MISSED validator changes from Proposal — epoch transition may diverge; \
                     requesting resync"
                );
                // Sync API requests the inclusive range (local_view + 1)..=target_view.
                // We need to re-fetch the committed block at `decide.view`, so report
                // the local committed view as the block immediately before it.
                self.emit(EngineOutput::SyncRequired {
                    local_view: decide.view.saturating_sub(1),
                    target_view: decide.view,
                })?;
            }
            changes
        } else {
            // No validator changes in this block.  If this node has local pending_adds
            // queued from an RPC call, keep them — they will be included in the next
            // Proposal when this node becomes leader.
            None
        };
        // Recorded only once the changes are staged: a staging failure returns
        // before this, so the commit is not left recorded without its
        // `BlockCommitted` and view advance (audit 2026-10 A-5).
        self.round_state.commit(decide.commit_qc.clone());
        // AM48 1.2: this Decide's own commit QC is the entry's certificate
        // and lock, not `last_committed_qc` (after a failed entry of a
        // higher Decide that one can be above the view entered here).
        let this_commit = decide.commit_qc.clone();

        self.emit(EngineOutput::BlockCommitted {
            view: decide.view,
            block_hash: decide.block_hash,
            commit_qc: decide.commit_qc,
            validator_changes: committed_changes,
        })?;

        let next_view = decide.view.saturating_add(1);
        // v1.4 V14-1: entered by the commit QC, journalled with the view.
        // AM48 1.2: the commit raised the lock only up to the view
        // (`RoundState::commit`); a Decide above it raises the lock with
        // the entry's write, never before. `c` was reset by the commit.
        let entry = n42_h2_primitives::consensus::EntryCertificate::Qc(this_commit.clone());
        self.advance_to_view_adopting(next_view, entry, Some(this_commit), false)?;

        // Notify the orchestrator that the view has advanced so the next leader
        // can start building immediately instead of waiting for a pacemaker timeout.
        let actual_view = self.round_state.current_view();
        self.emit(EngineOutput::ViewChanged {
            new_view: actual_view,
        })
    }
}
