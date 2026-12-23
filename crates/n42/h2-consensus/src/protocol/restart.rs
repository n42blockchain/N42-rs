// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM48 1.5b (`AM48-FINAL-lock-below-view.md`): the restart view, the L / C
//! repair half.
//!
//! The store's `load` already takes the restart view as
//! `max(persisted V, journalled entry view, lvv, lcvv, tv)` (a Timeout raises
//! both watermarks, so `tv` is inside them). What is left is the repair of a
//! lock `L` or a last committed QC `C` above that view, which an older binary
//! (a lock raised in place by a Timeout or a TC) or a failed entry write after
//! a Decide above the view (`C > V` in memory, checkpointed) can leave:
//! - only a QC above the view is re-verified, against the set of its view in
//!   either signing domain; nothing is re-verified on a start without one;
//! - before this repair `h2_validator` checks the checkpoint's last committed
//!   QC at any view (`n42_h2_node::persistence::check_restored_commit`,
//!   commit domain, zero changes hash): one that fails is corrupt local
//!   consensus state and refuses the start (exit 4, rebuild under R5), so on
//!   that path a committed QC reaching this repair has verified; the
//!   refusal below stays for embedders that skip that check;
//! - one that does not verify refuses the start (fail closed: a planted record
//!   cannot move the view). This is the repair's load-time refusal (the tamper
//!   tripwire): pin binaries can write a lock above the view (raised in place
//!   by a Timeout or a TC) and AM48 binaries a committed QC above it (a
//!   Decide whose entry write failed), so neither state is refused as such;
//!   only a QC that can be checked and fails is;
//! - a committed QC that cannot be checked because the data is missing (its
//!   view's set unknown, or on a native-profile chain the changes hash its
//!   commit signatures cover was not kept) is not a refusal: its term falls
//!   back to the persisted view, with a WARN and a reason id (as n42-52 ruled
//!   for gov5: no 1.5b refusal without the data). The lock's repair and
//!   refusal are not affected;
//! - otherwise the node enters `max(L.view, C.view) + 1`, journalled with that
//!   QC as its entry certificate before anything else is done (the repair is
//!   durable: the next `load` takes the journalled entry view), with `c`
//!   reset (1.6: L or C set the restart view). Nothing is signed.
//!
//! The journalled entry certificate counts too (ruling 57): a build without
//! AM48 entered a TC's VAT although its HighQC was at or above it. The node
//! enters what the certificate enters, journalled first, before the block of
//! that HighQC may be fetched and journalled: no journalled block is of a view
//! the vote log does not hold.

use n42_h2_primitives::consensus::{EntryCertificate, QuorumCertificate, ViewNumber};

use super::state_machine::ConsensusEngine;
use crate::error::{ConsensusError, ConsensusResult};

/// A restart repair that moved the view (AM48 1.5b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartRepair {
    /// The view restored from the store.
    pub from: ViewNumber,
    /// The view entered: `max(L.view, C.view) + 1`.
    pub to: ViewNumber,
    /// The lock's view at the restart.
    pub lock_view: ViewNumber,
    /// The last committed QC's view at the restart.
    pub committed_view: ViewNumber,
    /// The view was set by the journalled entry certificate (ruling 57), not
    /// by the lock or the last committed QC.
    pub by_entry: bool,
}

impl ConsensusEngine {
    /// AM48 1.5b, the L / C repair: call once after the engine is restored
    /// and configured (signing profile, tenure, rotation, entry
    /// certificates), before it handles anything. `Ok(None)`: neither QC is
    /// above the view, nothing was checked. `Err(InvalidQC)`: a QC above the
    /// view does not re-verify; the node must not start. An error from the
    /// entry write also stops the start (nothing moved).
    pub fn repair_restart_view(&mut self) -> ConsensusResult<Option<RestartRepair>> {
        let view = self.round_state.current_view();
        let lock = self.round_state.locked_qc().clone();
        let committed = self.round_state.last_committed_qc().clone();
        let above: Vec<(&'static str, &QuorumCertificate)> =
            [("lock", &lock), ("last committed QC", &committed)].into_iter().filter(|(_, qc)| qc.view > view).collect();
        if above.is_empty() {
            return self.enter_by_journalled_entry(view, &lock, &committed);
        }
        let mut checked = Vec::new();
        for (what, qc) in &above {
            let is_commit = std::ptr::eq(*qc, &committed);
            match self.reverify_restart_qc(qc) {
                Ok(()) => checked.push(*qc),
                Err(err) => {
                    if is_commit && let Some(reason) = self.commit_check_data_missing(qc) {
                        tracing::warn!(target: "n42::cl::restart", view, qc_view = qc.view, reason, %err,
                            "AM48 1.5b: the last committed QC above the restart view cannot be re-checked \
                             (data missing); its term falls back to the persisted view");
                        continue;
                    }
                    tracing::error!(target: "n42::cl::restart", view, qc_view = qc.view, what, %err,
                        "AM48 1.5b: a persisted QC above the restart view does not re-verify; refusing to start");
                    return Err(ConsensusError::InvalidQC {
                        view: qc.view,
                        reason: format!(
                            "AM48 1.5b restart repair: the persisted {what} above view {view} does not re-verify: {err}"
                        ),
                    });
                }
            }
        }
        let Some(best) = checked.into_iter().max_by_key(|qc| qc.view).cloned() else {
            return self.enter_by_journalled_entry(view, &lock, &committed);
        };
        let to = best.view.saturating_add(1);
        tracing::warn!(target: "n42::cl::restart", from = view, to, lock_view = lock.view, committed_view = committed.view,
            "AM48 1.5b: the persisted lock / committed QC is above the restart view; re-verified, entering the view after it");
        let lock_after = (lock.view > view).then(|| lock.clone());
        self.advance_to_view_adopting(to, EntryCertificate::Qc(best), lock_after, true)?;
        let further = self.enter_by_journalled_entry(view, &lock, &committed)?;
        Ok(further.or(Some(RestartRepair { from: view, to, lock_view: lock.view, committed_view: committed.view, by_entry: false })))
    }

    /// Enters the view that the journalled entry certificate enters when it is
    /// above the current one. The certificate was verified when it was
    /// restored. The lock is not touched: whether its QC may become the lock
    /// is decided by its block (rulings 49 and 52). Nor is the vote floor: a
    /// member that abstains goes on abstaining.
    fn enter_by_journalled_entry(
        &mut self,
        from: ViewNumber,
        lock: &QuorumCertificate,
        committed: &QuorumCertificate,
    ) -> ConsensusResult<Option<RestartRepair>> {
        let view = self.round_state.current_view();
        let to = self.journalled_enter();
        let Some(entry) = self.journalled_entry().cloned().filter(|_| to > view) else {
            return Ok(None);
        };
        tracing::warn!(target: "n42::cl::restart", from = view, to, kind = entry.kind_name(), entry_view = entry.view(),
            "the journalled entry certificate enters a view above the restart view; entering it");
        self.advance_to_view_adopting(to, entry, None, false)?;
        Ok(Some(RestartRepair { from, to, lock_view: lock.view, committed_view: committed.view, by_entry: true }))
    }

    /// Why a committed QC that did not re-verify could not be checked at all
    /// (a reason id), or `None` when the check was possible and failed: its
    /// view's set is unknown, or on a native-profile chain (whose commit
    /// signatures cover the validator-changes hash) no changes hash was kept
    /// for its block. Under H2-v4 and gov5 legacy the commit domain needs no
    /// stored data.
    fn commit_check_data_missing(&self, qc: &QuorumCertificate) -> Option<&'static str> {
        // Only a missing set is missing data: a signer bitmap whose length
        // does not match a known set is a verification failure (refuse), on
        // every profile.
        let Some(set) = self.epoch_manager.known_validator_set_for_view(qc.view) else {
            return Some("am48-1.5b-c-set-unknown");
        };
        if set.len() as usize != qc.signers.len() {
            return None;
        }
        if !self.signing_profile.is_gov5() && self.pending_changes_hashes.get(&qc.block_hash).is_none() {
            return Some("am48-1.5b-c-changes-hash-missing");
        }
        None
    }

    /// Re-verifies a persisted QC against the set of its exact view, in
    /// either signing domain (the Commit domain over the cached changes
    /// hash, else zero). Unlike the gossip check it does not take the held
    /// lock or commit as already verified: they are what is being checked.
    fn reverify_restart_qc(&self, qc: &QuorumCertificate) -> ConsensusResult<()> {
        let set = self.resolve_qc_validator_set(qc)?;
        let changes_hash = self.cached_changes_hash(&qc.block_hash);
        let domain = super::quorum::verify_qc_domain_with_profile(qc, set, &changes_hash, self.signing_profile)?;
        self.note_qc_domain(qc, domain);
        Ok(())
    }
}
