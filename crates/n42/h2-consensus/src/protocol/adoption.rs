// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM48 1.2 / 1.3 (`docs/MIXED_PRODUCTION_STANDARD.md`, AM48; ruling text
//! `AM48-FINAL-lock-below-view.md`): QC adoption that never leaves the lock
//! above the current view (invariant 1.1, `L.view <= V`).
//!
//! - A verified QC `q` below the view raises the lock in place. At the view
//!   it is raised in place when its carrier is a message for a view `<= V`
//!   ([`QcCarrier::AtOrBelowView`]); any other carrier (a message for a
//!   higher view, a quorum-derived reply, a Decide, a commit-QC pull, the
//!   CP1 anchor: [`QcCarrier::AboveView`]) takes the node to `V + 1`. Above
//!   the view the node enters `q.view + 1`.
//! - A TC that moves the node (`VAT > V`) enters `max(VAT, hqc + 1)`, by the
//!   TC unless the HighQC wins strictly, then by the QC (1.3).
//! - Every entry is journalled before anything is done in the entered view
//!   (`advance_to_view`, V14-1); the lock follows the journal write, never
//!   precedes it. A failed write leaves the view, the lock and the
//!   consecutive-timeout counter as they were (F8).
//! - `c` resets on an entry won by a QC (1.6); a TC entry keeps it, ties
//!   included.

use n42_h2_primitives::consensus::{EntryCertificate, QuorumCertificate, TimeoutCertificate, ViewNumber};

use super::state_machine::{ConsensusEngine, EngineOutput};
use crate::error::ConsensusResult;

/// How the message that carried a QC relates to the current view `V`; it
/// decides only the `q.view == V` case of AM48 1.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcCarrier {
    /// A message for a view `<= V` (a current-view or late Timeout, a
    /// TC/NewView, a piggybacked high_tc or prepare_qc, a stale TC): a QC of
    /// view `V` raises the lock in place.
    AtOrBelowView,
    /// A message for a view `> V`, a `view_cert` / view-report reply, a
    /// Decide, a commit-QC pull or the CP1 anchor: a QC of view `V` takes
    /// the node to `V + 1`.
    AboveView,
}

/// What one AM48 1.2 adoption did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcAdoption {
    /// Nothing: the QC is the genesis QC, or not above the lock and not one
    /// that moves the view.
    Unchanged,
    /// The lock was raised in place; the view did not move.
    RaisedInPlace,
    /// The node entered the view after the QC; the lock follows it.
    Entered,
    /// The QC does not verify: nothing adopted.
    Unverified,
}

impl QcAdoption {
    /// Whether the lock moved (in place or with an entry).
    pub const fn lock_moved(self) -> bool {
        matches!(self, Self::RaisedInPlace | Self::Entered)
    }
}

impl ConsensusEngine {
    /// Whether `qc` would change anything under AM48 1.2 with this carrier:
    /// it is above the lock, or it moves the view.
    pub(super) fn qc_would_act(&self, qc: &QuorumCertificate, carrier: QcCarrier) -> bool {
        let view = self.round_state.current_view();
        qc.view > self.round_state.locked_qc().view
            || qc.view > view
            || (qc.view == view && carrier == QcCarrier::AboveView)
    }

    /// AM48 1.2 for a QC not verified yet: verified (either domain against
    /// its view's set; a QC already held as the lock or the last commit is
    /// not checked again) only when it would act, then
    /// [`Self::adopt_verified_qc_by`]. One that does not verify is
    /// [`QcAdoption::Unverified`] and changes nothing; an error is only a
    /// failed step of an entry (the journal write, an output).
    pub fn adopt_qc_by(&mut self, qc: &QuorumCertificate, carrier: QcCarrier) -> ConsensusResult<QcAdoption> {
        if qc.view == 0 || !self.qc_would_act(qc, carrier) {
            return Ok(QcAdoption::Unchanged);
        }
        if self.refuses_view(qc.view) {
            return Ok(QcAdoption::Unverified);
        }
        let held = qc == self.round_state.locked_qc() || self.is_trusted_committed_qc(qc);
        if !held && let Err(err) = self.verify_qc_any_domain_or_known(qc) {
            tracing::debug!(target: "n42::cl::adopt", qc_view = qc.view, ?carrier, %err,
                "a carried QC does not verify; not adopted");
            return Ok(QcAdoption::Unverified);
        }
        self.adopt_verified_qc_by(qc, carrier)
    }

    /// AM48 1.2 for a QC this engine verified: below the view (or at it, on
    /// a carrier at or below it) the lock is raised in place; otherwise the
    /// node enters `q.view + 1` ([`Self::enter_after_verified_qc`]), the lock
    /// raised only after the entry is journalled.
    pub fn adopt_verified_qc_by(&mut self, qc: &QuorumCertificate, carrier: QcCarrier) -> ConsensusResult<QcAdoption> {
        if qc.view == 0 || self.is_void_qc(qc) {
            return Ok(QcAdoption::Unchanged);
        }
        self.note_own_quorum(qc);
        // The committed-head rule first: no view is entered on a commit it
        // finds on another chain.
        self.note_carried_commit(qc);
        if self.offer_verified_commits() {
            return Ok(QcAdoption::Unchanged);
        }
        self.raise_or_enter(qc, carrier)
    }

    fn raise_or_enter(&mut self, qc: &QuorumCertificate, carrier: QcCarrier) -> ConsensusResult<QcAdoption> {
        let view = self.round_state.current_view();
        let enters = qc.view > view || (qc.view == view && carrier == QcCarrier::AboveView);
        if enters {
            return Ok(if self.enter_after_verified_qc(qc)? { QcAdoption::Entered } else { QcAdoption::Unchanged });
        }
        if qc.view <= self.round_state.locked_qc().view {
            return Ok(QcAdoption::Unchanged);
        }
        self.note_certificate_signers(qc.view, &qc.signers);
        self.round_state.update_locked_qc(qc);
        Ok(QcAdoption::RaisedInPlace)
    }

    /// Enters `new_view` by `cert` (journalled in one write with the view,
    /// [`Self::advance_to_view_by`]) and then, only once that write
    /// succeeded and before anything is done in the view (the buffered
    /// replay included), raises the lock to `lock`. `qc_entry`: the entry is
    /// won by a QC, so `c` resets (AM48 1.6) and the reset is journalled
    /// with the entry. A failed write leaves the view, the lock and `c` as
    /// they were (F8).
    pub(super) fn advance_to_view_adopting(
        &mut self,
        new_view: ViewNumber,
        cert: EntryCertificate,
        lock: Option<QuorumCertificate>,
        qc_entry: bool,
    ) -> ConsensusResult<()> {
        let before = self.round_state.consecutive_timeouts();
        if qc_entry {
            self.round_state.reset_consecutive_timeouts();
        }
        self.entry.set_pending_lock(lock);
        let result = self.advance_to_view_by(new_view, cert);
        // Never outlives the entry it was set for (an early return of the
        // monotonicity guard takes it too; this is belt and braces).
        self.entry.set_pending_lock(None);
        if result.is_err() && self.round_state.current_view() < new_view {
            self.round_state.restore_consecutive_timeouts(before);
        }
        result
    }

    /// Applies the lock that an entry carried, once its journal write
    /// succeeded (`advance_to_view`). `view` is the view being entered; the
    /// lock never goes above it.
    pub(super) fn apply_entry_lock(&mut self, lock: Option<QuorumCertificate>, view: ViewNumber) {
        let Some(lock) = lock else { return };
        if lock.view > view {
            tracing::error!(target: "n42::cl::adopt", qc_view = lock.view, view,
                "an entry's lock is above the view it enters; not raised");
            debug_assert!(false, "an entry's lock {} is above the view {view} it enters", lock.view);
            return;
        }
        self.note_certificate_signers(lock.view, &lock.signers);
        self.round_state.update_locked_qc(&lock);
    }

    /// AM48 1.3: the view a TC that moves this node enters, `max(VAT, hqc +
    /// 1)`, and whether its HighQC won it strictly (`hqc + 1 > VAT`; a tie
    /// is the TC's).
    pub fn tc_entry_target(&self, tc: &TimeoutCertificate) -> (ViewNumber, bool) {
        let vat = self.view_after_tc(tc.view);
        let after_qc = tc.high_qc.view.saturating_add(1);
        if tc.high_qc.view != 0 && after_qc > vat { (after_qc, true) } else { (vat, false) }
    }

    /// AM48 1.3 for a verified TC whose VAT is above the view: noted as the
    /// highest TC, then the node enters `T = max(VAT, hqc + 1)`, by the TC
    /// unless the HighQC wins strictly, then by the QC (`c` reset, sync
    /// asked for). The HighQC is raised in place when below the view and
    /// otherwise follows the entry's journal write. Returns `T`.
    pub(super) fn enter_by_tc(&mut self, tc: &TimeoutCertificate) -> ConsensusResult<ViewNumber> {
        let view = self.round_state.current_view();
        if self.is_void_qc(&tc.high_qc) {
            return Ok(view);
        }
        // Its HighQC may be a commit QC: a commit like any other.
        self.note_carried_commit(&tc.high_qc);
        if self.offer_verified_commits() {
            return Ok(view);
        }
        let (target, qc_won) = self.tc_entry_target(tc);
        self.note_certificate_signers(tc.view, &tc.signers);
        self.note_high_tc(tc);
        let lock = if tc.high_qc.view < view {
            if tc.high_qc.view > self.round_state.locked_qc().view {
                self.note_certificate_signers(tc.high_qc.view, &tc.high_qc.signers);
                self.round_state.update_locked_qc(&tc.high_qc);
            }
            None
        } else {
            Some(tc.high_qc.clone())
        };
        let cert = if qc_won {
            tracing::info!(target: "n42::cl::adopt", tc_view = tc.view, high_qc_view = tc.high_qc.view, target,
                "a TC's HighQC is at or above its VAT: entering by the QC (AM48 1.3)");
            self.emit(EngineOutput::SyncRequired { local_view: view, target_view: target })?;
            EntryCertificate::Qc(tc.high_qc.clone())
        } else {
            EntryCertificate::Tc(tc.clone())
        };
        self.advance_to_view_adopting(target, cert, lock, qc_won)?;
        Ok(target)
    }
}
