// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 (`docs/V14_SPEC_DRAFT.md`, "Durability", "Consistency test at
//! start", "Responder"): the entry-certificate journal and the start rule.
//!
//! **Invariant and durability.** Before anything signed in view w is sent,
//! the journal durably holds a QC, TC or JC with `enter() >= w`. Every view
//! entry goes through `advance_to_view`, which writes the view and the
//! certificate it was entered by (QC jump, commit, NewView, a TC formed or
//! adopted, the weak-sync join's JC) in one record before anything happens in
//! the view: arming, voting, proposing, the Timeout and the NewView all come
//! after it. A QC entry is journalled too, not left to the lock: on profile
//! 1 the lock reaches the journal only once its block is durable (AM35), so
//! the lock can be below the QC a view was entered by. Only the maximal
//! certificate is kept (`enter()`, then the view, then QC > TC > JC), and
//! the journalled value never goes down.
//!
//! **Start rule.** E is the maximal `enter()` over the journalled
//! certificates that verified again at start (at least 1: the genesis QC is
//! held by every member), S the
//! highest view this key may have signed in
//! ([`ConsensusEngine::view_report_signed`]): the vote record's (votes,
//! commit votes, Timeouts, which raise both watermarks, and a view reserved
//! for an own block) and the vote floor in force, which stands for a record
//! that was lost. E >= S is consistent. With E < S (a first upgrade from
//! v1.3, a v1.3 interlude, a damaged or missing entry record, a floor above
//! every certificate) the node keeps signing by its vote record but answers
//! no V14-1 view request ([`ConsensusEngine::view_report_silenced`]) until a
//! journalled entry brings E to S again. With no journal it abstains (AM43)
//! and answers none either: nothing bounds what its key signed. The rule is
//! evaluated on every request, not only at start.
//!
//! Why: a requester's floor is safe only when a report covers every view the
//! reporter's key may have signed in. Otherwise two keys that lose their
//! records one after the other, plus one liar, give a second Round-1 vote in
//! one view (`h2-node/testdata/v14-lost-records`).
//!
//! **Responder.** [`ConsensusEngine::view_report_certificate`] answers with
//! the maximal-`enter()` certificate this node holds (journalled, formed or
//! verified), `v_m = min(current view, enter(cert))`, and never reports a
//! lower one later.

use n42_h2_primitives::consensus::{EntryCertificate, QcDomain, QuorumCertificate, ViewNumber};

use super::state_machine::ConsensusEngine;
use crate::{ConsensusError, ConsensusResult};

/// The engine's entry-certificate state.
#[derive(Debug, Default)]
pub struct EntryState {
    /// The maximal certificate in the journal (written by this process, or
    /// restored at start).
    journalled: Option<EntryCertificate>,
    /// The certificate the view entry in progress was reached by, taken by
    /// `advance_to_view`.
    pending: Option<EntryCertificate>,
    /// The maximal certificate reported so far: reports never go down.
    reported: Option<EntryCertificate>,
    /// AM48 1.2: the lock an entry in progress raises once its journal write
    /// succeeded (`advance_to_view` takes it with `pending`).
    pending_lock: Option<QuorumCertificate>,
    /// AM48 1.2 for a range pull: the highest pulled QC at or above the view,
    /// held (not the lock) until the pull ends and enters by it.
    pub(super) pulled_qc: Option<QuorumCertificate>,
    /// The highest view the disk named at the start (rule 5e).
    pub(super) disk_view: ViewNumber,
    /// The signing domains of the QCs this engine formed, verified or
    /// restored ([`super::qc_domain`]). Behind a lock so the `&self`
    /// verification paths can record what they found.
    pub(super) domains: std::sync::Mutex<super::qc_domain::QcDomains>,
}

impl EntryState {
    /// Sets (or clears) the lock the next view entry raises after its
    /// journal write.
    pub(super) fn set_pending_lock(&mut self, lock: Option<QuorumCertificate>) {
        self.pending_lock = lock;
    }

    /// Takes the lock of the view entry in progress.
    pub(super) fn take_pending_lock(&mut self) -> Option<QuorumCertificate> {
        self.pending_lock.take()
    }
}

impl ConsensusEngine {
    /// The chain's `ViewAfterTimeout`, as the engine moves on a TC.
    pub(super) fn vat(&self) -> impl Fn(ViewNumber) -> ViewNumber + Copy + '_ {
        move |tc_view| self.view_after_tc(tc_view)
    }

    /// Enters `new_view` by `cert` (`enter(cert) >= new_view`): the view and
    /// the certificate are journalled in one write before anything is done
    /// in the view. Same contract as `advance_to_view` otherwise.
    pub(super) fn advance_to_view_by(
        &mut self,
        new_view: ViewNumber,
        cert: EntryCertificate,
    ) -> ConsensusResult<()> {
        debug_assert!(
            cert.enter(self.vat()) >= new_view,
            "{} of view {} cannot enter {new_view}",
            cert.kind_name(),
            cert.view()
        );
        self.entry.pending = Some(cert);
        self.advance_to_view(new_view)
    }

    /// Takes the certificate of the view entry in progress (see
    /// [`Self::advance_to_view_by`]); every call of `advance_to_view` takes
    /// it, so it never outlives the entry it was set for.
    pub(super) fn take_pending_entry(&mut self) -> Option<EntryCertificate> {
        self.entry.pending.take()
    }

    /// The journal write of a view entry: the view with its certificate when
    /// the certificate ranks above the journalled one, the view alone
    /// otherwise. On success the certificate is the journalled one.
    pub(super) fn journal_view_entry(
        &mut self,
        new_view: ViewNumber,
        entry: Option<EntryCertificate>,
    ) -> ConsensusResult<()> {
        let vat = self.vat();
        let raises = |cert: &EntryCertificate| {
            self.entry.journalled.as_ref().is_none_or(|held| cert.ranks_above(held, vat))
        };
        // AM33: the counter `new_view`'s timer arms with. Every caller has
        // already applied what entering changes (a Timeout's increment, a
        // QC jump's or a commit's reset), and nothing between this write
        // and `arm_view_timer(new_view)` touches it.
        let timeouts = self.round_state.consecutive_timeouts();
        match entry.filter(raises) {
            Some(cert) => {
                let domain = self.entry_qc_domain(&cert);
                self.vote_log.record_view_entry_with_timeouts(new_view, &cert, domain, timeouts)?;
                self.entry.journalled = Some(cert);
                Ok(())
            }
            None => self.vote_log.record_view_with_timeouts(new_view, timeouts),
        }
    }

    /// The signing domain journalled with `cert`: its QC's (a TC's
    /// HighQC's) recorded domain; [`QcDomain::Unknown`] for a JC or when
    /// none is recorded.
    pub(super) fn entry_qc_domain(&self, cert: &EntryCertificate) -> QcDomain {
        match cert {
            EntryCertificate::Qc(qc) => self.qc_domain(qc),
            EntryCertificate::Tc(tc) => self.qc_domain(&tc.high_qc),
            EntryCertificate::Jc(_) => QcDomain::Unknown,
        }
    }

    /// [`Self::restore_entry_certificates_with_domains`] for certificates
    /// whose journalled domain is not known.
    pub fn restore_entry_certificates(&mut self, certs: impl IntoIterator<Item = EntryCertificate>) {
        self.restore_entry_certificates_with_domains(certs.into_iter().map(|cert| (cert, QcDomain::Unknown)));
    }

    /// Seeds the journalled certificate from the journal at start: the valid
    /// slots of the entry record (none for a v1.3 journal, a damaged record
    /// or a fresh datadir), each with the journalled domain of its QC (a
    /// TC's HighQC). Keeps the maximal one, never lowering what is already
    /// held. Call it once the signing profile and the rotation rules are set.
    ///
    /// Each one is verified again: the slot's checksum says that the bytes
    /// are the ones written, not that they are a certificate. One that does
    /// not verify is dropped with a warning; it counts for nothing in E and
    /// is never sent. The start goes on with what is left, at worst silent
    /// (E < S). The domain recorded is the one that verified, not the tag.
    pub fn restore_entry_certificates_with_domains(
        &mut self,
        certs: impl IntoIterator<Item = (EntryCertificate, QcDomain)>,
    ) {
        let mut best = self.entry.journalled.take();
        for (cert, tag) in certs {
            match self.verify_restored_entry(&cert, tag) {
                Ok(domain) => match &cert {
                    EntryCertificate::Qc(qc) => self.note_qc_domain(qc, domain),
                    EntryCertificate::Tc(tc) => self.note_qc_domain(&tc.high_qc, domain),
                    EntryCertificate::Jc(_) => {}
                },
                Err(error) => {
                    tracing::warn!(target: "n42::cl::entry", kind = cert.kind_name(), view = cert.view(), %error,
                        "a journalled entry certificate does not verify; dropped: it is not counted and not sent");
                    continue;
                }
            }
            if best.as_ref().is_none_or(|held| cert.ranks_above(held, self.vat())) {
                best = Some(cert);
            }
        }
        self.entry.journalled = best;
        let (enter, signed) = (self.journalled_enter(), self.view_report_signed());
        if enter < signed {
            tracing::warn!(target: "n42::cl::entry", enter, signed,
                "journalled entry certificate enters {enter} < highest signed view {signed} (vote record or floor): \
                 signing by the vote record, no view-report replies until an entry reaches {signed}");
        } else {
            tracing::info!(target: "n42::cl::entry", enter, signed, "entry certificate journal consistent");
        }
    }

    /// Verifies a journalled entry certificate as a requester of a view
    /// report would (`super::view_report`, check 4): its aggregate against
    /// the set of its exact view, and a TC's HighQC, which must be below the
    /// TC. Returns the domain its QC verified in ([`QcDomain::Unknown`] for a
    /// JC). What the engine already holds is not taken as verified.
    fn verify_restored_entry(&self, cert: &EntryCertificate, tag: QcDomain) -> ConsensusResult<QcDomain> {
        let unknown_set = |view| ConsensusError::InvalidTC {
            view,
            reason: "validator set unavailable for certificate view".to_owned(),
        };
        match cert {
            EntryCertificate::Qc(qc) => self.verify_restored_qc(qc, tag),
            EntryCertificate::Tc(tc) => {
                let set = self
                    .epoch_manager
                    .known_validator_set_for_view(tc.view)
                    .ok_or_else(|| unknown_set(tc.view))?;
                super::quorum::verify_tc_with_profile(tc, set, self.signing_profile)?;
                if tc.high_qc.view >= tc.view {
                    return Err(ConsensusError::InvalidTC {
                        view: tc.view,
                        reason: format!("HighQC of view {} is not below it", tc.high_qc.view),
                    });
                }
                self.verify_restored_qc(&tc.high_qc, tag)
            }
            EntryCertificate::Jc(jc) => {
                let set = self
                    .epoch_manager
                    .known_validator_set_for_view(jc.min_view())
                    .ok_or_else(|| unknown_set(jc.min_view()))?;
                super::quorum::verify_jc_with_profile(jc, set, self.signing_profile)?;
                Ok(QcDomain::Unknown)
            }
        }
    }

    /// A journalled QC in the domain it verifies in; the Commit domain is
    /// tried over the changes hash of `tag`, else the cached one (zero on
    /// Profile 1). A view-0 QC must be the genesis QC.
    fn verify_restored_qc(&self, qc: &QuorumCertificate, tag: QcDomain) -> ConsensusResult<QcDomain> {
        if qc.view == 0 {
            return if crate::wire_bridge::is_engine_genesis_qc(qc) {
                Ok(QcDomain::Vote)
            } else {
                Err(ConsensusError::InvalidQC { view: 0, reason: "a view-0 QC that is not the genesis QC".to_owned() })
            };
        }
        let set = self.resolve_qc_validator_set(qc)?;
        let changes_hash = match tag {
            QcDomain::Commit(changes_hash) => changes_hash,
            QcDomain::Vote | QcDomain::Unknown => self.cached_changes_hash(&qc.block_hash),
        };
        super::quorum::verify_qc_domain_with_profile(qc, set, &changes_hash, self.signing_profile)
    }

    /// Test hook: drops the journalled certificate from memory.
    #[cfg(test)]
    pub(super) fn forget_journalled_entry(&mut self) {
        self.entry.journalled = None;
    }

    /// Test hook: seeds the journalled certificate without any check.
    #[cfg(test)]
    pub(super) fn entry_journal_for_tests(&mut self, cert: EntryCertificate) {
        self.entry.journalled = Some(cert);
    }

    /// The maximal journalled certificate.
    pub const fn journalled_entry(&self) -> Option<&EntryCertificate> {
        self.entry.journalled.as_ref()
    }

    /// The QC the journalled certificate carries (a QC entry's QC, a TC
    /// entry's HighQC) when its view is above the lock's; `None` for no
    /// entry, a JC, or a QC the lock has reached.
    pub fn entry_qc_above_lock(&self) -> Option<&QuorumCertificate> {
        let qc = match self.entry.journalled.as_ref()? {
            EntryCertificate::Qc(qc) => qc,
            EntryCertificate::Tc(tc) => &tc.high_qc,
            EntryCertificate::Jc(_) => return None,
        };
        (qc.view > self.round_state.locked_qc().view).then_some(qc)
    }

    /// E: the maximal `enter()` over the journalled certificates, at least 1
    /// (the genesis QC, which every member holds, enters 1).
    pub fn journalled_enter(&self) -> ViewNumber {
        self.entry.journalled.as_ref().map_or(1, |cert| cert.enter(self.vat())).max(1)
    }

    /// S: the highest view this node signed in by its vote record (a Timeout
    /// raises both watermarks). Without the vote floor: a start decides by it
    /// whether a journal is present. View reports use
    /// [`Self::view_report_signed`].
    pub fn highest_signed_view(&self) -> ViewNumber {
        self.round_state.last_voted_view().max(self.round_state.last_commit_voted_view())
    }

    /// S of a view report: the highest view this key may have signed in, as
    /// of now. The vote record's, or the vote floor in force when that is
    /// higher. A view reserved for an own block is in the vote record before
    /// the block is sealed ([`Self::reserve_proposal`]).
    pub fn view_report_signed(&self) -> ViewNumber {
        self.highest_signed_view().max(self.vote_floor().floor().unwrap_or(0))
    }

    /// No reply at all to a V14-1 view request: while this node abstains
    /// (its record is lost and nothing bounds what its key signed), and while
    /// the journal holds no certificate entering S (E < S).
    pub fn view_report_silenced(&self) -> bool {
        self.vote_floor().is_abstaining() || self.journalled_enter() < self.view_report_signed()
    }

    /// The V14-1 responder's report: the maximal-`enter()` certificate this
    /// node holds (journalled, formed, verified or reported before) that can
    /// be reported, and `v_m = min(current view, enter(cert))`. `None` under
    /// the silence of [`Self::view_report_silenced`]. A certificate that cannot be reported (a QC, or a
    /// TC's HighQC, verifying in no domain) is passed over for the next
    /// best, and `None` again when that one enters below S
    /// ([`Self::view_report_signed`]). Choosing records nothing: only a
    /// reply actually built is noted (`note_view_reported`), and the
    /// reported certificate never goes down.
    pub fn view_report_certificate(&self) -> Option<(EntryCertificate, ViewNumber)> {
        if self.view_report_silenced() {
            return None;
        }
        let mut held = self.held_certificates();
        while !held.is_empty() {
            let index = held
                .iter()
                .enumerate()
                .fold(None, |best: Option<usize>, (i, cert)| match best {
                    Some(b) if !cert.ranks_above(&held[b], self.vat()) => Some(b),
                    _ => Some(i),
                })?;
            let best = held.swap_remove(index);
            if self.report_wire_cert(&best).is_some() {
                // The rule on what goes out: the certificate that brings the
                // journal to S may be one that cannot be sent. The rest enter
                // lower still.
                let (enter, signed) = (best.enter(self.vat()), self.view_report_signed());
                if enter < signed {
                    tracing::warn!(target: "n42::cl::view_report", enter, signed, kind = best.kind_name(), view = best.view(),
                        "no certificate that can be sent enters the highest signed view; no view report");
                    return None;
                }
                let v_m = self.current_view().min(best.enter(self.vat()));
                return Some((best, v_m));
            }
            tracing::warn!(target: "n42::cl::view_report", kind = best.kind_name(), view = best.view(),
                "a held certificate embeds a QC of no known domain; reporting the next best");
        }
        None
    }

    /// Every certificate this node holds as valid: journalled, reported
    /// before, its highest TC, its lock, its last commit QC, its prepare
    /// QCs, and the genesis QC. What the view-report and view-cert servers
    /// choose from.
    pub(super) fn held_certificates(&self) -> Vec<EntryCertificate> {
        let genesis = EntryCertificate::Qc(n42_h2_primitives::consensus::QuorumCertificate::genesis());
        [
            self.entry.journalled.clone(),
            self.entry.reported.clone(),
            self.high_tc.clone().map(EntryCertificate::Tc),
            Some(EntryCertificate::Qc(self.round_state.locked_qc().clone())),
            // A restored commit QC that failed its check is absent.
            self.trusted_last_committed_qc().cloned().map(EntryCertificate::Qc),
            self.prepare_qc.clone().map(EntryCertificate::Qc),
            self.previous_prepare_qc.clone().map(EntryCertificate::Qc),
            Some(genesis),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// Records the certificate of a reply actually built.
    pub(super) fn note_view_reported(&mut self, cert: EntryCertificate) {
        self.entry.reported = Some(cert);
    }
}
