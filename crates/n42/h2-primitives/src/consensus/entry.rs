// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 (`docs/V14_SPEC_DRAFT.md`, "Entering a view", "Join
//! certificate", "Durability"): the certificate a member entered a view by.
//!
//! A member holds, for every view it signs in, a QC, TC or JC whose
//! `enter()` reaches that view, and keeps it across a restart. `enter()`:
//!
//! | Certificate | `enter(cert)` |
//! |---|---|
//! | QC of view c (the genesis QC included) | c + 1 |
//! | TC of view t >= 1 | `VAT(t)` (`ViewAfterTimeout`, under the chain's tenure) |
//! | JC | `min(view_i)` (= JC.view + 1) |
//!
//! VAT depends on the chain (tenure, epoch length, rotation), so `enter()`
//! takes it as a function; the consensus engine passes its own
//! `view_after_tc`.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use super::messages::{QuorumCertificate, TimeoutCertificate, ValidatorIndex, ViewNumber};
use crate::bls::BlsSignature;

/// The signing domain of a QC: what its aggregate is over. A view report
/// names it (kind 1, Vote domain, also the genesis QC; kind 2, Commit domain
/// with the changes_hash), so a responder must know it for every QC it may
/// report, and a TC's HighQC's domain gives kind 3's changes_hash.
///
/// The engine's `QuorumCertificate` does not carry it (its encodings are
/// wire and journal formats), so the domain travels beside it: recorded
/// where a QC is formed or verified, and journalled with an entry
/// certificate as a trailer an older reader ignores.
///
/// [`QcDomain::Unknown`] is the default and the **safe reading** of a
/// missing tag: the domain is not assumed but found by verifying the QC
/// (Vote domain, then Commit domain) before it is reported; a QC that
/// verifies in neither is not reported. Assuming the Vote domain instead
/// would send a Commit-domain QC as kind 1, which every requester refuses as
/// forged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QcDomain {
    /// Not recorded: find it by verification before use.
    #[default]
    Unknown,
    /// `base(2, view) ‖ block_hash`: a Round-1 (Prepare) QC, and the
    /// genesis QC.
    Vote,
    /// `base(3, view) ‖ block_hash ‖ changes_hash`: a Round-2 (Commit) QC.
    Commit(B256),
}

impl QcDomain {
    /// Whether the domain is recorded.
    pub const fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown)
    }

    /// The known one of `self` and `other`, `self` first.
    pub const fn or(self, other: Self) -> Self {
        match self {
            Self::Unknown => other,
            known => known,
        }
    }
}

/// A join certificate (kind 4): f + 1 Timeouts `(signer_i, view_i)`, every
/// `view_i >= w`, combined into one aggregate. The member that joins w by the
/// weak-sync join forms it from the Timeouts it joined on; no member signs
/// anything new for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCertificate {
    /// `(signer, view)` entries, sorted by signer, each signer once.
    pub entries: Vec<(ValidatorIndex, ViewNumber)>,
    /// The aggregate of the entries' Timeout signatures, each over the
    /// Timeout message of its own view.
    pub aggregate_signature: BlsSignature,
}

impl JoinCertificate {
    /// Builds a JC from its entries (sorted here) and their aggregate.
    pub fn new(mut entries: Vec<(ValidatorIndex, ViewNumber)>, aggregate_signature: BlsSignature) -> Self {
        entries.sort_unstable();
        Self { entries, aggregate_signature }
    }

    /// `min(view_i)`, the view the JC enters; 0 for an empty one.
    pub fn min_view(&self) -> ViewNumber {
        self.entries.iter().map(|&(_, view)| view).min().unwrap_or(0)
    }

    /// `JC.view = min(view_i) - 1`.
    pub fn view(&self) -> ViewNumber {
        self.min_view().saturating_sub(1)
    }
}

/// The certificate a member holds for the view it is in: a QC, TC or JC.
/// One per view entry and per report, so the TC variant's size is not
/// worth a box.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EntryCertificate {
    /// A QC (Vote or Commit domain, or the genesis QC).
    Qc(QuorumCertificate),
    /// A TC.
    Tc(TimeoutCertificate),
    /// A JC.
    Jc(JoinCertificate),
}

impl EntryCertificate {
    /// The certificate's view (a JC's is `min(view_i) - 1`).
    pub fn view(&self) -> ViewNumber {
        match self {
            Self::Qc(qc) => qc.view,
            Self::Tc(tc) => tc.view,
            Self::Jc(jc) => jc.view(),
        }
    }

    /// The tie order after `enter()` and the view: QC (0) before TC (1)
    /// before JC (2), fewest pairings first.
    pub const fn kind_rank(&self) -> u8 {
        match self {
            Self::Qc(_) => 0,
            Self::Tc(_) => 1,
            Self::Jc(_) => 2,
        }
    }

    /// A short name for logs.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Qc(_) => "QC",
            Self::Tc(_) => "TC",
            Self::Jc(_) => "JC",
        }
    }

    /// `enter(cert)` under `vat`, the chain's `ViewAfterTimeout`. A QC
    /// saturates at the last view. A TC enters `max(VAT(tc.view),
    /// high_qc.view + 1)` (ruling 57, as AM48 1.3 for the entry itself): a
    /// verified HighQC enters by itself what it enters inside a TC. A TC of
    /// view 0 is refused everywhere it could come from; its VAT is taken as 1.
    pub fn enter(&self, vat: impl Fn(ViewNumber) -> ViewNumber) -> ViewNumber {
        match self {
            Self::Qc(qc) => qc.view.saturating_add(1),
            Self::Tc(tc) => {
                let after_timeout = if tc.view == 0 { 1 } else { vat(tc.view) };
                after_timeout.max(tc.high_qc.view.saturating_add(1))
            }
            Self::Jc(jc) => jc.min_view(),
        }
    }

    /// Whether a member in `view` leaves it on this certificate, received as a
    /// `view_cert/1` reply. Not the same as `enter() > view`: a TC whose own
    /// step ends at or below `view` moves nobody there, and its HighQC of
    /// exactly `view` only raises the lock in place (AM48 1.3), although
    /// `enter()` is `view + 1`. A JC is not sent so and moves nobody.
    pub fn leads_out_of(&self, view: ViewNumber, vat: impl Fn(ViewNumber) -> ViewNumber) -> bool {
        match self {
            Self::Qc(qc) => qc.view > 0 && qc.view >= view,
            Self::Tc(tc) => (tc.view > 0 && vat(tc.view) > view) || tc.high_qc.view > view,
            Self::Jc(_) => false,
        }
    }

    /// Whether `self` ranks above `other` in the responder's and the
    /// journal's order: the higher `enter()`, then the higher view, then QC
    /// over TC over JC. Equal ranks are not above each other.
    pub fn ranks_above(&self, other: &Self, vat: impl Fn(ViewNumber) -> ViewNumber + Copy) -> bool {
        (self.enter(vat), self.view(), std::cmp::Reverse(self.kind_rank()))
            > (other.enter(vat), other.view(), std::cmp::Reverse(other.kind_rank()))
    }

    /// The maximal certificate of `certs` in [`Self::ranks_above`]'s order.
    pub fn maximal<'a>(
        certs: impl IntoIterator<Item = &'a Self>,
        vat: impl Fn(ViewNumber) -> ViewNumber + Copy,
    ) -> Option<&'a Self> {
        certs.into_iter().fold(None, |best: Option<&Self>, cert| match best {
            Some(best) if !cert.ranks_above(best, vat) => Some(best),
            _ => Some(cert),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls::BlsSecretKey;
    use bitvec::prelude::*;

    fn sig() -> BlsSignature {
        BlsSecretKey::key_gen(&[7u8; 32]).expect("key").sign(b"x")
    }

    fn qc(view: u64) -> EntryCertificate {
        EntryCertificate::Qc(QuorumCertificate {
            view,
            block_hash: Default::default(),
            aggregate_signature: sig(),
            signers: BitVec::new(),
        })
    }

    fn tc(view: u64) -> EntryCertificate {
        EntryCertificate::Tc(TimeoutCertificate {
            view,
            aggregate_signature: sig(),
            signers: BitVec::new(),
            high_qc: QuorumCertificate::genesis(),
        })
    }

    fn jc(views: &[u64]) -> EntryCertificate {
        EntryCertificate::Jc(JoinCertificate::new(
            views.iter().enumerate().map(|(i, &v)| (i as u32, v)).collect(),
            sig(),
        ))
    }

    /// Tenure 8 without epoch clamp: the next window start.
    fn vat8(t: u64) -> u64 {
        (t / 8 + 1) * 8
    }

    fn vat1(t: u64) -> u64 {
        t + 1
    }

    #[test]
    fn a_missing_domain_reads_unknown() {
        assert_eq!(QcDomain::default(), QcDomain::Unknown);
        assert!(!QcDomain::Unknown.is_known());
        assert!(QcDomain::Vote.is_known());
        let commit = QcDomain::Commit(B256::repeat_byte(3));
        assert_eq!(QcDomain::Unknown.or(commit), commit);
        assert_eq!(QcDomain::Vote.or(commit), QcDomain::Vote);
    }

    #[test]
    fn enter_by_kind() {
        assert_eq!(qc(0).enter(vat8), 1, "the genesis QC enters 1");
        assert_eq!(qc(9).enter(vat8), 10);
        assert_eq!(tc(9).enter(vat8), 16, "a TC enters VAT(t)");
        assert_eq!(tc(9).enter(vat1), 10);
        assert_eq!(jc(&[12, 11]).enter(vat8), 11, "a JC enters min(view_i)");
        assert_eq!(jc(&[12, 11]).view(), 10);
        assert_eq!(qc(u64::MAX).enter(vat1), u64::MAX);
    }

    /// The tenure counterexample: TC(9) and QC(9) tie on the view; the TC
    /// enters 16 and must be reported, not the QC (which enters 10).
    #[test]
    fn the_maximal_enter_wins_over_the_highest_view() {
        let held = [qc(9), tc(9), qc(12)];
        let best = EntryCertificate::maximal(&held, vat8).expect("one");
        assert!(matches!(best, EntryCertificate::Tc(t) if t.view == 9));
        // At tenure 1 QC(12) enters 13 and wins.
        let best = EntryCertificate::maximal(&held, vat1).expect("one");
        assert!(matches!(best, EntryCertificate::Qc(q) if q.view == 12));
    }

    fn tc_with_high_qc(view: u64, high: u64) -> EntryCertificate {
        let EntryCertificate::Qc(high_qc) = qc(high) else { unreachable!() };
        let EntryCertificate::Tc(tc) = tc(view) else { unreachable!() };
        EntryCertificate::Tc(TimeoutCertificate { high_qc, ..tc })
    }

    /// Ruling 57: a TC enters the higher of its VAT and its HighQC's next
    /// view, and the choice between two TCs turns with it.
    #[test]
    fn a_tc_s_high_qc_counts_for_the_view_it_enters() {
        for (high, enters) in [(8, 16), (9, 16), (15, 16), (16, 17), (30, 31)] {
            assert_eq!(tc_with_high_qc(9, high).enter(vat8), enters, "TC(9) with HighQC({high})");
        }
        // By VAT alone TC(17) (24) is above TC(9) (16).
        let held = [tc_with_high_qc(17, 8), tc_with_high_qc(9, 30)];
        let best = EntryCertificate::maximal(&held, vat8).expect("one");
        assert!(matches!(best, EntryCertificate::Tc(tc) if tc.view == 9));
    }

    /// Ties: the higher view, then QC over TC over JC.
    #[test]
    fn ties_go_to_the_higher_view_then_qc_tc_jc() {
        // enter 10 for all three at tenure 1, views 9 / 9 / 9.
        let held = [jc(&[10, 10]), tc(9), qc(9)];
        assert!(matches!(EntryCertificate::maximal(&held, vat1), Some(EntryCertificate::Qc(_))));
        let held = [jc(&[10, 10]), tc(9)];
        assert!(matches!(EntryCertificate::maximal(&held, vat1), Some(EntryCertificate::Tc(_))));
        // At tenure 8, TC(10) and TC(12) both enter 16: the higher view.
        let held = [tc(10), tc(12), tc(11)];
        assert!(matches!(EntryCertificate::maximal(&held, vat8), Some(EntryCertificate::Tc(t)) if t.view == 12));
        // Order of the input does not matter.
        let held = [qc(9), jc(&[10, 10]), tc(9)];
        assert!(matches!(EntryCertificate::maximal(&held, vat1), Some(EntryCertificate::Qc(_))));
        assert!(!qc(9).ranks_above(&qc(9), vat1), "equal is not above");
    }
}
