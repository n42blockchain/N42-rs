// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The signing domain of the QCs this engine holds (v1.4 V14-1, Q4): a
//! view report names it (kind 1 Vote domain, kind 2 Commit domain with its
//! changes_hash; kind 3 carries the HighQC's changes_hash), and the engine's
//! `QuorumCertificate` does not record it.
//!
//! The domain is recorded beside the QC, keyed by the QC's exact identity
//! (view, block hash and aggregate: a view's Prepare QC and Commit QC share
//! the view and the block), where it is known for certain:
//! - **formed**: a Prepare QC from Round-1 votes (Vote), a Commit QC from
//!   Round-2 votes (Commit, under the changes_hash the votes signed);
//! - **adopted**: a QC verified in one domain (a Decide's Commit QC, a
//!   PrepareQC message, a piggybacked PrepareQC) or in either (a justify, a
//!   HighQC, a jump QC: the domain that verified);
//! - **restored**: an entry certificate read from the journal, verified again
//!   (the journal's tag only names the changes hash to try).
//!
//! A QC with no record reads [`QcDomain::Unknown`], the safe reading: before
//! it is reported, [`ConsensusEngine::resolve_qc_domain`] verifies it (Vote,
//! then Commit under the cached changes_hash) and records the result; one
//! that verifies in neither is not reported. The memo is bounded
//! ([`QC_DOMAIN_MEMO`] entries, oldest out first): an evicted QC is resolved
//! again, never mislabelled.

use std::collections::{HashMap, VecDeque};

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{QcDomain, QuorumCertificate, ViewNumber};

use super::state_machine::ConsensusEngine;

/// QCs whose domain is remembered.
pub const QC_DOMAIN_MEMO: usize = 1024;

/// A QC's exact identity.
type QcKey = (ViewNumber, B256, [u8; 96]);

fn key(qc: &QuorumCertificate) -> QcKey {
    (qc.view, qc.block_hash, qc.aggregate_signature.to_bytes())
}

/// The bounded memo of QC domains.
#[derive(Debug, Default)]
pub struct QcDomains {
    known: HashMap<QcKey, QcDomain>,
    order: VecDeque<QcKey>,
    /// Verified QCs recorded and not yet offered to the committed-head rule,
    /// and whether each is a commit QC.
    unoffered: Vec<(QuorumCertificate, bool)>,
}

impl QcDomains {
    /// Records `domain` for `qc`; [`QcDomain::Unknown`] records nothing. A
    /// known domain is never overwritten: a QC's aggregate verifies in one
    /// domain only.
    pub fn note(&mut self, qc: &QuorumCertificate, domain: QcDomain) {
        if !domain.is_known() {
            return;
        }
        let key = key(qc);
        if self.known.contains_key(&key) {
            return;
        }
        if self.order.len() >= QC_DOMAIN_MEMO
            && let Some(oldest) = self.order.pop_front()
        {
            self.known.remove(&oldest);
        }
        self.known.insert(key, domain);
        self.order.push_back(key);
    }

    /// Replaces the recorded domain of `qc` by the one just proven.
    pub fn correct(&mut self, qc: &QuorumCertificate, proven: QcDomain) {
        match self.known.get_mut(&key(qc)) {
            Some(recorded) if proven.is_known() => *recorded = proven,
            _ => self.note(qc, proven),
        }
    }

    /// The recorded domain, [`QcDomain::Unknown`] when there is none. The
    /// genesis QC (view 0) is kind 1, the Vote domain, by definition.
    pub fn get(&self, qc: &QuorumCertificate) -> QcDomain {
        if qc.view == 0 {
            return QcDomain::Vote;
        }
        self.known.get(&key(qc)).copied().unwrap_or_default()
    }

    /// The blocks named by the commit QCs held.
    pub fn committed_blocks(&self) -> impl Iterator<Item = B256> {
        self.known.iter().filter(|(_, domain)| matches!(domain, QcDomain::Commit(_))).map(|((_, block, _), _)| *block)
    }

    /// Entries held.
    pub fn len(&self) -> usize {
        self.known.len()
    }

    /// Whether none is held.
    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

impl ConsensusEngine {
    /// Records the domain `qc` was formed or just verified in. One the
    /// committed-head rule has not seen is offered to it
    /// ([`Self::offer_verified_commits`]), whatever message, header or answer
    /// it came in.
    pub(super) fn note_qc_domain(&self, qc: &QuorumCertificate, domain: QcDomain) {
        let commit = matches!(domain, QcDomain::Commit(_));
        let offered = domain.is_known() && self.committed_head.wants(qc, commit);
        self.record_qc_domain(qc, domain);
        if offered {
            let mut domains = self.entry.domains.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            // The callers take them with the event; the bound is for one that
            // only verifies.
            if domains.unoffered.len() < QC_DOMAIN_MEMO {
                domains.unoffered.push((qc.clone(), commit));
            }
        }
    }

    /// Records the domain of a QC that has a road of its own to the
    /// committed-head rule or none yet: one read from this node's files (the
    /// start judges those), a withheld entry certificate's, a pulled block's
    /// ([`Self::offer_pulled_commit`]).
    pub(super) fn record_qc_domain(&self, qc: &QuorumCertificate, domain: QcDomain) {
        if domain.is_known() {
            self.name_certified(qc);
        }
        self.entry.domains.lock().unwrap_or_else(std::sync::PoisonError::into_inner).note(qc, domain);
    }

    /// Hands the committed-head rule every QC verified since the last call: a
    /// commit QC as a commit, any other to be compared with those of its view.
    /// The lock is judged against the committed head when either moved.
    /// `true` when two of them contradict each other and the service has not
    /// halted this engine yet ([`Self::halt_voting`]): until then it enters no
    /// view, takes no event and signs nothing.
    pub fn offer_verified_commits(&mut self) -> bool {
        let verified =
            std::mem::take(&mut self.entry.domains.lock().unwrap_or_else(std::sync::PoisonError::into_inner).unoffered);
        for (qc, commit) in verified {
            if commit {
                self.note_own_commit(&qc);
            } else {
                self.committed_head.judge_view(&qc, false);
            }
        }
        self.judge_lock_against_committed_head();
        self.stands_on_conflict()
    }

    /// Hands the rule the verified commit QC of a pulled block, whose road
    /// only records it ([`Self::record_qc_domain`]), with every other one not
    /// offered yet. Before the lock follows it. `true` as
    /// [`Self::offer_verified_commits`].
    pub fn offer_pulled_commit(&mut self, qc: &QuorumCertificate) -> bool {
        if self.committed_head.wants(qc, true) {
            self.note_carried_commit(qc);
        }
        self.offer_verified_commits()
    }

    /// Records the domain a full verification of `qc` has just proven, over
    /// one that a record on disk named otherwise.
    pub fn correct_qc_domain(&self, qc: &QuorumCertificate, proven: QcDomain) {
        self.entry.domains.lock().unwrap_or_else(std::sync::PoisonError::into_inner).correct(qc, proven);
    }

    /// Every block a commit certificate held here names, whatever road the
    /// certificate came by: this node's last commit (not a restored one found
    /// not to verify), the committed head and the commits it cannot place yet,
    /// and the verified commit QCs of the memo (a sync answer's, a header's, an
    /// entry certificate's, a stale Decide's). The last commit and the
    /// committed head come first.
    pub fn known_commits(&self) -> Vec<B256> {
        let mut commits: Vec<B256> = self.trusted_last_committed_qc().map(|qc| qc.block_hash).into_iter().collect();
        if let super::committed_head::CommittedHead::Known { hash, .. } = self.committed_head.head() {
            commits.push(hash);
        }
        commits.extend(self.committed_head.pending_commits().into_iter().map(|(hash, _)| hash));
        commits.extend(self.entry.domains.lock().unwrap_or_else(std::sync::PoisonError::into_inner).committed_blocks());
        commits
    }

    /// The height and the parent of `block` by the hash-checked header links
    /// of the committed-head rule.
    pub fn header_link(&self, block: &B256) -> Option<(u64, B256)> {
        self.committed_head.link(block)
    }

    /// The parent in [`Self::header_link`].
    pub fn linked_parent(&self, block: &B256) -> Option<B256> {
        self.header_link(block).map(|(_, parent)| parent)
    }

    /// The recorded domain of `qc` ([`QcDomain::Unknown`] when none).
    pub fn qc_domain(&self, qc: &QuorumCertificate) -> QcDomain {
        self.entry.domains.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(qc)
    }

    /// The domain of `qc`, found by verification when none is recorded (the
    /// safe reading of a missing tag): the Vote domain, then the Commit
    /// domain under the changes_hash cached for its block (zero on Profile
    /// 1). Records what it finds. [`QcDomain::Unknown`] when the QC verifies
    /// in neither, or its view's set is unknown: such a QC is not reported.
    pub fn resolve_qc_domain(&self, qc: &QuorumCertificate) -> QcDomain {
        let recorded = self.qc_domain(qc);
        if recorded.is_known() {
            return recorded;
        }
        let changes_hash = self.cached_changes_hash(&qc.block_hash);
        let found = self
            .resolve_qc_validator_set(qc)
            .and_then(|set| super::quorum::verify_qc_domain_with_profile(qc, set, &changes_hash, self.signing_profile));
        match found {
            Ok(domain) => {
                self.record_qc_domain(qc, domain);
                domain
            }
            Err(error) => {
                tracing::warn!(target: "n42::cl::entry", view = qc.view, %error,
                    "a held QC verifies in no domain; its domain stays unknown");
                QcDomain::Unknown
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n42_h2_primitives::BlsSecretKey;

    fn qc(view: u64, seed: u8) -> QuorumCertificate {
        QuorumCertificate {
            view,
            block_hash: B256::repeat_byte(view as u8),
            aggregate_signature: BlsSecretKey::key_gen(&[seed; 32]).expect("key").sign(b"x"),
            signers: Default::default(),
        }
    }

    #[test]
    fn same_view_and_block_in_two_domains_are_two_qcs() {
        let mut memo = QcDomains::default();
        let (prepare, commit) = (qc(5, 1), qc(5, 2));
        memo.note(&prepare, QcDomain::Vote);
        memo.note(&commit, QcDomain::Commit(B256::ZERO));
        assert_eq!(memo.get(&prepare), QcDomain::Vote);
        assert_eq!(memo.get(&commit), QcDomain::Commit(B256::ZERO));
        memo.note(&prepare, QcDomain::Commit(B256::ZERO));
        assert_eq!(memo.get(&prepare), QcDomain::Vote, "a known domain is never overwritten");
        memo.note(&qc(6, 1), QcDomain::Unknown);
        assert_eq!(memo.len(), 2, "unknown records nothing");
        assert_eq!(memo.get(&qc(0, 9)), QcDomain::Vote, "the genesis QC is kind 1");
    }

    #[test]
    fn the_memo_is_bounded_and_evicts_the_oldest() {
        let mut memo = QcDomains::default();
        let first = qc(1, 1);
        memo.note(&first, QcDomain::Vote);
        let template = qc(2, 2);
        for view in 2..=QC_DOMAIN_MEMO as u64 {
            let mut next = template.clone();
            next.view = view;
            memo.note(&next, QcDomain::Vote);
        }
        assert_eq!(memo.len(), QC_DOMAIN_MEMO);
        assert_eq!(memo.get(&first), QcDomain::Vote);
        let mut one_more = template;
        one_more.view = QC_DOMAIN_MEMO as u64 + 1;
        memo.note(&one_more, QcDomain::Vote);
        assert_eq!(memo.len(), QC_DOMAIN_MEMO);
        assert_eq!(memo.get(&first), QcDomain::Unknown, "evicted: resolved again, never mislabelled");
    }
}
