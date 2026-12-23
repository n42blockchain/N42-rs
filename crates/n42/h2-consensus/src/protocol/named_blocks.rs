// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The blocks consensus has named.
//!
//! A block's own seal only says that a leader made it, and a leader can make
//! any number of blocks for one view. What tells one of them from the others
//! is a consensus message that names its hash:
//! - **a certificate** this node verified, formed or restored, wherever it
//!   came from: a quorum stands behind the block. Certificates enter here
//!   where their signing domain is recorded ([`ConsensusEngine::note_qc_domain`])
//!   and where a message's certificate is already known to hold
//!   ([`ConsensusEngine::name_known_certificates`]): a certificate that moves
//!   nothing is not verified again by the engine, and it still names;
//! - **the first signed proposal of a view**, from the moment its signature is
//!   checked, also while the proposal waits for its view. A second one of the
//!   view is evidence of double signing and names nothing.
//!
//! The two are kept apart: a leader's word pushes no certificate's name out.
//! Neither changes a vote, the lock or anything written to disk.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ops::RangeInclusive;
use std::sync::{MutexGuard, PoisonError};

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{ConsensusMessage, Proposal, QuorumCertificate, ViewNumber};

use super::state_machine::ConsensusEngine;

/// Names of each kind kept; the lowest view goes first, so old certificates
/// played again push nothing newer out.
const NAMES_KEPT: usize = 1024;

/// Who names a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockName {
    /// A certificate this node verified.
    Certified,
    /// The first signed proposal of its view, and no certificate.
    Proposed,
}

/// The names held (see the module docs).
#[derive(Debug, Default)]
pub struct NamedBlocks {
    /// The highest view a certificate names the block at.
    certified: HashMap<B256, ViewNumber>,
    by_view: BTreeSet<(ViewNumber, B256)>,
    /// Certified names not handed on yet.
    fresh: VecDeque<B256>,
    /// The block of each view's first signed proposal.
    proposed: BTreeMap<ViewNumber, B256>,
    /// The lowest view of `proposed` that names the block.
    proposed_at: HashMap<B256, ViewNumber>,
    /// The withheld entry certificate's QC as last looked at, and whether it
    /// verifies.
    withheld: Option<(QuorumCertificate, bool)>,
}

impl NamedBlocks {
    fn certify(&mut self, view: ViewNumber, block: B256) {
        if view == 0 || self.certified.get(&block).is_some_and(|held| *held >= view) {
            return;
        }
        let known = self.certified.insert(block, view);
        if let Some(held) = known {
            self.by_view.remove(&(held, block));
        }
        self.by_view.insert((view, block));
        if self.by_view.len() > NAMES_KEPT
            && let Some((_, lowest)) = self.by_view.pop_first()
        {
            self.certified.remove(&lowest);
            if lowest == block {
                return;
            }
        }
        if known.is_none() {
            self.fresh.push_back(block);
            if self.fresh.len() > NAMES_KEPT {
                self.fresh.pop_front();
            }
        }
    }

    /// Whether `block` is the one its view's proposal names now.
    fn propose(&mut self, view: ViewNumber, block: B256) -> bool {
        if view == 0 {
            return false;
        }
        if let Some(named) = self.proposed.get(&view) {
            return *named == block;
        }
        self.proposed.insert(view, block);
        let lowest = self.proposed_at.entry(block).or_insert(view);
        *lowest = (*lowest).min(view);
        if self.proposed.len() > NAMES_KEPT
            && let Some((gone, lost)) = self.proposed.pop_first()
            && self.proposed_at.get(&lost) == Some(&gone)
        {
            // A block proposed again keeps the name of its next view.
            match self.proposed.iter().find(|(_, named)| **named == lost) {
                Some((next, _)) => self.proposed_at.insert(lost, *next),
                None => self.proposed_at.remove(&lost),
            };
        }
        self.proposed.get(&view) == Some(&block)
    }
}

impl ConsensusEngine {
    fn names(&self) -> MutexGuard<'_, NamedBlocks> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `qc` was verified here: it names its block.
    pub fn name_certified(&self, qc: &QuorumCertificate) {
        self.names().certify(qc.view, qc.block_hash);
    }

    /// Names the block of every certificate in `message` that is known to
    /// hold. No signature is checked here: a certificate checked before the
    /// message came in, or with an earlier message, is looked up.
    pub(super) fn name_known_certificates(&self, message: &ConsensusMessage) {
        match message {
            ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_) => {}
            ConsensusMessage::Timeout(timeout) => self.name_if_known(&timeout.high_qc),
            ConsensusMessage::Proposal(proposal) => {
                self.name_if_known(&proposal.justify_qc);
                if let Some(qc) = &proposal.prepare_qc {
                    self.name_if_known(qc);
                }
            }
            ConsensusMessage::NewView(new_view) => self.name_if_known(&new_view.timeout_cert.high_qc),
            ConsensusMessage::PrepareQC(prepared) => self.name_if_known(&prepared.qc),
            ConsensusMessage::Decide(decide) => self.name_if_known(&decide.commit_qc),
        }
    }

    /// [`Self::name_certified`] when `qc` is known to hold.
    pub(super) fn name_if_known(&self, qc: &QuorumCertificate) {
        if qc.view == 0 || self.names().certified.get(&qc.block_hash).is_some_and(|held| *held >= qc.view) {
            return;
        }
        let Ok(set) = self.resolve_qc_validator_set(qc) else { return };
        if super::quorum::is_known_qc(qc, set, &self.cached_changes_hash(&qc.block_hash), self.signing_profile) {
            self.name_certified(qc);
        }
    }

    /// `proposal`'s signature holds: it names its block when it is the first
    /// of its view.
    pub(super) fn name_proposed(&self, proposal: &Proposal) {
        self.name_proposed_block(proposal.view, proposal.block_hash);
    }

    /// [`Self::name_proposed`] for this leader's own proposal.
    pub(super) fn name_proposed_block(&self, view: ViewNumber, block: B256) {
        self.names().propose(view, block);
    }

    /// A proposal of a view that is over names its block only when it came
    /// just after ([`super::equivocation::LATE_WINDOW`]) and its signature was
    /// checked before the engine saw it.
    pub(super) fn name_late_proposal(&self, proposal: &Proposal) {
        let current = self.current_view();
        if proposal.view >= current || current - proposal.view > super::equivocation::LATE_WINDOW {
            return;
        }
        let Some(set) = self.epoch_manager.known_validator_set_for_view(proposal.view) else { return };
        if proposal.proposer != self.leader_index_for_view(proposal.view) {
            return;
        }
        let Ok(key) = set.get_public_key(proposal.proposer) else { return };
        let message =
            self.signing_profile.proposal_message(proposal.view, proposal.block_hash, &proposal.validator_changes);
        if self.signing_profile.is_known_single(key, message.as_ref(), &proposal.signature) {
            self.name_proposed(proposal);
        }
    }

    /// Who names `block`, if anyone does. The lock and the committed blocks
    /// are named by the certificates the engine stands on, whatever became of
    /// the record; a proposal beyond the near views names nothing yet.
    pub fn block_name(&self, block: &B256) -> Option<BlockName> {
        let locked = self.locked_qc();
        if (locked.view > 0 && locked.block_hash == *block)
            || self.trusted_last_committed_qc().is_some_and(|qc| qc.block_hash == *block)
            || self.committed_head_qc().is_some_and(|qc| qc.block_hash == *block)
        {
            return Some(BlockName::Certified);
        }
        let last = *self.near_views().end();
        let names = self.names();
        if names.certified.contains_key(block) {
            return Some(BlockName::Certified);
        }
        drop(names);
        if self.withheld_entry_names(block) {
            return Some(BlockName::Certified);
        }
        self.names().proposed_at.get(block).is_some_and(|view| *view <= last).then_some(BlockName::Proposed)
    }

    /// Whether every view whose first proposal is `block` ended more than
    /// [`super::equivocation::LATE_WINDOW`] views ago: as long as a proposal
    /// that comes late still names. What such a proposal alone names can no
    /// longer be voted for unless it is proposed again or certified, and
    /// either names it anew.
    pub fn proposals_are_over(&self, block: &B256) -> bool {
        let first = self.current_view().saturating_sub(super::equivocation::LATE_WINDOW);
        !self.names().proposed.range(first..).any(|(_, named)| named == block)
    }

    /// Whether `block` is the one of the restored entry certificate that is
    /// held back ([`Self::withheld_entry_qc`]) and that QC verifies here: the
    /// journal's record may not say in which domain it was verified. Checked
    /// once for each QC.
    fn withheld_entry_names(&self, block: &B256) -> bool {
        let Some(qc) = self.withheld_entry_qc().filter(|qc| qc.block_hash == *block) else { return false };
        if let Some((seen, holds)) = &self.names().withheld
            && seen == qc
        {
            return *holds;
        }
        // Without the set of its view nothing is known of it yet.
        if self.resolve_qc_validator_set(qc).is_err() {
            return false;
        }
        // Not under the lock on the names: the check may name the block.
        let holds = self.verify_embedded_qc(qc).is_ok();
        self.names().withheld = Some((qc.clone(), holds));
        holds
    }

    /// The blocks certificates named since the last call.
    pub fn take_newly_certified(&self) -> Vec<B256> {
        self.names().fresh.drain(..).collect()
    }

    /// The views whose blocks may be close to their turn: from the engine's
    /// view to the last one of the tenure after the one it is in.
    pub fn near_views(&self) -> RangeInclusive<ViewNumber> {
        let tenure = self.leader_tenure.max(1);
        let current = self.current_view();
        let end = (current / tenure).saturating_add(2).saturating_mul(tenure).saturating_sub(1);
        current..=end.max(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(n: u64) -> B256 {
        B256::from(alloy_primitives::U256::from(n + 1))
    }

    #[test]
    fn the_first_proposal_of_a_view_keeps_the_name() {
        let mut names = NamedBlocks::default();
        assert!(names.propose(5, block(1)));
        assert!(!names.propose(5, block(2)));
        assert!(names.propose(5, block(1)));
        assert!(!names.propose(0, block(3)), "genesis is proposed by nobody");
    }

    #[test]
    fn a_block_proposed_again_is_named_as_long_as_one_of_its_views_is_kept() {
        let mut names = NamedBlocks::default();
        names.propose(1, block(1));
        names.propose(3, block(1));
        names.propose(2, block(2));
        for view in 4..=NAMES_KEPT as u64 + 1 {
            names.propose(view, block(view + 100));
        }
        assert_eq!(names.proposed_at.get(&block(1)), Some(&3));
        names.propose(NAMES_KEPT as u64 + 2, block(5));
        assert!(!names.proposed_at.contains_key(&block(2)));
        names.propose(NAMES_KEPT as u64 + 3, block(6));
        assert!(!names.proposed_at.contains_key(&block(1)));
        assert_eq!(names.proposed_at.len(), NAMES_KEPT);
    }

    /// Certificates played again, however many, push out only what is older
    /// than they are, and proposals push out no certificate.
    #[test]
    fn the_lowest_view_goes_first_and_the_kinds_do_not_share_room() {
        let mut names = NamedBlocks::default();
        let first = 10_000;
        for n in 0..NAMES_KEPT as u64 {
            names.certify(first + n, block(n));
        }
        assert_eq!(names.fresh.drain(..).count(), NAMES_KEPT);
        for n in 0..100 {
            names.certify(n + 1, block(1_000_000 + n));
            names.propose(first * 2 + n, block(2_000_000 + n));
        }
        assert!((0..NAMES_KEPT as u64).all(|n| names.certified.contains_key(&block(n))), "nothing newer went");
        assert!(names.fresh.is_empty(), "a name that found no room is not handed on");
        names.certify(first * 3, block(3_000_000));
        assert!(!names.certified.contains_key(&block(0)));
        assert_eq!((names.certified.len(), names.by_view.len()), (NAMES_KEPT, NAMES_KEPT));
        assert_eq!(names.fresh, [block(3_000_000)]);
        // The same block at a higher view is one name, handed on once.
        names.certify(first * 3 + 1, block(3_000_000));
        assert_eq!((names.fresh.len(), names.by_view.len()), (1, NAMES_KEPT));
    }
}
