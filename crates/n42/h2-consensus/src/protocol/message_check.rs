// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Every signature of one consensus message, checked off the loop that holds
//! the engine and before the engine sees the message.
//!
//! The sender's signature first, then the certificates the message carries: a
//! Timeout signs its view and nothing else, so anyone can put another
//! certificate beside a true signature. A message holds when all of it does.
//! Each signature that held is remembered ([`super::verified`]): the engine,
//! and the next message carrying the same certificate, do not check it again.
//!
//! The TC a vote or a timeout carries beside it is no part of the message and
//! has a check of its own ([`ConsensusEngine::high_tc_check`]).

use alloy_primitives::B256;
use n42_h2_primitives::bls::{BlsPublicKey, BlsSignature};
use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutCertificate, ViewNumber};

use super::quorum::{self, ConsensusSigningProfile};
use super::state_machine::ConsensusEngine;
use crate::validator::{LeaderSelector, ValidatorSet};

/// What the check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageVerdict {
    /// The sender's signature and every certificate hold.
    Holds,
    /// The sender's signature is false, or the sender is no member (for a
    /// proposal: not the leader) of the view.
    ForgedSender,
    /// The sender's signature holds, a certificate beside it does not.
    /// Whoever relayed the message may have put it there, the sender too.
    FalseCertificate,
}

/// The domain a certificate has to hold in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Domain {
    /// Round 1.
    Vote,
    /// Round 2.
    Commit,
    /// Either: a `justify_qc` or `high_qc` does not say which it is.
    Any,
}

#[derive(Debug, Clone)]
enum Certificate {
    Quorum(Box<QuorumCertificate>, Domain, ValidatorSet),
    Timeout(Box<TimeoutCertificate>, ValidatorSet),
}

impl Certificate {
    fn holds(&self, profile: ConsensusSigningProfile) -> bool {
        match self {
            Self::Quorum(qc, Domain::Vote, set) => quorum::verify_qc_with_profile(qc, set, profile).is_ok(),
            Self::Quorum(qc, Domain::Commit, set) => {
                quorum::verify_commit_qc_with_profile(qc, set, &B256::ZERO, profile).is_ok()
            }
            Self::Quorum(qc, Domain::Any, set) => {
                quorum::verify_qc_any_domain_with_profile(qc, set, &B256::ZERO, profile).is_ok()
            }
            Self::Timeout(tc, set) => quorum::verify_tc_with_profile(tc, set, profile).is_ok(),
        }
    }
}

/// The sender's part: any one of the messages under the key and signature.
#[derive(Clone)]
struct Sender {
    public_key: BlsPublicKey,
    signature: BlsSignature,
    messages: Vec<Vec<u8>>,
}

/// One message's check, owned ([`ConsensusEngine::message_check`]).
#[derive(Clone)]
pub struct MessageCheck {
    profile: ConsensusSigningProfile,
    /// `None` for a message without a sender: it is its certificate.
    sender: Option<Sender>,
    certificates: Vec<Certificate>,
    /// False already without a signature looked at.
    refused: Option<MessageVerdict>,
}

impl std::fmt::Debug for MessageCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageCheck")
            .field("profile", &self.profile)
            .field("certificates", &self.certificates.len())
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl MessageCheck {
    /// The check of one signature under `public_key`, over any one of `messages`.
    pub(super) const fn of_signature(
        profile: ConsensusSigningProfile,
        public_key: BlsPublicKey,
        signature: BlsSignature,
        messages: Vec<Vec<u8>>,
    ) -> Self {
        Self { profile, sender: Some(Sender { public_key, signature, messages }), certificates: Vec::new(), refused: None }
    }

    /// The verdict when it takes no signature: a field alone says it.
    pub const fn refused(&self) -> Option<MessageVerdict> {
        self.refused
    }

    /// The pairings: about a millisecond each, so off the event loop.
    pub fn verify(&self) -> MessageVerdict {
        if let Some(refused) = self.refused {
            return refused;
        }
        if let Some(sender) = &self.sender
            && !sender
                .messages
                .iter()
                .any(|message| self.profile.verify_single(&sender.public_key, message, &sender.signature))
        {
            return MessageVerdict::ForgedSender;
        }
        if self.certificates.iter().all(|certificate| certificate.holds(self.profile)) {
            MessageVerdict::Holds
        } else {
            MessageVerdict::FalseCertificate
        }
    }
}

impl ConsensusEngine {
    /// What the sender of `message` may have signed: any one of these. `None` for
    /// a message without a sender.
    pub(super) fn signed_by_sender(&self, message: &ConsensusMessage) -> Option<Vec<Vec<u8>>> {
        let profile = self.signing_profile;
        Some(match message {
            ConsensusMessage::Vote(vote) => {
                // A progress vote is a `Vote` signed over a message of its own.
                // Where the rules know none (profile 1) it is no vote: it
                // would take the place of the member's true one.
                let mut messages = vec![profile.vote_message(vote.view, vote.block_hash)];
                if self.vote_rules.progress_votes_allowed() {
                    messages.push(profile.progress_vote_message(vote.view, vote.block_hash));
                }
                messages
            }
            ConsensusMessage::CommitVote(vote) => vec![profile.commit_message(vote.view, vote.block_hash, B256::ZERO)],
            ConsensusMessage::Timeout(timeout) => vec![profile.timeout_message(timeout.view)],
            ConsensusMessage::Proposal(proposal) => {
                vec![profile.proposal_message(proposal.view, proposal.block_hash, &proposal.validator_changes)]
            }
            ConsensusMessage::NewView(new_view) => vec![profile.new_view_message(new_view.view)],
            ConsensusMessage::PrepareQC(_) | ConsensusMessage::Decide(_) => return None,
        })
    }

    /// The check of everything signed in `message`, against the sets known
    /// exactly for the views named. Changes nothing.
    ///
    /// `None` when it cannot be judged here: a set is not known, or the chain
    /// is not under gov5's profiles (the native one signs a changes hash a
    /// commit vote does not carry).
    pub fn message_check(&self, message: &ConsensusMessage) -> Option<MessageCheck> {
        if !self.checks_messages() {
            return None;
        }
        let profile = self.signing_profile;
        let mut check = MessageCheck { profile, sender: None, certificates: Vec::new(), refused: None };
        let mut quorum = |qc: &QuorumCertificate, domain: Domain| -> Option<()> {
            // The genesis sentinel certifies nothing and is not signed.
            if qc.view > 0 {
                check.certificates.push(Certificate::Quorum(Box::new(qc.clone()), domain, self.set_of_qc(qc.view)?.clone()));
            }
            Some(())
        };
        let (view, sender, signature) = match message {
            ConsensusMessage::Vote(vote) => (vote.view, vote.voter, &vote.signature),
            ConsensusMessage::CommitVote(vote) => (vote.view, vote.voter, &vote.signature),
            ConsensusMessage::Timeout(timeout) => {
                quorum(&timeout.high_qc, Domain::Any)?;
                (timeout.view, timeout.sender, &timeout.signature)
            }
            ConsensusMessage::Proposal(proposal) => {
                quorum(&proposal.justify_qc, Domain::Any)?;
                if let Some(qc) = &proposal.prepare_qc {
                    quorum(qc, Domain::Vote)?;
                }
                let set = self.set_known_at(proposal.view)?;
                if proposal.proposer != LeaderSelector::leader_for_view_with_tenure(proposal.view, self.leader_tenure, set) {
                    check.refused = Some(MessageVerdict::ForgedSender);
                }
                (proposal.view, proposal.proposer, &proposal.signature)
            }
            ConsensusMessage::NewView(new_view) => {
                let tc = &new_view.timeout_cert;
                let set = self.set_known_at(new_view.view)?;
                if new_view.leader != LeaderSelector::leader_for_view_with_tenure(new_view.view, self.leader_tenure, set) {
                    check.refused = Some(MessageVerdict::ForgedSender);
                } else if tc.view >= new_view.view || self.view_after_tc(tc.view) != new_view.view {
                    // The TC of another view beside a true signature.
                    check.refused = Some(MessageVerdict::FalseCertificate);
                }
                quorum(&tc.high_qc, Domain::Any)?;
                check.certificates.push(Certificate::Timeout(Box::new(tc.clone()), self.set_known_at(tc.view)?.clone()));
                (new_view.view, new_view.leader, &new_view.signature)
            }
            // No sender. View and hash stand unsigned beside the certificate:
            // other ones make another message id of the same certificate, so a
            // true one would pay for any number of copies.
            ConsensusMessage::PrepareQC(prepared) => {
                quorum(&prepared.qc, Domain::Vote)?;
                if (prepared.view, prepared.block_hash) != (prepared.qc.view, prepared.qc.block_hash) {
                    check.refused = Some(MessageVerdict::FalseCertificate);
                }
                return Some(check);
            }
            ConsensusMessage::Decide(decide) => {
                quorum(&decide.commit_qc, Domain::Commit)?;
                if (decide.view, decide.block_hash) != (decide.commit_qc.view, decide.commit_qc.block_hash)
                    || decide.validator_changes_hash != B256::ZERO
                {
                    check.refused = Some(MessageVerdict::FalseCertificate);
                }
                return Some(check);
            }
        };
        match self.set_known_at(view)?.get_public_key(sender) {
            Ok(key) => {
                let messages = self.signed_by_sender(message)?;
                check.sender = Some(Sender { public_key: key.clone(), signature: signature.clone(), messages });
            }
            Err(_) => check.refused = Some(MessageVerdict::ForgedSender),
        }
        Some(check)
    }

    /// The check of the certificates in `message` alone, for one whose
    /// sender's set is not known: those of a view whose set is not known
    /// either are left out, and with none left there is nothing to check.
    /// None of a message that is refused as a whole is looked at.
    pub fn certificates_check(&self, message: &ConsensusMessage) -> Option<MessageCheck> {
        if !self.checks_messages() || self.void_gate().is_some_and(|gate| gate.range().in_message(message).is_some()) {
            return None;
        }
        let mut certificates = Vec::new();
        let mut quorum = |qc: &QuorumCertificate, domain: Domain| {
            if qc.view > 0
                && let Some(set) = self.set_of_qc(qc.view)
            {
                certificates.push(Certificate::Quorum(Box::new(qc.clone()), domain, set.clone()));
            }
        };
        match message {
            ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_) => {}
            ConsensusMessage::Timeout(timeout) => quorum(&timeout.high_qc, Domain::Any),
            ConsensusMessage::Proposal(proposal) => {
                quorum(&proposal.justify_qc, Domain::Any);
                if let Some(qc) = &proposal.prepare_qc {
                    quorum(qc, Domain::Vote);
                }
            }
            ConsensusMessage::NewView(new_view) => {
                let tc = &new_view.timeout_cert;
                quorum(&tc.high_qc, Domain::Any);
                if let Some(set) = self.set_known_at(tc.view) {
                    certificates.push(Certificate::Timeout(Box::new(tc.clone()), set.clone()));
                }
            }
            ConsensusMessage::PrepareQC(prepared) => quorum(&prepared.qc, Domain::Vote),
            ConsensusMessage::Decide(decide) => quorum(&decide.commit_qc, Domain::Commit),
        }
        (!certificates.is_empty()).then(|| MessageCheck {
            profile: self.signing_profile,
            sender: None,
            certificates,
            refused: None,
        })
    }

    /// Whether a TC of `view` can move this node on: by its own view, or by its
    /// high QC, which may be of a later one.
    pub fn tc_leads_on(&self, view: u64, high_qc_view: u64) -> bool {
        view != 0 && self.view_after_tc(view).max(high_qc_view.saturating_add(1)) > self.current_view()
    }

    /// The check of a TC that came beside a message: the TC and its high QC.
    /// `None` when the engine would not look at it: it leads nowhere ahead,
    /// or a set is not known.
    pub fn high_tc_check(&self, tc: &TimeoutCertificate) -> Option<MessageCheck> {
        if !self.checks_messages() || !self.tc_leads_on(tc.view, tc.high_qc.view) {
            return None;
        }
        let mut certificates = vec![Certificate::Timeout(Box::new(tc.clone()), self.set_known_at(tc.view)?.clone())];
        if tc.high_qc.view > 0 {
            certificates.push(Certificate::Quorum(Box::new(tc.high_qc.clone()), Domain::Any, self.set_of_qc(tc.high_qc.view)?.clone()));
        }
        Some(MessageCheck { profile: self.signing_profile, sender: None, certificates, refused: None })
    }

    /// Whether messages can be checked beside the engine at all; see
    /// [`Self::message_check`].
    pub const fn checks_messages(&self) -> bool {
        self.signing_profile.is_gov5()
    }

    /// Whether the headers held here show that `justify` is not of
    /// `block_hash`'s chain: its block is neither the parent nor a block below
    /// it. In doubt, and for the genesis QC, false.
    pub fn justify_cannot_fit(&self, block_hash: B256, justify: &QuorumCertificate) -> bool {
        let certified = justify.block_hash;
        if justify.view == 0 || certified == B256::ZERO || certified == block_hash {
            return false;
        }
        let links = &self.committed_head;
        let recorded = links.link(&block_hash).map(|(_, parent)| parent);
        let Some(parent) = recorded.or_else(|| self.imported_parents.get(&block_hash).copied()) else {
            return false;
        };
        if parent == B256::ZERO || parent == certified {
            return false;
        }
        links.is_off_chain(certified, parent, &self.imported_parents)
    }

    /// The set of a quorum certificate's view: none for a void one, which is
    /// not checked and not used.
    fn set_of_qc(&self, view: ViewNumber) -> Option<&ValidatorSet> {
        if self.is_void_view(view) { None } else { self.set_known_at(view) }
    }

    fn set_known_at(&self, view: ViewNumber) -> Option<&ValidatorSet> {
        self.epoch_manager.known_validator_set_for_view(view)
    }
}
