// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify before forward (P2P-OPEN phase 1): the signature check of one
//! gossiped consensus message, detached from the engine so the pairing runs
//! off the consensus loop. Changes nothing in the engine.
//!
//! [`ConsensusEngine::gossip_check`] answers, for a message of any kind:
//! * [`GossipCheck::Verify`]: the signer (or the QC's signers) is in the
//!   validator set known for the message's view; run
//!   [`GossipSignatureCheck::verify`] anywhere;
//! * [`GossipCheck::NotYet`]: it cannot be checked yet -- no validator set is
//!   known for that view (a future epoch); hold it, ask again;
//! * [`GossipCheck::Bad`]: verified bad without a pairing (the named signer
//!   is not in the known set).
//!
//! A native-profile CommitVote signs its block's changes hash, known only
//! once the proposal is seen. Before that the check is *provisional*: it
//! assumes the zero hash (every block without validator changes); a
//! provisional failure means "not yet", never "bad" -- the caller holds the
//! vote and asks again, and a later answer for it is never provisional.

use alloy_primitives::B256;
use n42_h2_primitives::bls::{BlsPublicKey, BlsSignature};
use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate};

use super::quorum::ConsensusSigningProfile;
use super::state_machine::ConsensusEngine;
use crate::validator::ValidatorSet;

/// What the engine says about checking one gossiped message.
#[derive(Debug)]
pub enum GossipCheck {
    /// Check this (a pairing; run it off the loop).
    Verify(Box<GossipSignatureCheck>),
    /// Not checkable yet; hold it and ask again.
    NotYet(&'static str),
    /// Bad without a pairing.
    Bad(&'static str),
}

/// One message's signature check, owned.
#[derive(Clone)]
pub struct GossipSignatureCheck {
    profile: ConsensusSigningProfile,
    kind: CheckKind,
    provisional: bool,
}

#[derive(Clone)]
enum CheckKind {
    Single { public_key: BlsPublicKey, message: Vec<u8>, signature: BlsSignature },
    Prepare { qc: QuorumCertificate, set: ValidatorSet },
    Commit { qc: QuorumCertificate, set: ValidatorSet, changes_hash: B256 },
}

impl std::fmt::Debug for GossipSignatureCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            CheckKind::Single { .. } => "single",
            CheckKind::Prepare { .. } => "prepare_qc",
            CheckKind::Commit { .. } => "commit_qc",
        };
        f.debug_struct("GossipSignatureCheck").field("profile", &self.profile).field("kind", &kind).finish()
    }
}

impl GossipSignatureCheck {
    /// Whether a failure only means "not yet" (see the module docs).
    pub const fn is_provisional(&self) -> bool {
        self.provisional
    }

    /// The verification itself: one pairing (or one aggregate check).
    pub fn verify(&self) -> bool {
        match &self.kind {
            CheckKind::Single { public_key, message, signature } => {
                self.profile.verify_single(public_key, message, signature)
            }
            CheckKind::Prepare { qc, set } => super::quorum::verify_qc_with_profile(qc, set, self.profile).is_ok(),
            CheckKind::Commit { qc, set, changes_hash } => {
                super::quorum::verify_commit_qc_with_profile(qc, set, changes_hash, self.profile).is_ok()
            }
        }
    }
}

impl ConsensusEngine {
    /// The check of one gossiped message; see the module docs.
    pub fn gossip_check(&self, message: &ConsensusMessage) -> GossipCheck {
        let profile = self.signing_profile;
        let single = |view, index, message: Vec<u8>, signature: &BlsSignature, provisional: bool| {
            let Some(set) = self.epoch_manager.known_validator_set_for_view(view) else {
                return GossipCheck::NotYet("no validator set for the view yet");
            };
            match set.get_public_key(index) {
                Ok(public_key) => GossipCheck::Verify(Box::new(GossipSignatureCheck {
                    profile,
                    kind: CheckKind::Single { public_key: public_key.clone(), message, signature: signature.clone() },
                    provisional,
                })),
                Err(_) => GossipCheck::Bad("signer not in the validator set"),
            }
        };
        match message {
            ConsensusMessage::Proposal(p) => single(
                p.view,
                p.proposer,
                profile.proposal_message(p.view, p.block_hash, &p.validator_changes),
                &p.signature,
                false,
            ),
            ConsensusMessage::Vote(v) => {
                single(v.view, v.voter, profile.vote_message(v.view, v.block_hash), &v.signature, false)
            }
            ConsensusMessage::CommitVote(v) => {
                let (changes_hash, provisional) = if profile.is_gov5() {
                    (B256::ZERO, false)
                } else {
                    match self.pending_changes_hashes.get(&v.block_hash) {
                        Some(hash) => (*hash, false),
                        None => (B256::ZERO, true),
                    }
                };
                single(v.view, v.voter, profile.commit_message(v.view, v.block_hash, changes_hash), &v.signature, provisional)
            }
            ConsensusMessage::Timeout(t) => {
                single(t.view, t.sender, profile.timeout_message(t.view), &t.signature, false)
            }
            ConsensusMessage::NewView(n) => {
                single(n.view, n.leader, profile.new_view_message(n.view), &n.signature, false)
            }
            ConsensusMessage::PrepareQC(p) => match self.epoch_manager.known_validator_set_for_view(p.qc.view) {
                Some(set) => GossipCheck::Verify(Box::new(GossipSignatureCheck {
                    profile,
                    kind: CheckKind::Prepare { qc: p.qc.clone(), set: set.clone() },
                    provisional: false,
                })),
                None => GossipCheck::NotYet("no validator set for the QC's view yet"),
            },
            ConsensusMessage::Decide(d) => match self.epoch_manager.known_validator_set_for_view(d.commit_qc.view) {
                Some(set) => GossipCheck::Verify(Box::new(GossipSignatureCheck {
                    profile,
                    kind: CheckKind::Commit { qc: d.commit_qc.clone(), set: set.clone(), changes_hash: d.validator_changes_hash },
                    provisional: false,
                })),
                None => GossipCheck::NotYet("no validator set for the QC's view yet"),
            },
        }
    }
}
