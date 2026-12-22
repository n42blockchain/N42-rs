// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What this node's own execution layer said about the blocks this node
//! proposed (`VoteRules::leader_commit_needs_own_verdict`, profile 1).
//!
//! A leader proposes, and casts its Round-1 vote, before its execution layer
//! has answered for the block. Its commit vote is the execution attestation,
//! so that one waits for VALID (and for the block's durable write, AM35), and
//! an INVALID is final for this run of the node: no later vote on the block,
//! in Round 1 or 2, also after a later VALID. Proposing the block, or on it,
//! ends with the INVALID too, until the layer has executed the whole block
//! again and accepted it ([`ConsensusEngine::own_block_revalidated`]). No
//! answer is not a verdict; the vote stays held.
//!
//! None of this touches commits: a block a quorum committed without this
//! node's vote is committed here too, and the lock follows its QC.

use super::state_machine::ConsensusEngine;
use crate::error::ConsensusResult;
use alloy_primitives::B256;
use n42_h2_primitives::consensus::ViewNumber;
use std::collections::VecDeque;

/// Own blocks whose verdict is remembered; far more than are in flight.
const MAX_OWN_VERDICTS: usize = 64;

/// What is known of an own block's execution here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnVerdict {
    Valid,
    Invalid,
    /// INVALID first, then VALID from a new execution: still no vote.
    Revalidated,
}

/// The verdicts on own blocks, oldest first. A VALID answer never replaces an
/// INVALID.
#[derive(Debug, Default)]
pub(super) struct OwnVerdicts(VecDeque<(B256, OwnVerdict)>);

impl OwnVerdicts {
    fn get(&self, block_hash: &B256) -> Option<OwnVerdict> {
        self.0.iter().rev().find(|(hash, _)| hash == block_hash).map(|(_, valid)| *valid)
    }

    fn note(&mut self, block_hash: B256, valid: bool) {
        match self.0.iter_mut().find(|(hash, _)| *hash == block_hash) {
            Some((_, known)) if !valid => *known = OwnVerdict::Invalid,
            Some(_) => {}
            None => {
                if self.0.len() >= MAX_OWN_VERDICTS {
                    // A VALID goes first: what was once INVALID is remembered.
                    let oldest = self.0.iter().position(|(_, known)| *known == OwnVerdict::Valid).unwrap_or(0);
                    self.0.remove(oldest);
                }
                self.0.push_back((block_hash, if valid { OwnVerdict::Valid } else { OwnVerdict::Invalid }));
            }
        }
    }
}

impl ConsensusEngine {
    /// Whether this node's own execution layer called `block_hash`, a block
    /// this node proposed, INVALID, and has not accepted it in a new
    /// execution since. Always false off profile 1.
    pub fn own_block_refused(&self, block_hash: &B256) -> bool {
        self.vote_rules.leader_commit_needs_own_verdict()
            && self.own_verdicts.get(block_hash) == Some(OwnVerdict::Invalid)
    }

    /// Whether this node casts no vote on `block_hash` any more: its own
    /// execution layer called the block INVALID once in this process,
    /// whatever it answered later. Always false off profile 1.
    pub fn own_block_barred(&self, block_hash: &B256) -> bool {
        self.vote_rules.leader_commit_needs_own_verdict()
            && matches!(self.own_verdicts.get(block_hash), Some(OwnVerdict::Invalid | OwnVerdict::Revalidated))
    }

    /// The own execution layer executed a block it had called INVALID again,
    /// in full, and accepted it: the block may be proposed and built on. Votes
    /// on it do not come back. The caller has checked that it was a new
    /// execution, not an answer for a block the layer holds.
    pub fn own_block_revalidated(&mut self, block_hash: &B256) {
        if let Some((_, known)) = self.own_verdicts.0.iter_mut().find(|(hash, known)| hash == block_hash && *known == OwnVerdict::Invalid) {
            *known = OwnVerdict::Revalidated;
        }
    }

    /// The own execution layer's explicit answer for a block this node
    /// proposed (`ConsensusEvent::OwnBlockVerdict`).
    pub(super) fn on_own_block_verdict(&mut self, block_hash: B256, valid: bool) -> ConsensusResult<()> {
        if !self.vote_rules.leader_commit_needs_own_verdict() {
            return Ok(());
        }
        self.own_verdicts.note(block_hash, valid);
        if !valid {
            let dropped = self.held_leader_commit.take_if(|(_, held)| *held == block_hash).is_some();
            tracing::error!(target: "n42::interop::h2v4", view = self.round_state.current_view(), %block_hash, dropped_commit_vote = dropped,
                "own execution layer calls this node's own block INVALID: no further vote on it and no proposal on it");
            return Ok(());
        }
        if self.own_block_barred(&block_hash) {
            return Ok(());
        }
        self.release_leader_commit(block_hash, "own block executed")
    }

    /// Whether the own verdict lets the leader's commit vote for its block
    /// go now. Without a verdict the vote is held; after an INVALID it is
    /// dropped.
    pub(super) fn own_verdict_permits_commit(&mut self, view: ViewNumber, block_hash: B256) -> bool {
        if !self.vote_rules.leader_commit_needs_own_verdict() {
            return true;
        }
        if self.own_block_barred(&block_hash) {
            tracing::error!(target: "n42::interop::h2v4", view, %block_hash, "no commit vote for this node's own block: its execution layer called it INVALID");
            return false;
        }
        // An import by the follower's road is the same layer's VALID.
        if self.own_verdicts.get(&block_hash) == Some(OwnVerdict::Valid) || self.executed_blocks.contains(&block_hash) {
            return true;
        }
        tracing::info!(target: "n42::interop::h2v4", view, %block_hash, "holding the leader's commit vote until its own execution layer answers VALID");
        self.held_leader_commit = Some((view, block_hash));
        false
    }

    /// Casts the leader's held commit vote for `block_hash` if its view is
    /// still current; what it still waits for puts it back.
    pub(super) fn release_leader_commit(&mut self, block_hash: B256, why: &'static str) -> ConsensusResult<()> {
        let Some((view, _)) = self.held_leader_commit.take_if(|(_, held)| *held == block_hash) else {
            return Ok(());
        };
        if view != self.round_state.current_view() {
            return Ok(());
        }
        if !self.block_durable_for_commit(&block_hash) {
            self.held_leader_commit = Some((view, block_hash));
            return Ok(());
        }
        if self.cast_leader_commit_vote(view, block_hash)? {
            tracing::info!(target: "n42::interop::h2v4", view, %block_hash, why, "the leader's held commit vote is cast");
            return self.try_form_commit_qc();
        }
        Ok(())
    }
}
