// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What this node's own execution layer said about the blocks this node
//! proposed (`VoteRules::leader_commit_needs_own_verdict`, profile 1).
//!
//! A leader proposes, and casts its Round-1 vote, before its execution layer
//! has answered for the block. Its commit vote is the execution attestation,
//! so that one waits for VALID (and for the block's durable write, AM35), and
//! an INVALID is final for this run of the node: no later vote on the block
//! and no proposal on it. No answer is not a verdict; the vote stays held.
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

/// The verdicts on own blocks, oldest first. An INVALID is never replaced.
#[derive(Debug, Default)]
pub(super) struct OwnVerdicts(VecDeque<(B256, bool)>);

impl OwnVerdicts {
    fn get(&self, block_hash: &B256) -> Option<bool> {
        self.0.iter().rev().find(|(hash, _)| hash == block_hash).map(|(_, valid)| *valid)
    }

    fn note(&mut self, block_hash: B256, valid: bool) {
        match self.0.iter_mut().find(|(hash, _)| *hash == block_hash) {
            Some((_, known)) => *known &= valid,
            None => {
                if self.0.len() >= MAX_OWN_VERDICTS {
                    self.0.pop_front();
                }
                self.0.push_back((block_hash, valid));
            }
        }
    }
}

impl ConsensusEngine {
    /// Whether this node's own execution layer called `block_hash`, a block
    /// this node proposed, INVALID. Always false off profile 1.
    pub fn own_block_refused(&self, block_hash: &B256) -> bool {
        self.vote_rules.leader_commit_needs_own_verdict() && self.own_verdicts.get(block_hash) == Some(false)
    }

    /// The own execution layer's explicit answer for a block this node
    /// proposed (`ConsensusEvent::OwnBlockVerdict`).
    pub(super) fn on_own_block_verdict(&mut self, block_hash: B256, valid: bool) -> ConsensusResult<()> {
        if !self.vote_rules.leader_commit_needs_own_verdict() {
            return Ok(());
        }
        self.own_verdicts.note(block_hash, valid);
        if self.own_block_refused(&block_hash) {
            let dropped = self.held_leader_commit.take_if(|(_, held)| *held == block_hash).is_some();
            tracing::error!(target: "n42::interop::h2v4", view = self.round_state.current_view(), %block_hash, dropped_commit_vote = dropped,
                "own execution layer calls this node's own block INVALID: no further vote on it and no proposal on it");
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
        if self.own_block_refused(&block_hash) {
            tracing::error!(target: "n42::interop::h2v4", view, %block_hash, "no commit vote for this node's own block: its execution layer calls it INVALID");
            return false;
        }
        // An import by the follower's road is the same layer's VALID.
        if self.own_verdicts.get(&block_hash) == Some(true) || self.executed_blocks.contains(&block_hash) {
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
