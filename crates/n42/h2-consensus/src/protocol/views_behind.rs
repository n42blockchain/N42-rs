// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Timeouts for the views behind a member that has no certificate to show
//! for its own (ruling 52 (e)).
//!
//! With f members away exactly a quorum is left. If one of them is in view
//! v + 1 without a certificate it may send, and the others are in v, no view
//! gets a quorum of Timeouts, one Timeout for v + 1 is no join certificate,
//! and nobody can show a TC: the set waits for an absent member. It got there
//! by a certificate it withholds ([`ConsensusEngine::withheld_entry`]), or it
//! joined f + 1 Timeouts of members that did: a join certificate is not sent
//! as a `view_cert/1`. So a member answers a valid Timeout for a view `w`
//! below its own with its own Timeout for `w`, when all of these hold:
//!
//! - it holds no QC or TC it may send that leads past `w`
//!   ([`ConsensusEngine::view_cert_reply`]). A member that does signs
//!   nothing here: the certificate is the answer, as before;
//! - `w` is above its lock's view and at most [`MAX_VIEWS_BACK`] views below
//!   its own. The lock is never below the last `CommitVote` (it is raised to
//!   the `PrepareQC` before that vote is signed, and the vote log writes the
//!   two together), so `w` is above that one too;
//! - it does not abstain, and `w` is above its vote floor: a member that
//!   lost its record may have forgotten a `CommitVote` in `w`, and its
//!   `HighQC` would hide that lock;
//! - both vote watermarks, which reach the vote log before anything they
//!   cover is signed, are at or above `w`: no Round-1 vote and no commit vote
//!   can follow in `w` or below, across a restart too. That is all a Timeout
//!   promises. A wish for a `w` not covered yet is kept until this member's
//!   own Timeout covers it.
//!
//! The HighQC is the lock that is durable here
//! ([`ConsensusEngine::persistable_lock`]). Asked again, it sends the same
//! message again, at most once per base timeout and `w`.
//!
//! **Across a restart** this needs no record of its own. A Timeout's
//! signature covers the view alone and BLS signatures are deterministic, so
//! signing `w` again gives the same signature; the promise rests on the
//! watermarks, which the vote log restores; and a collector counts one
//! Timeout per sender and view.

use std::time::Instant;

use n42_h2_primitives::consensus::{ConsensusMessage, TimeoutMessage, ViewNumber};

use super::state_machine::{ConsensusEngine, EngineOutput};
use crate::ConsensusResult;

/// How far below its own view a member signs a Timeout on request.
pub const MAX_VIEWS_BACK: u64 = 50;

/// A view behind this one somebody asked for: this node's own Timeout there
/// and when it was last sent, or `None` while it may not be signed yet.
pub(super) type Wish = Option<(TimeoutMessage, Instant)>;

impl ConsensusEngine {
    fn is_view_behind(&self, view: ViewNumber) -> bool {
        let current = self.round_state.current_view();
        view > self.round_state.locked_qc().view && view < current && current - view <= MAX_VIEWS_BACK
    }

    /// A Timeout for a view this node has left: a valid one is a wish for this
    /// node's own Timeout there, unless it can show a certificate instead.
    pub(super) fn note_view_behind(&mut self, timeout: &TimeoutMessage) -> ConsensusResult<()> {
        let view = timeout.view;
        let interval = self.pacemaker.timeout_duration(0);
        // Checked before, and waiting for the vote record: looked at again.
        if matches!(self.entry.views_behind.get(&view), Some(None)) {
            return self.time_out_views_behind();
        }
        if timeout.sender == self.my_index
            || !self.is_view_behind(view)
            // Sent within the interval: no signature check to pay for.
            || self.entry.views_behind.get(&view).and_then(Option::as_ref).is_some_and(|(_, sent)| sent.elapsed() < interval)
            // Before any signature check: what a member that can show a
            // certificate pays for a late Timeout ends here.
            || self.view_cert_reply(view).is_some()
            || self.epoch_manager.known_validator_set_for_view(view).is_none()
            || !self.verify_timeout_signature(timeout)
            || self.verify_embedded_qc(&timeout.high_qc).is_err()
        {
            return Ok(());
        }
        if let Some((message, sent)) = self.entry.views_behind.entry(view).or_default() {
            *sent = Instant::now();
            let message = message.clone();
            return self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(message)));
        }
        self.time_out_views_behind()
    }

    /// Signs and broadcasts the Timeouts wished for that are allowed now.
    pub(super) fn time_out_views_behind(&mut self) -> ConsensusResult<()> {
        if self.entry.views_behind.is_empty() {
            return Ok(());
        }
        let mut wished = std::mem::take(&mut self.entry.views_behind);
        wished.retain(|view, _| self.is_view_behind(*view));
        // Durable: raised with the vote log write, rolled back without it.
        let gave_up = self.round_state.last_voted_view().min(self.round_state.last_commit_voted_view());
        let mut out = Vec::new();
        for (view, wish) in &mut wished {
            if wish.is_some()
                || *view > gave_up
                || !self.round_state.vote_floor().permits(*view)
                || !self.is_local_validator_active_for_view(*view)
                || self.view_cert_reply(*view).is_some()
            {
                continue;
            }
            let mut timeout = self.own_timeout_message(*view);
            timeout.high_qc = self.persistable_lock().clone();
            tracing::info!(target: "n42::cl::timeout", view = *view, current_view = self.round_state.current_view(),
                high_qc_view = timeout.high_qc.view,
                "no certificate to show that leads past a view behind this one: signing a Timeout for it");
            out.push(timeout.clone());
            *wish = Some((timeout, Instant::now()));
        }
        self.entry.views_behind = wished;
        for timeout in out {
            self.emit(EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(timeout)))?;
        }
        Ok(())
    }
}
