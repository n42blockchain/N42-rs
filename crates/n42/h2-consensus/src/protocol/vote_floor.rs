// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM43 (`docs/MIXED_PRODUCTION_STANDARD.md`): a validator without its
//! consensus journal takes a vote floor.
//!
//! A node whose journal is gone has no record of the views it voted in, so
//! the AM38 item 9 watermarks start at zero and it could vote twice in a view
//! it already signed. It votes (either phase) and proposes only above a vote
//! floor, persisted before it takes effect.
//!
//! A floor comes from the operator (`--consensus.vote-floor <view>`, "this key
//! signed nothing above this view"), where the start table of `n42-h2-node`
//! (`start_rules`) takes one, or on profile 1 from the view reports of 2f + 1
//! other members (V14-1, [`super::view_report`]). Until then the node
//! abstains: it signs no vote, commit vote, proposal, view report, Timeout or
//! NewView. It follows: it enters views by the certificates of others, its
//! view timer signs nothing and moves nothing, and an f + 1 join enters the
//! view without a Timeout of its own.
//!
//! A floor of the operator ends the abstention at once. A collected one does
//! not: the node abstains on, running or restarted, until it holds a commit
//! above the floor whose block is durable here with its ancestors, and a lock
//! above the floor ([`ConsensusEngine::collected_floor_secured`]). A restart
//! before that collects anew, with the first floor as the least one.
//!
//! Before the end every message that had arrived is handled, and the floor
//! covers each view they show ([`ConsensusEngine::note_shown`]):
//! - a verified certificate shows the view it enters;
//! - a message signed by this very key shows its view. The commit has to be
//!   above the view of a vote, a commit vote or a proposal among them too: a
//!   leader counts its own votes without sending them, so its proposal may be
//!   all that shows them.
//!
//! What another member alone claims shows nothing. When a message that had
//! arrived is lost before it was looked at, the collected floor is given up and
//! collected anew ([`ConsensusEngine::drop_collected_floor`]).
//!
//! More than f abstaining or stopped nodes neither commit nor collect: the
//! chain stands still until operators give a floor.

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{ConsensusMessage, EntryCertificate, QuorumCertificate, TimeoutCertificate, ViewNumber};

use super::state_machine::ConsensusEngine;

/// What [`super::RoundState::may_vote_in`] and
/// [`super::RoundState::may_commit_vote_in`] check besides the watermarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VoteFloor {
    /// No floor: the journal was present (its watermarks bind), or the engine
    /// runs without one (tests, dev mode).
    #[default]
    Off,
    /// No journal and no floor source: nothing is signed.
    Abstaining,
    /// A floor collected from view reports, and no commit above it yet:
    /// nothing is signed.
    Collected(ViewNumber),
    /// No vote of either phase, and no proposal, in any view at or below this.
    At(ViewNumber),
}

impl VoteFloor {
    /// Whether a vote (or a proposal) in `view` is allowed by the floor alone.
    pub const fn permits(&self, view: ViewNumber) -> bool {
        match self {
            Self::Off => true,
            Self::Abstaining | Self::Collected(_) => false,
            Self::At(floor) => view > *floor,
        }
    }

    /// The floor, if one is known.
    pub const fn floor(&self) -> Option<ViewNumber> {
        match self {
            Self::At(floor) | Self::Collected(floor) => Some(*floor),
            _ => None,
        }
    }

    /// Whether the node abstains: it signs nothing.
    pub const fn is_abstaining(&self) -> bool {
        matches!(self, Self::Abstaining | Self::Collected(_))
    }
}

impl ConsensusEngine {
    /// Started without a journal and without a floor source: nothing is
    /// signed. A floor already in force is kept.
    pub fn abstain_without_floor(&mut self) {
        if matches!(self.round_state.vote_floor(), VoteFloor::Off) {
            *self.round_state.vote_floor_mut() = VoteFloor::Abstaining;
            tracing::warn!(target: "n42::cl::vote_floor", "journal missing, no floor source, abstaining");
        }
    }

    /// AM43 rules 6 and 7: a known floor -- the persisted floor of an earlier
    /// start, or the operator's `--consensus.vote-floor` (0 for a key that
    /// never signed), both checked against the disk before the engine exists.
    /// Never lowers a floor in force; the journal's voted views still apply
    /// beside it (a vote needs both).
    pub fn set_vote_floor(&mut self, floor: ViewNumber) -> crate::ConsensusResult<()> {
        self.end_abstention(floor).map(drop)
    }

    /// The floor of a completed round of view reports. It is raised to
    /// [`Self::least_vote_floor`], and so over every view a verified certificate
    /// in a report enters ([`Self::note_shown_view`]): that view, too, may be one
    /// this key signed in (rule 5e). An abstaining member abstains on, with
    /// this floor; one whose floor is in force has it raised. Persisted first.
    /// Returns the floor.
    pub fn take_collected_floor(&mut self, floor: ViewNumber) -> crate::ConsensusResult<ViewNumber> {
        let floor = floor.max(self.least_vote_floor());
        if matches!(self.vote_floor(), VoteFloor::At(_)) {
            return self.end_abstention(floor);
        }
        let floor = self.vote_floor().floor().map_or(floor, |held| held.max(floor));
        self.vote_log.record_collected_floor(floor)?;
        *self.round_state.vote_floor_mut() = VoteFloor::Collected(floor);
        tracing::info!(target: "n42::cl::vote_floor", floor, "vote floor collected: nothing is signed until a commit above it is durable");
        Ok(floor)
    }

    /// The view a commit has to be above to end the abstention, while a
    /// collected floor waits for it.
    pub fn collected_floor(&self) -> Option<ViewNumber> {
        match self.vote_floor() {
            VoteFloor::Collected(floor) => Some((*floor).max(self.entry.own_voted_view)),
            _ => None,
        }
    }

    /// Something that had arrived was lost before it was looked at: a collected
    /// floor may miss what it showed. It is given up, not below it the next
    /// one, and what was shown stays. Returns whether there was one.
    pub fn drop_collected_floor(&mut self) -> bool {
        let VoteFloor::Collected(floor) = *self.vote_floor() else { return false };
        self.note_shown_view(floor);
        *self.round_state.vote_floor_mut() = VoteFloor::Abstaining;
        true
    }

    /// Notes the views a message shows whose signature and certificates hold,
    /// `high_tc` being a TC that came beside it (see the module docs).
    pub fn note_shown(&mut self, message: &ConsensusMessage, high_tc: Option<&TimeoutCertificate>) {
        if !self.vote_floor().is_abstaining() {
            return;
        }
        let vat = self.vat();
        let by_tc = |tc: &TimeoutCertificate| EntryCertificate::Tc(tc.clone()).enter(vat);
        let after = |qc: &QuorumCertificate| if qc.view == 0 { 0 } else { qc.view.saturating_add(1) };
        let (signer, votes, enters) = match message {
            ConsensusMessage::Vote(m) => (Some((m.voter, m.view)), true, 0),
            ConsensusMessage::CommitVote(m) => (Some((m.voter, m.view)), true, 0),
            ConsensusMessage::Proposal(m) => {
                let prepared = m.prepare_qc.as_ref().map_or(0, after);
                (Some((m.proposer, m.view)), true, after(&m.justify_qc).max(prepared))
            }
            ConsensusMessage::Timeout(m) => (Some((m.sender, m.view)), false, after(&m.high_qc)),
            ConsensusMessage::NewView(m) => (Some((m.leader, m.view)), false, by_tc(&m.timeout_cert)),
            ConsensusMessage::PrepareQC(m) => (None, false, after(&m.qc)),
            ConsensusMessage::Decide(m) => (None, false, after(&m.commit_qc)),
        };
        self.note_shown_view(enters.max(high_tc.map_or(0, by_tc)));
        if let Some((_, view)) = signer.filter(|(signer, _)| *signer == self.my_index) {
            self.note_shown_view(view);
            if votes && view > self.entry.own_voted_view {
                tracing::info!(target: "n42::cl::vote_floor", view, "a vote or a proposal of this key from before the loss: the abstention ends with a commit above it");
                self.entry.own_voted_view = view;
            }
        }
    }

    /// A view a verified certificate enters that came by another road than a
    /// consensus message.
    pub fn note_shown_view(&mut self, view: ViewNumber) {
        self.entry.shown = self.entry.shown.max(view);
    }

    /// [`Self::collected_floor`] once the last commit is above it and the
    /// commit's block was reported durable here, which includes its ancestors
    /// ([`super::state_machine::ConsensusEvent::BlockDurable`]), and once the
    /// lock a checkpoint would hold is above it too. The lock is asked for by
    /// itself: it may follow the commit only with the entry into the next view.
    /// A checkpoint of that state gives a restart a lock above every view this
    /// key may have voted in.
    pub fn collected_floor_secured(&self) -> Option<ViewNumber> {
        let committed = self.last_committed_qc();
        self.collected_floor_secured_by(committed.view, &committed.block_hash)
    }

    /// The same by the commit of `block` in `view`, one that this node has
    /// made: the last one or, while the blocks of later ones are on their way
    /// here, one before it.
    pub fn collected_floor_secured_by(&self, view: ViewNumber, block: &B256) -> Option<ViewNumber> {
        self.collected_floor().filter(|floor| {
            view > *floor
                && view <= self.last_committed_qc().view
                && self.durable_blocks.contains(block)
                && self.persistable_lock().view > *floor
        })
    }

    /// Ends the abstention when the collected floor is secured: the floor is
    /// raised over every view shown, durable with the end of the abstention,
    /// and only then in force. The node calls it once what had arrived is
    /// handled, right AFTER it has written, durably, the checkpoint of this
    /// very state. A crash before the end leaves a member that abstains and
    /// collects anew. On a failed write nothing changes, and the next call
    /// tries again.
    pub fn settle_collected_floor(&mut self) -> crate::ConsensusResult<()> {
        let committed = self.last_committed_qc();
        let (view, block) = (committed.view, committed.block_hash);
        self.settle_collected_floor_by(view, &block)
    }

    /// The same by a commit that [`Self::collected_floor_secured_by`] takes.
    pub fn settle_collected_floor_by(&mut self, view: ViewNumber, block: &B256) -> crate::ConsensusResult<()> {
        let Some(floor) = self.collected_floor_secured_by(view, block) else { return Ok(()) };
        let floor = self.end_abstention(floor.max(self.least_vote_floor()))?;
        tracing::info!(target: "n42::cl::vote_floor", floor, secured_by = view, committed = self.last_committed_qc().view,
            "a commit above the collected vote floor is durable: the abstention ends");
        Ok(())
    }

    /// The highest view this member may have been in as far as it can tell:
    /// its view, every view that a certificate it holds enters, what its disk
    /// named at the start, and what the messages since have shown. A future message in the buffer adds nothing:
    /// a certificate it carries moved the view when the message came.
    pub fn least_vote_floor(&self) -> ViewNumber {
        let vat = self.vat();
        let held = self.held_certificates().iter().map(|cert| cert.enter(vat)).max().unwrap_or(0);
        let waiting = [self.held_prepare_qc.as_ref().map(|held| held.qc.view), self.entry.pulled_qc.as_ref().map(|qc| qc.view)];
        let waiting = waiting.into_iter().flatten().max().map_or(0, |view| view.saturating_add(1));
        // Also by a certificate that is withheld: it is not sent on,
        // but this member entered the view by it.
        self.current_view().max(held).max(self.journalled_enter()).max(waiting).max(self.entry.disk_view).max(self.entry.shown)
    }

    /// The highest view the disk names at the start (the block journal, the
    /// execution layer's head, an earlier floor), for
    /// [`Self::least_vote_floor`].
    pub fn note_disk_view(&mut self, view: ViewNumber) {
        self.entry.disk_view = self.entry.disk_view.max(view);
    }

    /// Puts `floor` in force: the one place where an abstention ends.
    /// Persisted before it takes effect; on a failed write nothing changes.
    fn end_abstention(&mut self, floor: ViewNumber) -> crate::ConsensusResult<ViewNumber> {
        let floor = self.round_state.vote_floor().floor().map_or(floor, |held| held.max(floor));
        self.vote_log.record_vote_floor(floor)?;
        *self.round_state.vote_floor_mut() = VoteFloor::At(floor);
        tracing::info!(target: "n42::cl::vote_floor", floor, "vote floor set: no vote or proposal at or below it");
        Ok(floor)
    }

    /// The AM43 vote floor state.
    pub fn vote_floor(&self) -> &VoteFloor {
        self.round_state.vote_floor()
    }
}
