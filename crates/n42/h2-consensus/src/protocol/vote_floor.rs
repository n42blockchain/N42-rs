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
//! abstains: no vote, no commit vote, no proposal, no view report.
//!
//! A collected floor ends the abstention in this process only. On the disk the
//! node goes on abstaining until a checkpoint holds a commit above the floor
//! whose block is durable here with its ancestors, and a lock above the floor
//! ([`ConsensusEngine::collected_floor_secured`]): a restart before that
//! collects anew, with the first floor as the least one.
//!
//! An abstaining node neither votes nor answers a collection, so more than f
//! abstaining or stopped nodes neither commit nor collect.
//!
//! An abstaining node signs Timeouts. With a collected floor the running node
//! votes above it.

use n42_h2_primitives::consensus::ViewNumber;

use super::state_machine::ConsensusEngine;

/// What [`super::RoundState::may_vote_in`] and
/// [`super::RoundState::may_commit_vote_in`] check besides the watermarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VoteFloor {
    /// No floor: the journal was present (its watermarks bind), or the engine
    /// runs without one (tests, dev mode).
    #[default]
    Off,
    /// No journal and no floor source: no vote of either phase, no proposal;
    /// Timeouts only.
    Abstaining,
    /// No vote of either phase, and no proposal, in any view at or below this.
    At(ViewNumber),
}

impl VoteFloor {
    /// Whether a vote (or a proposal) in `view` is allowed by the floor alone.
    pub const fn permits(&self, view: ViewNumber) -> bool {
        match self {
            Self::Off => true,
            Self::Abstaining => false,
            Self::At(floor) => view > *floor,
        }
    }

    /// The floor in force, if one is known.
    pub const fn floor(&self) -> Option<ViewNumber> {
        match self {
            Self::At(floor) => Some(*floor),
            _ => None,
        }
    }

    /// Whether the node abstains for want of a floor source.
    pub const fn is_abstaining(&self) -> bool {
        matches!(self, Self::Abstaining)
    }
}

impl ConsensusEngine {
    /// AM43 interim rule 1: started without a journal and without a floor
    /// source. No vote and no proposal; Timeouts still go out. A floor
    /// already in force is kept.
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
        self.end_abstention(floor, false).map(drop)
    }

    /// The floor of a completed round of view reports. It is raised to
    /// [`Self::least_vote_floor`] and to `reported_enter`, the highest view a
    /// verified certificate in a report enters: that view, too, may be one
    /// this key signed in (rule 5e). Returns the floor in force.
    pub fn take_collected_floor(
        &mut self,
        floor: ViewNumber,
        reported_enter: ViewNumber,
    ) -> crate::ConsensusResult<ViewNumber> {
        self.end_abstention(floor.max(reported_enter).max(self.least_vote_floor()), true)
    }

    /// The floor in force, if this process collected it from view reports and
    /// the abstention still stands on the disk. A floor from the disk or from
    /// the operator is not one.
    pub fn collected_floor(&self) -> Option<ViewNumber> {
        self.vote_floor().floor().filter(|_| self.entry.floor_collected)
    }

    /// [`Self::collected_floor`] once the last commit is above it and the
    /// commit's block was reported durable here, which includes its ancestors
    /// ([`super::state_machine::ConsensusEvent::BlockDurable`]), and once the
    /// lock a checkpoint would hold is above it too. The lock is asked for by
    /// itself: it may follow the commit only with the entry into the next view.
    /// A checkpoint of that state gives a restart a lock above every view this
    /// key may have signed in, so with it the abstention may end on the disk too
    /// ([`Self::settle_collected_floor`]).
    pub fn collected_floor_secured(&self) -> Option<ViewNumber> {
        let committed = self.last_committed_qc();
        self.collected_floor().filter(|floor| {
            committed.view > *floor
                && self.durable_blocks.contains(&committed.block_hash)
                && self.persistable_lock().view > *floor
        })
    }

    /// Ends the abstention on the disk when the collected floor is secured;
    /// the node calls it right AFTER it has written, durably, the checkpoint of
    /// this very state. A crash between the two leaves a member that abstains
    /// and collects anew. On a failed write nothing changes, and the next call
    /// tries again.
    pub fn settle_collected_floor(&mut self) -> crate::ConsensusResult<()> {
        let Some(floor) = self.collected_floor_secured() else { return Ok(()) };
        self.vote_log.record_vote_floor(floor)?;
        self.entry.floor_collected = false;
        tracing::info!(target: "n42::cl::vote_floor", floor, committed = self.last_committed_qc().view,
            "a commit above the collected vote floor is durable: a restart keeps the floor and does not abstain again");
        Ok(())
    }

    /// The highest view this member may have been in as far as it can tell:
    /// its view, every view that a certificate it holds enters, and what its
    /// disk named at the start. A future message in the buffer adds nothing:
    /// a certificate it carries moved the view when the message came.
    pub fn least_vote_floor(&self) -> ViewNumber {
        let vat = self.vat();
        let held = self.held_certificates().iter().map(|cert| cert.enter(vat)).max().unwrap_or(0);
        let waiting = [self.held_prepare_qc.as_ref().map(|held| held.qc.view), self.entry.pulled_qc.as_ref().map(|qc| qc.view)];
        let waiting = waiting.into_iter().flatten().max().map_or(0, |view| view.saturating_add(1));
        // Also by a certificate that is withheld (ruling 52): it is not sent on,
        // but this member entered the view by it.
        self.current_view().max(held).max(self.journalled_enter()).max(waiting).max(self.entry.disk_view)
    }

    /// The highest view the disk names at the start (the block journal, the
    /// execution layer's head, an earlier floor), for
    /// [`Self::least_vote_floor`].
    pub fn note_disk_view(&mut self, view: ViewNumber) {
        self.entry.disk_view = self.entry.disk_view.max(view);
    }

    /// Puts `floor` in force: the one place where an abstention ends.
    /// Persisted before it takes effect; on a failed write nothing changes.
    fn end_abstention(&mut self, floor: ViewNumber, collected: bool) -> crate::ConsensusResult<ViewNumber> {
        let floor = self.round_state.vote_floor().floor().map_or(floor, |held| held.max(floor));
        if collected {
            self.vote_log.record_collected_floor(floor)?;
        } else {
            self.vote_log.record_vote_floor(floor)?;
        }
        self.entry.floor_collected = collected;
        *self.round_state.vote_floor_mut() = VoteFloor::At(floor);
        tracing::info!(target: "n42::cl::vote_floor", floor, "vote floor set: no vote or proposal at or below it");
        Ok(floor)
    }

    /// The AM43 vote floor state.
    pub fn vote_floor(&self) -> &VoteFloor {
        self.round_state.vote_floor()
    }
}
