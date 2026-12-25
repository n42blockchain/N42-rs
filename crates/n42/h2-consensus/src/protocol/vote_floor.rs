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
//! A floor says where the key may have signed, not what it was locked on. So
//! a collected one does not end the abstention: the node abstains on, running
//! or restarted, until it holds a commit above the floor whose block is durable
//! here with its ancestors, and a lock above the floor
//! ([`ConsensusEngine::collected_floor_secured`]). A restart before that
//! collects anew, with the first floor as the least one.
//!
//! On profile 1 the same holds for a floor above 0 that the operator gives
//! ([`VoteFloor::Given`]), with one difference: it stays given over a restart,
//! and a commit above it ends the abstention then too. Reports only raise it.
//! Floor 0 ("this key never signed") ends the abstention at once, and so does
//! any floor of the operator on another chain.
//!
//! A member that takes a handover file has, beside the operator's floor, the
//! lock of its key ([`VoteFloor::Handed`],
//! [`ConsensusEngine::take_handed_lock`]). Nothing it was locked on is missing
//! then, so it needs no commit above the floor: the abstention ends once the
//! block of the lock in force, that one or a higher one, is durable here with
//! its ancestors. Only a message of its key above every view that the file names
//! asks for a commit after all, above the floor and above that message
//! ([`super::own_key`]).
//!
//! Before the end every message that had arrived is handled, and the floor
//! covers each view they show ([`ConsensusEngine::note_shown`]):
//! - a verified certificate shows the view it enters;
//! - a message signed by this very key shows its view. The commit has to be
//!   above the view of a vote, a commit vote or a proposal among them too: a
//!   leader counts its own votes without sending them, so its proposal may be
//!   all that shows them. Under a floor that counts for its Timeouts and
//!   NewViews as well ([`super::own_key`]).
//!
//! What another member alone claims shows nothing. When a message that had
//! arrived is lost before it was looked at, the collected floor is given up and
//! collected anew ([`ConsensusEngine::drop_collected_floor`]). A given floor is
//! barred then, on the disk as well: it ends nothing any more until reports are
//! collected or the operator gives a floor again.
//!
//! More than f abstaining or stopped nodes neither commit nor collect, and on
//! profile 1 no floor changes that: each of them would wait for a commit above
//! it. The way out is a new start of all members
//! (docs/OPERATOR_FAULTS.md, section 10).

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{ConsensusMessage, EntryCertificate, QcDomain, QuorumCertificate, TimeoutCertificate, ViewNumber};

use super::own_key::BarredFloor;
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
    /// A floor above 0 given by the operator, and no commit above it yet:
    /// nothing is signed.
    Given(ViewNumber),
    /// A floor given together with the lock of this key, whose block is not
    /// durable here yet: nothing is signed.
    Handed(ViewNumber),
    /// No vote of either phase, and no proposal, in any view at or below this.
    At(ViewNumber),
}

impl VoteFloor {
    /// Whether a vote (or a proposal) in `view` is allowed by the floor alone.
    pub const fn permits(&self, view: ViewNumber) -> bool {
        match self {
            Self::Off => true,
            Self::Abstaining | Self::Collected(_) | Self::Given(_) | Self::Handed(_) => false,
            Self::At(floor) => view > *floor,
        }
    }

    /// The floor, if one is known.
    pub const fn floor(&self) -> Option<ViewNumber> {
        match self {
            Self::At(floor) | Self::Collected(floor) | Self::Given(floor) | Self::Handed(floor) => Some(*floor),
            _ => None,
        }
    }

    /// Whether the node abstains: it signs nothing.
    pub const fn is_abstaining(&self) -> bool {
        matches!(self, Self::Abstaining | Self::Collected(_) | Self::Given(_) | Self::Handed(_))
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
        if let Some(view) = self.own_key_waits() {
            return Err(crate::ConsensusError::VoteLogFsync(format!("no vote floor ends the wait for a commit above view {view}")));
        }
        let floor = self.floor_over_void_views(floor);
        self.end_abstention(floor).map(drop)
    }

    /// A floor above 0 from the operator, for a member that abstains: it goes
    /// on abstaining under it, until a commit above it is durable here. Recorded
    /// first, as given, so that a restart without the flag does the same. A
    /// floor in force is raised and stays in force.
    pub fn abstain_under_given_floor(&mut self, floor: ViewNumber) -> crate::ConsensusResult<()> {
        let floor = self.floor_over_void_views(floor);
        if matches!(self.vote_floor(), VoteFloor::At(_)) {
            return self.end_abstention(floor).map(drop);
        }
        let floor = self.vote_floor().floor().max(self.own_key_waits()).map_or(floor, |held| held.max(floor));
        self.vote_log.record_given_floor(floor)?;
        *self.round_state.vote_floor_mut() = VoteFloor::Given(floor);
        tracing::info!(target: "n42::cl::vote_floor", floor, "vote floor given: nothing is signed until a commit above it is durable");
        Ok(())
    }

    /// Takes `qc`, the verified lock of this key from a handover file (or a
    /// higher certificate in its place), for a member that abstains under a
    /// given floor. The lock is raised to it, never lowered, and is written
    /// although its block is not durable here: this key may have voted on it.
    /// Then the floor is recorded as one that came with the lock. A stop or a
    /// failed write before that leaves the given floor alone in force.
    ///
    /// Where this key was heard signing elsewhere the floor has to be above that
    /// view, and stays a given one: the lock is older than what was signed, so a
    /// commit above the floor ends the abstention, and never the lock's block.
    pub fn take_handed_lock(&mut self, qc: &QuorumCertificate, domain: QcDomain) -> crate::ConsensusResult<()> {
        let VoteFloor::Given(floor) = *self.vote_floor() else {
            return Err(crate::ConsensusError::VoteLogFsync("a handed lock needs a given vote floor beside it".to_owned()));
        };
        let heard = self.own_key_waits();
        if heard.is_some_and(|view| view >= floor) {
            self.no_handed_lock_while_waiting()?;
        }
        self.adopt_verified_qc_and_enter(qc, Some(domain))?;
        let lock = self.locked_qc().clone();
        if lock.view < qc.view {
            return Err(crate::ConsensusError::VoteLogFsync(format!("the lock stays at view {}, below the handed one of view {}", lock.view, qc.view)));
        }
        self.vote_log.record_lock(&lock)?;
        self.durable_lock = lock;
        if let Some(view) = heard {
            tracing::info!(target: "n42::cl::vote_floor", floor, view, lock = self.locked_qc().view,
                "lock handed over beside a message of this key from elsewhere: nothing is signed until a commit above the floor is durable");
            return Ok(());
        }
        self.vote_log.record_handed_floor(floor)?;
        *self.round_state.vote_floor_mut() = VoteFloor::Handed(floor);
        tracing::info!(target: "n42::cl::vote_floor", floor, lock = self.locked_qc().view, block = %self.locked_qc().block_hash,
            "vote floor and lock handed over: nothing is signed until the lock's block is durable");
        Ok(())
    }

    /// The floor that an earlier start recorded together with the lock, for a
    /// member whose lock is restored from its store.
    pub fn wait_for_handed_lock(&mut self, floor: ViewNumber) -> crate::ConsensusResult<()> {
        self.no_handed_lock_while_waiting()?;
        let floor = self.floor_over_void_views(floor);
        self.vote_log.record_handed_floor(floor)?;
        *self.round_state.vote_floor_mut() = VoteFloor::Handed(floor);
        Ok(())
    }

    fn no_handed_lock_while_waiting(&self) -> crate::ConsensusResult<()> {
        match self.own_key_waits() {
            Some(view) => Err(crate::ConsensusError::VoteLogFsync(format!("this key has signed in view {view}, which the handed lock does not cover"))),
            None => Ok(()),
        }
    }

    /// The floor of a completed round of view reports. It is raised to
    /// [`Self::least_vote_floor`], and so over every view a verified certificate
    /// in a report enters ([`Self::note_shown_view`]): that view, too, may be one
    /// this key signed in (rule 5e). An abstaining member abstains on, with
    /// this floor; one whose floor is in force has it raised. Persisted first.
    /// Returns the floor.
    pub fn take_collected_floor(&mut self, floor: ViewNumber) -> crate::ConsensusResult<ViewNumber> {
        if self.own_key_has_halted() {
            return Err(crate::ConsensusError::VoteLogFsync("this member is halted and takes no vote floor".to_owned()));
        }
        let floor = self.floor_over_void_views(floor.max(self.least_vote_floor()));
        if matches!(self.vote_floor(), VoteFloor::At(_)) {
            let from_reports = self.floor_is_from_reports();
            return self.end_abstention_with(floor, from_reports);
        }
        let floor = self.vote_floor().floor().map_or(floor, |held| held.max(floor));
        self.vote_log.record_collected_floor(floor)?;
        // A given floor that is raised by the reports stays a given one, and
        // one with a lock keeps it.
        *self.round_state.vote_floor_mut() = match self.vote_floor() {
            VoteFloor::Given(_) => VoteFloor::Given(floor),
            VoteFloor::Handed(_) => VoteFloor::Handed(floor),
            _ => VoteFloor::Collected(floor),
        };
        self.end_loss();
        tracing::info!(target: "n42::cl::vote_floor", floor, "vote floor collected: nothing is signed until a commit above it is durable");
        Ok(floor)
    }

    /// The view a commit has to be above to end the abstention, while a
    /// collected or a given floor waits for it.
    pub fn collected_floor(&self) -> Option<ViewNumber> {
        match self.vote_floor() {
            VoteFloor::Collected(floor) | VoteFloor::Given(floor) | VoteFloor::Handed(floor) => Some((*floor).max(self.entry.own_voted_view)),
            _ => None,
        }
    }

    /// Something that had arrived was lost before it was looked at: a collected
    /// floor may miss what it showed. It is given up, not below it the next
    /// one, and what was shown stays. A given floor is barred the same way, and
    /// that is recorded, so that a restart without a floor does not bring it
    /// back ([`Self::record_floor_bar`]). Returns whether there was one.
    pub fn drop_collected_floor(&mut self) -> bool {
        // Where no floor is in force either.
        self.note_loss();
        let (VoteFloor::Collected(floor) | VoteFloor::Given(floor) | VoteFloor::Handed(floor)) = *self.vote_floor() else { return false };
        if matches!(self.vote_floor(), VoteFloor::Given(_) | VoteFloor::Handed(_)) {
            self.bar_given_floor();
        }
        let given = matches!(self.vote_floor(), VoteFloor::Given(_) | VoteFloor::Handed(_));
        self.note_barred_floor(BarredFloor { floor, given });
        self.note_shown_view(floor);
        *self.round_state.vote_floor_mut() = VoteFloor::Abstaining;
        true
    }

    /// Bars the given floor on the disk where it is out of force already
    /// ([`Self::own_message_bars_above`]): no start brings it back.
    pub fn bar_given_floor(&mut self) {
        self.entry.floor_bar_unwritten = true;
        self.record_floor_bar();
    }

    /// Records that the given floor is barred, and what was heard of this key
    /// from elsewhere, if that is still to be done: the node calls it again after
    /// a write that failed.
    pub fn record_floor_bar(&mut self) {
        self.record_own_key();
        if !self.entry.floor_bar_unwritten {
            return;
        }
        match self.vote_log.record_floor_barred() {
            Ok(()) => self.entry.floor_bar_unwritten = false,
            Err(error) => tracing::error!(target: "n42::cl::vote_floor", %error,
                "could not record that the given vote floor is barred; tried again"),
        }
    }

    /// Notes the views a message shows whose signature and certificates hold,
    /// `high_tc` being a TC that came beside it (see the module docs). A message
    /// of this key is looked at also while the member signs
    /// ([`super::own_key`]).
    pub fn note_shown(&mut self, message: &ConsensusMessage, high_tc: Option<&TimeoutCertificate>) {
        if self.void_gate().is_some_and(|gate| gate.range().in_message(message).is_some()) {
            return;
        }
        let high_tc = high_tc.filter(|tc| !self.is_void_qc(&tc.high_qc));
        if self.names_own_key(message) {
            self.judge_own_message(message);
        }
        self.note_own_certificates(message, high_tc);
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
    ///
    /// Under a handed floor it is the lock in force that has to be durable here,
    /// in memory and as a checkpoint would hold it.
    pub fn collected_floor_secured(&self) -> Option<ViewNumber> {
        let by = if self.waits_for_handed_lock() { self.locked_qc() } else { self.last_committed_qc() };
        self.collected_floor_secured_by(by.view, &by.block_hash)
    }

    /// The same by the commit of `block` in `view`, one that this node has
    /// made: the last one or, while the blocks of later ones are on their way
    /// here, one before it. Under a handed floor the lock in force is the one
    /// certificate that counts.
    pub fn collected_floor_secured_by(&self, view: ViewNumber, block: &B256) -> Option<ViewNumber> {
        if self.entry.held || self.own_key_bars_the_end() || !self.durable_blocks.contains(block) {
            return None;
        }
        if self.waits_for_handed_lock() {
            let lock = self.locked_qc();
            let in_force = (lock.view, &lock.block_hash) == (view, block) && self.persistable_lock().view == view;
            return self.collected_floor().filter(|_| in_force);
        }
        self.collected_floor()
            .filter(|floor| view > *floor && view <= self.last_committed_qc().view && self.persistable_lock().view > *floor)
    }

    /// Keeps the abstention of this run without an end: a start that takes a
    /// handover file is written in part, and only that start goes on.
    pub fn hold_abstention(&mut self) {
        self.entry.held = true;
    }

    /// Ends the signing of this run, also of a member that signs. Nothing is
    /// recorded: the next start goes by what the directory has. What is heard of
    /// the own key is judged on by what the member had on record as it signed.
    pub fn sign_nothing_in_this_run(&mut self) {
        self.hold_abstention();
        self.note_loss();
        if !self.vote_floor().is_abstaining() {
            self.listen_while_halted(None);
            *self.round_state.vote_floor_mut() = VoteFloor::Abstaining;
        }
    }

    /// Whether this run has no end of its abstention, whatever it hears.
    pub const fn is_held(&self) -> bool {
        self.entry.held
    }

    /// Whether the block of the lock in force is what the abstention waits for.
    pub fn waits_for_handed_lock(&self) -> bool {
        matches!(self.vote_floor(), VoteFloor::Handed(floor) if self.entry.own_voted_view <= *floor)
    }

    /// Ends the abstention when the collected floor is secured: the floor is
    /// raised over every view shown, durable with the end of the abstention,
    /// and only then in force. The node calls it once what had arrived is
    /// handled, right AFTER it has written, durably, the checkpoint of this
    /// very state. A crash before the end leaves a member that abstains and
    /// collects anew. On a failed write nothing changes, and the next call
    /// tries again.
    pub fn settle_collected_floor(&mut self) -> crate::ConsensusResult<()> {
        let by = if self.waits_for_handed_lock() { self.locked_qc() } else { self.last_committed_qc() };
        let (view, block) = (by.view, by.block_hash);
        self.settle_collected_floor_by(view, &block)
    }

    /// The same by a certificate that [`Self::collected_floor_secured_by`] takes.
    pub fn settle_collected_floor_by(&mut self, view: ViewNumber, block: &B256) -> crate::ConsensusResult<()> {
        let Some(floor) = self.collected_floor_secured_by(view, block) else { return Ok(()) };
        if self.waits_for_handed_lock() {
            // Also where no checkpoint is kept: the first signature follows it.
            let lock = self.lock_for_log();
            self.vote_log.record_lock(&lock)?;
            let floor = self.end_abstention(floor.max(self.least_vote_floor()))?;
            tracing::info!(target: "n42::cl::vote_floor", floor, lock = lock.view, block = %lock.block_hash,
                "the block of the lock beside the handed vote floor is durable: the abstention ends");
            return Ok(());
        }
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
        self.end_abstention_with(floor, matches!(self.vote_floor(), VoteFloor::Collected(_)))
    }

    /// The same with a floor that came from view reports, or did not.
    fn end_abstention_with(&mut self, floor: ViewNumber, from_reports: bool) -> crate::ConsensusResult<ViewNumber> {
        if self.entry.held || self.own_key_bars_the_end() {
            return Err(crate::ConsensusError::VoteLogFsync("the abstention of this start does not end".to_owned()));
        }
        let floor = self.round_state.vote_floor().floor().map_or(floor, |held| held.max(floor));
        if from_reports {
            self.vote_log.record_vote_floor_from_reports(floor)?;
        } else {
            self.vote_log.record_vote_floor(floor)?;
        }
        self.own_key_came_back()?;
        if from_reports {
            self.note_floor_from_reports(floor);
        }
        self.note_end_of_the_wait(floor, matches!(self.vote_floor(), VoteFloor::Handed(_)));
        *self.round_state.vote_floor_mut() = VoteFloor::At(floor);
        tracing::info!(target: "n42::cl::vote_floor", floor, "vote floor set: no vote or proposal at or below it");
        Ok(floor)
    }

    #[cfg(test)]
    pub(super) fn settle_for_test(&mut self, floor: ViewNumber) {
        self.end_abstention(floor).expect("in force");
    }

    /// The AM43 vote floor state.
    pub fn vote_floor(&self) -> &VoteFloor {
        self.round_state.vote_floor()
    }
}
