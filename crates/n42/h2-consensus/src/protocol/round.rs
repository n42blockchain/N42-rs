use alloy_primitives::B256;
use n42_h2_primitives::consensus::{QuorumCertificate, ViewNumber};

/// The phase within a consensus round (view).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for the leader to propose a block.
    WaitingForProposal,
    /// Leader has proposed; collecting Round 1 (Prepare) votes.
    Voting,
    /// QC formed from Round 1 votes; collecting Round 2 (Commit) votes.
    PreCommit,
    /// Block is committed (terminal state for this view).
    Committed,
    /// View has timed out; collecting timeout messages for ViewChange.
    TimedOut,
}

/// Tracks the state of the current consensus round.
///
/// Each view progresses through phases:
/// `WaitingForProposal → Voting → PreCommit → Committed`
///
/// A timeout at any point transitions to `TimedOut`, triggering view change.
#[derive(Debug, Clone)]
pub struct RoundState {
    current_view: ViewNumber,
    phase: Phase,
    /// The highest QC this node has seen (safety lock).
    /// Nodes only vote for proposals that extend this QC (justify_qc.view >= locked_qc.view).
    locked_qc: QuorumCertificate,
    /// View and block of a QC waited for as the lock ([`Self::await_lock`]).
    awaited_lock: Option<(ViewNumber, B256)>,
    last_committed_qc: QuorumCertificate,
    consecutive_timeouts: u32,
    /// The last view in which this node cast a Round-1 vote.
    ///
    /// Persisted to disk so that after a crash the node will not vote twice
    /// in the same view (fundamental BFT safety invariant).
    last_voted_view: ViewNumber,
    /// The last view in which this node cast a Round-2 commit vote.
    /// Persisted independently from R1 because a validator may crash between
    /// the two phases and must not sign a conflicting CommitVote after restart.
    last_commit_voted_view: ViewNumber,
    /// AM43: the vote floor of a node that started without its consensus
    /// journal (or with an operator floor). Separate from the two watermarks
    /// above and checked beside them: a vote needs both.
    vote_floor: super::vote_floor::VoteFloor,
}

impl RoundState {
    pub fn new() -> Self {
        let genesis_qc = QuorumCertificate::genesis();
        Self {
            current_view: 1,
            phase: Phase::WaitingForProposal,
            locked_qc: genesis_qc.clone(),
            awaited_lock: None,
            last_committed_qc: genesis_qc,
            consecutive_timeouts: 0,
            last_voted_view: 0,
            last_commit_voted_view: 0,
            vote_floor: super::vote_floor::VoteFloor::Off,
        }
    }

    /// Restores state from a persisted snapshot (crash recovery).
    ///
    /// Preserves safety invariants (locked_qc, last_committed_qc, last_voted_view)
    /// across restarts.
    pub fn from_snapshot(
        view: ViewNumber,
        locked_qc: QuorumCertificate,
        last_committed_qc: QuorumCertificate,
        consecutive_timeouts: u32,
        last_voted_view: ViewNumber,
        last_commit_voted_view: ViewNumber,
    ) -> Self {
        Self {
            current_view: view,
            phase: Phase::WaitingForProposal,
            locked_qc,
            awaited_lock: None,
            last_committed_qc,
            consecutive_timeouts,
            last_voted_view,
            last_commit_voted_view,
            vote_floor: super::vote_floor::VoteFloor::Off,
        }
    }

    pub fn current_view(&self) -> ViewNumber {
        self.current_view
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn locked_qc(&self) -> &QuorumCertificate {
        &self.locked_qc
    }

    pub fn last_committed_qc(&self) -> &QuorumCertificate {
        &self.last_committed_qc
    }

    pub fn consecutive_timeouts(&self) -> u32 {
        self.consecutive_timeouts
    }

    pub fn last_voted_view(&self) -> ViewNumber {
        self.last_voted_view
    }

    pub fn last_commit_voted_view(&self) -> ViewNumber {
        self.last_commit_voted_view
    }

    /// Whether `view` is the current view and this node timed out of it. The
    /// phase changes before the Timeout's record is written, so it also
    /// covers a view whose record is still outstanding.
    fn timed_out_in(&self, view: ViewNumber) -> bool {
        view == self.current_view && self.phase == Phase::TimedOut
    }

    /// Returns `true` if this node has NOT yet voted in the given view.
    /// After returning `true`, the caller MUST call `record_vote(view)` before
    /// actually broadcasting the vote, to prevent double-voting after a crash.
    ///
    /// AM48 1.5a: a Round-1 vote in `view` also needs `view` above the R2
    /// watermark (no Round-1 vote at or below a view this node commit-voted
    /// in). The E7a timeout view needs no comparison of its own:
    /// [`Self::record_timeout`] raises both watermarks to it.
    ///
    /// Nor in the current view once it is timed out, whether or not the
    /// Timeout is recorded yet.
    pub fn may_vote_in(&self, view: ViewNumber) -> bool {
        if self.timed_out_in(view) {
            return false;
        }
        if view > self.last_voted_view && view <= self.last_commit_voted_view {
            tracing::debug!(
                target: "n42::cl::voting",
                view,
                last_commit_voted_view = self.last_commit_voted_view,
                "refusing Round-1 vote at or below the commit-vote watermark (AM48 1.5a)"
            );
            return false;
        }
        view > self.last_voted_view
            && view > self.last_commit_voted_view
            && self.vote_floor.permits(view)
    }

    /// The AM43 vote floor; see [`super::vote_floor::VoteFloor`].
    pub fn vote_floor(&self) -> &super::vote_floor::VoteFloor {
        &self.vote_floor
    }

    pub(super) fn vote_floor_mut(&mut self) -> &mut super::vote_floor::VoteFloor {
        &mut self.vote_floor
    }

    /// Records that this node has voted in `view`. Must be called immediately
    /// after `may_vote_in()` returns `true` and before the vote is broadcast.
    pub fn record_vote(&mut self, view: ViewNumber) -> ViewNumber {
        debug_assert!(
            view > self.last_voted_view,
            "record_vote called without may_vote_in guard"
        );
        std::mem::replace(&mut self.last_voted_view, view)
    }

    /// Restores the R1 watermark returned by [`Self::record_vote`] when the
    /// vote log write failed and no signature was produced.
    ///
    /// The one place a watermark goes down (AM48 5a' exception): it undoes
    /// an in-memory raise whose vote-log write failed, in the same step; no
    /// signature at the raised value was produced and nothing else read it,
    /// and the durable record is never lowered.
    pub fn rollback_vote(&mut self, previous: ViewNumber) {
        debug_assert!(previous <= self.last_voted_view, "rollback_vote would raise the watermark");
        self.last_voted_view = previous;
    }

    /// Returns `true` if this node has not cast an R2 commit vote in `view`
    /// and may still cast one there.
    ///
    /// AM48 1.5a: no CommitVote in `view` after a Round-1 vote or a Timeout
    /// in any view above it, so `view` must also be at least the R1
    /// watermark. The E7a half needs no comparison of its own:
    /// [`Self::record_timeout`] raises both watermarks to the timeout view,
    /// so `view > last_commit_voted_view` already refuses every view at or
    /// below a Timeout, and `view >= last_voted_view` is the only new check.
    /// A Round-1 vote in `view` itself still permits the CommitVote in it.
    ///
    /// Nor in the current view once it is timed out, as in
    /// [`Self::may_vote_in`].
    pub fn may_commit_vote_in(&self, view: ViewNumber) -> bool {
        if self.timed_out_in(view) {
            return false;
        }
        if view < self.last_voted_view {
            tracing::debug!(
                target: "n42::cl::voting",
                view,
                last_voted_view = self.last_voted_view,
                "refusing commit vote below the Round-1 watermark (AM48 1.5a)"
            );
            return false;
        }
        view > self.last_commit_voted_view && self.vote_floor.permits(view)
    }

    /// Records an R2 commit vote before its signature is produced.
    pub fn record_commit_vote(&mut self, view: ViewNumber) -> ViewNumber {
        debug_assert!(
            view > self.last_commit_voted_view,
            "record_commit_vote called without may_commit_vote_in guard"
        );
        std::mem::replace(&mut self.last_commit_voted_view, view)
    }

    /// Restores the R2 watermark returned by [`Self::record_commit_vote`].
    ///
    /// The one place a watermark goes down (AM48 5a' exception): it undoes
    /// an in-memory raise whose vote-log write failed, in the same step; no
    /// signature at the raised value was produced and nothing else read it,
    /// and the durable record is never lowered.
    pub fn rollback_commit_vote(&mut self, previous: ViewNumber) {
        debug_assert!(previous <= self.last_commit_voted_view, "rollback_commit_vote would raise the watermark");
        self.last_commit_voted_view = previous;
    }

    /// E7a: after sending a Timeout for `view` this node casts no Round-1
    /// vote and no commit vote in it. Raises both watermarks to `view` (never
    /// lowers them) and returns the previous pair for
    /// [`Self::rollback_timeout`].
    pub fn record_timeout(&mut self, view: ViewNumber) -> (ViewNumber, ViewNumber) {
        let previous = (self.last_voted_view, self.last_commit_voted_view);
        self.last_voted_view = self.last_voted_view.max(view);
        self.last_commit_voted_view = self.last_commit_voted_view.max(view);
        previous
    }

    /// Restores the watermarks [`Self::record_timeout`] returned, when the
    /// vote log write failed and the timeout was not sent.
    ///
    /// The one place a watermark goes down (AM48 5a' exception): it undoes
    /// an in-memory raise whose vote-log write failed, in the same step; no
    /// signature at the raised value was produced and nothing else read it,
    /// and the durable record is never lowered.
    pub fn rollback_timeout(&mut self, previous: (ViewNumber, ViewNumber)) {
        debug_assert!(
            previous.0 <= self.last_voted_view && previous.1 <= self.last_commit_voted_view,
            "rollback_timeout would raise a watermark"
        );
        (self.last_voted_view, self.last_commit_voted_view) = previous;
    }

    /// A proposal taken in the current view. A timed-out view stays timed
    /// out (v1.3.1 R1): a late first proposal used to put it back into
    /// voting, so the next timer fire took the first-timeout branch, counted
    /// the AM33 timeout group again and could re-fire the f+1 join. E7a
    /// already stops the vote itself.
    pub fn enter_voting(&mut self) {
        if self.phase != Phase::TimedOut {
            self.phase = Phase::Voting;
        }
    }

    /// A PrepareQC seen in the current view. As [`Self::enter_voting`], a
    /// timed-out view stays timed out; the caller still adopts the QC into
    /// the lock (AM38 item 1), which does not depend on the phase.
    pub fn enter_pre_commit(&mut self) {
        if self.phase != Phase::TimedOut {
            self.phase = Phase::PreCommit;
        }
    }

    /// Marks the current view as committed and updates QC state.
    ///
    /// AM48 1.1: the lock is raised only up to the current view; a commit QC
    /// above it (a Decide for a later view) is locked by the entry of the
    /// view after it, once that entry is journalled.
    pub fn commit(&mut self, commit_qc: QuorumCertificate) {
        self.phase = Phase::Committed;
        if commit_qc.view > self.locked_qc.view && commit_qc.view <= self.current_view {
            self.set_lock(&commit_qc);
        }
        // Enforce monotonicity: last_committed_qc should never regress.
        if commit_qc.view >= self.last_committed_qc.view {
            self.last_committed_qc = commit_qc;
        }
        self.consecutive_timeouts = 0;
    }

    /// The last commit as a restart finds it: never a lower one.
    pub(super) fn restore_last_commit(&mut self, commit_qc: QuorumCertificate) {
        if commit_qc.view > self.last_committed_qc.view {
            self.last_committed_qc = commit_qc;
        }
    }

    /// Advances to a new view, resetting the phase.
    /// Enforces monotonicity: the view can only move forward.
    pub fn advance_view(&mut self, new_view: ViewNumber) {
        if new_view <= self.current_view {
            return;
        }
        self.current_view = new_view;
        self.phase = Phase::WaitingForProposal;
    }

    /// Transitions to timed-out phase and increments the backoff counter.
    pub fn timeout(&mut self) {
        self.phase = Phase::TimedOut;
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
    }

    /// Resets the consecutive timeout counter after a QC-based view jump.
    pub fn reset_consecutive_timeouts(&mut self) {
        self.consecutive_timeouts = 0;
    }

    /// Puts back the counter a view entry reset, when the entry's journal
    /// write failed (AM48 F8: a failed entry changes nothing).
    pub(crate) const fn restore_consecutive_timeouts(&mut self, consecutive_timeouts: u32) {
        self.consecutive_timeouts = consecutive_timeouts;
    }

    /// Updates the locked QC if the given QC has a higher view.
    pub fn update_locked_qc(&mut self, qc: &QuorumCertificate) {
        if qc.view > self.locked_qc.view {
            self.set_lock(qc);
        }
    }

    fn set_lock(&mut self, qc: &QuorumCertificate) {
        if self.awaited_lock == Some((qc.view, qc.block_hash)) {
            self.awaited_lock = None;
        }
        self.locked_qc = qc.clone();
    }

    /// Waits for the QC of this view and block to be the lock, or no longer
    /// for any (`None`). Once it was the lock the wait is over, whatever the
    /// lock is later.
    pub(super) const fn await_lock(&mut self, qc: Option<(ViewNumber, B256)>) {
        self.awaited_lock = qc;
    }

    /// Whether the QC of [`Self::await_lock`] has not been the lock yet.
    pub(super) const fn awaits_lock(&self) -> bool {
        self.awaited_lock.is_some()
    }

    /// HotStuff-2 safety rule: a proposal is safe to vote on if its
    /// justify_qc extends the locked QC (justify_qc.view >= locked_qc.view).
    pub fn is_safe_to_vote(&self, justify_qc: &QuorumCertificate) -> bool {
        justify_qc.view >= self.locked_qc.view
    }
}

impl Default for RoundState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use bitvec::prelude::*;
    use n42_h2_primitives::BlsSecretKey;

    fn test_key(seed: u8) -> BlsSecretKey {
        BlsSecretKey::key_gen(&[seed; 32]).expect("deterministic test key should be valid")
    }

    fn make_qc(view: ViewNumber) -> QuorumCertificate {
        let sk = test_key(view as u8 + 0x11);
        let sig = sk.sign(b"test-qc");
        QuorumCertificate {
            view,
            block_hash: B256::repeat_byte(view as u8),
            aggregate_signature: sig,
            signers: bitvec![u8, Msb0; 1, 1, 0, 1],
        }
    }

    #[test]
    fn test_initial_state() {
        let state = RoundState::new();
        assert_eq!(state.current_view(), 1);
        assert_eq!(state.phase(), Phase::WaitingForProposal);
        assert_eq!(state.consecutive_timeouts(), 0);
        assert_eq!(state.locked_qc().view, 0);
        assert_eq!(state.last_committed_qc().view, 0);
    }

    #[test]
    fn test_phase_transitions() {
        let mut state = RoundState::new();

        state.enter_voting();
        assert_eq!(state.phase(), Phase::Voting);

        state.enter_pre_commit();
        assert_eq!(state.phase(), Phase::PreCommit);

        state.commit(make_qc(1));
        assert_eq!(state.phase(), Phase::Committed);
    }

    #[test]
    fn test_timeout() {
        let mut state = RoundState::new();

        state.timeout();
        assert_eq!(state.phase(), Phase::TimedOut);
        assert_eq!(state.consecutive_timeouts(), 1);

        state.timeout();
        assert_eq!(state.consecutive_timeouts(), 2);

        state.timeout();
        assert_eq!(state.consecutive_timeouts(), 3);
    }

    #[test]
    fn test_advance_view() {
        let mut state = RoundState::new();

        state.timeout();
        state.advance_view(2);
        assert_eq!(state.current_view(), 2);
        assert_eq!(state.phase(), Phase::WaitingForProposal);

        state.advance_view(10);
        assert_eq!(state.current_view(), 10);
        assert_eq!(state.phase(), Phase::WaitingForProposal);
    }

    #[test]
    fn test_safety_rule() {
        let mut state = RoundState::new();

        assert!(state.is_safe_to_vote(&QuorumCertificate::genesis()));

        state.update_locked_qc(&make_qc(5));
        assert_eq!(state.locked_qc().view, 5);

        assert!(state.is_safe_to_vote(&make_qc(5)));
        assert!(state.is_safe_to_vote(&make_qc(7)));
        assert!(!state.is_safe_to_vote(&make_qc(3)));
    }

    #[test]
    fn test_commit_resets_consecutive_timeouts() {
        let mut state = RoundState::new();

        state.timeout();
        state.timeout();
        assert_eq!(state.consecutive_timeouts(), 2);

        state.advance_view(2);
        state.enter_voting();
        state.enter_pre_commit();
        state.commit(make_qc(2));
        assert_eq!(state.consecutive_timeouts(), 0);
    }

    #[test]
    fn test_commit_updates_locked_qc() {
        let mut state = RoundState::new();
        state.advance_view(7);

        state.commit(make_qc(5));
        assert_eq!(state.locked_qc().view, 5);
        assert_eq!(state.last_committed_qc().view, 5);

        // Lower commit should not downgrade locked_qc or last_committed_qc
        state.commit(make_qc(3));
        assert_eq!(state.locked_qc().view, 5);
        assert_eq!(state.last_committed_qc().view, 5);

        // Higher commit should update both
        state.commit(make_qc(7));
        assert_eq!(state.locked_qc().view, 7);
        assert_eq!(state.last_committed_qc().view, 7);
    }

    /// AM48 1.1: a commit QC above the current view (a Decide for a later
    /// view) is recorded as committed but does not raise the lock; the
    /// entry of the view after it does, once journalled.
    #[test]
    fn test_commit_above_the_view_does_not_lock() {
        let mut state = RoundState::new();
        state.advance_view(3);
        state.commit(make_qc(5));
        assert_eq!(state.locked_qc().view, 0, "the lock stays at or below the view");
        assert_eq!(state.last_committed_qc().view, 5);
        assert_eq!(state.consecutive_timeouts(), 0);
    }

    #[test]
    fn test_reset_consecutive_timeouts() {
        let mut state = RoundState::new();

        state.timeout();
        state.timeout();
        state.timeout();
        assert_eq!(state.consecutive_timeouts(), 3);

        state.reset_consecutive_timeouts();
        assert_eq!(state.consecutive_timeouts(), 0);

        state.timeout();
        assert_eq!(state.consecutive_timeouts(), 1);
    }

    #[test]
    fn test_default() {
        let state = RoundState::default();
        assert_eq!(state.current_view(), 1);
        assert_eq!(state.phase(), Phase::WaitingForProposal);
    }

    #[test]
    fn test_update_locked_qc_no_downgrade() {
        let mut state = RoundState::new();

        state.update_locked_qc(&make_qc(10));
        assert_eq!(state.locked_qc().view, 10);

        // Lower view — no-op
        state.update_locked_qc(&make_qc(5));
        assert_eq!(state.locked_qc().view, 10);

        // Same view — no-op
        state.update_locked_qc(&make_qc(10));
        assert_eq!(state.locked_qc().view, 10);

        // Higher view — updates
        state.update_locked_qc(&make_qc(15));
        assert_eq!(state.locked_qc().view, 15);
    }

    #[test]
    fn a_timed_out_view_stays_timed_out_on_a_late_proposal_or_prepare_qc() {
        let mut state = RoundState::new();
        state.timeout();
        assert_eq!(state.consecutive_timeouts(), 1);
        state.enter_voting();
        assert_eq!(state.phase(), Phase::TimedOut, "a late proposal does not un-time-out the view");
        state.enter_pre_commit();
        assert_eq!(state.phase(), Phase::TimedOut, "nor does a late PrepareQC");
        state.update_locked_qc(&make_qc(7));
        assert_eq!(state.locked_qc().view, 7, "the QC is still adopted into the lock");
        assert_eq!(state.consecutive_timeouts(), 1);
        state.advance_view(2);
        state.enter_voting();
        assert_eq!(state.phase(), Phase::Voting, "the next view votes as before");
    }

    #[test]
    fn test_advance_view_resets_phase() {
        let mut state = RoundState::new();

        state.enter_voting();
        state.timeout();
        assert_eq!(state.phase(), Phase::TimedOut);

        state.advance_view(2);
        assert_eq!(state.phase(), Phase::WaitingForProposal);
        assert_eq!(state.current_view(), 2);

        state.enter_voting();
        state.enter_pre_commit();
        state.advance_view(3);
        assert_eq!(state.phase(), Phase::WaitingForProposal);
    }

    #[test]
    fn rollback_restores_the_watermarks_so_the_view_can_be_voted_again() {
        let mut state = RoundState::new();
        let prev = state.record_vote(3);
        assert_eq!((prev, state.may_vote_in(3)), (0, false));
        state.rollback_vote(prev);
        assert!(state.may_vote_in(3));
        let prev = state.record_commit_vote(3);
        assert_eq!((prev, state.may_commit_vote_in(3)), (0, false));
        state.rollback_commit_vote(prev);
        assert!(state.may_commit_vote_in(3));
    }

    #[test]
    fn commit_vote_follows_a_round1_vote_in_the_same_view() {
        let mut state = RoundState::new();
        state.record_vote(5);
        assert!(state.may_commit_vote_in(5), "R1 then R2 in one view is the normal flow");
        state.record_commit_vote(5);
        assert!(!state.may_commit_vote_in(5));
    }

    #[test]
    fn no_commit_vote_below_a_round1_vote_am48_1_5a() {
        let mut state = RoundState::new();
        state.record_vote(6);
        assert_eq!(state.last_commit_voted_view(), 0, "the R2 watermark alone would permit view 5");
        assert!(!state.may_commit_vote_in(5), "R1 vote in 6, then CommitVote(5)");
        assert!(state.may_commit_vote_in(6));
    }

    #[test]
    fn no_round1_vote_at_or_below_a_commit_vote_am48_1_5a() {
        let mut state = RoundState::new();
        state.record_commit_vote(6);
        assert_eq!(state.last_voted_view(), 0, "the R1 watermark alone would permit 5 and 6");
        assert!(!state.may_vote_in(5), "CommitVote(6), then a Round-1 vote in 5");
        assert!(!state.may_vote_in(6), "CommitVote(6), then a Round-1 vote in 6");
        assert!(state.may_vote_in(7));
    }

    #[test]
    fn no_round1_vote_at_or_below_a_timeout_am48_1_5a() {
        let mut state = RoundState::new();
        state.record_timeout(6);
        assert!(!state.may_vote_in(5) && !state.may_vote_in(6));
        assert!(state.may_vote_in(7));
    }

    #[test]
    fn recovered_watermarks_bind_both_phases_am48_1_5a() {
        // A snapshot with the watermarks apart (a legacy or partial restore).
        let state = RoundState::from_snapshot(
            5,
            QuorumCertificate::genesis(),
            QuorumCertificate::genesis(),
            0,
            8,
            6,
        );
        assert!(!state.may_commit_vote_in(7), "below the R1 watermark 8");
        assert!(state.may_commit_vote_in(8));
        assert!(!state.may_vote_in(8) && state.may_vote_in(9));
    }

    #[test]
    fn no_commit_vote_below_a_timeout_am48_1_5a() {
        let mut state = RoundState::new();
        state.record_timeout(6);
        assert!(!state.may_commit_vote_in(5), "Timeout in 6, then CommitVote(5)");
        assert!(!state.may_commit_vote_in(6), "E7a: none in the timed-out view either");
        assert!(state.may_commit_vote_in(7));
    }

    /// The wait for a QC ends when that very QC becomes the lock, by a commit
    /// as by a raise, and by no other one.
    #[test]
    fn a_wait_for_the_lock_ends_with_that_qc_only() {
        for by_commit in [false, true] {
            let mut state = RoundState::new();
            state.advance_view(9);
            let set = |state: &mut RoundState, view: u64| {
                if by_commit { state.commit(make_qc(view)) } else { state.update_locked_qc(&make_qc(view)) }
            };
            let awaited = make_qc(5);
            state.await_lock(Some((5, awaited.block_hash)));
            set(&mut state, 3);
            assert!(state.awaits_lock(), "by commit {by_commit}: another QC");
            set(&mut state, 5);
            assert!(!state.awaits_lock(), "by commit {by_commit}");
            assert_eq!(state.locked_qc().view, 5);
        }
    }
}
