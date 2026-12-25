//! Persistent vote log: durable last-voted-view storage.
//!
//! HotStuff-2 safety requires that a validator never votes twice in the same
//! view. The in-memory `RoundState::last_voted_view` enforces this within one
//! process lifetime, but a crash before the snapshot is written would let a
//! recovered node re-vote in the view it had already advanced into. The
//! `VoteLogWriter` trait lets the `ConsensusEngine` request a synchronous
//! durable record of the last R1 and R2 vote views, together with the QC the
//! validator is locked on, immediately *before* signing. The lock is part of
//! the record because a vote is a promise not to support anything the lock
//! forbids: a node that restarts with an older lock than the one it voted
//! under can be led into a conflicting certificate. The orchestrator owns the file handle so the engine itself stays
//! pure / event-driven and unit tests can plug a `NoopVoteLog`.
//!
//! See `Plan #1` in `~/.claude/plans/atomic-dreaming-hare.md`.

use crate::error::{ConsensusError, ConsensusResult};
use crate::protocol::own_key::OwnKeyRecord;
use n42_h2_primitives::consensus::{EntryCertificate, QcDomain, QuorumCertificate};

/// A sink that durably records the highest R1 and R2 views this validator has
/// signed. Implementations must `fsync` (or equivalent) before returning
/// `Ok(())`; on `Err`, the engine aborts the corresponding vote.
pub trait VoteLogWriter: Send + Sync + std::fmt::Debug {
    /// Record `view` as the latest signed R1 vote view, together with the
    /// current `locked_qc`. MUST `fsync` before returning so a power loss
    /// after this call cannot lose the record.
    fn record_vote(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()>;

    /// Record `view` as the latest signed R2 CommitVote view, together with
    /// the current `locked_qc`. MUST `fsync` before returning.
    fn record_commit_vote(&self, view: u64, locked_qc: &QuorumCertificate)
        -> ConsensusResult<()>;

    /// AM43: record the vote floor of a node that started without its
    /// journal (no vote of either phase at or below `floor`), before the
    /// first vote it signs. MUST `fsync` before returning and MUST never
    /// lower a floor already recorded. The default records nothing, which
    /// is right only for a writer whose node keeps no journal at all.
    fn record_vote_floor(&self, _floor: u64) -> ConsensusResult<()> {
        Ok(())
    }

    /// As [`Self::record_vote_floor`], for a floor that was collected from view
    /// reports: the record says so as well, until an operator raises the floor.
    fn record_vote_floor_from_reports(&self, floor: u64) -> ConsensusResult<()> {
        self.record_vote_floor(floor)
    }

    /// As [`Self::record_vote_floor`], for a floor collected from view
    /// reports: the floor is recorded, and a record that the member abstains
    /// MUST stay beside it, so that a restart abstains and collects anew.
    /// [`Self::record_vote_floor`] with the same floor ends that record, once a
    /// commit above the floor is durable
    /// (`ConsensusEngine::settle_collected_floor`). The default refuses, so a
    /// writer that does not know this call (a wrapper that does not pass it on)
    /// leaves its member abstaining rather than ending the abstention early.
    fn record_collected_floor(&self, floor: u64) -> ConsensusResult<()> {
        Err(ConsensusError::VoteLogFsync(format!("this vote log cannot record the collected floor {floor}")))
    }

    /// Record a floor above 0 that the operator gave to a member that abstains:
    /// it goes on abstaining, and a restart does too, under this floor. MUST
    /// `fsync` before returning and MUST never lower a floor already recorded.
    /// The default refuses, as for [`Self::record_collected_floor`].
    fn record_given_floor(&self, floor: u64) -> ConsensusResult<()> {
        Err(ConsensusError::VoteLogFsync(format!("this vote log cannot record the given floor {floor}")))
    }

    /// As [`Self::record_given_floor`], for a floor beside which the lock of
    /// this key is recorded already: a restart waits for that lock's block. The
    /// default refuses.
    fn record_handed_floor(&self, floor: u64) -> ConsensusResult<()> {
        Err(ConsensusError::VoteLogFsync(format!("this vote log cannot record the handed floor {floor}")))
    }

    /// Record that a given floor ends no abstention any more
    /// ([`Self::record_given_floor`] takes that back). MUST `fsync` before
    /// returning. The default refuses.
    fn record_floor_barred(&self) -> ConsensusResult<()> {
        Err(ConsensusError::VoteLogFsync("this vote log cannot record a barred floor".to_owned()))
    }

    /// Record what this member does about messages of its key that its record
    /// does not hold ([`crate::protocol::own_key`]), in the place of an earlier
    /// such record. While it waits, a restart MUST abstain until a commit above
    /// the view named, and once it has stopped, sign nothing. MUST `fsync` before
    /// returning. The default refuses, and the member then signs nothing more.
    fn record_own_key(&self, _record: &OwnKeyRecord) -> ConsensusResult<()> {
        Err(ConsensusError::VoteLogFsync("this vote log cannot record a message of the own key".to_owned()))
    }

    /// AM38 item 9: record `view` as the view this node is in, on entering
    /// it and before acting in it (arming, voting, proposing or sending a
    /// Timeout), so a restart resumes at it or above. MUST `fsync` before
    /// returning and MUST never lower a view already recorded. One write per
    /// view change. The default records nothing, which is right only for a
    /// writer whose node keeps no journal at all.
    fn record_view(&self, _view: u64) -> ConsensusResult<()> {
        Ok(())
    }

    /// v1.4 V14-1 durability: record `view` as entered (as
    /// [`Self::record_view`]) together with `entry`, the certificate it was
    /// entered by (`enter(entry) >= view`), in one durable write, before
    /// anything signed in `view` is sent. The engine passes a certificate only
    /// when it ranks above the one already journalled, so the journalled
    /// value never goes down. MUST `fsync` before returning. The default
    /// records the view alone, which is right only for a writer whose node
    /// keeps no journal at all (such a node answers no view request with a
    /// journalled certificate, see `ConsensusEngine::view_report_silenced`).
    fn record_view_entry(&self, view: u64, _entry: &EntryCertificate) -> ConsensusResult<()> {
        self.record_view(view)
    }

    /// [`Self::record_view_entry`] with the signing domain of the entry's
    /// QC (the QC itself, or a TC's HighQC; [`QcDomain::Unknown`] for a JC
    /// or when not recorded), which a view report names. A writer that keeps
    /// it stores it where an older reader ignores it, and reads a missing one
    /// as [`QcDomain::Unknown`] (the safe reading: the domain is found by
    /// verification before the QC is reported). The default drops the domain
    /// and records the entry, so every existing writer keeps working.
    fn record_view_entry_with_domain(
        &self,
        view: u64,
        entry: &EntryCertificate,
        _domain: QcDomain,
    ) -> ConsensusResult<()> {
        self.record_view_entry(view, entry)
    }

    /// AM33 restart backoff: [`Self::record_view`] together with
    /// `consecutive_timeouts`, the counter `view`'s timer arms with, in the
    /// same durable write, so a restart that resumes at `view` backs off as
    /// it would have without the restart. Only a view above the one already
    /// recorded carries its counter. The default drops the counter and
    /// records the view, so every existing writer keeps working (its node
    /// restarts with the checkpoint's counter, as before).
    fn record_view_with_timeouts(&self, view: u64, _consecutive_timeouts: u32) -> ConsensusResult<()> {
        self.record_view(view)
    }

    /// [`Self::record_view_entry_with_domain`] together with
    /// `consecutive_timeouts`, as [`Self::record_view_with_timeouts`]. The
    /// default drops the counter.
    fn record_view_entry_with_timeouts(
        &self,
        view: u64,
        entry: &EntryCertificate,
        domain: QcDomain,
        _consecutive_timeouts: u32,
    ) -> ConsensusResult<()> {
        self.record_view_entry_with_domain(view, entry, domain)
    }

    /// Records the lock alone, for a member that signs nothing (it abstains):
    /// a start under an operator's floor begins with it.
    fn record_lock(&self, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }

    /// Record that this node sent a Timeout for `view` (E7a): from then on
    /// it casts no R1 vote and no R2 commit vote in that view, so both
    /// watermarks rise to `view`. MUST `fsync` before returning. The default
    /// writes the two records in turn; a writer that holds both in one record
    /// overrides it with a single write.
    fn record_timeout(&self, view: u64, locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        self.record_vote(view, locked_qc)?;
        self.record_commit_vote(view, locked_qc)
    }
}

/// No-op writer used by tests, single-validator dev mode, and any path where
/// crash-safe vote persistence is not required.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopVoteLog;

impl VoteLogWriter for NoopVoteLog {
    fn record_vote(&self, _view: u64, _locked_qc: &QuorumCertificate) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_commit_vote(
        &self,
        _view: u64,
        _locked_qc: &QuorumCertificate,
    ) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_collected_floor(&self, _floor: u64) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_handed_floor(&self, _floor: u64) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_given_floor(&self, _floor: u64) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_floor_barred(&self) -> ConsensusResult<()> {
        Ok(())
    }

    fn record_own_key(&self, _record: &OwnKeyRecord) -> ConsensusResult<()> {
        Ok(())
    }
}

/// Helper used by orchestrators that own a `std::fs::File`-backed vote log.
/// Wraps an `io::Error` into the consensus error variant so the engine can
/// surface it through `ConsensusResult`.
pub fn map_io_err(err: std::io::Error) -> ConsensusError {
    ConsensusError::VoteLogFsync(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_vote_log_always_succeeds() {
        let log = NoopVoteLog;
        let qc = QuorumCertificate::genesis();
        for view in [0, 1, 100, u64::MAX] {
            log.record_vote(view, &qc).expect("noop must always succeed");
            log.record_commit_vote(view, &qc)
                .expect("noop must always succeed");
        }
    }
}
