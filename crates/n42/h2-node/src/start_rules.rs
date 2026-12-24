// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a start does about the vote floor (V14-1, rules 5a to 5e).
//!
//! A member whose vote record is gone does not know what its key signed. A
//! start therefore reads everything the consensus directory and the execution
//! layer show ([`StartEvidence`], [`ElHead`]) before it writes anything, and
//! [`decide`] picks the row. L is `vote-log.bin`; "empty" is the record a new
//! log is created with, 0 bytes is a log that was cut. The floor record is
//! `vote-floor.bin` with `vote-abstain.bin`: an abstention shown by either
//! one holds; a floor collected from view reports stays under one (row E or F)
//! until a commit and a lock above it are durable
//! (`ConsensusEngine::settle_collected_floor`). Traces are a checkpoint, a
//! committed-head marker that is not the CP1 bundle's own, and a journalled
//! block.
//!
//! | | L | floor record | an operator's floor | none given |
//! |---|---|---|---|---|
//! | A | missing, 0 bytes or empty | none, no trace | above the execution layer's head | abstain |
//! | B | missing or 0 bytes | any, or a trace | refused | abstain, loss recorded |
//! | C | empty | a floor k, nothing shows a view from k on | taken, never below k | k |
//! | D | empty | a floor k, and a trace or a head from k on | refused | abstain, loss recorded |
//! | E | empty or records | "no floor" | above every view named here | abstain |
//! | F | any | a recorded loss | refused | abstain |
//! | G | records | a floor, or none | refused below any view named here or k, else taken | k, or none |
//! | H | records, older than a file beside it | any | refused | abstain, loss recorded |
//!
//! An empty L beside a trace counts as B unless a floor k is there (then D).
//! H is a log that an old copy was put back for: it lacks what is written to it
//! before the checkpoint or the block journal (`ConsensusStore::older_log`).
//! A start that is refused changes nothing on the disk.

use std::path::PathBuf;

use crate::persistence::{FloorStart, StoreError, VoteFloorRecord};

/// The execution layer's head, as far as a start needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElHead {
    /// Its number.
    pub number: u64,
    /// The view its extra data names; `None` when it names none.
    pub view: Option<u64>,
}

impl ElHead {
    /// An execution layer that holds the genesis block only.
    pub const GENESIS: Self = Self { number: 0, view: None };
}

/// The state of `vote-log.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogState {
    /// There is no file.
    Missing,
    /// 0 bytes. A new log has 20.
    Cut,
    /// The record a new log is created with.
    Empty,
    /// It names a view, a vote or a lock.
    Records,
}

impl std::fmt::Display for LogState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing",
            Self::Cut => "cut to 0 bytes",
            Self::Empty => "empty",
            Self::Records => "with records",
        })
    }
}

/// What a consensus directory shows, read without writing to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartEvidence {
    /// The consensus directory.
    pub dir: PathBuf,
    /// The vote log.
    pub log: LogState,
    /// The floor record, both files taken together.
    pub record: VoteFloorRecord,
    /// A floor that was in force once, also under a later abstention.
    pub floor: Option<u64>,
    /// The files, besides the floor record, that show an earlier life.
    pub traces: Vec<&'static str>,
    /// The highest view each file names.
    pub views: Vec<(&'static str, u64)>,
    /// A file whose views could not be read.
    pub unreadable: Option<String>,
    /// Why the vote log is older than the files beside it, if it is.
    pub stale: Option<String>,
    /// The height in the committed-head marker.
    pub committed_height: Option<u64>,
}

impl StartEvidence {
    /// The highest view named here, and by what.
    pub fn highest(&self) -> Option<(&'static str, u64)> {
        self.views.iter().copied().filter(|(_, view)| *view > 0).max_by_key(|(_, view)| *view)
    }

    /// The least floor this disk allows a member that collects one.
    pub fn least_floor(&self, el: ElHead) -> u64 {
        let named = self.highest().map_or(0, |(_, view)| view);
        named.max(self.floor.unwrap_or(0)).max(el.view.unwrap_or(0))
    }

    /// The warning for a vote record that is older than the execution
    /// layer's head: a member enters a view above a block before that block
    /// is its head, so the directory may be an old copy put back. A pull cut
    /// off by a crash can look the same, so this is a warning only.
    pub fn behind(&self, el: ElHead) -> Option<String> {
        let here = self.highest().map_or(0, |(_, view)| view);
        let there = el.view.filter(|view| self.log == LogState::Records && *view > here)?;
        let height = self.committed_height.map_or_else(|| "unknown".to_owned(), |height| height.to_string());
        Some(format!(
            "this consensus directory is older than the execution layer's head: committed height {height}, highest view \
             {here} in {}; the head is block {} of view {there}. A pull that was cut off looks the same. If an older copy of \
             the directory was put back, stop this validator: its key may have signed in later views",
            self.dir.display(),
            el.number
        ))
    }
}

/// The row of the table in the module docs for `operator`
/// (`--consensus.vote-floor`). Decides only; nothing is read or written.
pub fn decide(evidence: &StartEvidence, operator: Option<u64>, el: ElHead) -> Result<FloorStart, StoreError> {
    let (log, traced) = (evidence.log, !evidence.traces.is_empty());
    let held = evidence.floor.unwrap_or(0);
    // A head whose view cannot be read does not show that it is below k.
    let head_from = |floor: u64| el.number > 0 && el.view.is_none_or(|view| view >= floor);
    let gone = matches!(log, LogState::Missing | LogState::Cut);
    let lost = match evidence.record {
        VoteFloorRecord::Lost(_) | VoteFloorRecord::Collected { lost: true, .. } => true,
        VoteFloorRecord::Set(floor) => gone || (log == LogState::Empty && (traced || head_from(floor))),
        VoteFloorRecord::NoFloor | VoteFloorRecord::Collected { .. } => gone || (log == LogState::Empty && traced),
        VoteFloorRecord::Absent => log != LogState::Records && traced,
    } || evidence.stale.is_some();
    if lost {
        return operator.map_or(Ok(FloorStart::AbstainAfterLoss(held)), |floor| Err(after_loss(evidence, floor)));
    }
    if log == LogState::Records && matches!(evidence.record, VoteFloorRecord::Set(_) | VoteFloorRecord::Absent) {
        not_below_the_record(evidence, operator)?;
    }
    match (evidence.record, operator) {
        (VoteFloorRecord::Set(floor), operator) => Ok(FloorStart::Floor(operator.map_or(floor, |op| op.max(floor)))),
        (VoteFloorRecord::Absent, None) if log == LogState::Records => Ok(FloorStart::None),
        (VoteFloorRecord::Absent, Some(floor)) if log == LogState::Records => Ok(FloorStart::Floor(floor)),
        (_, None) => Ok(FloorStart::Abstain),
        (_, Some(floor)) => {
            above_everything(evidence, floor, el)?;
            Ok(FloorStart::Floor(floor.max(held)))
        }
    }
}

/// An operator's floor beside a whole record is not below what the
/// record names.
fn not_below_the_record(evidence: &StartEvidence, operator: Option<u64>) -> Result<(), StoreError> {
    let recorded = evidence.floor.map(|floor| ("the recorded vote floor", floor));
    let named = evidence.highest().into_iter().chain(recorded).max_by_key(|(_, view)| *view);
    match (operator, named) {
        (Some(floor), Some((what, view))) if floor < view => Err(StoreError::FloorBelowRecord { floor, view, what }),
        _ => Ok(()),
    }
}

/// Rules 5a, 5c and 5e: the operator's floor of a member without a record,
/// or of one that abstained, is above every view its disk names.
fn above_everything(evidence: &StartEvidence, floor: u64, el: ElHead) -> Result<(), StoreError> {
    if let Some(what) = &evidence.unreadable {
        return Err(StoreError::FloorNotChecked { floor, reason: format!("the views in {what} cannot be read") });
    }
    if let Some((what, view)) = evidence.highest().filter(|(_, view)| floor <= *view) {
        return Err(StoreError::FloorTooLow { floor, view, what });
    }
    if el.number == 0 {
        return Ok(());
    }
    match el.view.filter(|view| *view > 0) {
        None => Err(StoreError::FloorNotChecked {
            floor,
            reason: format!("the execution layer's head, block {}, names no view", el.number),
        }),
        Some(view) if floor <= view => {
            Err(StoreError::FloorTooLow { floor, view, what: "the execution layer's head" })
        }
        Some(_) => Ok(()),
    }
}

fn after_loss(evidence: &StartEvidence, floor: u64) -> StoreError {
    let highest = evidence.highest().map_or_else(
        || "No other file here names a view".to_owned(),
        |(what, view)| format!("The other files here name view {view} at least ({what})"),
    );
    StoreError::FloorAfterLoss {
        floor,
        dir: evidence.dir.clone(),
        log: evidence.log,
        highest: match &evidence.stale {
            Some(why) => format!("The vote log is an older one: {why}. {highest}"),
            None => highest,
        },
    }
}

#[cfg(test)]
#[path = "start_rules_tests.rs"]
mod tests;
