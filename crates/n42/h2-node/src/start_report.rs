// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What `h2_validator` prints about the CP1 anchor and the restart's lock.
//!
//! The runbook and the alarms search these lines: each outcome has one fixed
//! text, every anchor line begins with `cp1 anchor   : `, and an anchor that
//! was present and could not be used continues with `NOT` or `REFUSED`.

use crate::cp1_anchor::AnchorSeed;
use crate::settlement_start::StartDecision;

/// One console line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartLine {
    /// Printed on stderr rather than stdout.
    pub error: bool,
    /// The line.
    pub text: String,
}

/// The lines of a start, and why it must not go on, if so: the process then
/// ends with this error (exit code 1) before the service exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReport {
    /// In print order.
    pub lines: Vec<StartLine>,
    /// The error that ends the start.
    pub refusal: Option<String>,
}

/// The report on `start`, with the engine's lock and view after it.
pub fn start_report(start: &StartDecision, lock_view: u64, view: u64) -> StartReport {
    let mut report = StartReport { lines: Vec::new(), refusal: None };
    let mut line = |error: bool, text: String| report.lines.push(StartLine { error, text });
    if let Some(err) = &start.anchor_read_error {
        line(true, format!("cp1 anchor   : NOT READ ({err}); starting without it"));
    }
    match &start.seed {
        None | Some(AnchorSeed::NoAnchor | AnchorSeed::JournalPresent) => {}
        Some(AnchorSeed::LockRaised { qc_view }) => line(false, format!(
            "cp1 anchor   : lock raised at this restart to the anchor CommitQC of view {qc_view}; lock view {lock_view}"
        )),
        Some(AnchorSeed::NotNeeded { qc_view }) => line(false, format!(
            "cp1 anchor   : present, not used (the consensus journal decides the start); lock view {lock_view}, \
             not below the anchor CommitQC of view {qc_view}"
        )),
        Some(AnchorSeed::Unusable(reason)) => line(true, format!(
            "cp1 anchor   : NOT VERIFIED ({reason}); the consensus journal decides the start; lock view {lock_view}"
        )),
        Some(AnchorSeed::LockBelowAnchor { lock_view, anchor_view }) => {
            line(true, format!(
                "cp1 anchor   : REFUSING TO START: the restored lock is at view {lock_view}, below this datadir's \
                 verified anchor CommitQC of view {anchor_view}, and adopting it failed (see the log); fix the \
                 consensus datadir's storage or re-import the bundle into a new directory"
            ));
            report.refusal =
                Some(format!("the restored lock (view {lock_view}) is below the anchor CommitQC (view {anchor_view})"));
            return report;
        }
        Some(AnchorSeed::Seeded { qc_view, view }) => line(false, format!(
            "cp1 anchor   : locked on the anchor CommitQC of view {qc_view}; entered view {view} (journalled)"
        )),
        Some(AnchorSeed::Refused(reason)) => {
            line(true, format!("cp1 anchor   : REFUSED ({reason}); starting without it"));
        }
        Some(AnchorSeed::EntryWriteFailed { qc_view, reason }) => {
            line(true, format!(
                "cp1 anchor   : REFUSING TO START: the anchor CommitQC of view {qc_view} verified, but its view \
                 entry could not be journalled ({reason}); the lock stays below it"
            ));
            report.refusal = Some(format!("the CP1 anchor's entry write failed: {reason}"));
            return report;
        }
        Some(AnchorSeed::LockedNotEntered { qc_view, reason }) => line(true, format!(
            "cp1 anchor   : NOT SEEDED: the lock was raised to the anchor CommitQC of view {qc_view} in memory, \
             but the view was not entered ({reason}); starting at view {view} with that lock"
        )),
    }
    if let Some(qc_view) = start.entry_commit_lock {
        line(false, format!("entry lock   : raised at this restart to the journalled entry's CommitQC of view {qc_view}"));
    }
    report
}

#[cfg(test)]
#[path = "start_report_tests.rs"]
mod tests;
