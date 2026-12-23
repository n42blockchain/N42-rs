// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The console texts, whole: the runbook and the alarms search them.

use super::*;
use crate::settlement_start::{SettlementFloor, StartPoint};
use alloy_primitives::B256;

fn decision(seed: Option<AnchorSeed>, entry_commit_lock: Option<u64>, read_error: Option<&str>) -> StartDecision {
    StartDecision {
        start: StartPoint { head: B256::ZERO, last_committed: B256::ZERO, floor: SettlementFloor::None },
        el_head: (0, B256::ZERO),
        checkpoint_not_held: None,
        anchor_present: true,
        anchor_read_error: read_error.map(str::to_owned),
        seed,
        entry_commit_lock,
        anchor_commit: None,
    }
}

/// The one line of `seed` at lock 40, view 41, and whether the start goes on.
fn only(seed: AnchorSeed) -> (bool, String, Option<String>) {
    let mut report = start_report(&decision(Some(seed), None, None), 40, 41);
    assert_eq!(report.lines.len(), 1, "{report:?}");
    let line = report.lines.remove(0);
    (line.error, line.text, report.refusal)
}

#[test]
fn each_outcome_has_its_own_fixed_line() {
    let why = || "why".to_owned();
    for (seed, error, text) in [
        (AnchorSeed::LockRaised { qc_view: 40 }, false,
         "cp1 anchor   : lock raised at this restart to the anchor CommitQC of view 40; lock view 40"),
        (AnchorSeed::NotNeeded { qc_view: 30 }, false,
         "cp1 anchor   : present, not used (the consensus journal decides the start); lock view 40, not below the anchor CommitQC of view 30"),
        (AnchorSeed::Unusable(why()), true,
         "cp1 anchor   : NOT VERIFIED (why); the consensus journal decides the start; lock view 40"),
        (AnchorSeed::Seeded { qc_view: 40, view: 41 }, false,
         "cp1 anchor   : locked on the anchor CommitQC of view 40; entered view 41 (journalled)"),
        (AnchorSeed::Refused(why()), true, "cp1 anchor   : REFUSED (why); starting without it"),
        (AnchorSeed::LockedNotEntered { qc_view: 40, reason: why() }, true,
         "cp1 anchor   : NOT SEEDED: the lock was raised to the anchor CommitQC of view 40 in memory, but the view was not entered (why); starting at view 41 with that lock"),
    ] {
        assert_eq!(only(seed), (error, text.to_owned(), None));
    }
    for quiet in [None, Some(AnchorSeed::NoAnchor), Some(AnchorSeed::JournalPresent)] {
        assert_eq!(start_report(&decision(quiet, None, None), 40, 41), StartReport { lines: Vec::new(), refusal: None });
    }
    let report = start_report(&decision(Some(AnchorSeed::JournalPresent), Some(40), Some("no permission")), 40, 41);
    let lines: Vec<_> = report.lines.iter().map(|line| (line.error, line.text.as_str())).collect();
    assert_eq!(lines, [
        (true, "cp1 anchor   : NOT READ (no permission); starting without it"),
        (false, "entry lock   : raised at this restart to the journalled entry's CommitQC of view 40"),
    ]);
}

/// The two starts that must not go on (exit code 1), with the texts of
/// docs/OPERATOR_FAULTS.md sections 6 and 7.
#[test]
fn a_lock_left_below_the_anchor_ends_the_start() {
    let (error, text, refusal) = only(AnchorSeed::LockBelowAnchor { lock_view: 0, anchor_view: 40 });
    assert!(error);
    assert!(text.starts_with("cp1 anchor   : REFUSING TO START: the restored lock is at view 0, below this datadir's verified anchor CommitQC of view 40, and adopting it failed"), "{text}");
    assert_eq!(refusal.as_deref(), Some("the restored lock (view 0) is below the anchor CommitQC (view 40)"));

    let (error, text, refusal) = only(AnchorSeed::EntryWriteFailed { qc_view: 40, reason: "disk full".to_owned() });
    assert!(error);
    assert_eq!(text, "cp1 anchor   : REFUSING TO START: the anchor CommitQC of view 40 verified, but its view entry could not be journalled (disk full); the lock stays below it");
    assert_eq!(refusal.as_deref(), Some("the CP1 anchor's entry write failed: disk full"));
}
