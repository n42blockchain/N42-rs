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
//! | G | records | a floor, or none | not below any view named here and k: taken. Else left out if the record has passed it, or refused | k, or none |
//! | H | records, older than a file beside it | any | refused | abstain, loss recorded |
//!
//! On profile 1 a floor above 0 from the operator does not end an abstention by
//! itself: in rows A and E the member goes on abstaining under it, also over
//! later starts, until a commit above it is durable here
//! ([`FloorStart::AbstainUnder`]). Two rows more:
//!
//! | | L | floor record | an operator's floor | none given |
//! |---|---|---|---|---|
//! | I | empty or records | a given floor k | k or lower: k. Higher: as E | abstain under k |
//! | J | records without a signature of this key | none | as E | abstain |
//! | K | records | a floor k beside a handed lock | k or lower: k. Higher: as E | abstain until that lock's block is durable |
//! | M | no signature of this key | a floor k above 0 of an earlier build | refused | abstain, loss recorded |
//! | N | records without a signature of this key | the floor 0 of an earlier build | as E | abstain |
//!
//! A given floor that is barred (a message was lost before it was looked at) is
//! row E, and no floor below k is taken. 0 is refused beside any floor k, and
//! beside what a start with a handover file leaves: that key has signed. Row J
//! is not a loss: the record is whole and does not show what the key signed.
//!
//! Over all rows: where a message of the member's key was heard that its record
//! did not hold (`own-key.json`, `n42_h2_consensus::protocol::own_key`), every
//! start abstains until a commit above that view, without regard to a handed
//! lock, and an operator's floor in the command does nothing, but for the start
//! that a handover file has begun (`crate::handover::start`). While the member
//! has halted on such messages (`own-key-halt.json`) [`decide`] refuses every
//! start, as a safety halt does; a plain one goes on halted and signs nothing
//! (`ConsensusStore::check_plain_start`). Where its key has signed two blocks of one view the record says so itself, and
//! moving the halt file changes nothing.
//!
//! A floor that this build puts in force carries the sign that a lock came with
//! it (`VoteFloorRecord::Set`), and keeps it when it is raised. With it the record
//! of a new key (k = 0) binds also while L is empty and the execution layer has
//! blocks: rows C and D look at the head and the traces only above 0. What is
//! journalled counts all the same (`ConsensusStore::older_log`). An earlier build wrote no
//! such sign (`VoteFloorRecord::SetAlone`); beside a signature of this key it
//! binds as before.
//!
//! Where the member is the only validator of the chain nobody else can make the
//! commit that ends an abstention: rows B, D, F, H, J, M and N and a floor above 0 in
//! row A are refused, and so is row A beside a snapshot or a block of the execution
//! layer (`ConsensusStore::check_plain_start`).
//!
//! An empty L beside a trace counts as B unless a floor k is there (then D).
//! H is a log that an old copy was put back for: it lacks what is written to it
//! before the checkpoint or the block journal (`ConsensusStore::older_log`).
//! A start that is refused changes nothing on the disk.

use std::path::PathBuf;

use alloy_primitives::B256;
use n42_h2_consensus::{HandedRange, OwnKeyRecord, OwnKeyState};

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
    /// The floor in force that came from view reports.
    pub from_reports: Option<u64>,
    /// The files, besides the floor record, that show an earlier life.
    pub traces: Vec<&'static str>,
    /// The highest view each file names.
    pub views: Vec<(&'static str, u64)>,
    /// A file whose views could not be read.
    pub unreadable: Option<String>,
    /// Why the vote log is older than the files beside it, if it is.
    pub stale: Option<String>,
    /// What shows that the key has signed, although no view is named: a start
    /// with a handover file, begun or finished.
    pub taken: Option<&'static str>,
    /// The views that the start with a handover file left without a signature.
    pub handed: Option<HandedRange>,
    /// What was heard of this member's key that its record did not hold.
    pub own_key: Option<OwnKeyRecord>,
    /// The halt on such messages, while its file is there.
    pub own_halt: Option<OwnKeyRecord>,
    /// The highest view the record shows a signature of this member's key in, 0
    /// for none.
    pub signed: u64,
    /// The highest view that a start on this record casts no vote in and seals no
    /// block of: its floor in force, or the last view it has left.
    pub passed: u64,
    /// The view and block of the highest lock on record.
    pub lock: Option<(u64, B256)>,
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

    /// The view that a commit has to be above before this member signs, because
    /// its key was heard signing there.
    pub fn heard_elsewhere(&self) -> Option<u64> {
        self.own_key.as_ref().filter(|heard| heard.state == OwnKeyState::Waits).map(|heard| heard.view)
    }

    /// Whether an operator's floor is taken beside that view: beside a collected
    /// one, unless a message was lost unchecked since.
    pub fn takes_a_floor_beside_the_view(&self) -> bool {
        self.record == VoteFloorRecord::NoFloor && self.own_key.as_ref().is_some_and(|heard| !heard.floor_lost)
    }

    /// The halt on messages of this member's key: by the record, or by the halt
    /// file, which is one whatever it says.
    pub fn own_key_halt(&self) -> Option<OwnKeyRecord> {
        if let Some(record) = self.own_key.as_ref().filter(|record| record.state.is_halt()) {
            return Some(record.clone());
        }
        let halt = self.own_halt.as_ref()?;
        let state = if halt.state == OwnKeyState::DoubleSigned { halt.state } else { OwnKeyState::SecondSigner };
        Some(OwnKeyRecord { state, view: self.heard_up_to(halt.view), counted: true, messages: halt.messages.clone(), floor_lost: false })
    }

    /// `view`, or the highest one heard of this member's key if that is above it.
    pub fn heard_up_to(&self, view: u64) -> u64 {
        self.own_key.as_ref().map_or(view, |record| record.view.max(view))
    }

    /// Whether a record that has moved shows no signature of this member's key,
    /// and no floor that came with its lock and would say what it may have signed:
    /// it is no base for a vote. A record that is empty has not moved.
    pub fn shows_no_signature(&self, profile1: bool) -> bool {
        let unsaid = matches!(self.record, VoteFloorRecord::Absent | VoteFloorRecord::SetAlone(_));
        profile1 && self.log == LogState::Records && unsaid && self.signed == 0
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
/// (`--consensus.vote-floor`), and over all rows what was heard of the
/// member's key. Decides only; nothing is read or written.
pub fn decide(
    evidence: &StartEvidence,
    operator: Option<u64>,
    el: ElHead,
    profile1: bool,
) -> Result<FloorStart, StoreError> {
    for (file, record) in [("own-key-halt.json", &evidence.own_halt), ("own-key.json", &evidence.own_key)] {
        let Some(record) = record.as_ref() else { continue };
        let (path, view) = (evidence.dir.join(file), evidence.heard_up_to(record.view));
        match record.state {
            OwnKeyState::DoubleSigned => return Err(StoreError::DoubleSigned { path, view }),
            OwnKeyState::Waits | OwnKeyState::CameBack if file == "own-key.json" => {}
            // The halt file is a halt, whatever it says.
            _ => return Err(StoreError::SecondSigner { path, view }),
        }
    }
    let Some(view) = evidence.heard_elsewhere() else { return by_the_record(evidence, operator, el, profile1) };
    // The view takes the place of the floor: none is asked for, and one in the
    // command does nothing.
    let mut start = by_the_record(evidence, None, el, profile1)?;
    // But a collected floor (the evidence has it beside "no floor") is only the least value for the next one, and no
    // commit ends a wait by it: there an operator's floor is taken, above the view.
    if operator.is_some() && start == FloorStart::Abstain && evidence.takes_a_floor_beside_the_view() {
        start = by_the_record(evidence, operator, el, profile1)?;
    }
    Ok(match start {
        FloorStart::None => FloorStart::AbstainUnder(view),
        FloorStart::Floor(floor) | FloorStart::AbstainUnder(floor) | FloorStart::AbstainForLock(floor) => {
            FloorStart::AbstainUnder(floor.max(view))
        }
        FloorStart::Abstain => FloorStart::Abstain,
        FloorStart::AbstainAfterLoss(floor) => FloorStart::AbstainAfterLoss(floor.max(view)),
    })
}

/// Whether a start without an operator's floor goes by the execution layer's head:
/// an empty log beside a floor above 0 is a new one below that floor (row C) and a
/// lost one from it on (row D).
pub(crate) fn depends_on_the_head(evidence: &StartEvidence, profile1: bool) -> bool {
    let above_all = ElHead { number: 1, view: None };
    let start = |el| decide(evidence, None, el, profile1).ok();
    start(ElHead::GENESIS) != start(above_all)
}

/// The table alone.
pub(crate) fn by_the_record(
    evidence: &StartEvidence,
    operator: Option<u64>,
    el: ElHead,
    profile1: bool,
) -> Result<FloorStart, StoreError> {
    let (log, traced) = (evidence.log, !evidence.traces.is_empty());
    let held = evidence.floor.unwrap_or(0);
    // A head whose view cannot be read does not show that it is below k.
    let head_from = |floor: u64| el.number > 0 && el.view.is_none_or(|view| view >= floor);
    let gone = matches!(log, LogState::Missing | LogState::Cut);
    let lost = match evidence.record {
        VoteFloorRecord::Lost(_) | VoteFloorRecord::Collected { lost: true, .. } => true,
        // The mark of a new key: the log is there and holds nothing, so nothing
        // was signed, whatever the execution layer has. A block of this key's
        // seal, a journalled block or a checkpoint of a view above 1, or a
        // checkpoint that names a vote makes the log an older one.
        VoteFloorRecord::Set(0) => gone || (log == LogState::Empty && evidence.own_key.is_some()),
        // A floor above 0 without a sign of its lock, beside no signature.
        VoteFloorRecord::SetAlone(floor) if profile1 && floor > 0 && evidence.signed == 0 => true,
        VoteFloorRecord::Set(floor) | VoteFloorRecord::SetAlone(floor) => gone || (log == LogState::Empty && (traced || head_from(floor))),
        VoteFloorRecord::NoFloor | VoteFloorRecord::Collected { .. } | VoteFloorRecord::Given { .. } | VoteFloorRecord::Handed(_) => gone || (log == LogState::Empty && traced),
        VoteFloorRecord::Absent => log != LogState::Records && traced,
    } || evidence.stale.is_some();
    if lost {
        return operator.map_or(Ok(FloorStart::AbstainAfterLoss(held)), |floor| Err(after_loss(evidence, floor)));
    }
    let silent = evidence.shows_no_signature(profile1);
    if log == LogState::Records && !silent && matches!(evidence.record, VoteFloorRecord::Set(_) | VoteFloorRecord::SetAlone(_) | VoteFloorRecord::Absent) {
        not_below_the_record(evidence, operator)?;
    }
    match (evidence.record, operator) {
        (VoteFloorRecord::Set(floor), operator) => Ok(FloorStart::Floor(operator.map_or(floor, |op| op.max(floor)))),
        (VoteFloorRecord::SetAlone(floor), operator) if !silent => Ok(FloorStart::Floor(operator.map_or(floor, |op| op.max(floor)))),
        (VoteFloorRecord::Absent, None) if log == LogState::Records && !silent => Ok(FloorStart::None),
        (VoteFloorRecord::Absent, Some(floor)) if log == LogState::Records && !silent => Ok(FloorStart::Floor(floor)),
        (VoteFloorRecord::Given { floor, barred: false }, None) => Ok(FloorStart::AbstainUnder(floor)),
        (VoteFloorRecord::Handed(floor), None) => Ok(FloorStart::AbstainForLock(floor)),
        (_, None) => Ok(FloorStart::Abstain),
        (_, Some(0)) if profile1 && held > 0 => {
            Err(StoreError::ZeroBesideFloor { held, least: least_accepted(evidence, 0, el)? })
        }
        (_, Some(0)) if profile1 && evidence.taken.is_some() => {
            Err(StoreError::ZeroBesideHandover { what: evidence.taken.unwrap_or_default(), dir: evidence.dir.clone() })
        }
        // Nothing new is said, and the member may have followed the others
        // above it since.
        (VoteFloorRecord::Given { floor: given, barred: false }, Some(floor)) if floor <= given => {
            Ok(FloorStart::AbstainUnder(given))
        }
        (VoteFloorRecord::Handed(handed), Some(floor)) if floor <= handed => Ok(FloorStart::AbstainForLock(handed)),
        // The lock stays beside a higher one.
        (VoteFloorRecord::Handed(_), Some(floor)) => {
            above_everything(evidence, floor, el)?;
            Ok(FloorStart::AbstainForLock(floor))
        }
        (VoteFloorRecord::Given { floor: given, barred: true }, Some(floor)) if floor < given => {
            Err(StoreError::FloorBelowGiven { floor, held: given, least: least_accepted(evidence, floor, el)? })
        }
        (_, Some(floor)) => {
            above_everything(evidence, floor, el)?;
            // A collected floor of an earlier start is the least value for a
            // later one, which is refused below it and not raised.
            if profile1 && floor < held {
                return Err(StoreError::FloorTooLow { floor, view: held, what: "a vote floor recorded here before", least: least_accepted(evidence, floor, el)? });
            }
            let floor = floor.max(held);
            Ok(if profile1 && floor > 0 { FloorStart::AbstainUnder(floor) } else { FloorStart::Floor(floor) })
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
    let least = least_accepted(evidence, floor, el)?;
    let head = el.view.map(|view| ("the execution layer's head", view));
    match evidence.highest().into_iter().chain(head).max_by_key(|(_, view)| *view) {
        Some((what, view)) if view > 0 && floor <= view => Err(StoreError::FloorTooLow { floor, view, what, least }),
        _ => Ok(()),
    }
}

/// The least floor that such a member takes: above every view named, and not
/// below one it holds. An error when what is here cannot be compared with
/// `floor`.
pub(crate) fn least_accepted(evidence: &StartEvidence, floor: u64, el: ElHead) -> Result<u64, StoreError> {
    if let Some(what) = &evidence.unreadable {
        return Err(StoreError::FloorNotChecked { floor, reason: format!("the views in {what} cannot be read") });
    }
    if el.number > 0 && el.view.is_none_or(|view| view == 0) {
        return Err(StoreError::FloorNotChecked {
            floor,
            reason: format!("the execution layer's head, block {}, names no view", el.number),
        });
    }
    let named = evidence.highest().map_or(0, |(_, view)| view).max(el.view.unwrap_or(0));
    Ok(named.saturating_add(1).max(evidence.floor.unwrap_or(0)))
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
pub(crate) mod tests;

#[cfg(test)]
#[path = "start_given_tests.rs"]
pub(crate) mod given_tests;
