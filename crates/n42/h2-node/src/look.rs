// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a restart would find in a member's consensus directory
//! (`h2_handover look`), for scripts and people that must not read its files
//! themselves. It asks the start's own functions
//! ([`ConsensusStore::plain_plan`], [`crate::member_start::on_record`]) and writes
//! nothing.
//!
//! [`Look::lines`] is a form that the clients have in common:
//!
//! ```text
//! look=1 client=rs chain=<id> key=<first 8 hex of the public key|none>
//! restart=<yes|waits|no> reason=<word>
//! signed=<view|unknown> floor=<view> given=<view> needs=<view>
//! halt=<none|double-signature|second-signer|fork|execution> handover=<none|begun|noted|finished|retired>
//! ```
//!
//! `restart` is for a start without a floor or a handover file in its command:
//! `yes`, the member signs; `waits`, it abstains until something comes; `no`, the
//! start is refused, or it is no routine restart and needs a person's word first.
//! The reasons:
//!
//! | restart | reason | |
//! |---|---|---|
//! | yes | ok | |
//! | yes | unplaced | a commit on record is not placed in the chain yet: votes and proposals can wait for it |
//! | yes | follower | a node without a key |
//! | waits | collecting | no floor is known yet |
//! | waits | commit | a commit above `needs` has to be durable here |
//! | waits | lock | the block of a handed lock has to be durable here |
//! | waits | handover-begun | only the start with the same handover file goes on |
//! | waits | check-again | the execution layer has to execute the refused block |
//! | waits | needs-layer | the execution layer's head decides between `ok` and `lost` |
//! | no | retired | a handover file was written from here |
//! | no | halted | |
//! | no | lost, older-record | the start itself would abstain; that of an only validator is refused |
//! | no | no-record | a first start is no restart |
//! | no | floor-unfinished | an earlier start with a floor was cut off before the floor was written |
//! | no | record-damaged | |
//!
//! `signed` is a view that no own signature on record is above: the highest of the
//! record's marks, of every floor, and of what was heard of the key elsewhere. It is
//! `unknown` where the record does not show what the key signed: lost, older,
//! damaged or absent, and while the member has no floor and collects one. It speaks
//! of this directory alone. `floor` is the floor that the start takes, also while
//! the member only waits under it; `given` the highest one ever given or collected here.
//!
//! Of several halts the gravest one is named, in the order above; the notes name
//! all. `none` is said of the disk: a halt whose write failed is in the log alone.

use std::path::Path;

use n42_h2_consensus::committed_head_marker;
use n42_h2_consensus::OwnKeyState;

use crate::handover::holders::{check_unused, Unused};
use crate::handover::{HandoverError, Member};
use crate::member_start::{on_record, MemberStartError};
use crate::persistence::{
    an_earlier_build_refuses, ConsensusStore, FloorStart, HandoverStep, StartPlan, StoreError, VoteFloorRecord, FIRST_COMMIT_FILE,
};
use crate::safety_halt::is_missing;
use crate::start_rules::{decide, depends_on_the_head, ElHead, LogState, StartEvidence};

/// What a plain start would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Restart {
    /// The member signs.
    Yes,
    /// It abstains until something comes.
    Waits,
    /// The start is refused, or needs a person's word first.
    No,
}

/// The halts, the gravest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HaltKind {
    /// The key has signed two blocks of one view.
    DoubleSignature,
    /// The key was heard signing elsewhere again.
    SecondSigner,
    /// Two commits on different chains.
    Fork,
    /// The execution layer refused a committed block.
    Execution,
}

impl HaltKind {
    /// Its word.
    pub const fn word(self) -> &'static str {
        match self {
            Self::DoubleSignature => "double-signature",
            Self::SecondSigner => "second-signer",
            Self::Fork => "fork",
            Self::Execution => "execution",
        }
    }
}

/// How far a handover has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoverSeen {
    /// Nothing of one is here.
    None,
    /// A start has begun to take a file, and the old directory may not name this one.
    Begun,
    /// The old directory names this one.
    Noted,
    /// The member had everything of the file, or a commit above its floor.
    Finished,
    /// A file was written from this directory.
    Retired,
}

impl HandoverSeen {
    const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Begun => "begun",
            Self::Noted => "noted",
            Self::Finished => "finished",
            Self::Retired => "retired",
        }
    }
}

/// What was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// The chain's id.
    pub chain: u64,
    /// The first 8 hex digits of the member's public key, `None` for a follower.
    pub key: Option<String>,
    /// What a plain start would do.
    pub restart: Restart,
    /// Why.
    pub reason: &'static str,
    /// No own signature on record is above this view. `None`: not known.
    pub signed: Option<u64>,
    /// The floor that the start goes by, 0 for none.
    pub floor: u64,
    /// The highest floor ever given or collected here.
    pub given: u64,
    /// The view that a commit has to be above, 0 for none.
    pub needs: u64,
    /// The gravest halt.
    pub halt: Option<HaltKind>,
    /// The handover.
    pub handover: HandoverSeen,
    /// What else a person has to know.
    pub notes: Vec<String>,
}

impl Look {
    /// The four lines.
    pub fn lines(&self) -> [String; 4] {
        let restart = match self.restart {
            Restart::Yes => "yes",
            Restart::Waits => "waits",
            Restart::No => "no",
        };
        [
            format!("look=1 client=rs chain={} key={}", self.chain, self.key.as_deref().unwrap_or("none")),
            format!("restart={restart} reason={}", self.reason),
            format!(
                "signed={} floor={} given={} needs={}",
                self.signed.map_or_else(|| "unknown".to_owned(), |view| view.to_string()),
                self.floor,
                self.given,
                self.needs
            ),
            format!("halt={} handover={}", self.halt.map_or("none", HaltKind::word), self.handover.word()),
        ]
    }

    /// 0 where a plain start may be made, 1 where not.
    pub const fn exit_code(&self) -> u8 {
        match self.restart {
            Restart::Yes | Restart::Waits => 0,
            Restart::No => 1,
        }
    }
}

/// Why nothing can be said: exit code 2, and nothing on stdout.
#[derive(Debug, thiserror::Error)]
pub enum LookError {
    /// A member runs on the directory, or another process has it.
    #[error("RUNNING: {0}")]
    Running(String),
    /// Something could not be read.
    #[error("NOT READ: {0}")]
    NotRead(String),
}

fn not_read(err: impl std::fmt::Display) -> LookError {
    LookError::NotRead(err.to_string())
}

/// Looks at the consensus directory `dir` of `member`, or of a node without a key
/// (`follower`; of `member` only the chain counts then). The directory is held
/// meanwhile as a member holds it, by the locks that are there: no file is made.
pub fn look(dir: &Path, member: &Member, follower: bool) -> Result<Look, LookError> {
    let dir = &std::fs::canonicalize(dir).map_err(|err| not_read(format!("{}: {err}", dir.display())))?;
    // Also a version that does not take the locks.
    let Unused { not_inspected, .. } = check_unused(dir, None).map_err(|err| match err {
        HandoverError::InUse { dir, holders } => LookError::Running(format!("{} is in use: {holders}", dir.display())),
        err => not_read(err),
    })?;
    let store = ConsensusStore::existing(dir).map_err(|err| match err {
        StoreError::InUse { .. } => LookError::Running(err.to_string()),
        err => not_read(err),
    })?;
    let mut seen = look_in(store, member, follower)?;
    if not_inspected > 0 {
        seen.notes.push(format!("{not_inspected} processes of other users could not be looked into; none names the directory in its arguments"));
    }
    Ok(seen)
}

/// Whether `err` says that a file could not be read, and not what is in it.
fn is_unread(err: &StoreError) -> bool {
    match err {
        // A file that was read and is no such file gives an error of this kind; the
        // system's own errors have others.
        StoreError::Io { source, .. } => !matches!(source.kind(), std::io::ErrorKind::Other | std::io::ErrorKind::InvalidData),
        StoreError::HaltNotRead { .. } | StoreError::InUse { .. } => true,
        _ => false,
    }
}

type Verdict = (Restart, &'static str);

fn damaged(err: &dyn std::fmt::Display, notes: &mut Vec<String>) -> Verdict {
    notes.push(format!("the start refuses: {err}"));
    (Restart::No, "record-damaged")
}

/// The halts in a directory.
#[derive(Default)]
struct Halts {
    kinds: Vec<HaltKind>,
    /// One of them ends by a person's word alone, or never.
    word_needed: bool,
    /// The execution layer has to be asked for the block.
    check_again: bool,
}

impl Halts {
    fn read(store: &ConsensusStore, member: &Member, evidence: Option<&StartEvidence>, notes: &mut Vec<String>) -> Result<Self, LookError> {
        let dir = store.dir();
        let mut halts = Self::default();
        let safety = crate::safety_halt::evidence_path(dir);
        if let Some((path, error)) = crate::safety_halt::not_read(&safety) {
            return Err(not_read(format!("whether the member is halted: {}: {error}", path.display())));
        }
        let own_key = match evidence {
            Some(evidence) => evidence.own_key_halt().map(|halt| halt.state),
            None => store.own_key_halt_state(),
        };
        if let Some(state) = own_key {
            let kind = if state == OwnKeyState::DoubleSigned { HaltKind::DoubleSignature } else { HaltKind::SecondSigner };
            halts.word(kind);
        }
        if crate::safety_halt::stands(&safety) {
            halts.word(HaltKind::Fork);
        }
        if crate::execution_halt::stands(dir) {
            let named = member.holder().map_err(not_read).map(|holder| crate::execution_halt::refused(dir, &holder))?;
            match named {
                _ if crate::execution_halt::halt_file_stands(dir) => halts.word(HaltKind::Execution),
                Ok(refused) => halts.again(refused.block, refused.number, notes),
                // The start halts again by such a record.
                Err(why) => {
                    halts.word(HaltKind::Execution);
                    notes.push(format!("the record of the refused block cannot be used: {why}"));
                }
            }
        }
        match crate::handover::halt::standing(dir) {
            Ok(None) => {}
            Ok(Some(halt)) => halts.again(halt.block, Some(halt.height), notes),
            Err(why) => {
                halts.word(HaltKind::Execution);
                notes.push(format!("the halt that came with the handover file cannot be read and stands: {why}"));
            }
        }
        halts.kinds.sort_unstable();
        halts.kinds.dedup();
        Ok(halts)
    }

    fn word(&mut self, kind: HaltKind) {
        self.kinds.push(kind);
        self.word_needed = true;
    }

    fn again(&mut self, block: alloy_primitives::B256, height: Option<u64>, notes: &mut Vec<String>) {
        self.kinds.push(HaltKind::Execution);
        self.check_again = true;
        let height = height.map_or_else(|| "unknown".to_owned(), |height| height.to_string());
        notes.push(format!("nothing is signed until this execution layer has executed block {block} at height {height} itself"));
    }
}

/// What the start does about the floor once no halt stands. A halted start leaves
/// messages of the own key aside, which hold it back later.
fn floor_start(plan: &StartPlan, profile1: bool) -> FloorStart {
    decide(&plan.evidence, None, ElHead::GENESIS, profile1).unwrap_or(plan.floor)
}

/// The verdict by the record alone.
fn by_the_record(evidence: &StartEvidence, start: FloorStart, held: bool, profile1: bool) -> Verdict {
    match start {
        FloorStart::AbstainAfterLoss(_) if evidence.stale.is_some() && !evidence.record.is_loss() => (Restart::No, "older-record"),
        FloorStart::AbstainAfterLoss(_) => (Restart::No, "lost"),
        FloorStart::Abstain if evidence.record == VoteFloorRecord::Absent && evidence.log != LogState::Records => (Restart::No, "no-record"),
        _ if depends_on_the_head(evidence, profile1) => (Restart::Waits, "needs-layer"),
        _ if held => (Restart::Waits, "handover-begun"),
        FloorStart::Abstain => (Restart::Waits, "collecting"),
        FloorStart::AbstainUnder(_) => (Restart::Waits, "commit"),
        FloorStart::AbstainForLock(_) => (Restart::Waits, "lock"),
        FloorStart::None | FloorStart::Floor(_) => (Restart::Yes, "ok"),
    }
}

/// [`look`] in a directory that `store` holds.
fn look_in(store: ConsensusStore, member: &Member, follower: bool) -> Result<Look, LookError> {
    let store = if follower { store } else { store.for_member(member.store_member().map_err(not_read)?) };
    let dir = store.dir();
    let mut notes = Vec::new();
    let retired = match store.check_not_handed_over() {
        Ok(()) => false,
        Err(StoreError::HandedOver { .. }) => true,
        Err(err) => return Err(not_read(err)),
    };

    // The record, by the start's own decision.
    let mark = match store.handover_mark() {
        Err(err) if is_unread(&err) => return Err(not_read(err)),
        read => read,
    };
    let held = matches!(&mark, Ok(Some(mark)) if mark.step == HandoverStep::Begun);
    let profile1 = member.profile1 && !follower;
    let (plan, mut verdict) = match store.plain_plan(None, ElHead::GENESIS) {
        Ok(plan) => {
            let verdict = by_the_record(&plan.evidence, floor_start(&plan, profile1), held, profile1);
            (Some(plan), verdict)
        }
        Err(err) if is_unread(&err) => return Err(not_read(err)),
        Err(err @ StoreError::VoteFloorRequestRefused { .. }) => {
            notes.push(format!("the start refuses: {err}"));
            (None, (Restart::No, "floor-unfinished"))
        }
        // Nothing is damaged: nobody else can make the commit it would wait for.
        Err(err @ StoreError::OnlyValidator { .. }) => {
            notes.push(format!("the start refuses: {err}"));
            let lost = store.start_evidence().is_ok_and(|evidence| {
                matches!(crate::start_rules::decide(&evidence, None, ElHead::GENESIS, profile1), Ok(FloorStart::AbstainAfterLoss(_)))
            });
            (None, (Restart::No, if lost { "lost" } else { "no-record" }))
        }
        Err(err) => (None, damaged(&err, &mut notes)),
    };
    let evidence = match &plan {
        Some(plan) => Some(plan.evidence.clone()),
        None => store.start_evidence().ok(),
    };
    let start = plan.as_ref().map(|plan| floor_start(plan, profile1));
    // A halted start does not ask for it.
    if plan.as_ref().is_some_and(StartPlan::is_halted)
        && verdict.0 != Restart::No
        && let Err(err) = store.check_vote_floor_request(None)
    {
        notes.push(format!("the start refuses: {err}"));
        verdict = (Restart::No, "floor-unfinished");
    }
    if let Err(err) = &mark {
        verdict = damaged(err, &mut notes);
    }
    // An observer's start, too, ends here.
    let mut record_refused = None;
    match on_record(&store, &member.validators, member.signing) {
        Ok(_) => {}
        Err(MemberStartError::Store(err)) if is_unread(&err) => return Err(not_read(err)),
        Err(err) => {
            verdict = damaged(&err, &mut notes);
            record_refused = Some(verdict);
        }
    }
    let whole = !matches!(verdict.1, "record-damaged" | "lost" | "older-record" | "no-record" | "needs-layer")
        && start.is_some_and(|start| start != FloorStart::Abstain);

    // What the numbers say.
    let marked = mark.as_ref().ok().and_then(Option::as_ref).map_or(0, |mark| mark.floor);
    let held_floor = evidence.as_ref().and_then(|evidence| evidence.floor).unwrap_or(0).max(marked);
    let request = store.vote_floor_request().ok().flatten().unwrap_or(0);
    let known = store.views_that_can_be_read();
    let signed = evidence.as_ref().filter(|_| whole).map(|evidence| {
        let heard = [&evidence.own_key, &evidence.own_halt].into_iter().flatten().map(|record| record.view).max().unwrap_or(0);
        evidence.signed.max(heard).max(held_floor).max(request)
    });
    if signed.is_none() {
        notes.push(match known.iter().max_by_key(|(_, view)| *view) {
            Some((what, view)) => format!("signed: at least view {view} has to be reckoned with ({what}); the key may have signed in later ones"),
            None => "signed: no file here names a view, which does not say that the key never signed".to_owned(),
        });
    }
    let (floor, needs) = match start {
        Some(FloorStart::Floor(floor) | FloorStart::AbstainForLock(floor)) => (floor, 0),
        Some(FloorStart::AbstainUnder(floor)) => (floor, floor),
        Some(FloorStart::None | FloorStart::Abstain | FloorStart::AbstainAfterLoss(_)) | None => (0, 0),
    };
    if verdict.0 == Restart::No && matches!(verdict.1, "lost" | "older-record" | "no-record") && plan.is_some() {
        notes.push("a start without a floor would not be refused: it would abstain, and sign nothing until it has a floor, from its operator or with --consensus.floor-from-reports from the others, and a commit above it is durable here".to_owned());
    }
    if let Some(why) = evidence.as_ref().and_then(|evidence| evidence.stale.as_ref()) {
        notes.push(format!("the vote log is older than the files beside it: {why}"));
    }
    if let Some(what) = evidence.as_ref().and_then(|evidence| evidence.unreadable.as_ref()) {
        notes.push(format!("the views in {what} cannot be read"));
    }

    let halts = Halts::read(&store, member, evidence.as_ref(), &mut notes)?;
    if !halts.kinds.is_empty() {
        let words: Vec<&str> = halts.kinds.iter().map(|kind| kind.word()).collect();
        notes.push(format!("halted: {}", words.join(", ")));
    }
    if follower {
        // It signs nothing: neither a halt nor a lost record keeps it back.
        verdict = match (record_refused, store.observer_start()) {
            (Some(refused), _) => refused,
            (None, Ok(_) | Err(StoreError::HandedOver { .. })) => (Restart::Yes, "follower"),
            (None, Err(err)) => damaged(&err, &mut notes),
        };
    } else {
        if halts.word_needed {
            verdict = (Restart::No, "halted");
        } else if halts.check_again && verdict.0 != Restart::No {
            verdict = (Restart::Waits, "check-again");
        }
        if verdict == (Restart::Yes, "ok") && has_an_unplaced_commit(&store, member) {
            verdict = (Restart::Yes, "unplaced");
        }
    }
    if retired {
        verdict = (Restart::No, "retired");
        notes.push("a handover file was written from this directory: it is never started again".to_owned());
    }
    if !an_earlier_build_refuses(dir) {
        notes.push("by its vote-floor file the version before this one would still start here".to_owned());
    }
    let handover = match &mark {
        _ if retired => HandoverSeen::Retired,
        Ok(Some(mark)) => match mark.step {
            HandoverStep::Begun => HandoverSeen::Begun,
            HandoverStep::Noted => HandoverSeen::Noted,
            _ => HandoverSeen::Finished,
        },
        Ok(None) | Err(_) => HandoverSeen::None,
    };
    let key = if follower {
        None
    } else {
        Some(alloy_primitives::hex::encode(&member.public_key().map_err(not_read)?.to_bytes()[..4]))
    };
    Ok(Look {
        chain: member.identity.chain_id,
        key,
        restart: verdict.0,
        reason: verdict.1,
        signed,
        floor,
        given: held_floor.max(request),
        needs,
        halt: halts.kinds.first().copied(),
        handover,
        notes,
    })
}

/// Whether a commit on record has no place in the chain yet: one that is still
/// compared with a lock, or one in the checkpoint above the committed-head marker.
fn has_an_unplaced_commit(store: &ConsensusStore, member: &Member) -> bool {
    if !is_missing(&store.dir().join(FIRST_COMMIT_FILE)) {
        return true;
    }
    let Ok((_, Some(checkpoint))) = store.raw_records() else { return false };
    let placed = match committed_head_marker::read(&committed_head_marker::marker_path(store.dir())) {
        Ok(Some(marker)) => match crate::handover::format::decode_qc(&marker.qc, member.validators.len()) {
            Ok(qc) => qc.view,
            Err(_) => return false,
        },
        Ok(None) | Err(_) => return false,
    };
    checkpoint.last_committed_qc.view > placed
}

#[cfg(test)]
#[path = "look_tests.rs"]
mod tests;
