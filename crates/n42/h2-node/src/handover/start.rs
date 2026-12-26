// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start of a member in a new directory with the handover file of its old
//! one (`--consensus.handover` beside `--consensus.vote-floor`).
//!
//! [`ConsensusStore::check_handover_start`] refuses with nothing written. Then,
//! each step synced before the next:
//!
//! 0. `handover-halt.json`, where the member that gave the file has halted on a
//!    committed block ([`super::halt`]): no abstention ends before it is over;
//! 1. `handover-start.bin`: the SHA-256 of the file, a token drawn for this
//!    directory, the floor of the command and the highest view that the file
//!    names, which stays there for good: no vote and no proposal of this key is
//!    from between the two; "begun". Then the floor, as a
//!    given one: the member abstains under it
//!    ([`ConsensusStore::begin_start`] writes 1 to 3);
//! 2. `handover-used` in the SEALED directory, with file and token. From here on
//!    the file is for this directory alone: a directory without that token, also
//!    one made anew at the same path, does not take it. So the sealed directory
//!    has to be there and writable;
//! 3. `handover-start.bin` again: "noted";
//! 4. the file's blocks, under [`HANDED_DIR`], apart from the block journal: the
//!    member has not checked them ([`store_blocks`]); the lock, and that it is
//!    there (`ConsensusEngine::take_handed_lock`);
//! 5. when the block of the lock in force is durable with every ancestor, or a
//!    commit above the floor is: `handover-start.bin` says "finished", and by
//!    which of the two;
//! 6. the floor as one in force, which ends the abstention
//!    (`ConsensusEngine::settle_collected_floor`).
//!
//! The file goes only into a new, empty directory, or the unused output of a
//! bundle import, or on where the start with it was cut off. Between 1 and 3
//! nothing ends the abstention: only the start with the same file goes on. After
//! 3 a stop leaves a member that abstains under a given floor, and goes on so
//! without the file as well; the start with the file and the same or a higher
//! floor can be made again. From 5 on neither the note nor the sealed directory
//! is needed for it.
//!
//! Where a message of the member's key was heard before 5, that start goes on
//! with a floor above its view and above everything else the directory names.
//! The floor goes to the disk first. The lock is taken, and ends nothing: the
//! key has signed since, so a commit above the new floor has to come. What was
//! heard stays on record, with its count.
//! The file itself is never put into the directory.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use alloy_primitives::{Bytes, B256};
use n42_h2_consensus::{HandedRange, OwnKeyState};
use n42_h2_primitives::consensus::{QcDomain, QuorumCertificate};

use super::halt::TakenHalt;
use super::verify::check_body;
use super::seal::{read_used, Used};
use super::verify::Commit;
use super::{io, second_look, Domain, Handover, HandoverError, Member, Verified};
use crate::persistence::{ConsensusStore, FloorStart, HandoverMark, HandoverStep, HandoverUse, StartPlan, VoteFloorRecord};
use crate::start_rules::{by_the_record, decide, least_accepted, ElHead, LogState, StartEvidence};

/// Where the blocks of a handover file are kept in the new directory.
pub const HANDED_DIR: &str = "handover-blocks";

/// The file's highest known commit in [`HANDED_DIR`], `null` where it names none.
const COMMIT_FILE: &str = "commit.json";

/// The highest commit that the handover file named.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum HandedCommit {
    /// It named none.
    #[default]
    None,
    /// This one.
    Known(Box<Commit>),
    /// What was kept of it cannot be read: nothing says that there was none.
    Unreadable,
}

/// A checked handover start.
#[derive(Debug)]
pub struct HandoverStart {
    /// What [`ConsensusStore::begin_start`] writes first.
    pub plan: StartPlan,
    /// The lock to take: the file's, or the certificate given in its place.
    pub lock: QuorumCertificate,
    /// Its domain.
    pub domain: QcDomain,
    /// The file's claims.
    pub verified: Verified,
}

/// What a start with `--consensus.handover` is.
#[derive(Debug)]
pub enum HandoverStartPlan {
    /// The start of a new directory, or one more of a member that still waits
    /// for the handed lock's block.
    Counts(Box<(Handover, HandoverStart)>),
    /// The file and the floor are left out: the member's own record covers both,
    /// or its key was heard signing above them.
    LeftOut {
        /// The start by the record alone.
        plan: Box<StartPlan>,
        /// What to tell the operator.
        warning: String,
    },
}

impl HandoverStartPlan {
    /// What [`ConsensusStore::begin_start`] writes.
    pub fn plan(&self) -> &StartPlan {
        match self {
            Self::Counts(taken) => &taken.1.plan,
            Self::LeftOut { plan, .. } => plan,
        }
    }
}

impl ConsensusStore {
    /// Checks a start with the handover file at `path`, which the directory
    /// `sealed` gave, and the operator's `floor`, and with `replacement` (a
    /// certificate in H2 SSZ form) in place of the file's lock if there is one.
    /// Reads only.
    ///
    /// A member's own record in the directory covers the file when it has passed
    /// `floor` and holds a lock that is not below the one to take: then the
    /// command is an old one, and the file is left out. Any other record of its
    /// own refuses the start. The file may be all that shows how far the key has
    /// signed since.
    pub fn check_handover_start(
        &self,
        member: &Member,
        path: &Path,
        sealed: &Path,
        floor: u64,
        replacement: Option<&[u8]>,
        el: ElHead,
    ) -> Result<HandoverStartPlan, HandoverError> {
        let refuse = |reason: &str| Err(HandoverError::Start(reason.to_owned()));
        if !member.profile1 {
            return refuse("it is for a validator of a profile 1 chain");
        }
        self.check_not_handed_over()?;
        let unreadable = |err: HandoverError| HandoverError::Unreadable { path: path.to_owned(), source: Box::new(err) };
        let real = |path: &Path| path.canonicalize().map_err(io(path));
        if real(path).map_err(unreadable)?.starts_with(real(self.dir())?) {
            return refuse("the handover file lies in the consensus directory. It is no part of it: keep it outside");
        }
        let handover = Handover::read(path).map_err(unreadable)?;
        let verified = handover.verify(member)?;
        verified.check_floor(member, floor)?;
        let (lock, domain) = match replacement {
            Some(qc) => verified.check_replacement(member, qc)?,
            None => (verified.lock.clone(), verified.domain),
        };
        self.check_no_halt()?;
        let evidence = self.start_evidence()?;
        let heard = evidence.own_key.as_ref().filter(|heard| evidence.own_halt.is_some() || heard.state != OwnKeyState::CameBack);
        let above = match heard {
            Some(heard) if heard.state == OwnKeyState::Waits && evidence.own_halt.is_none() => {
                self.goes_on_above(heard.view, &handover, floor, &evidence, el)?
            }
            _ => false,
        };
        if let Some(heard) = heard.filter(|_| !above) {
            // Neither the file's floor nor its lock covers what the key signed.
            // The other way round the view waited for has to cover the file,
            // where this directory has not taken the file itself.
            let covers = evidence.heard_up_to(evidence.floor.unwrap_or(0));
            if floor > covers && !self.handover_mark()?.is_some_and(|mark| mark.file == handover.sha256) {
                return refuse(&format!(
                    "the directory holds a vote record of its own, which waits for a commit above view {covers}, below the vote floor \
                     {floor} of the file: this member's key has signed elsewhere since that record, which counts as LOST. Keep the \
                     directory as it is and report it (docs/OPERATOR_FAULTS.md, section 10)"
                ));
            }
            let warning = format!(
                "--consensus.handover is ignored: a message of this member's key in view {} was heard here, which the file does not \
                 name. Remove the flag",
                heard.view
            );
            return Ok(HandoverStartPlan::LeftOut { plan: Box::new(self.check_start_rules(Some(floor), el)?), warning });
        }
        if matches!(decide(&evidence, None, el, true), Ok(FloorStart::Floor(_) | FloorStart::None)) {
            let passed = evidence.passed;
            if floor > passed {
                return refuse(&format!(
                    "the directory holds a vote record of its own that has passed view {passed}, not the vote floor {floor}. The file \
                     is for a new directory: this member's key may have signed elsewhere since that record"
                ));
            }
            if !evidence.lock.is_some_and(|(view, block)| view > lock.view || (view, block) == (lock.view, lock.block_hash)) {
                let held = evidence.lock.map_or_else(|| "none".to_owned(), |(view, block)| format!("of view {view}, block {block}"));
                return refuse(&format!(
                    "the directory holds a vote record of its own that has passed the vote floor {floor}, and its lock ({held}) does \
                     not cover the handed one of view {}, block {}. This member may have signed above the floor under a stale lock: \
                     its record counts as LOST. Do not start this directory again, with these flags, others or none; a start without the \
                     handover file is not refused here. Keep it as it is and report it (docs/OPERATOR_FAULTS.md, section 10)",
                    lock.view, lock.block_hash
                ));
            }
            // The record says all that is needed, whichever file it began with.
            let begun = match self.handover_mark() {
                Ok(Some(mark)) => mark.file.to_string(),
                Ok(None) => "none".to_owned(),
                Err(_) => "not readable".to_owned(),
            };
            let warning = format!(
                "--consensus.handover is ignored: this member's own record has passed view {passed} and covers the file. SHA-256 of the \
                 file given: {}; of the one this directory was started with: {begun}. Remove the flag",
                handover.sha256
            );
            return Ok(HandoverStartPlan::LeftOut { plan: Box::new(self.check_start_rules(Some(floor), el)?), warning });
        }
        // What an earlier start here took. The mark is written on a directory
        // that this very check has let through, before anything else.
        let mark = self.handover_mark()?;
        match mark {
            Some(mark) if mark.file != handover.sha256 => {
                return refuse(&format!("this directory was started with another handover file, of SHA-256 {}", mark.file))
            }
            Some(mark) if mark.step.is_finished() && !matches!(evidence.record, VoteFloorRecord::Given { .. } | VoteFloorRecord::Handed(_)) => {
                return refuse("the start with this file was finished here, and the vote record of the member since then is not there")
            }
            _ => {}
        }
        let finished = mark.is_some_and(|mark| mark.step.is_finished());
        let sealed = if finished { None } else { Some(self.not_taken_elsewhere(&handover, sealed, mark, &evidence)?) };
        match mark {
            Some(mark) if floor < mark.floor => {
                return refuse(&format!(
                    "the vote floor {floor} is below {}, with which this directory was started with the same file. Give that one or a higher one",
                    mark.floor
                ))
            }
            None => {
                if let Some(what) = not_new(&evidence, self.vote_floor_request()?) {
                    return refuse(&format!(
                        "the file is for a new, empty directory, or for the unused output of a bundle import, and this one holds {what}. \
                         Prepare a new directory and give it the same file"
                    ));
                }
            }
            Some(_) => {}
        }
        let mut plan = self.check_start_rules(Some(floor), el)?;
        if above {
            // Beside such a message a floor alone does nothing. With the file it
            // is taken as any given one is raised.
            plan.floor = by_the_record(&plan.evidence, Some(floor), el, true)?;
        }
        plan.evidence.handed = plan.evidence.handed.or(Some(HandedRange { signed_up_to: verified.signed_up_to, up_to: None }));
        plan.handover = Some(HandoverUse {
            sealed,
            file: handover.sha256,
            token: mark.map_or_else(|| B256::from(rand::random::<[u8; 32]>()), |mark| mark.token),
            floor,
            signed_up_to: verified.signed_up_to,
            halt: verified.halted_execution.as_ref().map(|halted| TakenHalt::of(handover.sha256, halted)),
        });
        plan.floor = match plan.floor {
            // Given anew: a stop from here on leaves the floor without the lock,
            // which waits for more, never for less.
            FloorStart::AbstainUnder(floor) | FloorStart::AbstainForLock(floor) => FloorStart::AbstainUnder(floor),
            _ => return refuse("the file is for a new directory, or one that abstains"),
        };
        let domain = match domain {
            Domain::Prepare => QcDomain::Vote,
            Domain::Commit => QcDomain::Commit(B256::ZERO),
        };
        Ok(HandoverStartPlan::Counts(Box::new((handover, HandoverStart { plan, lock, domain, verified }))))
    }

    /// Whether the start that this directory began with `handover` goes on with
    /// `floor` although a message of the member's key in `view` was heard here.
    /// Only that start ends the wait of a directory that has only begun, so
    /// there anything else is refused. From the note on a commit above `view`
    /// ends it as well, and a floor that is not above it is left out.
    fn goes_on_above(
        &self,
        view: u64,
        handover: &Handover,
        floor: u64,
        evidence: &StartEvidence,
        el: ElHead,
    ) -> Result<bool, HandoverError> {
        let refuse = |reason: String| Err(HandoverError::Start(reason));
        let Some(mark) = self.handover_mark()?.filter(|mark| !mark.step.is_finished()) else { return Ok(false) };
        let begun = mark.step == HandoverStep::Begun;
        if mark.file != handover.sha256 {
            if begun {
                return refuse(format!("this directory was started with another handover file, of SHA-256 {}", mark.file));
            }
            return Ok(false);
        }
        if floor <= view {
            if begun {
                let least = least_accepted(evidence, floor, el)?.max(mark.floor);
                return refuse(format!(
                    "a message of this member's key in view {view} was heard here since the start with this file began, and the vote floor \
                     {floor} is not above it. Give the same file with a floor of {least} or higher"
                ));
            }
            return Ok(false);
        }
        if matches!(evidence.record, VoteFloorRecord::Given { barred: true, .. }) {
            return refuse(format!(
                "this member waits for a commit above view {view}, in which its key was heard, and a message was lost unchecked since: no \
                 floor of the operator lifts that. Keep the directory as it is and report it (docs/OPERATOR_FAULTS.md, section 10)"
            ));
        }
        Ok(true)
    }

    /// Checks that `sealed` gave the file, is as it left it, and names no other
    /// directory than this one, whose own mark is `mark`. Returns its full path.
    fn not_taken_elsewhere(
        &self,
        handover: &Handover,
        sealed: &Path,
        mark: Option<HandoverMark>,
        evidence: &StartEvidence,
    ) -> Result<PathBuf, HandoverError> {
        let refuse = |reason: &str| Err(HandoverError::Start(reason.to_owned()));
        let looked = second_look(handover, sealed)?;
        if !looked.nodes.is_empty() {
            let nodes = looked.nodes.join(", ");
            tracing::warn!(target: "n42.h2.node", %nodes, sealed = %sealed.display(), "NODES OF ANOTHER USER could not be looked into: make sure that none of them uses the old directory");
            eprintln!("WARN nodes of another user could not be looked into: {nodes}. Make sure that none of them uses {}", sealed.display());
        }
        let used = read_used(sealed)?;
        let taken = mark.map(|mark| Used { file: mark.file, token: mark.token });
        match used {
            // The note names no directory by its path: one made anew there is
            // another one, and what the first one signed is not in it.
            Some(_) if used != taken => {
                return refuse(
                    "the sealed directory says that a start has taken the file, and this directory is not the one that did, or it was \
                     made anew. The file is dead. What the key signed with it is not here: its record counts as LOST, and the member goes \
                     the way of a lost record (docs/OPERATOR_FAULTS.md, section 10)",
                )
            }
            None if mark.is_some_and(|mark| mark.step != HandoverStep::Begun) || matches!(evidence.record, VoteFloorRecord::Handed(_)) => {
                return refuse("this directory has taken the file, and the sealed one does not say so: it is not the one the file was taken from")
            }
            _ => {}
        }
        sealed.canonicalize().map_err(io(sealed))
    }
}

/// What shows that a directory is neither new and empty nor the unused output of
/// a bundle import, whose own files are no trace. `request` is a vote floor that
/// an earlier start asked for.
fn not_new(evidence: &StartEvidence, request: Option<u64>) -> Option<String> {
    if let Some(trace) = evidence.traces.first() {
        return Some((*trace).to_owned());
    }
    if evidence.record != VoteFloorRecord::Absent || evidence.floor.is_some() {
        return Some("a vote floor or an abstention".to_owned());
    }
    if evidence.log != LogState::Missing {
        return Some("a vote log".to_owned());
    }
    if evidence.own_key.is_some() || evidence.own_halt.is_some() {
        return Some("messages of this member's key".to_owned());
    }
    if let Some(floor) = request {
        return Some(format!("the request for the vote floor {floor} of an earlier start"));
    }
    evidence.taken.map(str::to_owned)
}

/// Copies the commit and the blocks of `handover` into [`HANDED_DIR`] of `dir`, each checked
/// against its hash on the way, and syncs them. Returns how many.
pub fn store_blocks(handover: &Handover, member: &Member, dir: &Path) -> Result<usize, HandoverError> {
    let to = dir.join(HANDED_DIR);
    std::fs::create_dir_all(&to).map_err(io(&to))?;
    let put = |name: &str, raw: &[u8]| {
        let path = to.join(name);
        let temp = path.with_extension("tmp");
        let write = || {
            let mut file = std::fs::File::create(&temp)?;
            file.write_all(raw)?;
            file.sync_all()?;
            std::fs::rename(&temp, &path)
        };
        write().map_err(io(&path))
    };
    let commit = serde_json::to_vec(&handover.file.commit).map_err(|err| HandoverError::Commit(err.to_string()))?;
    put(COMMIT_FILE, &commit)?;
    for entry in &handover.file.blocks {
        let block = handover.block(member, entry)?;
        put(&file_name(&block.hash), &block.body)?;
    }
    for dir in [to.as_path(), dir] {
        std::fs::File::open(dir).and_then(|dir| dir.sync_all()).map_err(io(dir))?;
    }
    Ok(handover.file.blocks.len())
}

/// The headers of the handed blocks in `dir`, as far as they read.
pub(crate) fn handed_headers(dir: &Path) -> Vec<n42_h2_consensus::N42Header> {
    let Ok(files) = std::fs::read_dir(dir.join(HANDED_DIR)) else { return Vec::new() };
    files
        .flatten()
        .filter(|file| file.file_name().to_str().is_some_and(|name| name.ends_with(".block")))
        .filter_map(|file| {
            use alloy_rlp::Decodable as _;
            let raw = std::fs::read(file.path()).ok()?;
            let mut body = raw.as_slice();
            alloy_rlp::Header::decode(&mut body).ok().filter(|head| head.list)?;
            n42_h2_consensus::N42Header::decode(&mut body).ok()
        })
        .collect()
}

fn file_name(hash: &B256) -> String {
    format!("{hash:x}.block")
}

fn read_commit(path: &Path, member: &Member) -> Result<HandedCommit, HandoverError> {
    let raw = super::format::read_regular(path, super::format::MAX_JSON_BYTES)?;
    let entry: Option<super::format::CommitEntry> = serde_json::from_slice(&raw).map_err(|err| HandoverError::Commit(err.to_string()))?;
    let Some(entry) = entry else { return Ok(HandedCommit::None) };
    let qc = super::format::decode_qc(&entry.qc, member.validators.len()).map_err(HandoverError::Commit)?;
    if member.domain_of(&qc)? != Domain::Commit || (qc.block_hash, qc.view) != (entry.hash, entry.view) {
        return Err(HandoverError::Commit("it is not the certificate of the commit it names".to_owned()));
    }
    Ok(HandedCommit::Known(Box::new(Commit { qc, height: entry.height })))
}

/// The handed blocks of a directory. Bodies stay on the disk until they are
/// wanted.
#[derive(Debug, Clone, Default)]
pub struct HandedBlocks {
    dir: PathBuf,
    member: Option<Member>,
    parents: HashMap<B256, B256>,
    commit: HandedCommit,
}

impl HandedBlocks {
    /// Reads the blocks that [`store_blocks`] left in `dir`. One that is damaged
    /// is not used, and the peers are asked for it: it stops no start.
    pub fn load(dir: &Path, member: &Member) -> Self {
        let dir = dir.join(HANDED_DIR);
        let commit = read_commit(&dir.join(COMMIT_FILE), member).unwrap_or_else(|err| {
            tracing::error!(target: "n42.h2.node", dir = %dir.display(), %err,
                "the commit of the handover file cannot be read here: this member goes on abstaining. Start it again with the same file and flags");
            HandedCommit::Unreadable
        });
        let mut held = Self { dir, member: Some(member.clone()), parents: HashMap::new(), commit };
        let files = match std::fs::read_dir(&held.dir) {
            Ok(files) => files,
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(target: "n42.h2.node", dir = %held.dir.display(), %err, "the handed blocks cannot be read; the peers are asked for them");
                }
                return held;
            }
        };
        for file in files.flatten() {
            let name = file.file_name();
            let Some(hash) = name.to_str().and_then(|name| name.strip_suffix(".block")).and_then(|hash| hash.parse::<B256>().ok()) else {
                continue;
            };
            if let Some((parent, _)) = held.read(&hash) {
                held.parents.insert(hash, parent);
            }
        }
        held
    }

    /// The file's highest known commit.
    pub const fn commit(&self) -> &HandedCommit {
        &self.commit
    }

    #[cfg(test)]
    pub(crate) fn with_commit(commit: HandedCommit) -> Self {
        Self { commit, ..Self::default() }
    }

    /// How many blocks there are.
    pub fn len(&self) -> usize {
        self.parents.len()
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.parents.is_empty()
    }

    /// The parent of `hash`, if that block is here.
    pub fn parent(&self, hash: &B256) -> Option<B256> {
        self.parents.get(hash).copied()
    }

    /// The body of `hash`, checked against it again.
    pub fn body(&self, hash: &B256) -> Option<Bytes> {
        self.parents.get(hash)?;
        self.read(hash).map(|(_, body)| body)
    }

    /// `hash` is not used any more.
    pub fn forget(&mut self, hash: &B256) {
        self.parents.remove(hash);
    }

    fn read(&self, hash: &B256) -> Option<(B256, Bytes)> {
        let member = self.member.as_ref()?;
        let path = self.dir.join(file_name(hash));
        let limit = n42_h2_net::max_block_chunk() as u64;
        let read = super::format::read_regular(&path, limit).and_then(|raw| check_body(member, *hash, raw.into()));
        match read {
            Ok(block) => Some((block.parent, block.body)),
            Err(err) => {
                tracing::warn!(target: "n42.h2.node", file = %path.display(), %err, "a handed block is not used; the peers are asked for it");
                None
            }
        }
    }
}
