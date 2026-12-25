// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The first start of members with new directories from one replay output, while
//! fewer than a quorum run: of all members, or of some beside others that go on in
//! their directories and may hold commits above the output's.
//!
//! A floor above 0 from the operator leaves a member of a profile 1 chain
//! abstaining until a commit above it is durable here ([`crate::start_rules`]).
//! Where the members that run are fewer than a quorum, nobody makes that commit.
//! `--consensus.first-start-head <number>:<hash>` says so: the member signs
//! above its floor from this start on. A program sees one directory only. What the
//! other members' directories show, that no quorum forms without every member that
//! goes on, and that the key gets the flag once, in whatever directory, is for the
//! operator to see to (`docs/OPERATOR_FAULTS.md`, section 10). The flag counts when all of
//! these hold
//! ([`ConsensusStore::check_first_start`]):
//!
//! * the consensus directory is the one the bundle's import wrote: no vote log
//!   or an empty one, no floor file, no abstention mark, no floor request, no
//!   checkpoint, no journalled block, no safety halt, and the committed-head
//!   marker is the bundle's;
//! * the bundle's `CommitQC` verifies and names exactly the block after the
//!   execution layer's head P, and that block, H = P + 1, is the one the
//!   operator gives, number and hash;
//! * the body of H is there: it may be that nobody else can serve it;
//! * the floor is given, and not below the view that a timeout of the
//!   `CommitQC`'s view leads to.
//!
//! It counts once. The floor is written as one in force before anything is
//! signed; from then on the directory is a member's like any other. The flag is
//! ignored on the record of such a member, with a warning, so that the same
//! command starts it again after a crash: this start wrote its floor, or the
//! member has ended an abstention, or the record shows a signature of its own.
//! It is also ignored where the record says that the member abstains, which it
//! does not end. The start is then the one without the flag: a floor above the
//! record binds, and above it the member signs under its own lock.
//! In every other case the start is refused with nothing written: the record is
//! empty or lost, or it moved without a signature.
//!
//! The body of H comes with the bundle as [`NEXT_BLOCK_FILE`], which an
//! ordinary join may lack. Where it is there, the block goes into the block
//! journal at the start ([`journal_next_block`]) and is imported from there.

use std::path::Path;

use alloy_primitives::B256;
use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::{committed_head_marker, ValidatorSet};
use n42_h2_net::sync_v11::commit_qc::{check_commit_qc_capped, CommitQcRequest};

use crate::block_journal::BlockJournal;
use crate::cp1_anchor::{check_bundle_shape, read_anchor, MAX_BUNDLE_ANCHOR_HEADERS};
use crate::persistence::{ConsensusStore, FloorStart, StartPlan, StoreError, VoteFloorRecord};
use crate::start_rules::{decide, ElHead, LogState};

/// The bundle's `next-block.rlp` in the consensus datadir, byte for byte.
pub const NEXT_BLOCK_FILE: &str = "cp1-next-block.rlp";

/// The block after the bundle's pivot, as the operator gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstStartHead {
    /// Its number.
    pub number: u64,
    /// Its hash.
    pub hash: B256,
}

impl std::str::FromStr for FirstStartHead {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (number, hash) = text.split_once(':').ok_or("not <number>:<hash>")?;
        Ok(Self {
            number: number.parse().map_err(|err| format!("the number: {err}"))?,
            hash: hash.parse().map_err(|err| format!("the hash: {err}"))?,
        })
    }
}

impl std::fmt::Display for FirstStartHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.number, self.hash)
    }
}

/// What a start with `--consensus.first-start-head` is.
#[derive(Debug, Clone)]
pub enum FirstStartPlan {
    /// The first one of a member, from the bundle's block.
    Counts(StartPlan),
    /// The flag is ignored: the record is an ordinary member's, or it says that
    /// the member abstains.
    Ignored(StartPlan),
}

impl FirstStartPlan {
    /// What the start writes.
    pub const fn plan(&self) -> &StartPlan {
        match self {
            Self::Counts(plan) | Self::Ignored(plan) => plan,
        }
    }

    /// Whether the member has not left its first start behind: its vote log
    /// names no view yet. It does not run without the bundle's anchor then.
    pub fn needs_the_bundle(&self) -> bool {
        self.plan().evidence.log != LogState::Records && !self.plan().floor.abstains()
    }

    /// What to tell the operator, who gave `floor`, where the flag is ignored.
    pub fn warning(&self, floor: Option<u64>) -> Option<String> {
        let Self::Ignored(plan) = self else { return None };
        let why = if plan.floor.abstains() {
            "this member abstains, and the flag does not end that"
        } else {
            "this directory is a member's that has started before"
        };
        let floor = floor.map_or_else(|| "none".to_owned(), |floor| floor.to_string());
        Some(format!(
            "--consensus.first-start-head is ignored: {why}. Highest view signed on this record: {}; vote floor given: \
             {floor}. If this directory is an older copy, or the key has signed elsewhere since, stop this member: its \
             record counts as LOST. Otherwise remove the flag. A key gets it once: a further new directory of this key starts with \
             --consensus.vote-floor alone",
            plan.evidence.signed
        ))
    }
}

/// Why a start with `--consensus.first-start-head` is refused. Nothing was
/// written.
#[derive(Debug, thiserror::Error)]
pub enum FirstStartError {
    /// A condition does not hold.
    #[error(
        "--consensus.first-start-head refused, nothing was written: {0}. The flag is for a key's first start from a snapshot bundle while \
         fewer than a quorum run, and is given once for each key: a key that has signed since such a start, or one that starts when the running \
         members hold a commit above the floor, starts in a new directory with --consensus.vote-floor alone (docs/OPERATOR_FAULTS.md, section 10)"
    )]
    Refused(String),
    /// The directory could not be read.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What the check needs beside the directory.
#[derive(Debug, Clone, Copy)]
pub struct FirstStart<'a> {
    /// `--consensus.first-start-head`.
    pub head: FirstStartHead,
    /// `--consensus.vote-floor`.
    pub floor: Option<u64>,
    /// The execution layer's head, number and hash.
    pub el_head: (u64, B256),
    /// The same head as the vote floor is checked against.
    pub el: ElHead,
    /// The genesis validator set.
    pub set: &'a ValidatorSet,
    /// What the chain's messages are signed under.
    pub profile: ConsensusSigningProfile,
}

impl ConsensusStore {
    /// The start of a member among members that all start new, or the ordinary
    /// start of one that has begun already or abstains. The plan's floor is one in force
    /// ([`FloorStart::Floor`]) where the flag counts; [`Self::begin_start`]
    /// writes the plan.
    pub fn check_first_start(&self, start: &FirstStart<'_>) -> Result<FirstStartPlan, FirstStartError> {
        let refuse = |reason: String| Err(FirstStartError::Refused(reason));
        let Some(member) = self.member().filter(|member| member.profile1) else {
            return refuse("it is for a validator of a profile 1 chain".to_owned());
        };
        self.check_not_handed_over()?;
        self.check_no_halt()?;
        self.finish_own_key_halt()?;
        let evidence = self.start_evidence()?;
        let abstains = matches!(
            evidence.record,
            VoteFloorRecord::NoFloor | VoteFloorRecord::Collected { lost: false, .. } | VoteFloorRecord::Given { .. } | VoteFloorRecord::Handed(_)
        );
        let plain = decide(&evidence, None, start.el, true);
        if matches!(plain, Ok(FloorStart::Floor(_) | FloorStart::None))
            || evidence.own_key.is_some()
            || evidence.own_halt.is_some()
            || (abstains && !matches!(plain, Ok(FloorStart::AbstainAfterLoss(_))))
        {
            // The floor of the command counts as at any start: it is left out
            // once the member has gone on above it.
            let plan = self.not_a_lost_only_validator(self.check_start_rules(start.floor, start.el));
            return Ok(FirstStartPlan::Ignored(plan?));
        }
        let Some(floor) = start.floor else {
            return refuse("it needs --consensus.vote-floor".to_owned());
        };

        // The directory is the import's own.
        if !matches!(evidence.log, LogState::Missing | LogState::Empty) {
            return refuse(format!("the vote log is {}: it is neither a bundle import's nor a member's that has signed", evidence.log));
        }
        if evidence.record != VoteFloorRecord::Absent || evidence.floor.is_some() {
            return refuse("the directory holds a vote floor or an abstention of a record that is lost".to_owned());
        }
        if self.vote_floor_request()?.is_some() {
            return refuse("an earlier start asked for a vote floor here".to_owned());
        }
        if self.handover_mark()?.is_some() {
            return refuse("the directory was started with a handover file".to_owned());
        }
        if let Some(trace) = evidence.traces.first() {
            return refuse(format!("{trace} shows an earlier life of this directory"));
        }

        // The bundle's block is the operator's, and the one of all that start new.
        let payload = match read_anchor(self.dir()) {
            Ok(Some(payload)) => payload,
            Ok(None) => return refuse("no bundle was imported into this directory: it holds no anchor CommitQC".to_owned()),
            Err(err) => return refuse(format!("the anchor CommitQC cannot be read: {err}")),
        };
        let anchor = match check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS) {
            Ok(anchor) => anchor,
            Err(err) => return refuse(format!("the anchor CommitQC does not decode: {err}")),
        };
        let (pivot, pivot_hash) = start.el_head;
        if let Err(err) = check_bundle_shape(&anchor.headers, pivot) {
            return refuse(format!("the anchor is not the one of the execution layer's head, block {pivot}: {err}"));
        }
        let Some((hash, header)) = anchor.headers.first() else {
            return refuse("the anchor has no headers".to_owned());
        };
        if header.parent_hash != pivot_hash {
            return refuse(format!("the execution layer's head, block {pivot} {pivot_hash}, is not the parent of the anchor's block {hash}"));
        }
        if (start.head.number, start.head.hash) != (header.number, *hash) {
            return refuse(format!("the bundle's head is {}:{hash}, not {}", header.number, start.head));
        }
        let verified = n42_h2_consensus::wire_bridge::qc_to_engine(&anchor.qc, start.set.len() as usize, "anchor CommitQC")
            .map_err(|err| err.to_string())
            .and_then(|qc| {
                n42_h2_consensus::verify_commit_qc_with_profile(&qc, start.set, &B256::ZERO, start.profile)
                    .map_err(|err| err.to_string())
            });
        if let Err(err) = verified {
            return refuse(format!("the anchor CommitQC does not verify: {err}"));
        }
        match committed_head_marker::read(&committed_head_marker::marker_path(self.dir())) {
            Ok(Some(marker)) if (marker.hash, marker.height) == (*hash, Some(header.number)) => {}
            Ok(_) => return refuse("the committed-head marker is not the one the bundle's import writes".to_owned()),
            Err(err) => return refuse(format!("the committed-head marker cannot be read: {err}")),
        }
        match read_next_block(self.dir(), *hash) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return refuse(format!(
                    "the bundle was imported without the body of block {} ({NEXT_BLOCK_FILE}): it may be that nobody else can serve it",
                    header.number
                ))
            }
            Err(err) => return refuse(err),
        }

        // Above every view stored here, and above those a member that had this
        // commit may have signed a Timeout in.
        let least = member.view_after_tc(anchor.qc.view).max(start.el.view.unwrap_or(0).saturating_add(1));
        if floor < least {
            return refuse(format!("the vote floor {floor} is below {least}, which the bundle's CommitQC of view {} leads to", anchor.qc.view));
        }
        Ok(FirstStartPlan::Counts(StartPlan::first_start(FloorStart::Floor(floor), evidence, start.el)))
    }
}

/// The body of the block after the pivot from [`NEXT_BLOCK_FILE`] in `dir`, if
/// there is one: checked against `hash`, the block the anchor names.
fn read_next_block(dir: &Path, hash: B256) -> Result<Option<(n42_h2_consensus::block_body::RawBlockBody, Vec<u8>)>, String> {
    let path = dir.join(NEXT_BLOCK_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    let block = n42_h2_consensus::check_next_block(&bytes, hash, true).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(Some((block, bytes)))
}

/// Puts the bundle's block after the pivot into the block journal, from which
/// the start imports and serves it. `anchor` is the block of the anchor that
/// this start took. Returns its number and hash when the journal holds it now.
///
/// Call it once the view after the anchor is in the vote log: a journalled
/// block of a view the log does not know makes the log an older one. For the
/// same reason a block that this member's own key sealed in a view above
/// `floor` is left to the other members.
pub fn journal_next_block(
    dir: &Path,
    anchor: B256,
    floor: u64,
    key: &n42_h2_primitives::bls::BlsPublicKey,
    journal: &mut BlockJournal,
) -> Result<Option<(u64, B256)>, String> {
    let Some((block, bytes)) = read_next_block(dir, anchor)? else { return Ok(None) };
    let number = block.header.number;
    if journal.contains(&anchor) {
        return Ok(Some((number, anchor)));
    }
    let view = n42_h2_consensus::header_view(&block.header).unwrap_or(u64::MAX);
    if view > floor && n42_h2_consensus::verify_seal(&block.header, key).is_ok() {
        return Ok(None);
    }
    journal.append(number, anchor, block.header.parent_hash, &bytes).map_err(|err| err.to_string())?;
    Ok(Some((number, anchor)))
}

#[cfg(test)]
#[path = "first_start_tests.rs"]
mod tests;
