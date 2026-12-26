// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Writing a handover file from a sealed directory.
//!
//! The export holds the directory's locks from its first read to its end
//! (`n42_h2_consensus::dir_lock`), and so does the second look. The directory is
//! only read, but for two marks, each synced before the next step, once nothing is
//! left that could refuse:
//!
//! 1. the vote-floor file gets a state that no earlier build takes, where it has
//!    none yet: those do not know the second mark. For this build it says what it
//!    said before;
//! 2. `handed-over`: no start takes the directory from then on. It holds the file
//!    itself ([`super::seal`]).
//!
//! Then the file is given out. If one of the two writes fails there is no file.
//! The file names the records as the marks leave them, so the second look finds
//! them so, and the vote log is not touched. An export made again, after a stop between
//! the steps or because the file was lost, gives the same bytes, with the time of
//! the first one; it is refused when they would be others, and once a start has
//! taken the file. Before the first write the caller is told that there is no way
//! back ([`NO_WAY_BACK`]). A refusal writes nothing. No file is opened but the consensus records and the block journal;
//! the network identity and any key file never are.
//!
//! The export refuses a directory that does not show what its key signed: a
//! member that lost its record would otherwise get a clean-looking file with
//! views that are too low. It judges by the start table
//! ([`crate::start_rules`]): what a start without a floor would abstain on, or
//! refuse, is not exported.
//!
//! What it cannot see: a copy of the directory that ran elsewhere, whether the
//! directory is the named member's (nothing in it names one), and whether logs
//! are missing between the first and the last one given.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};

use alloy_primitives::{Bytes, B256};
use n42_h2_consensus::dir_lock::DirLock;
use n42_h2_consensus::{committed_head_marker, verify_seal, OwnKeyState};
use n42_h2_net::BlockChunk;
use n42_h2_primitives::consensus::{EntryCertificate, QuorumCertificate};

use super::format::{
    decode_qc, encode, encode_qc, max_block_file_bytes, BlockEntry, ChainPart, CommitEntry, HaltedOn, LockBlock, LockEntry,
    RecordHash, SignedParts, FILE_NAME, FORMAT, MAX_BLOCKS, MAX_TOTAL_BLOCK_BYTES, VERSION,
};
use super::holders::{check_unused, Unused};
use super::seal::{given_sha256, Given, VOTE_LOG_26};
use super::verify::check_body;
use super::{io, sha256, Domain, Handover, HandoverError, HandoverFile, Member};
use crate::block_journal::{header_views, JournalReader, JOURNAL_DIR};
use crate::persistence::{
    take_as_it_is, ConsensusCheckpoint, ConsensusStore, VoteFloorRecord, VoteRecord, FIRST_COMMIT_FILE, HANDED_OVER_FILE, RECORD_FILES, VOTE_FLOOR_FILE,
};
use crate::start_rules::LogState;

/// The file's name before the directory is marked.
const PART_NAME: &str = "handover.json.part";

/// The client's name in the file.
pub(super) const CLIENT: &str = "n42-rs";

/// What the log of a member says when an abstention was ended by reports
/// (`view_reports.rs`, the pins included).
const ENDED_BY_REPORTS: &[u8] = b"journal missing, vote floor ";
/// What that line goes on with where the reports alone end nothing: the member
/// waits for a commit above the floor, and its lock is above it then.
const WAITS_FOR_A_COMMIT: &[u8] = b"nothing is signed until a commit above it is durable";
/// How a member names its index at each start (`h2_validator`).
const INDEX: &[u8] = b"validator    : index ";
/// What it says at a start without a record, so at the first one
/// (`h2_validator`).
const FIRST_START: (&[u8], &[u8]) = (b"state        : ", b", fresh");

/// What the caller is told directly before the first write into the directory.
pub const NO_WAY_BACK: &str = "from here on there is no way back for this directory: this version never starts it again, and versions before it \
     refuse it. The member goes on only with the handover file, in a new directory";

/// A file that was written.
#[derive(Debug, Clone)]
pub struct Exported {
    /// The JSON.
    pub path: PathBuf,
    /// Its fields.
    pub file: HandoverFile,
    /// What the operator has to know. None of it makes the file wrong.
    pub notes: Vec<String>,
}

/// Writes the handover file of the sealed directory `dir` into the new
/// directory `out`. `logs` are all logs of `dir`, from its first start on.
pub fn export(dir: &Path, out: &Path, member: &Member, logs: &[PathBuf], now: u64) -> Result<Exported, HandoverError> {
    export_halted(dir, out, member, logs, now, None, |_| ())
}

/// [`export`] of a member that has halted on the committed block `halted_on`, which
/// its execution layer refused. The block is given by the operator, from the
/// written word that allows it, and has to be the one on record. The file names it
/// with its height, and the new directory goes on in the halt.
///
/// `say` gets [`NO_WAY_BACK`] when nothing is left that could refuse, before the
/// first write into `dir`; nothing where the directory holds both marks already.
pub fn export_halted(
    dir: &Path,
    out: &Path,
    member: &Member,
    logs: &[PathBuf],
    now: u64,
    halted_on: Option<B256>,
    say: impl FnOnce(&str),
) -> Result<Exported, HandoverError> {
    let dir = &std::fs::canonicalize(dir).map_err(io(dir))?;
    let mut notes = Vec::new();
    // Who uses it, by name, and then that nobody can begin to.
    let Unused { not_inspected } = check_unused(dir, None)?;
    let store = ConsensusStore::existing(dir)?.for_member(member.store_member()?);
    if not_inspected > 0 {
        notes.push(format!(
            "{not_inspected} processes of other users could not be looked into; none names the directory in its arguments"
        ));
    }
    if super::seal::read_used(dir)?.is_some() {
        return Err(HandoverError::Used);
    }
    let given = super::seal::given_file(dir)?;
    let records = record_hashes(dir)?;
    check_logs(logs, member.index)?;
    // A directory that gave its file has it already, or it was changed since.
    let floor_file = if given.is_none() { store.floor_file_for_export()? } else { None };

    let evidence = store.start_evidence()?;
    let not_whole = |reason: String| Err(HandoverError::NotWhole(reason));
    if evidence.log != LogState::Records {
        return not_whole(format!("the vote log is {}", evidence.log));
    }
    match evidence.record {
        VoteFloorRecord::NoFloor => return not_whole("the member abstains, it has no vote floor".to_owned()),
        VoteFloorRecord::Lost(_) => return not_whole("the member abstains, its vote record was lost".to_owned()),
        VoteFloorRecord::Given { floor, .. } => {
            return not_whole(format!("the member abstains under the given vote floor {floor}: no commit above it was durable here"))
        }
        VoteFloorRecord::Handed(floor) => {
            return not_whole(format!("the member abstains under the vote floor {floor}: the block of its handed lock was not durable here"))
        }
        // `vote_floor` gives a collected one as "no floor" or as a loss.
        VoteFloorRecord::Collected { .. } => return not_whole("the member abstains under a collected vote floor".to_owned()),
        VoteFloorRecord::Absent | VoteFloorRecord::Set(_) | VoteFloorRecord::SetAlone(_) => {}
    }
    if let Some(why) = &evidence.stale {
        return not_whole(format!("the vote log is older than the files beside it: {why}"));
    }
    if let Some(what) = &evidence.unreadable {
        return not_whole(format!("the views in {what} cannot be read"));
    }
    if let Some(requested) = store.vote_floor_request()?
        && evidence.floor.is_none_or(|floor| floor < requested)
    {
        return not_whole(format!("a start with vote floor {requested} was cut off before the floor was recorded"));
    }
    let halts = store.standing_halts()?;
    if halts.safety {
        return not_whole("the member halted on a safety violation, and the directory holds its evidence".to_owned());
    }
    if !matches!(super::halt::standing(dir), Ok(None)) {
        return not_whole("the member is halted by the handover file it was started from, and that halt is not over".to_owned());
    }
    let mut halted_execution = match (halts.execution, halted_on) {
        (false, None) => None,
        (false, Some(block)) => {
            return not_whole(format!("block {block} is given as the one the member halted on, and the directory holds no such halt"))
        }
        (true, None) => {
            return not_whole(format!(
                "the member halted on a committed block that its execution layer refused, and the directory holds the record of it ({}, {}). \
                 On the coordinator's written word it may be exported with that block named",
                crate::execution_halt::HALT_FILE,
                crate::execution_halt::RECORD_FILE
            ))
        }
        (true, Some(block)) => Some(refused_block(dir, member, block)?),
    };
    if halts.own_key {
        return not_whole("the member halted on messages of its own key from elsewhere".to_owned());
    }
    match evidence.own_key.as_ref().map(|heard| (heard.state, heard.counted, heard.view)) {
        // Of the life before a loss alone: the floor since covers it.
        Some((OwnKeyState::CameBack, false, _)) | None => {}
        Some((OwnKeyState::CameBack, true, view)) => {
            return not_whole(format!(
                "this key was heard signing elsewhere, in view {view} at least (own-key.json). A new directory would not know of it, and \
                 would count the next message as the first one: the member stays in this directory, and moves to another host only as a \
                 member whose record is lost"
            ))
        }
        Some((_, _, view)) => {
            return not_whole(format!("this key has signed elsewhere, in view {view} at least, and this record does not hold it"))
        }
    }
    if records.iter().any(|record| record.name == FIRST_COMMIT_FILE && record.len.is_some()) {
        return not_whole(format!(
            "the member's first commit is still compared with a lock ({FIRST_COMMIT_FILE}): let it run on until it has removed that file"
        ));
    }
    let (Some(log), checkpoint) = store.raw_records()? else {
        return not_whole("the vote log is missing".to_owned());
    };

    let held = Held::read(member, dir, &log, checkpoint.as_ref())?;
    let (lock, domain) = held.highest()?;
    // By the lock and the commits alone: a certificate that this member entered
    // a view by says nothing about the lock it had.
    if let Some(floor) = evidence.floor {
        let passed = held.stored.iter().map(|(qc, _)| qc).chain(held.commits()).map(|qc| qc.view).max().unwrap_or(0);
        if passed <= floor {
            return Err(HandoverError::FloorNotPassed { floor, lock: passed });
        }
    }

    let journal_dir = dir.join(JOURNAL_DIR);
    let key = member.public_key()?;
    let sealed = header_views(&journal_dir)
        .headers
        .iter()
        .filter(|(_, header)| verify_seal(header, key).is_ok())
        .map(|(view, _)| *view)
        .max();
    let checkpoint_votes = checkpoint.as_ref().map_or((0, 0), |held| (held.last_voted_view, held.last_commit_voted_view));
    let shown = |view: u64| Some(view).filter(|view| *view > 0);
    let signed_parts = SignedParts {
        // A Timeout raises both marks (E7a), so neither view shows by itself
        // that a vote was cast, and the Timeout's is not kept apart.
        vote: shown(log.last_vote_view.max(checkpoint_votes.0)),
        commit_vote: shown(log.last_commit_vote_view.max(checkpoint_votes.1)),
        timeout: None,
        proposal: sealed,
        floor: evidence.floor,
        // Every view that any file here names, the last one entered among them.
        entered: evidence.highest().map(|(_, view)| view).max(held.marker.as_ref().map(|(qc, _)| qc.view)),
    };

    // Without one the record says nothing about the key: it may be a lost one.
    if signed_parts.names_no_signature() {
        return Err(HandoverError::NoSignature);
    }

    let not_read = |err: crate::block_journal::JournalError| HandoverError::NotWhole(err.to_string());
    let journal = JournalReader::open(&journal_dir).map_err(not_read)?;
    let commit = held.known_commit(member, &journal)?;
    // The committed head may be that very block.
    if let (Some(halted), Some((qc, _))) = (&mut halted_execution, &commit)
        && halted.qc.is_none()
        && qc.block_hash == halted.block
    {
        halted.qc = Some(encode_qc(qc).map_err(HandoverError::Commit)?);
    }
    if let Some(HaltedOn { block, qc: None, .. }) = &halted_execution {
        notes.push(format!(
            "no commit certificate of block {block} itself is on record: a new directory from a bundle above it signs nothing until its execution \
             layer has executed that block"
        ));
    }
    let Blocks { entries, files, lock_block, chain } = blocks_to_lock(member, &journal, &commit, lock.block_hash, &mut notes)?;
    let commit = match commit {
        Some((qc, height)) => Some(CommitEntry {
            hash: qc.block_hash,
            height,
            view: qc.view,
            qc: encode_qc(&qc).map_err(HandoverError::Commit)?,
        }),
        None => None,
    };

    let mut file = HandoverFile {
        format: FORMAT.to_owned(),
        version: VERSION,
        chain_id: member.identity.chain_id,
        genesis_hash: member.identity.genesis_hash,
        epoch: member.epoch(lock.view),
        validator_set_hash: member.validator_set_hash(),
        member_index: member.index,
        public_key: Bytes::from(key.to_bytes().to_vec()),
        signed_up_to: signed_parts.highest(),
        signed_parts,
        records: marked(&records, floor_file.as_deref()),
        lock: LockEntry { domain, view: lock.view, qc: encode_qc(&lock).map_err(HandoverError::Lock)? },
        commit,
        lock_block,
        chain,
        blocks: entries,
        halted_execution,
        created_at: now,
        client: CLIENT.to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        checksum: B256::ZERO,
    };
    if let Some(given) = &given {
        // What the first export wrote of itself; all else has to be the same.
        let first = super::format::decode(given)?;
        file.created_at = first.created_at;
        file.client = first.client;
        file.tool_version = first.tool_version;
    }
    let json = encode(&mut file)?;
    if let Some(given) = given.as_ref().filter(|given| **given != json) {
        return Err(HandoverError::OtherFile { given: sha256(given) });
    }

    let made = NewDir::create(out, dir)?;
    for (entry, raw) in file.blocks.iter().zip(&files) {
        made.write(&entry.file_name(), raw)?;
    }
    // Everything was read between two looks that agree.
    unchanged(dir, &records, store.dir_lock())?;
    // Under a name that no start is given, until the directory is marked.
    let part = made.write(PART_NAME, &json)?;
    Handover::read(&part)?.verify(member)?;
    if given.is_none() {
        say(NO_WAY_BACK);
        if let Some(bytes) = &floor_file {
            store.write_floor_file(bytes)?;
        }
        store.mark_handed_over(&json)?;
    }
    // A start that began before the mark was there has left its trace now, also
    // one of a version that does not ask for the locks.
    unchanged(dir, &file.records, store.dir_lock())?;
    let path = made.path.join(FILE_NAME);
    std::fs::rename(&part, &path).map_err(io(&path))?;
    made.keep()?;
    Ok(Exported { path, file, notes })
}

/// The block of the execution halt in `dir`, which is `given` and has a height.
fn refused_block(dir: &Path, member: &Member, given: B256) -> Result<HaltedOn, HandoverError> {
    let not_whole = |reason: String| HandoverError::NotWhole(reason);
    let refused = crate::execution_halt::refused(dir, &member.holder()?)
        .map_err(|why| not_whole(format!("the member halted on a committed block, and the record does not name it: {why}")))?;
    if refused.block != given {
        return Err(not_whole(format!("the member halted on block {}, not on {given}", refused.block)));
    }
    let height = refused.number.ok_or_else(|| not_whole(format!("the member halted on block {given}, whose height is not on record")))?;
    let qc = refused.commit_qc.as_ref().map(encode_qc).transpose().map_err(HandoverError::Commit)?;
    Ok(HaltedOn { block: given, height, qc })
}

/// The second look at the sealed directory `dir`, directly before the new
/// directory's first start: no process uses it, it names this very file as the
/// one it gave, and its records are those the file was made from.
pub fn second_look(handover: &Handover, dir: &Path) -> Result<Unused, HandoverError> {
    let dir = &std::fs::canonicalize(dir).map_err(io(dir))?;
    check_unused(dir, None)?;
    let held = take_as_it_is(dir)?;
    let client = handover.file.client.as_str();
    let given = match given_sha256(dir, client)? {
        Given::File(given) => given,
        Given::NoMark(name) => return Err(HandoverError::Changed(name.to_owned())),
    };
    if given != handover.sha256 {
        return Err(HandoverError::Start(format!(
            "the sealed directory gave the handover file of SHA-256 {given}, not this one of {}",
            handover.sha256
        )));
    }
    let records = &handover.file.records;
    if client == CLIENT {
        return unchanged(dir, records, &held);
    }
    // Another client's directory: its own files, by the names in the file.
    if !records.iter().any(|record| record.name == VOTE_LOG_26 && record.sha256.is_some()) {
        return Err(HandoverError::Start(format!("the handover file does not name the record {VOTE_LOG_26}")));
    }
    unchanged_as_named(dir, records, &held, records.iter().map(|record| record.name.as_str()))
}

/// `held`: the caller's hold on `dir`.
fn unchanged(dir: &Path, records: &[RecordHash], held: &DirLock) -> Result<Unused, HandoverError> {
    unchanged_as_named(dir, records, held, RECORD_FILES)
}

/// `names`: the files to compare with `records`, in its order.
fn unchanged_as_named<'a>(
    dir: &Path,
    records: &[RecordHash],
    held: &DirLock,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<Unused, HandoverError> {
    let unused = check_unused(dir, Some(held))?;
    let now = hashes_of(dir, names)?;
    if now != records {
        let all = now.iter().chain(records).filter(|record| !(now.contains(record) && records.contains(record)));
        let mut names: Vec<&str> = all.map(|record| record.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        return Err(HandoverError::Changed(names.join(", ")));
    }
    Ok(unused)
}

/// Every record of this client in a fixed order, those that are not there too.
fn record_hashes(dir: &Path) -> Result<Vec<RecordHash>, HandoverError> {
    hashes_of(dir, RECORD_FILES)
}

fn hashes_of<'a>(dir: &Path, names: impl IntoIterator<Item = &'a str>) -> Result<Vec<RecordHash>, HandoverError> {
    let mut out = Vec::new();
    for name in names {
        let path = dir.join(name);
        match std::fs::read(&path) {
            Ok(raw) => out.push(RecordHash { name: name.to_owned(), len: Some(raw.len() as u64), sha256: Some(sha256(&raw)) }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                out.push(RecordHash { name: name.to_owned(), len: None, sha256: None });
            }
            Err(err) => return Err(io(&path)(err)),
        }
    }
    Ok(out)
}

/// `records` as they are once the vote-floor file holds `floor_file`.
fn marked(records: &[RecordHash], floor_file: Option<&[u8]>) -> Vec<RecordHash> {
    let mut records = records.to_vec();
    if let Some(bytes) = floor_file
        && let Some(record) = records.iter_mut().find(|record| record.name == VOTE_FLOOR_FILE)
    {
        *record = RecordHash { name: VOTE_FLOOR_FILE.to_owned(), len: Some(bytes.len() as u64), sha256: Some(sha256(bytes)) };
    }
    records
}

/// The condition on the logs: they are the member's of `index`, the first start
/// is in them, no abstention was ended by reports alone, and the member never
/// halted. A pin keeps one and the same floor file for a floor
/// the operator gave and for a collected one, so only the logs tell.
fn check_logs(logs: &[PathBuf], index: u32) -> Result<(), HandoverError> {
    let refuse = |reason: String| Err(HandoverError::Logs(reason));
    if logs.is_empty() {
        return refuse("no logs were given; all logs of the directory from its first start on are needed".to_owned());
    }
    let has = |line: &[u8], text: &[u8]| line.windows(text.len()).any(|part| part == text);
    let (mut first_start, mut indexed) = (false, false);
    for path in logs {
        let mut file = BufReader::new(std::fs::File::open(path).map_err(io(path))?);
        let head = file.fill_buf().map_err(io(path))?;
        if [&b"\x1f\x8b"[..], b"\x28\xb5\x2f\xfd", b"\xfd7zXZ", b"BZh"].iter().any(|magic| head.starts_with(magic)) {
            return refuse(format!("{} is compressed; unpack it first", path.display()));
        }
        let mut line = Vec::new();
        for number in 1u64.. {
            line.clear();
            if file.read_until(b'\n', &mut line).map_err(io(path))? == 0 {
                break;
            }
            if has(&line, ENDED_BY_REPORTS) && !has(&line, WAITS_FOR_A_COMMIT) {
                return refuse(format!(
                    "{} line {number}: an abstention was ended by the reports of other members, which give a floor and not the lock",
                    path.display()
                ));
            }
            if crate::safety_halt::HALT_LINES.iter().any(|text| has(&line, text.as_bytes())) {
                return refuse(format!("{} line {number}: the member halted on a safety violation", path.display()));
            }
            if has(&line, n42_h2_consensus::LINE_OWN_KEY_HALT.as_bytes()) {
                return refuse(format!("{} line {number}: the member halted on messages of its own key from elsewhere", path.display()));
            }
            if let Some(at) = line.windows(INDEX.len()).position(|part| part == INDEX) {
                let rest = &line[at + INDEX.len()..];
                let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
                let named = std::str::from_utf8(&rest[..digits]).ok().and_then(|text| text.parse::<u32>().ok());
                if named != Some(index) {
                    let named = named.map_or_else(|| "no index".to_owned(), |named| format!("validator {named}"));
                    return refuse(format!(
                        "{} line {number} names {named}, not {index}: this is another member's log, or its directory is not this member's",
                        path.display()
                    ));
                }
                indexed = true;
            }
            first_start |= has(&line, FIRST_START.0) && has(&line, FIRST_START.1);
        }
    }
    if !first_start {
        return refuse("the first start of the directory is in none of the logs given, so some are missing".to_owned());
    }
    if !indexed {
        return refuse("no log names the member's index (`validator    : index ...`), so nothing shows whose directory this is".to_owned());
    }
    Ok(())
}

fn is_genesis(qc: &QuorumCertificate) -> bool {
    qc.view == 0 && qc.block_hash == B256::ZERO && qc.signers.not_any()
}

/// The certificates of the sealed directory. Each of them has to verify: one
/// that does not is damage, and no reason to take a lower one.
struct Held {
    /// The locks of the vote record and the checkpoint.
    stored: Vec<(QuorumCertificate, Domain)>,
    /// The commit of the committed-head marker, whose place in the chain was
    /// known, with the height the marker names.
    marker: Option<(QuorumCertificate, Option<u64>)>,
    /// The checkpoint's last commit. It may be a later one whose place was not
    /// known yet.
    checkpoint: Option<QuorumCertificate>,
    /// The certificates that views were entered by.
    entries: Vec<(QuorumCertificate, Domain)>,
}

impl Held {
    fn read(
        member: &Member,
        dir: &Path,
        log: &VoteRecord,
        checkpoint: Option<&ConsensusCheckpoint>,
    ) -> Result<Self, HandoverError> {
        let verified = |qc: &QuorumCertificate| Ok::<_, HandoverError>((qc.clone(), member.domain_of(qc)?));
        let commit = |qc: &QuorumCertificate| {
            if member.domain_of(qc)? != Domain::Commit {
                return Err(HandoverError::NotWhole(format!("the commit of view {} is no commit certificate", qc.view)));
            }
            Ok(qc.clone())
        };
        let locks = log.locked_qc.iter().chain(checkpoint.map(|held| &held.locked_qc));
        let stored = locks.filter(|qc| !is_genesis(qc)).map(verified).collect::<Result<_, _>>()?;
        let entries = log.entry_certificates();
        let entries = entries.iter().filter_map(|entry| match entry {
            EntryCertificate::Qc(qc) => Some(qc),
            EntryCertificate::Tc(tc) => Some(&tc.high_qc),
            EntryCertificate::Jc(_) => None,
        });
        let entries = entries.filter(|qc| !is_genesis(qc)).map(verified).collect::<Result<_, _>>()?;
        let marker = committed_head_marker::read(&committed_head_marker::marker_path(dir)).map_err(HandoverError::NotWhole)?;
        let marker = match marker {
            Some(marker) => {
                let qc = decode_qc(&marker.qc, member.validators.len())
                    .map_err(|err| HandoverError::NotWhole(format!("the committed-head marker: {err}")))?;
                if qc.block_hash != marker.hash {
                    return Err(HandoverError::NotWhole("the committed-head marker's certificate is for another block".to_owned()));
                }
                Some((commit(&qc)?, marker.height))
            }
            None => None,
        };
        let last = checkpoint.map(|held| &held.last_committed_qc).filter(|qc| !is_genesis(qc));
        let held = Self { stored, marker, checkpoint: last.map(commit).transpose()?, entries };

        // One view certifies one block.
        let mut certified = HashMap::new();
        for qc in held.stored.iter().chain(&held.entries).map(|(qc, _)| qc).chain(held.commits()) {
            if *certified.entry(qc.view).or_insert(qc.block_hash) != qc.block_hash {
                return Err(HandoverError::NotWhole(format!("the records hold certificates for two blocks of view {}", qc.view)));
            }
        }
        Ok(held)
    }

    fn commits(&self) -> impl Iterator<Item = &QuorumCertificate> {
        self.marker.iter().map(|(qc, _)| qc).chain(&self.checkpoint)
    }

    /// L: the highest by view of the stored locks, the commits and the entry
    /// certificates. In one view the stored lock stays, with its domain.
    fn highest(&self) -> Result<(QuorumCertificate, Domain), HandoverError> {
        let commits = self.commits().map(|qc| (qc, Domain::Commit));
        let all = self.stored.iter().map(|(qc, domain)| (qc, *domain)).chain(commits);
        let mut highest: Option<(&QuorumCertificate, Domain)> = None;
        for (qc, domain) in all.chain(self.entries.iter().map(|(qc, domain)| (qc, *domain))) {
            if highest.is_none_or(|(held, _)| qc.view > held.view) {
                highest = Some((qc, domain));
            }
        }
        highest.map(|(qc, domain)| (qc.clone(), domain)).ok_or(HandoverError::NoLock)
    }

    /// The highest commit whose place in the chain is known, with its height:
    /// the marker's, or the checkpoint's where the journal leads from it down
    /// to the marker's, or where there is no marker.
    fn known_commit(
        &self,
        member: &Member,
        journal: &JournalReader,
    ) -> Result<Option<(QuorumCertificate, Option<u64>)>, HandoverError> {
        let read = |hash: B256| match journal.read(&hash) {
            Ok(Some(entry)) => check_body(member, hash, entry.body).map(Some),
            Ok(None) => Ok(None),
            Err(err) => Err(HandoverError::NotWhole(err.to_string())),
        };
        let known = match (&self.marker, &self.checkpoint) {
            (Some((marker, height)), Some(later)) if later.view > marker.view => {
                let mut at = later.block_hash;
                while at != marker.block_hash {
                    match read(at)? {
                        Some(block) if height.is_none_or(|height| block.number > height) => at = block.parent,
                        _ => break,
                    }
                }
                if at == marker.block_hash { later } else { marker }
            }
            (Some((marker, _)), _) => marker,
            (None, Some(last)) => last,
            (None, None) => return Ok(None),
        };
        let height = match read(known.block_hash)? {
            Some(block) => Some(block.number),
            None => self.marker.as_ref().filter(|(marker, _)| marker.block_hash == known.block_hash).and_then(|(_, height)| *height),
        };
        Ok(Some((known.clone(), height)))
    }
}

/// The blocks of a file.
struct Blocks {
    entries: Vec<BlockEntry>,
    files: Vec<Vec<u8>>,
    lock_block: LockBlock,
    chain: ChainPart,
}

/// The journalled blocks from the known commit (not included) up to `lock`,
/// lowest first, or the part of them that ends in `lock`.
fn blocks_to_lock(
    member: &Member,
    journal: &JournalReader,
    commit: &Option<(QuorumCertificate, Option<u64>)>,
    lock: B256,
    notes: &mut Vec<String>,
) -> Result<Blocks, HandoverError> {
    let mut out = Blocks { entries: Vec::new(), files: Vec::new(), lock_block: LockBlock::Committed, chain: ChainPart::Whole };
    // A chain that has committed nothing starts at its genesis block.
    let (bottom, height) =
        commit.as_ref().map_or((member.identity.genesis_hash, Some(0)), |(qc, height)| (qc.block_hash, *height));
    let mut fork_digest = [0u8; 4];
    fork_digest.copy_from_slice(&member.identity.genesis_hash.as_slice()[..4]);
    let (mut at, mut total) = (lock, 0u64);
    while at != bottom {
        let Some(entry) = journal.read(&at).map_err(|err| HandoverError::NotWhole(err.to_string()))? else {
            out.chain = ChainPart::Part;
            if out.entries.is_empty() {
                out.lock_block = LockBlock::Missing;
                notes.push(format!(
                    "the lock's block {at} is not in the block journal: another member has to have it, or the new one signs nothing"
                ));
            } else {
                notes.push(format!(
                    "block {at}, a parent on the way to the lock's block, is not in the block journal and not known here as committed"
                ));
            }
            break;
        };
        let block = check_body(member, at, entry.body)?;
        let refuse = |reason: String| HandoverError::Block { hash: at, reason };
        if (block.number, block.parent) != (entry.number, entry.parent) {
            return Err(refuse("the block journal names another number or parent than its header".to_owned()));
        }
        // The committed block of this height is another one.
        if height.is_some_and(|height| block.number <= height) {
            return Err(refuse("the lock's chain does not contain the committed block: a safety violation, no handover".to_owned()));
        }
        let raw = n42_h2_net::rpc::encode_block_by_hash_reply(&Ok(BlockChunk { fork_digest, rlp: block.body }))
            .map_err(|err| refuse(err.to_string()))?;
        let len = raw.len() as u64;
        if len > max_block_file_bytes() {
            return Err(refuse(format!("{len} bytes, over the limit of {}", max_block_file_bytes())));
        }
        total = total.saturating_add(len);
        if out.entries.len() >= MAX_BLOCKS || total > MAX_TOTAL_BLOCK_BYTES {
            out.chain = ChainPart::Part;
            notes.push(format!(
                "more than {MAX_BLOCKS} blocks or {MAX_TOTAL_BLOCK_BYTES} bytes up to the lock: block {at} and those below it are not in the file"
            ));
            break;
        }
        out.lock_block = LockBlock::InFile;
        out.entries.push(BlockEntry { number: block.number, hash: at, len, sha256: sha256(&raw) });
        out.files.push(raw);
        at = block.parent;
    }
    out.entries.reverse();
    out.files.reverse();
    Ok(out)
}

/// The output directory: new, for its owner alone, and removed again unless it
/// is kept.
struct NewDir {
    path: PathBuf,
    kept: bool,
}

impl NewDir {
    fn create(out: &Path, sealed: &Path) -> Result<Self, HandoverError> {
        use std::os::unix::fs::DirBuilderExt as _;
        let parent = match out.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let parent = std::fs::canonicalize(parent).map_err(io(parent))?;
        if parent.starts_with(sealed) {
            let source = std::io::Error::other("the output would lie in the sealed directory");
            return Err(HandoverError::Io { path: out.to_owned(), source });
        }
        let name = out.file_name().ok_or_else(|| HandoverError::Io {
            path: out.to_owned(),
            source: std::io::Error::other("not a name for a new directory"),
        })?;
        let path = parent.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(io(&path))?;
        Ok(Self { path, kept: false })
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, HandoverError> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let path = self.path.join(name);
        let mut file =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(io(&path))?;
        file.write_all(bytes).and_then(|()| file.sync_all()).map_err(io(&path))?;
        Ok(path)
    }

    fn keep(mut self) -> Result<(), HandoverError> {
        for dir in [Some(self.path.as_path()), self.path.parent()].into_iter().flatten() {
            std::fs::File::open(dir).and_then(|dir| dir.sync_all()).map_err(io(dir))?;
        }
        self.kept = true;
        Ok(())
    }
}

impl Drop for NewDir {
    fn drop(&mut self) {
        if !self.kept {
            // Only what this export made: the directory was new.
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
