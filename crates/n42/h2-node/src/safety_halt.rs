// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The safety halt: proof of a conflicting commit stops this node for good
//! (sync standard 3.3 "Conflict" / "Equivocation", owner rule: fail closed).
//!
//! **What counts as proof.** Only certificates this node verified against a
//! validator set it knows, in the commit domain:
//! - a live commit (a Decide, or a commit QC this node formed) whose block
//!   does not extend this node's committed chain -- another block at a
//!   committed height or view, or a chain that does not run through the
//!   committed head ([`crate::sync_safety::SyncSafety::live_commit_conflict`]);
//! - what the sync importer's record finds
//!   ([`crate::sync_safety`]): a verified anchor that does not join the
//!   committed chain, or two verified anchors for different blocks at one
//!   height or one view;
//! - what the committed-head rule finds
//!   (`n42_h2_consensus::protocol::committed_head`): two verified commits, or
//!   a commit and a verified lock of its view or a later one, on two chains by
//!   hash-checked headers, or two commit certificates of one view for two
//!   blocks.
//!
//! A certificate that does not verify, a prepare-domain one, one of a set
//! this node does not know, or one whose block's height or ancestry is not
//! held here is no proof and never halts: one peer cannot stop a node.
//! Uncommitted blocks never count (a same-parent rebuild, a reorg below the
//! lock): only commits are compared.
//!
//! **What stops** (gov5's `safety_halt.go`: no production, no outbound
//! consensus message): the engine casts no vote, commit vote or timeout and
//! proposes nothing (`ConsensusEngine::halt_voting`), so this node no longer
//! counts in any quorum; every consensus message already queued is dropped
//! on its way out; the execution driver sends no import and no forkchoice
//! (`ExecutionDriver::halt`), so nothing is executed or reorged; the sync
//! importer pulls nothing. It keeps answering status and serving ranges and
//! blocks by hash, up to what it committed, and inbound consensus messages
//! are still read, so peers and the operator can see it.
//!
//! **Evidence.** One `error!` line with both blocks, heights and QC views,
//! repeated every [`HALT_LOG_EVERY`]; the gauge [`METRIC_SAFETY_HALTED`]
//! (`reason` = `conflict` | `equivocation`) at 1; and both certificates,
//! with the headers held for them, written to
//! `<datadir>/`[`EVIDENCE_FILE`] before anything else happens: in the step
//! that finds them, before a pull is finished, a view entered, a message sent
//! or a view report answered (`H2Service::halt_on_found_conflict`). gov5 keeps
//! its halt in memory and relies on its chain refusing the same commit
//! again after a restart; here the files are the halt: a node that finds one
//! at start starts halted, and one whose file holds no evidence, or that finds
//! only the temporary file of its write, starts halted too. A start that cannot
//! read what is there is refused ([`SafetyHalt::NotRead`]).
//!
//! **The record.** Beside that file, and durable before it, the same evidence
//! is kept in [`RECORD_FILE`] ([`ForkRecord`]), with the chain and the validator
//! it was found by. Either file halts a start, before anything is signed; the
//! one of the two that is missing is written again. So moving the halt file
//! does not free the node. A record of another chain or validator is a halt too
//! ([`SafetyHalt::Foreign`]). Every halt of this module gets a record; the
//! stops for a refused own block or a failing vote log prove no fork and write
//! neither file.
//!
//! **Resume**: nothing in the node ends the halt. Which chain goes on, and what
//! happens to the record, is decided by people, not by this node or a script.

use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use n42_h2_consensus::N42Header;
use n42_h2_primitives::consensus::QuorumCertificate;
use serde::{Deserialize, Serialize};

use crate::sync_safety::{Certified, HaltKind, Origin, SyncHalt};

/// Gauge, label `reason` (`conflict` | `equivocation` | `unreadable` | `foreign`): 1
/// while this node is halted on proof of a conflicting commit.
pub const METRIC_SAFETY_HALTED: &str = "n42_h2_safety_halted";

/// The evidence file's name under the validator's datadir.
pub const EVIDENCE_FILE: &str = "safety-halt.json";

/// The record's name beside the evidence file (module docs).
pub const RECORD_FILE: &str = "fork-evidence.json";

/// How often the halt's `error!` line is repeated.
pub const HALT_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// What the `error!` line of a halted node begins with, at the halt, once a
/// minute and at every start with the evidence file or its record there.
pub const LINE_HALTED: &str = "SAFETY HALT:";

/// What [`starts_halted`] begins with.
pub const LINE_STARTS_HALTED: &str = "SAFETY HALT  :";

/// What the sync importer's `error!` line begins with. The halt of the node
/// follows it.
pub const LINE_SYNC_HALTED: &str = "SYNC HALTED:";

/// The record could not be written; the halt file is written all the same.
pub const LINE_NO_RECORD: &str = "could not write the fork evidence";

/// The halt is in memory alone.
pub const LINE_NOT_PERSISTED: &str = "could not persist the safety halt's evidence";

/// It still is.
pub const LINE_STILL_NOT_PERSISTED: &str = "the safety halt's evidence still cannot be persisted";

/// A later try has written it.
pub const LINE_PERSISTED_NOW: &str = "the safety halt's evidence is persisted now";

/// What versions up to 4f9115079 say in place of [`LINE_NOT_PERSISTED`]. No
/// path here prints it.
pub const LINE_NOT_WRITTEN: &str = "could not write the safety halt's evidence";

/// Every text that shows in a log that the node was halted. The evidence file
/// decides about a halt that stands; these are for one that no file shows: it
/// was never written, or its files are gone.
pub const HALT_LINES: [&str; 8] = [
    LINE_HALTED,
    LINE_STARTS_HALTED,
    LINE_SYNC_HALTED,
    LINE_NO_RECORD,
    LINE_NOT_PERSISTED,
    LINE_STILL_NOT_PERSISTED,
    LINE_PERSISTED_NOW,
    LINE_NOT_WRITTEN,
];

/// What a validator prints at a start with the evidence file at `path`, or its
/// record beside it.
pub fn starts_halted(path: &Path) -> String {
    format!(
        "{LINE_STARTS_HALTED} {} or {RECORD_FILE} present; this node will not vote, propose or import, also when one of them is moved",
        path.display()
    )
}

/// One side of the evidence: a block, its height when established, the
/// commit QC behind it and the header held for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSide {
    /// The block.
    pub hash: B256,
    /// Its height, when a header that hashes to it was held.
    pub number: Option<u64>,
    /// The commit QC certifying it (naming it, or a descendant).
    pub qc: QuorumCertificate,
    /// `committed` (this node's own commit) or `anchor` (a peer's data).
    pub origin: String,
    /// The block's header, when held.
    pub header: Option<N42Header>,
}

/// Both certificates of a safety violation, as persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyEvidence {
    /// `conflict` or `equivocation`.
    pub reason: String,
    /// The road the proof came by: `live-commit`, `sync`.
    pub source: String,
    /// The height the two chains differ at, when known.
    pub height: Option<u64>,
    /// What was certified first (for a conflict, this node's side).
    pub first: EvidenceSide,
    /// What contradicts it.
    pub second: EvidenceSide,
    /// When the halt was entered, Unix milliseconds.
    pub halted_at_ms: u64,
}

/// Now, Unix milliseconds.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl SafetyEvidence {
    /// The evidence of `halt`, found on `source`, with the headers
    /// `header_of` holds.
    pub fn new(
        halt: &SyncHalt,
        source: &str,
        height: Option<u64>,
        header_of: impl Fn(&B256) -> Option<N42Header>,
    ) -> Self {
        let side = |c: &Certified| EvidenceSide {
            hash: c.hash,
            number: c.number,
            qc: c.qc.clone(),
            origin: match c.origin {
                Origin::Committed => "committed",
                Origin::Anchor => "anchor",
            }
            .to_owned(),
            header: header_of(&c.hash),
        };
        Self {
            reason: halt.kind.label().to_owned(),
            source: source.to_owned(),
            height: height.or(halt.first.number).or(halt.second.number),
            first: side(&halt.first),
            second: side(&halt.second),
            halted_at_ms: now_ms(),
        }
    }

    /// The halt kind's label, for the gauge (`conflict` for anything else).
    pub fn reason_label(&self) -> &'static str {
        if self.reason == HaltKind::Equivocation.label() {
            HaltKind::Equivocation.label()
        } else {
            HaltKind::Conflict.label()
        }
    }
}

/// Whose evidence a [`ForkRecord`] is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    /// The chain's id.
    pub chain_id: u64,
    /// The hash of the chain's genesis block.
    pub genesis_hash: B256,
    /// The validator's BLS public key, hex.
    pub validator: String,
}

/// The evidence of a halt with the chain and the validator it belongs to, as
/// kept in [`RECORD_FILE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkRecord {
    /// The chain and the validator.
    pub holder: Holder,
    /// Both certificates, as in the evidence file.
    pub evidence: SafetyEvidence,
}

/// Why this node is halted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyHalt {
    /// Proof of a conflicting commit, found now or read back from the
    /// evidence file at start.
    Proven(Box<SafetyEvidence>),
    /// An evidence file is there and what is in it is no evidence, or only its
    /// begun write is there: halted all the same (fail closed).
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What was wrong with it.
        error: String,
    },
    /// Whether there is evidence cannot be told: the read itself failed. The
    /// start is refused, and nothing is written.
    NotRead {
        /// The file.
        path: PathBuf,
        /// The error of the read.
        error: String,
    },
    /// The record is one of another chain or validator: halted all the same.
    Foreign {
        /// The file.
        path: PathBuf,
        /// Whose it is and whose directory this is.
        error: String,
    },
}

impl SafetyHalt {
    /// The gauge label.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Proven(evidence) => evidence.reason_label(),
            Self::Unreadable { .. } => "unreadable",
            Self::NotRead { .. } => "not_read",
            Self::Foreign { .. } => "foreign",
        }
    }

    /// The evidence, when it could be read.
    pub fn evidence(&self) -> Option<&SafetyEvidence> {
        match self {
            Self::Proven(evidence) => Some(evidence),
            Self::Unreadable { .. } | Self::NotRead { .. } | Self::Foreign { .. } => None,
        }
    }
}

/// The evidence file under `datadir`.
pub fn evidence_path(datadir: &Path) -> PathBuf {
    datadir.join(EVIDENCE_FILE)
}

/// The record's file beside the evidence file `path`.
pub fn record_path(path: &Path) -> PathBuf {
    path.with_file_name(RECORD_FILE)
}

/// The extension of the temporary file [`persist`] renames over the evidence.
pub(crate) const TMP_EXTENSION: &str = "json.tmp";

/// Reads the evidence file: `None` when there is none, a halt otherwise
/// (one that holds no evidence is a halt too, and a read that fails is
/// [`SafetyHalt::NotRead`]). Without it, the temporary file
/// of its write alone says that a write was begun and not finished: a halt
/// as well, which names that file. A finished write leaves none, and the
/// probe of [`check_writable`] has another name.
pub fn load(path: &Path) -> Option<SafetyHalt> {
    Some(match read(path)?.and_then(|bytes| parse::<SafetyEvidence>(path, &bytes)) {
        Ok(evidence) => SafetyHalt::Proven(Box::new(evidence)),
        Err(halt) => halt,
    })
}

/// The file of the halt at the evidence file `path` whose read fails, with the
/// error: whether the member is halted cannot be told then.
pub fn not_read(path: &Path) -> Option<(PathBuf, String)> {
    [path.to_owned(), record_path(path)].iter().find_map(|file| match read(file) {
        Some(Err(SafetyHalt::NotRead { path, error })) => Some((path, error)),
        _ => None,
    })
}

/// Reads the record at `path` as [`load`] does the evidence file; one that is
/// not `holder`'s is [`SafetyHalt::Foreign`].
pub fn load_record(path: &Path, holder: &Holder) -> Option<SafetyHalt> {
    Some(match read(path)?.and_then(|bytes| parse::<ForkRecord>(path, &bytes)) {
        Ok(record) if record.holder == *holder => SafetyHalt::Proven(Box::new(record.evidence)),
        Ok(record) => SafetyHalt::Foreign {
            path: path.to_owned(),
            error: format!("the record is of {:?}, this directory's validator is {holder:?}", record.holder),
        },
        Err(halt) => halt,
    })
}

/// Whether a halt stands beside or at the evidence file `path`: that file, its
/// record or a begun write of either.
pub fn stands(path: &Path) -> bool {
    [path.to_owned(), record_path(path)].iter().any(|file| !is_missing(file) || !is_missing(&file.with_extension(TMP_EXTENSION)))
}

/// Whether nothing at all is at `path`.
pub(crate) fn is_missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
}

pub(crate) fn parse<T: serde::de::DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T, SafetyHalt> {
    serde_json::from_slice(bytes).map_err(|err| SafetyHalt::Unreadable { path: path.to_owned(), error: err.to_string() })
}

/// The bytes at `path`, `None` when neither it nor its temporary file is there.
pub(crate) fn read(path: &Path) -> Option<Result<Vec<u8>, SafetyHalt>> {
    Some(match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let begun = path.with_extension(TMP_EXTENSION);
            match std::fs::symlink_metadata(&begun) {
                Ok(_) => Err(SafetyHalt::Unreadable { path: begun, error: "the write of the halt was begun and not finished".to_owned() }),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
                Err(err) => Err(SafetyHalt::NotRead { path: begun, error: err.to_string() }),
            }
        }
        Err(err) => Err(SafetyHalt::NotRead { path: path.to_owned(), error: err.to_string() }),
    })
}

/// Writes `evidence` to `path` durably: a temporary file beside it, synced,
/// renamed over, the directory synced. Every step's error is returned, the
/// directory sync's included: a halt that may not survive a power loss is
/// not persisted, and the caller refuses to run on (fail closed).
pub fn persist(path: &Path, evidence: &SafetyEvidence) -> std::io::Result<()> {
    persist_with(path, evidence, sync_dir)
}

/// Writes `record` to `path` as durably as [`persist`].
pub fn persist_record(path: &Path, record: &ForkRecord) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?;
    write_durably(path, &path.with_extension(TMP_EXTENSION), &bytes, sync_dir)
}

/// Keeps what is left of the halt file at `halt`, which cannot be read, at the
/// record's `path`: [`load_record`] finds no evidence in it and halts.
pub fn persist_unreadable(path: &Path, holder: &Holder, halt: &Path, error: &str) -> std::io::Result<()> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(halt)?.take(64 * 1024).read_to_end(&mut bytes)?;
    let left = serde_json::json!({ "holder": holder, "halt_file_unreadable": error, "bytes": alloy_primitives::hex::encode(bytes) });
    write_durably(path, &path.with_extension(TMP_EXTENSION), left.to_string().as_bytes(), sync_dir)
}

/// [`persist`] with the directory sync given, so a test can make it fail.
pub(crate) fn persist_with(
    path: &Path,
    evidence: &SafetyEvidence,
    sync_dir: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(evidence).map_err(std::io::Error::other)?;
    write_durably(path, &path.with_extension(TMP_EXTENSION), &bytes, sync_dir)
}

/// Checks at start that a halt could be persisted at `path`: its directory
/// exists or is created, and a probe file beside it can be written, synced,
/// renamed and removed, the directory synced after each. An error means
/// this node could not keep a safety halt across a restart, so it must not
/// run (fail closed). Writes nothing at `path` itself.
pub fn check_writable(path: &Path) -> std::io::Result<()> {
    check_writable_with(path, sync_dir)
}

/// The look of a start, before it changes anything else in the directory: where
/// no halt stands at `path` one has to be writable there ([`check_writable`]).
/// A probe that a stopped start left goes in either case.
pub fn check_writable_at_start(path: &Path) -> std::io::Result<()> {
    if !stands(path) {
        return check_writable(path);
    }
    // A halted member starts, and an old probe says nothing.
    let _ = remove_probe(path);
    Ok(())
}

/// Removes the files of a probe for `path`, those that are there.
fn remove_probe(path: &Path) -> std::io::Result<()> {
    let removed = ["json.probe.tmp", "json.probe"].map(|extension| match std::fs::remove_file(path.with_extension(extension)) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    });
    removed.into_iter().collect()
}

/// [`check_writable`] with the directory sync given.
pub(crate) fn check_writable_with(path: &Path, sync_dir: impl Fn(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    let probe = path.with_extension("json.probe");
    let written = write_durably(&probe, &path.with_extension("json.probe.tmp"), b"probe", &sync_dir);
    // The probe goes whether or not the write worked; the first error wins.
    let removed = remove_probe(path);
    written?;
    removed?;
    sync_dir(parent_dir(path))
}

/// The directory `path` lives in (`.` for a bare file name).
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// `bytes` to `tmp`, synced, renamed over `path`, the directory (created
/// if missing) synced.
pub(crate) fn write_durably(
    path: &Path,
    tmp: &Path,
    bytes: &[u8],
    sync_dir: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    std::fs::create_dir_all(parent_dir(path))?;
    begin_write(tmp, bytes)?;
    end_write(path, tmp, sync_dir)
}

/// The first half of [`write_durably`]: `bytes` to `tmp`, synced.
pub(crate) fn begin_write(tmp: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::File::create(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// The second half: `tmp` renamed over `path`, the directory synced.
pub(crate) fn end_write(path: &Path, tmp: &Path, sync_dir: impl Fn(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    std::fs::rename(tmp, path)?;
    sync_dir(parent_dir(path))
}

/// Syncs a directory, so a rename in it survives a power loss.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn halt() -> SyncHalt {
        let mut qc = QuorumCertificate::genesis();
        qc.view = 7;
        qc.block_hash = B256::repeat_byte(1);
        let mut other = qc.clone();
        other.view = 9;
        other.block_hash = B256::repeat_byte(2);
        SyncHalt {
            kind: HaltKind::Conflict,
            first: Certified { hash: qc.block_hash, number: Some(4), qc, origin: Origin::Committed },
            second: Certified { hash: other.block_hash, number: Some(4), qc: other, origin: Origin::Anchor },
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("n42-safety-halt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn evidence_round_trips_through_its_file_and_no_file_is_no_halt() {
        let dir = scratch("roundtrip");
        let path = evidence_path(&dir);
        assert_eq!(load(&path), None);
        let header = N42Header::from(alloy_consensus::Header { number: 4, ..Default::default() });
        let evidence = SafetyEvidence::new(&halt(), "live-commit", None, |h| (*h == B256::repeat_byte(1)).then(|| header.clone()));
        assert_eq!((evidence.height, evidence.first.origin.as_str(), evidence.second.origin.as_str()), (Some(4), "committed", "anchor"));
        assert_eq!(evidence.first.header.as_ref().map(|h| h.number), Some(4));
        assert!(evidence.second.header.is_none());
        persist(&path, &evidence).expect("written");
        let back = load(&path).expect("halted");
        assert_eq!(back.reason(), "conflict");
        assert_eq!(back.evidence(), Some(&evidence));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record gives back both certificates to the chain and the validator it
    /// names; to any other, and where it cannot be read, it is a halt without
    /// evidence.
    #[test]
    fn a_record_is_read_by_its_holder_alone_and_halts_everyone() {
        let dir = scratch("record");
        let path = evidence_path(&dir);
        let file = record_path(&path);
        let holder = Holder { chain_id: 7, genesis_hash: B256::repeat_byte(9), validator: "ab".to_owned() };
        assert!(load_record(&file, &holder).is_none() && !stands(&path));
        let evidence = SafetyEvidence::new(&halt(), "test", None, |_| None);
        persist_record(&file, &ForkRecord { holder: holder.clone(), evidence: evidence.clone() }).expect("written");
        assert!(stands(&path) && load(&path).is_none());
        assert_eq!(load_record(&file, &holder), Some(SafetyHalt::Proven(Box::new(evidence))));
        for other in [
            Holder { chain_id: 8, ..holder.clone() },
            Holder { genesis_hash: B256::ZERO, ..holder.clone() },
            Holder { validator: "cd".to_owned(), ..holder },
        ] {
            let found = load_record(&file, &other).expect("a halt");
            assert!(matches!(&found, SafetyHalt::Foreign { path, .. } if *path == file), "{found:?}");
            assert_eq!((found.reason(), found.evidence()), ("foreign", None));
        }
        std::fs::rename(&file, file.with_extension(TMP_EXTENSION)).expect("only begun");
        assert!(stands(&path));
        assert_eq!(load_record(&file, &holder).map(|halt| halt.reason()), Some("unreadable"));
        std::fs::write(&file, b"{").expect("cut");
        assert_eq!(load_record(&file, &holder).map(|halt| halt.reason()), Some("unreadable"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_directory_sync_fails_the_persist() {
        let dir = scratch("dirsync");
        let path = evidence_path(&dir);
        let evidence = SafetyEvidence::new(&halt(), "live-commit", None, |_| None);
        let err = persist_with(&path, &evidence, |_| Err(std::io::Error::other("injected dir fsync")))
            .expect_err("a directory sync error is returned, not ignored");
        assert!(err.to_string().contains("injected dir fsync"));
        persist(&path, &evidence).expect("a working directory sync persists");
        assert!(load(&path).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_start_probe_refuses_a_place_that_cannot_keep_a_halt() {
        let dir = scratch("probe");
        let path = evidence_path(&dir);
        check_writable(&path).expect("a writable datadir");
        assert!(load(&path).is_none(), "the probe writes no evidence");
        assert!(!path.with_extension("json.probe").exists(), "and leaves no probe");
        assert!(check_writable_with(&path, |_| Err(std::io::Error::other("injected"))).is_err(), "a failed sync refuses");
        let blocker = dir.join("file");
        std::fs::write(&blocker, b"x").expect("written");
        assert!(check_writable(&evidence_path(&blocker)).is_err(), "a directory that cannot be created refuses");
        std::fs::create_dir_all(path.with_extension("json.probe")).expect("a directory in the way");
        assert!(check_writable(&path).is_err(), "a file that cannot be written refuses");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No probe stays: not behind a write that failed at any step, and not from
    /// a start that was stopped before it removed its own, also where a halt
    /// stands.
    #[test]
    fn a_probe_never_outlives_the_next_look() {
        let dir = scratch("probe-left");
        let path = evidence_path(&dir);
        let (probe, begun) = (path.with_extension("json.probe"), path.with_extension("json.probe.tmp"));
        assert!(check_writable_with(&path, |_| Err(std::io::Error::other("injected"))).is_err());
        assert!(is_missing(&probe) && is_missing(&begun), "a failed sync");
        std::fs::create_dir_all(&probe).expect("a directory in the way");
        assert!(check_writable_at_start(&path).is_err());
        assert!(is_missing(&begun), "a failed rename");
        std::fs::remove_dir(&probe).expect("removed");
        for halted in [false, true] {
            if halted {
                std::fs::write(&path, b"{}").expect("a halt");
            }
            for left in [&probe, &begun] {
                std::fs::write(left, b"pro").expect("left by a stop");
                check_writable_at_start(&path).expect("starts");
                assert!(is_missing(&probe) && is_missing(&begun), "halted: {halted}, {}", left.display());
            }
        }
        assert_eq!(std::fs::read(&path).expect("there"), b"{}", "the halt is not touched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whatever stands in the evidence's place is a halt, and so is the
    /// temporary file of a write alone; one that cannot be read at all is told
    /// apart. The line names the file that is there.
    #[test]
    fn whatever_stands_in_the_files_place_is_a_halt() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("in-its-place");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = evidence_path(&dir);
        let begun = path.with_extension("json.tmp");
        let evidence = SafetyEvidence::new(&halt(), "test", None, |_| None);
        for case in ["empty", "half written", "not readable", "a directory", "temporary alone", "an empty temporary alone"] {
            let named = if case.contains("temporary") { &begun } else { &path };
            match case {
                "empty" | "an empty temporary alone" => std::fs::write(named, b"").expect("written"),
                "a directory" => std::fs::create_dir(named).expect("made"),
                "half written" => std::fs::write(named, b"{\"reason\": \"conf").expect("written"),
                _ => persist(&path, &evidence).expect("written"),
            }
            if case == "not readable" {
                std::fs::set_permissions(named, std::fs::Permissions::from_mode(0o000)).expect("mode");
            }
            if case == "temporary alone" {
                std::fs::rename(&path, named).expect("renamed");
            }
            let failed = matches!(case, "not readable" | "a directory");
            match load(&path) {
                Some(SafetyHalt::Unreadable { path, .. }) if !failed => assert_eq!(&path, named, "{case}"),
                Some(SafetyHalt::NotRead { path, .. }) if failed => assert_eq!(&path, named, "{case}"),
                other => panic!("{case}: {other:?}"),
            }
            if case == "a directory" { std::fs::remove_dir(named) } else { std::fs::remove_file(named) }.expect("gone");
            assert_eq!(load(&path), None, "{case}: moved away");
        }
        // A finished write leaves no temporary file, the start's probe none
        // that counts.
        persist(&path, &evidence).expect("written");
        assert!(!begun.exists());
        std::fs::remove_file(&path).expect("gone");
        check_writable(&path).expect("writable");
        assert_eq!(load(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_evidence_file_is_a_halt_too() {
        let dir = scratch("unreadable");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = evidence_path(&dir);
        std::fs::write(&path, b"{ not json").expect("written");
        let halt = load(&path).expect("fail closed");
        assert_eq!(halt.reason(), "unreadable");
        assert!(halt.evidence().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
