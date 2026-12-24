// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution halt: a committed block that this node's own execution layer
//! refuses. The node signs nothing and goes on following; the halt outlives the
//! process.
//!
//! It is no safety halt ([`crate::safety_halt`]): no two certificates
//! contradict each other. The files lie beside that one's and are written the
//! same way, each durably, in the same order: the record [`RECORD_FILE`] with the
//! block, its height, what the execution layer said, the commit certificate where
//! one is held, the chain and the validator it was found by; then [`HALT_FILE`]
//! with the same contents. The halt file's write is begun before the record's, so
//! a stop between the two leaves a halt and not a record alone.
//!
//! Any of them, a begun write of one, or one that holds nothing readable halts a
//! start ([`stands`]). [`ConsensusStore::settle_execution_halt`] runs before a
//! start is decided: with the record there and the halt file moved away it asks
//! the execution layer for the block. Where the layer has this very block on its
//! chain and the record notes that it was executed since the halt, the record is
//! put aside under another name and the member starts as its vote record says. In
//! every other case the halt file is written again: a layer that only holds the
//! block, or was filled from a snapshot above it, has not looked at it. Without an
//! answer there is no start.
//!
//! The halted member itself makes that note while it follows on
//! ([`RefusedCommit::executed_at_ms`]), and it counts over later restarts. A VALID
//! alone is no execution: the layer gives it for a block it holds too. The layer is
//! asked how long ago it last executed the block in full (`n42Engine_executedAgo`),
//! an age on its process's monotonic clock, and the age is taken off this process's
//! monotonic clock ([`executed_after`]). No time of day takes part, so none that
//! is set back or forth does either. The execution has to have ended after this
//! process entered the halt, found it at its start or last heard the layer refuse
//! the block. A layer that was restarted knows of nothing before its own start:
//! what it did unasked before that is not counted, and never too much. Beside a safety halt nothing of this is
//! looked at or changed.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_execution::{ElError, ExecutionLayer};
use n42_h2_primitives::consensus::QuorumCertificate;
use serde::{Deserialize, Serialize};

use crate::persistence::{ConsensusStore, StoreError};
use crate::safety_halt::{begin_write, end_write, is_missing, parse, read, sync_dir, write_durably, Holder, SafetyHalt, TMP_EXTENSION};

/// The halt file's name in the consensus directory.
pub const HALT_FILE: &str = "execution-halt.json";

/// The record's name beside it.
pub const RECORD_FILE: &str = "refused-commit.json";

/// What the `error!` lines of the halted node begin with, and what a start with
/// the files there prints.
pub const LINE_HALTED: &str = "EXECUTION HALT:";

/// The label that `ConsensusEngine::halt_voting` gets.
pub const REASON: &str = "commit_invalid";

/// A committed block that the execution layer refuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedCommit {
    /// The chain and the validator.
    pub holder: Holder,
    /// The block.
    pub block: B256,
    /// Its height, when known.
    pub number: Option<u64>,
    /// What the execution layer said.
    pub reason: String,
    /// It is a block of this node's own.
    pub own_block: bool,
    /// A certificate that names the block as committed, when one is held.
    pub commit_qc: Option<QuorumCertificate>,
    /// When the halt was entered, Unix milliseconds, for a person to read.
    pub halted_at_ms: u64,
    /// The member's execution layer has executed the block itself since, with the
    /// result its header names: when that was noted, Unix milliseconds. Taken back
    /// when the layer refuses the block again.
    #[serde(default)]
    pub executed_at_ms: Option<u64>,
}

/// What [`ConsensusStore::settle_execution_halt`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// No halt of this kind is here.
    None,
    /// The halt stands: the start runs halted.
    Stands,
    /// The halt file was moved away, and the record notes no execution of the block
    /// since or the layer does not have it on its chain: written again.
    HaltedAgain(String),
    /// The execution layer has executed the block and has it on its chain: the
    /// record is kept at the path given, and no longer halts.
    Agrees(PathBuf),
}

/// Why no start can be decided on.
#[derive(Debug, thiserror::Error)]
pub enum SettleError {
    /// The directory takes no start at all.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A file could not be read, written or moved.
    #[error("execution halt: {path}: {source}; nothing is signed and there is no start without it")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The execution layer gave no answer.
    #[error("execution halt: the execution layer did not say which block it has for {block}: {reason}; nothing was changed, start again once it answers")]
    NoAnswer {
        /// The block asked for.
        block: B256,
        /// Its error.
        reason: String,
    },
}

/// The halt file of the consensus directory `dir`.
pub fn halt_path(dir: &Path) -> PathBuf {
    dir.join(HALT_FILE)
}

/// The record of the consensus directory `dir`.
pub fn record_path(dir: &Path) -> PathBuf {
    dir.join(RECORD_FILE)
}

/// The files of this halt in `dir`, the begun writes among them, that are there
/// or cannot be told from ones that are.
pub(crate) fn files_there(dir: &Path) -> Vec<PathBuf> {
    let both = [record_path(dir), halt_path(dir)];
    both.iter().flat_map(|file| [file.clone(), file.with_extension(TMP_EXTENSION)]).filter(|file| !is_missing(file)).collect()
}

/// Whether a halt of this kind stands in `dir`.
pub fn stands(dir: &Path) -> bool {
    !files_there(dir).is_empty()
}

/// Whether the halt file itself is in `dir`, or its write was begun. Only one that was
/// moved away as a whole asks for the block to be looked at again.
pub(crate) fn halt_file_stands(dir: &Path) -> bool {
    let halt = halt_path(dir);
    !is_missing(&halt) || !is_missing(&halt.with_extension(TMP_EXTENSION))
}

/// Writes what of the halt is not in `dir` yet, the record first. The halt file
/// is written also when the record's write failed; the first error is returned.
pub fn persist(dir: &Path, refused: &RefusedCommit) -> std::io::Result<()> {
    persist_with(dir, refused, sync_dir)
}

/// [`persist`] with the directory sync given.
pub(crate) fn persist_with(
    dir: &Path,
    refused: &RefusedCommit,
    sync_dir: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(refused).map_err(std::io::Error::other)?;
    std::fs::create_dir_all(dir)?;
    let (record, halt) = (record_path(dir), halt_path(dir));
    let begun = halt.with_extension(TMP_EXTENSION);
    let halts = begin_write(&begun, &bytes).and_then(|()| sync_dir(dir));
    let recorded = write_durably(&record, &record.with_extension(TMP_EXTENSION), &bytes, &sync_dir);
    let halts = halts.and_then(|()| end_write(&halt, &begun, &sync_dir));
    recorded.and(halts)
}

/// Writes the record alone, once the halt is in `dir`: what is learned of the block
/// later. A halt file that was moved away meanwhile does not come back by it.
pub(crate) fn note(dir: &Path, refused: &RefusedCommit) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(refused).map_err(std::io::Error::other)?;
    let record = record_path(dir);
    write_durably(&record, &record.with_extension(TMP_EXTENSION), &bytes, sync_dir)
}

/// What the halt in `dir` holds for a member that runs on halted: the block, by
/// the record or by the halt file.
pub(crate) fn refused(dir: &Path, holder: &Holder) -> Result<RefusedCommit, String> {
    load(&record_path(dir), holder).or_else(|why| load(&halt_path(dir), holder).map_err(|also| format!("{why}; {also}")))
}

/// What the file at `path` holds; the error says why it names no block of
/// `holder`.
fn load(path: &Path, holder: &Holder) -> Result<RefusedCommit, String> {
    let found = match read(path) {
        None => return Err(format!("{} is not there", path.display())),
        Some(raw) => raw.and_then(|raw| parse::<RefusedCommit>(path, &raw)),
    };
    match found {
        Ok(refused) if refused.holder == *holder => Ok(refused),
        Ok(refused) => Err(format!("{} is of {:?}, this directory's validator is {holder:?}", path.display(), refused.holder)),
        Err(SafetyHalt::Unreadable { path, error } | SafetyHalt::NotRead { path, error }) => Err(format!("{}: {error}", path.display())),
        Err(_) => Err(format!("{} names no block", path.display())),
    }
}

impl ConsensusStore {
    /// Before a start here is decided: see [`crate::execution_halt`]. Not for an
    /// observer, which signs nothing either way.
    pub async fn settle_execution_halt<E: ExecutionLayer>(&self, holder: &Holder, el: &E) -> Result<Settled, SettleError> {
        self.check_not_handed_over()?;
        if self.standing_halts()?.safety {
            return Ok(if stands(self.dir()) { Settled::Stands } else { Settled::None });
        }
        settle_start(self.dir(), holder, el).await
    }
}

async fn settle_start<E: ExecutionLayer>(dir: &Path, holder: &Holder, el: &E) -> Result<Settled, SettleError> {
    if !stands(dir) {
        return Ok(Settled::None);
    }
    let halt = halt_path(dir);
    if halt_file_stands(dir) {
        // The record says which block to ask for once the halt file is moved.
        if is_missing(&record_path(dir))
            && let Ok(refused) = load(&halt, holder)
        {
            persist(dir, &refused).map_err(|source| SettleError::Io { path: record_path(dir), source })?;
        }
        return Ok(Settled::Stands);
    }
    let at = |path: &Path| {
        let path = path.to_owned();
        move |source| SettleError::Io { path, source }
    };
    let refused = match load(&record_path(dir), holder) {
        Ok(refused) => refused,
        Err(why) => {
            let left = serde_json::json!({ "holder": holder, "record_not_usable": why });
            write_durably(&halt, &halt.with_extension(TMP_EXTENSION), left.to_string().as_bytes(), sync_dir).map_err(at(&halt))?;
            return Ok(Settled::HaltedAgain(why));
        }
    };
    if let Err(why) = executed_by_the_layer(el, &refused).await? {
        let bytes = serde_json::to_vec_pretty(&refused).map_err(std::io::Error::other).map_err(at(&halt))?;
        write_durably(&halt, &halt.with_extension(TMP_EXTENSION), &bytes, sync_dir).map_err(at(&halt))?;
        return Ok(Settled::HaltedAgain(why));
    }
    let (record, kept) = (record_path(dir), put_aside_path(dir));
    // A write of the record that a stop cut off: the record was read whole and
    // stands for it. Gone before the record is, so that it is never alone.
    remove_durably(&record.with_extension(TMP_EXTENSION), dir)?;
    std::fs::rename(&record, &kept).and_then(|()| sync_dir(dir)).map_err(at(&record))?;
    Ok(Settled::Agrees(kept))
}

fn remove_durably(file: &Path, dir: &Path) -> Result<(), SettleError> {
    match std::fs::remove_file(file) {
        Ok(()) => sync_dir(dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
    .map_err(|source| SettleError::Io { path: file.to_owned(), source })
}

/// A name that is not taken yet: a record that was put aside before stays.
fn put_aside_path(dir: &Path) -> PathBuf {
    (1u32..).map(|n| dir.join(format!("{RECORD_FILE}.settled-{n}"))).find(|path| is_missing(path)).unwrap_or_else(|| dir.join(format!("{RECORD_FILE}.settled")))
}

/// Whether the process of the execution layer has executed `block` itself, with the
/// result that its header names, after `since`. The age is counted from before the
/// question and comes in whole milliseconds, rounded down: the execution is never
/// dated later than it was.
pub(crate) async fn executed_after<E: ExecutionLayer>(el: &E, block: B256, since: Instant) -> Result<bool, ElError> {
    let asked = Instant::now();
    let ago = el.executed_ago(block).await?.map(|ago| ago.saturating_add(Duration::from_millis(1)));
    Ok(ago.and_then(|ago| asked.checked_sub(ago)).is_some_and(|ended| ended > since))
}

/// Whether the record notes that the member's layer executed the block since the
/// halt, and the layer has it on its chain; if not, what is missing.
async fn executed_by_the_layer<E: ExecutionLayer>(el: &E, refused: &RefusedCommit) -> Result<Result<(), String>, SettleError> {
    if let Err(why) = on_the_layers_chain(el, refused).await? {
        return Ok(Err(why));
    }
    let block = refused.block;
    Ok(if refused.executed_at_ms.is_some() {
        Ok(())
    } else {
        Err(format!(
            "the execution layer holds block {block}, and {RECORD_FILE} notes no execution of its own since the halt: that it holds the block, \
             or was filled from a snapshot above it, shows nothing. The halted member makes that note when its layer executes the block"
        ))
    })
}

/// Whether the execution layer has the block on its chain; if not, what it has.
async fn on_the_layers_chain<E: ExecutionLayer>(el: &E, refused: &RefusedCommit) -> Result<Result<(), String>, SettleError> {
    let block = refused.block;
    let no_answer = |err: &dyn std::fmt::Display| SettleError::NoAnswer { block, reason: err.to_string() };
    let number = match refused.number {
        Some(number) => number,
        None => match el.block_by_hash(block).await.map_err(|err| no_answer(&err))? {
            Some(held) if held.header.hash_slow() == block => held.header.number,
            _ => return Ok(Err(format!("the execution layer does not hold block {block}, whose height is not on record"))),
        },
    };
    Ok(match el.block_by_number(number).await.map_err(|err| no_answer(&err))? {
        Some(held) if held.header.hash_slow() == block => Ok(()),
        Some(held) => Err(format!("the execution layer has block {} at height {number}, not {block}", held.header.hash_slow())),
        None => Err(format!("the execution layer has no block at height {number} yet")),
    })
}

#[cfg(test)]
#[path = "execution_halt_tests.rs"]
mod tests;
