// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution halt that comes with a handover file.
//!
//! The member that gave the file had halted on a committed block that its
//! execution layer refused ([`crate::execution_halt`]). The new directory keeps the
//! block in [`HALT_FILE`], written before anything else of the file, and no
//! abstention ends there while it stands. One of two things ends it:
//!
//! 1. this directory's execution layer has executed the block itself, with the
//!    result its header names, after the file was made ([`TakenHalt::executed`]);
//! 2. the directory was made from a bundle whose anchor is at or above the block,
//!    on the same chain ([`TakenHalt::covered`]). The anchor's `CommitQC` is
//!    verified at the start. The state root was checked against the anchor's header
//!    by the import, which writes the anchor file only after that. In the old
//!    directory a later state ends nothing; here none of the member's own is left.
//!
//! What ended it is not asked again: the file goes on under another name
//! ([`end`]), and a start with the same handover file does not bring it back. A
//! file that cannot be read stands and has no end.

use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use n42_h2_consensus::N42Header;
use n42_h2_execution::{ElError, ExecutionLayer};
use n42_h2_primitives::consensus::QuorumCertificate;
use serde::{Deserialize, Serialize};

use super::Handover;
use crate::safety_halt::{is_missing, sync_dir, write_durably, TMP_EXTENSION};

/// The file in the new directory.
pub const HALT_FILE: &str = "handover-halt.json";

/// Its name once the halt is over.
pub const ENDED_FILE: &str = "handover-halt.json.settled";

/// A halt that was taken over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakenHalt {
    /// The SHA-256 of the handover file.
    pub file: B256,
    /// The block that was refused.
    pub block: B256,
    /// Its height.
    pub height: u64,
    /// When the handover file was made, Unix milliseconds.
    pub since_ms: u64,
}

/// The halt that `dir` holds. The error says why it cannot be read; it stands all
/// the same.
pub fn standing(dir: &Path) -> Result<Option<TakenHalt>, String> {
    let path = dir.join(HALT_FILE);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    serde_json::from_slice(&raw).map(Some).map_err(|err| format!("{}: {err}", path.display()))
}

/// Notes in `dir`, durably, that the halt is over. Returns the file's new path.
pub fn end(dir: &Path) -> std::io::Result<PathBuf> {
    let ended = dir.join(ENDED_FILE);
    std::fs::rename(dir.join(HALT_FILE), &ended)?;
    sync_dir(dir)?;
    Ok(ended)
}

impl TakenHalt {
    /// The halt that `handover` names.
    pub(super) fn of(handover: &Handover) -> Option<Self> {
        let halt = handover.file.execution_halt?;
        let since_ms = handover.file.created_at.saturating_mul(1_000);
        Some(Self { file: handover.sha256, block: halt.block, height: halt.height, since_ms })
    }

    /// Writes it into the new directory `dir`, durably, unless it is there or is
    /// over there already.
    pub(crate) fn take(&self, dir: &Path) -> std::io::Result<()> {
        let path = dir.join(HALT_FILE);
        if !is_missing(&dir.join(ENDED_FILE)) || standing(dir).is_ok_and(|held| held.as_ref() == Some(self)) {
            // A stop may have come before the name was durable.
            return sync_dir(dir);
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        write_durably(&path, &path.with_extension(TMP_EXTENSION), &bytes, sync_dir)
    }

    /// Whether `el` has executed the block itself since the file was made.
    pub async fn executed<E: ExecutionLayer>(&self, el: &E) -> Result<bool, ElError> {
        crate::execution_halt::executed_since(el, self.block, self.since_ms).await
    }

    /// Whether the bundle this directory was made from covers the block; if not,
    /// why. `qc` is the anchor's `CommitQC`, verified, and `headers` those that came
    /// with it, linked down from its block. The block is one of them, or lies
    /// below them: then the execution layer must not have another one at its
    /// height.
    pub async fn covered<E: ExecutionLayer>(&self, qc: &QuorumCertificate, headers: &[(B256, N42Header)], el: &E) -> Result<(), String> {
        let Some((_, top)) = headers.first().filter(|(hash, _)| *hash == qc.block_hash) else {
            return Err("the bundle's anchor comes without its header".to_owned());
        };
        if top.number < self.height {
            return Err(format!("the bundle's anchor is block {}, below block {}", top.number, self.height));
        }
        let named = headers.iter().find(|(_, header)| header.number == self.height).map(|(hash, _)| *hash);
        let there = match named {
            Some(hash) => Some(hash),
            None => {
                let held = el.block_by_number(self.height).await.map_err(|err| format!("the execution layer gave no answer: {err}"))?;
                held.map(|held| held.header.hash_slow())
            }
        };
        match there {
            Some(hash) if hash != self.block => Err(format!("the bundle's chain has block {hash} at height {}, not {}", self.height, self.block)),
            _ => Ok(()),
        }
    }
}

/// Ends the halt in `dir` where the bundle's `anchor` covers its block, at the
/// start of the node. Returns what to tell the operator, `None` without a halt.
pub async fn settle_by_the_bundle<E: ExecutionLayer>(
    dir: &Path,
    anchor: Option<&(QuorumCertificate, Vec<(B256, N42Header)>)>,
    el: &E,
) -> std::io::Result<Option<String>> {
    let halt = match standing(dir) {
        Ok(None) => return Ok(None),
        Ok(Some(halt)) => halt,
        Err(why) => return Ok(Some(format!("the halt that came with the handover file cannot be read and stands: {why}"))),
    };
    let covered = match anchor {
        Some((qc, headers)) => halt.covered(qc, headers, el).await,
        None => Err("no verified anchor of a bundle is here".to_owned()),
    };
    Ok(Some(match covered {
        Ok(()) => {
            let kept = end(dir)?;
            format!("the halt on block {} at height {} is over: this directory's bundle is above it; kept at {}", halt.block, halt.height, kept.display())
        }
        Err(why) => format!(
            "the member that gave the handover file had halted on block {} at height {}: nothing is signed until this execution layer has \
             executed it ({why})",
            halt.block, halt.height
        ),
    }))
}

#[cfg(test)]
#[path = "halt_tests.rs"]
mod tests;
