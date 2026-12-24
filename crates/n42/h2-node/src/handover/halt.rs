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
//!    result its header names, while the member waited
//!    ([`crate::execution_halt::executed_after`]);
//! 2. the directory was made from a bundle whose anchor is at or above the block
//!    ([`TakenHalt::covered`]), and the file holds the commit certificate that
//!    names the block itself: two committed blocks are on one chain. Both
//!    certificates are verified at the start. Without the block's own one the
//!    bundle ends nothing. The state root was checked against the anchor's header
//!    by the import, which writes the anchor file only after that. In the old
//!    directory a later state ends nothing; here none of the member's own is left.
//!
//! What ended it is not asked again: the file goes on under another name
//! ([`end`]), and a start with the same handover file does not bring it back. A
//! file that cannot be read stands and has no end.

use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use n42_h2_consensus::N42Header;
use n42_h2_execution::ExecutionLayer;
use n42_h2_primitives::consensus::QuorumCertificate;
use serde::{Deserialize, Serialize};

use super::verify::HaltedBlock;
use super::Member;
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
    /// The commit certificate that names it, if the file held one.
    pub qc: Option<QuorumCertificate>,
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
    /// The halt that the handover file with this SHA-256 names.
    pub(super) fn of(file: B256, halted: &HaltedBlock) -> Self {
        Self { file, block: halted.block, height: halted.height, qc: halted.qc.clone() }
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

    /// Whether the bundle this directory was made from covers the block; if not,
    /// why. `qc` is the anchor's `CommitQC`, verified, and `headers` those that came
    /// with it, linked down from its block. The block's own certificate has to
    /// verify for `member`, and neither those headers nor the execution layer may
    /// have another block at its height.
    pub async fn covered<E: ExecutionLayer>(
        &self,
        member: &Member,
        qc: &QuorumCertificate,
        headers: &[(B256, N42Header)],
        el: &E,
    ) -> Result<(), String> {
        let Some(own) = &self.qc else {
            return Err("the handover file held no commit certificate of that block itself, so a bundle above it does not end this".to_owned());
        };
        member.check_commit_of(own, self.block).map_err(|err| format!("the block's own certificate: {err}"))?;
        let Some((_, top)) = headers.first().filter(|(hash, _)| *hash == qc.block_hash) else {
            return Err("the bundle's anchor comes without its header".to_owned());
        };
        if top.number < self.height {
            return Err(format!("the bundle's anchor is block {}, below block {}", top.number, self.height));
        }
        let named = headers.iter().find(|(_, header)| header.number == self.height).map(|(hash, _)| *hash);
        if let Some(hash) = named.filter(|hash| *hash != self.block) {
            return Err(format!("the bundle's chain has block {hash} at height {}, not {}", self.height, self.block));
        }
        let held = el.block_by_number(self.height).await.map_err(|err| format!("the execution layer gave no answer: {err}"))?;
        match held.map(|held| held.header.hash_slow()) {
            Some(hash) if hash != self.block => {
                Err(format!("the execution layer has block {hash} at height {}, not {}", self.height, self.block))
            }
            _ => Ok(()),
        }
    }
}

/// Ends the halt in `dir` where the bundle's `anchor` covers its block, at the
/// start of the node. Returns what to tell the operator, `None` without a halt.
pub async fn settle_by_the_bundle<E: ExecutionLayer>(
    dir: &Path,
    member: &Member,
    anchor: Option<&(QuorumCertificate, Vec<(B256, N42Header)>)>,
    el: &E,
) -> std::io::Result<Option<String>> {
    let halt = match standing(dir) {
        Ok(None) => return Ok(None),
        Ok(Some(halt)) => halt,
        Err(why) => return Ok(Some(format!("the halt that came with the handover file cannot be read and stands: {why}"))),
    };
    let covered = match anchor {
        Some((qc, headers)) => halt.covered(member, qc, headers, el).await,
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
