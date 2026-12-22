// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Commits not yet checked for conflict, kept across a restart (durability
//! audit 2026-12-22 F6).
//!
//! A live commit whose block's height is not known here cannot be checked
//! against this node's committed chain (`commitConflictsWithFloor`) until
//! the header arrives, but the checkpoint is written with it all the same.
//! Kept only in memory, the pending check and the committed record it is
//! checked against were lost by a restart in between: the restarted node's
//! only committed record was the unchecked commit, so a conflicting one
//! could no longer be detected. This file holds both -- the highest commit
//! that was checked (its height and QC) and the unchecked commits -- written
//! durably before the checkpoint, read back at start, removed once nothing
//! is pending. It changes nothing a node signs; only what it can detect.

use std::path::{Path, PathBuf};

use n42_h2_primitives::consensus::QuorumCertificate;
use serde::{Deserialize, Serialize};

/// The file's name in the validator's datadir.
pub const FILE: &str = "unchecked-commits.json";

/// The file in `datadir`.
pub fn path_in(datadir: &Path) -> PathBuf {
    datadir.join(FILE)
}

/// What the file holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncheckedCommits {
    /// The highest commit this node checked, `(height, QC)`: what an
    /// unchecked commit is checked against after a restart.
    pub checked: Option<(u64, QuorumCertificate)>,
    /// Commits decided before their block's height was known here.
    pub unchecked: Vec<QuorumCertificate>,
}

/// Writes `record` at `path` durably (a temporary file, synced, renamed, the
/// directory synced), or removes the file when nothing is unchecked.
pub fn store(path: &Path, record: &UncheckedCommits) -> std::io::Result<()> {
    if record.unchecked.is_empty() {
        return match std::fs::remove_file(path) {
            Ok(()) => crate::safety_halt::sync_dir(path.parent().unwrap_or_else(|| Path::new("."))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
    }
    let bytes = serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?;
    crate::safety_halt::write_durably(path, &path.with_extension("json.tmp"), &bytes, crate::safety_halt::sync_dir)
}

/// The record at `path`; `Ok(None)` when there is no file.
pub fn load(path: &Path) -> Result<Option<UncheckedCommits>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|err| format!("{}: {err}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("{}: {err}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;

    #[test]
    fn the_record_round_trips_and_an_empty_one_removes_the_file() {
        let dir = tempfile::tempdir().expect("a dir");
        let path = path_in(dir.path());
        assert_eq!(load(&path), Ok(None));
        let mut qc = QuorumCertificate::genesis();
        qc.view = 7;
        qc.block_hash = B256::repeat_byte(7);
        let record = UncheckedCommits { checked: Some((3, QuorumCertificate::genesis())), unchecked: vec![qc] };
        store(&path, &record).expect("stored");
        assert_eq!(load(&path), Ok(Some(record)));
        store(&path, &UncheckedCommits { checked: None, unchecked: Vec::new() }).expect("removed");
        assert!(!path.exists());
        store(&path, &UncheckedCommits { checked: None, unchecked: Vec::new() }).expect("nothing to remove");
        std::fs::write(&path, b"{").expect("torn");
        assert!(load(&path).is_err());
    }
}
