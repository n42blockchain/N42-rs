// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `first-commit.bin`: the first commit after a start that found none, and the
//! locks it is still compared with, beside the committed-head marker. There
//! only while headers between them are missing: written when the execution
//! layer's chain joined the commit to the lock and whenever the locks change,
//! before the marker names a later commit; removed when the headers have
//! decided, or once a halt they led to is on disk.
//!
//! Every reader verifies the certificates again, and headers bound by hashes
//! decide. So a version that does not know the file and runs in between does
//! no harm: it compares less, and what it leaves here still holds.
//!
//! Layout: `N42FCM01` | the commit's height (u64 BE, a hash-checked header's
//! when written) | the CommitQC (u32 BE length, gov5's H2 wire encoding) | the
//! number of locks (one byte, 1 to [`MAX_LOCKS`]) | per lock: 1 when the
//! execution layer's chain joined it, else 0, and its certificate of either
//! round as above | keccak-256 of everything before it.

use std::path::{Path, PathBuf};

use alloy_primitives::keccak256;

use crate::committed_head_marker::{write_durably, MAX_QC_BYTES};

/// The file's name in the validator's consensus datadir.
pub const FIRST_COMMIT_FILE: &str = "first-commit.bin";

const MAGIC: &[u8; 8] = b"N42FCM01";

/// Locks compared at most with the first commit at one time.
pub const MAX_LOCKS: usize = 8;

/// The commit and the locks compared with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstCommitRecord {
    /// The commit's height.
    pub height: u64,
    /// Its CommitQC, gov5 H2 wire encoding.
    pub commit: Vec<u8>,
    /// Whether the execution layer's chain joined the lock to the commit, and
    /// the lock's certificate.
    pub locks: Vec<(bool, Vec<u8>)>,
}

impl FirstCommitRecord {
    /// The file bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        let put = |out: &mut Vec<u8>, qc: &[u8]| {
            out.extend_from_slice(&(qc.len() as u32).to_be_bytes());
            out.extend_from_slice(qc);
        };
        out.extend_from_slice(&self.height.to_be_bytes());
        put(&mut out, &self.commit);
        out.push(self.locks.len() as u8);
        for (joined, qc) in &self.locks {
            out.push(u8::from(*joined));
            put(&mut out, qc);
        }
        let sum = keccak256(&out);
        out.extend_from_slice(sum.as_slice());
        out
    }

    /// Parses the file bytes strictly (magic, bounds, checksum, no trailing
    /// bytes). The certificates are not verified here.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        fn take<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], String> {
            let (taken, left) = rest.split_at_checked(len).ok_or("cut short")?;
            *rest = left;
            Ok(taken)
        }
        fn qc(rest: &mut &[u8]) -> Result<Vec<u8>, String> {
            let len = u32::from_be_bytes(take(rest, 4)?.try_into().map_err(|_| "length")?) as usize;
            if len > MAX_QC_BYTES {
                return Err(format!("QC of {len} bytes, over the {MAX_QC_BYTES}-byte bound"));
            }
            Ok(take(rest, len)?.to_vec())
        }
        let (mut rest, sum) = bytes.split_at_checked(bytes.len().saturating_sub(32)).ok_or("cut short")?;
        if keccak256(rest).as_slice() != sum {
            return Err("checksum mismatch".to_owned());
        }
        if take(&mut rest, 8)? != MAGIC {
            return Err("bad magic".to_owned());
        }
        let height = u64::from_be_bytes(take(&mut rest, 8)?.try_into().map_err(|_| "height")?);
        let commit = qc(&mut rest)?;
        let count = take(&mut rest, 1)?[0] as usize;
        if !(1..=MAX_LOCKS).contains(&count) {
            return Err(format!("{count} locks"));
        }
        let mut locks = Vec::with_capacity(count);
        for _ in 0..count {
            let joined = match take(&mut rest, 1)? {
                [0] => false,
                [1] => true,
                _ => return Err("bad flag".to_owned()),
            };
            locks.push((joined, qc(&mut rest)?));
        }
        if !rest.is_empty() {
            return Err("trailing bytes".to_owned());
        }
        Ok(Self { height, commit, locks })
    }
}

/// The path of the file beside the marker at `marker`.
pub fn first_commit_path(marker: &Path) -> PathBuf {
    marker.with_file_name(FIRST_COMMIT_FILE)
}

/// Reads the file as the marker is read: `Ok(None)` when there is none (a
/// temporary file alone is none: that write never ended, and nothing was
/// written after it), `Err` for one that cannot be read or parsed.
pub fn read(path: &Path) -> Result<Option<FirstCommitRecord>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    FirstCommitRecord::decode(&bytes).map(Some).map_err(|err| format!("{}: {err}", path.display()))
}

/// Writes the file durably, as the marker is written.
pub fn write(path: &Path, record: &FirstCommitRecord) -> std::io::Result<()> {
    write_durably(path, &record.encode())
}

/// Moves a file that cannot be read aside, before another is written in its
/// place: to `first-commit.bin.damaged`, or the first free one of
/// `first-commit.bin.damaged.1` and on. Returns where it is now; none when it is gone already.
pub fn set_aside(path: &Path) -> std::io::Result<Option<PathBuf>> {
    let dir = path.parent().ok_or_else(|| std::io::Error::other("the file has no directory"))?;
    let names = std::iter::once(format!("{FIRST_COMMIT_FILE}.damaged"))
        .chain((1..1_000).map(|at| format!("{FIRST_COMMIT_FILE}.damaged.{at}")));
    for kept in names.map(|name| dir.join(name)) {
        match std::fs::symlink_metadata(&kept) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::rename(path, &kept) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    moved => moved?,
                }
                std::fs::File::open(dir)?.sync_all()?;
                return Ok(Some(kept));
            }
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::other("too many damaged records in the directory"))
}

/// Removes the file, the directory synced.
pub fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        removed => removed?,
    }
    let dir = path.parent().ok_or_else(|| std::io::Error::other("the file has no directory"))?;
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_round_trips_and_any_damage_is_refused() {
        let record = FirstCommitRecord { height: 14_700_663, commit: vec![1, 2, 3], locks: vec![(true, vec![4; 5]), (false, vec![6])] };
        let bytes = record.encode();
        assert_eq!(FirstCommitRecord::decode(&bytes).unwrap(), record);
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(FirstCommitRecord::decode(&bad).is_err(), "flip at {at} accepted");
            assert!(FirstCommitRecord::decode(&bytes[..at]).is_err(), "cut at {at} accepted");
        }
        for count in [0, MAX_LOCKS + 1] {
            let wrong = FirstCommitRecord { locks: vec![(false, vec![1]); count], ..record.clone() };
            assert!(FirstCommitRecord::decode(&wrong.encode()).is_err(), "{count} locks");
        }
    }

    #[test]
    fn write_read_and_remove() {
        let dir = std::env::temp_dir().join(format!("n42-first-commit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = first_commit_path(&dir.join(crate::committed_head_marker::MARKER_FILE));
        assert_eq!(read(&path).unwrap(), None);
        remove(&path).unwrap();
        // A write that never ended is none, and the next one replaces it.
        std::fs::write(path.with_extension("bin.tmp"), b"N42F").unwrap();
        assert_eq!(read(&path).unwrap(), None);
        let record = FirstCommitRecord { height: 9, commit: vec![5; 10], locks: vec![(true, vec![7])] };
        write(&path, &record).unwrap();
        assert_eq!(read(&path).unwrap(), Some(record));
        assert!(!path.with_extension("bin.tmp").exists());
        std::fs::write(&path, b"garbage").unwrap();
        assert!(read(&path).is_err());
        remove(&path).unwrap();
        assert_eq!(read(&path).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_moved_away_already_is_done() {
        let dir = std::env::temp_dir().join(format!("n42-first-commit-aside-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = first_commit_path(&dir.join(crate::committed_head_marker::MARKER_FILE));
        assert_eq!(set_aside(&path).unwrap(), None);
        for name in ["first-commit.bin.damaged", "first-commit.bin.damaged.1"] {
            std::fs::write(&path, name).unwrap();
            assert_eq!(set_aside(&path).unwrap(), Some(dir.join(name)));
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), name.as_bytes());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
