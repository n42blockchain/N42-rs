// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `committed-head.bin`: the committed head C of a validator, kept in its
//! consensus datadir beside (not inside) `consensus-checkpoint.json`, so a
//! reset of the checkpoint leaves it.
//!
//! Exactly two writers: the service's commit step (after the commit passed
//! the conflict check and before the checkpoint is saved) and
//! `n42-init-snapshot` with a bundle's anchor once it verified on the commit
//! domain against the genesis set. Every reader re-verifies the QC; the
//! height in the file is a hint for operators, never used for a decision
//! (heights come from hash-checked headers).
//!
//! Layout: `N42CHD01` | height (u64 BE, `u64::MAX` = unknown) | block hash
//! (32) | QC length (u32 BE) | the QC in gov5's H2 wire encoding |
//! keccak-256 of everything before it.

use std::path::{Path, PathBuf};

use alloy_primitives::{keccak256, B256};

/// The file's name in the validator's consensus datadir.
pub const MARKER_FILE: &str = "committed-head.bin";

const MAGIC: &[u8; 8] = b"N42CHD01";

/// The largest QC accepted (a profile-1 QC is a few hundred bytes).
pub const MAX_QC_BYTES: usize = 64 * 1024;

/// One committed head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    /// The committed block.
    pub hash: B256,
    /// Its height when known (a hint only).
    pub height: Option<u64>,
    /// The CommitQC naming `hash`, gov5 H2 wire encoding.
    pub qc: Vec<u8>,
}

impl Marker {
    /// The file bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 8 + 32 + 4 + self.qc.len() + 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.height.unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(self.hash.as_slice());
        out.extend_from_slice(&(self.qc.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.qc);
        let sum = keccak256(&out);
        out.extend_from_slice(sum.as_slice());
        out
    }

    /// Parses the file bytes strictly (magic, bounds, checksum, no trailing
    /// bytes). The QC is not verified here.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        const HEAD: usize = 8 + 8 + 32 + 4;
        if bytes.len() < HEAD + 32 {
            return Err(format!("{} bytes, shorter than the smallest marker", bytes.len()));
        }
        if &bytes[..8] != MAGIC {
            return Err("bad magic".to_owned());
        }
        let len = u32::from_be_bytes(bytes[48..52].try_into().map_err(|_| "length")?) as usize;
        if len > MAX_QC_BYTES {
            return Err(format!("QC of {len} bytes, over the {MAX_QC_BYTES}-byte bound"));
        }
        if bytes.len() != HEAD + len + 32 {
            return Err(format!("{} bytes, expected {}", bytes.len(), HEAD + len + 32));
        }
        let (body, sum) = bytes.split_at(HEAD + len);
        if keccak256(body).as_slice() != sum {
            return Err("checksum mismatch".to_owned());
        }
        let height = u64::from_be_bytes(bytes[8..16].try_into().map_err(|_| "height")?);
        Ok(Self {
            hash: B256::from_slice(&bytes[16..48]),
            height: (height != u64::MAX).then_some(height),
            qc: bytes[HEAD..HEAD + len].to_vec(),
        })
    }
}

/// The marker's path under `datadir`.
pub fn marker_path(datadir: &Path) -> PathBuf {
    datadir.join(MARKER_FILE)
}

/// Reads the marker: `Ok(None)` when there is none, `Err` for a file that
/// cannot be read or parsed.
pub fn read(path: &Path) -> Result<Option<Marker>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    Marker::decode(&bytes).map(Some).map_err(|err| format!("{}: {err}", path.display()))
}

/// Writes the marker durably: a temporary file written and fsynced, renamed
/// over, the directory fsynced. An error means the marker may be the old
/// one; the caller fails closed.
pub fn write(path: &Path, marker: &Marker) -> std::io::Result<()> {
    write_durably(path, &marker.encode())
}

/// See [`write`].
pub(crate) fn write_durably(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let dir = path.parent().ok_or_else(|| std::io::Error::other("marker path has no directory"))?;
    let tmp = path.with_extension("bin.tmp");
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marker_round_trips_and_any_damage_is_refused() {
        let marker = Marker { hash: B256::repeat_byte(7), height: Some(14_700_663), qc: vec![1, 2, 3, 4] };
        let bytes = marker.encode();
        assert_eq!(Marker::decode(&bytes).unwrap(), marker);
        let unknown = Marker { height: None, ..marker.clone() };
        assert_eq!(Marker::decode(&unknown.encode()).unwrap().height, None);
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(Marker::decode(&bad).is_err(), "flip at {at} accepted");
        }
        assert!(Marker::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes;
        long.push(0);
        assert!(Marker::decode(&long).is_err());
    }

    #[test]
    fn write_then_read_and_a_missing_file_is_none() {
        let dir = std::env::temp_dir().join(format!("n42-chmarker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = marker_path(&dir);
        assert_eq!(read(&path).unwrap(), None);
        let marker = Marker { hash: B256::repeat_byte(9), height: None, qc: vec![5; 10] };
        write(&path, &marker).unwrap();
        assert_eq!(read(&path).unwrap(), Some(marker));
        std::fs::write(&path, b"garbage").unwrap();
        assert!(read(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
