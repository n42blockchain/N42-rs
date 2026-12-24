// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a sealed directory says about its handover file: which one it gave,
//! and which new directory took it.
//!
//! `handed-over` is written before the file is given out. It holds the file
//! whole behind two lines of text, so an export made again gives the same bytes
//! or none. `handover-used` is written by the start that takes the file, after
//! the new directory holds a random token and before anything is taken over; it
//! names the file and that token, and is never written over. From then on the
//! file is for the directory with the token alone.

use std::io::Write as _;
use std::path::Path;

use alloy_primitives::B256;

use super::sha256;
use crate::persistence::{crc32, io, sync_parent, StoreError, HANDED_OVER_FILE};

/// The note of use in the sealed directory.
pub(crate) const USED_FILE: &str = "handover-used";
const USED_MAGIC: &[u8; 8] = b"N42HUSE1";
const USED_LEN: usize = 8 + 32 + 32 + 4;

const MARK_LINE: &str = "a handover file was written from this directory; do not start it again\n";

/// The bytes of `handed-over` for the handover file `json`.
pub(crate) fn mark_bytes(json: &[u8]) -> Vec<u8> {
    let mut out = MARK_LINE.as_bytes().to_vec();
    out.extend_from_slice(format!("sha256 {}\n", sha256(json)).as_bytes());
    out.extend_from_slice(json);
    out
}

/// The handover file that the sealed directory `dir` gave, or was about to
/// give. `None` without the mark.
pub(crate) fn given_file(dir: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    let path = dir.join(HANDED_OVER_FILE);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(&path)(error)),
    };
    let json = raw.strip_prefix(MARK_LINE.as_bytes()).and_then(|rest| {
        let end = rest.iter().position(|byte| *byte == b'\n')?;
        let (line, json) = (&rest[..end], &rest[end + 1..]);
        (line == format!("sha256 {}", sha256(json)).as_bytes()).then(|| json.to_vec())
    });
    json.map(Some).ok_or_else(|| io(&path)(std::io::Error::other("it does not hold the handover file that was written from this directory")))
}

/// Which directory took the handover file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Used {
    /// The SHA-256 of the file.
    pub(crate) file: B256,
    /// The token of the new directory.
    pub(crate) token: B256,
}

/// The note of use of the sealed directory `dir`.
pub(crate) fn read_used(dir: &Path) -> Result<Option<Used>, StoreError> {
    let path = dir.join(USED_FILE);
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(&path)(error)),
    };
    let whole = raw.len() == USED_LEN && raw[..8] == *USED_MAGIC && raw[72..] == crc32(&raw[..72]).to_le_bytes();
    if !whole {
        return Err(io(&path)(std::io::Error::other("it does not say which directory took the handover file")));
    }
    Ok(Some(Used { file: B256::from_slice(&raw[8..40]), token: B256::from_slice(&raw[40..72]) }))
}

/// Writes the note of use, durably. Of two starts at once one makes it; a note
/// that is there is never changed.
pub(crate) fn write_used(dir: &Path, used: Used) -> Result<(), StoreError> {
    let path = dir.join(USED_FILE);
    #[cfg(test)]
    crate::persistence::write_cut::next(&path)?;
    let mut raw = USED_MAGIC.to_vec();
    raw.extend_from_slice(used.file.as_slice());
    raw.extend_from_slice(used.token.as_slice());
    let crc = crc32(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    // One name for each directory that tries.
    let temp = dir.join(format!("{USED_FILE}-{:x}.tmp", used.token));
    let write = || {
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        // Fails when the note is there.
        let linked = std::fs::hard_link(&temp, &path);
        std::fs::remove_file(&temp)?;
        linked
    };
    write().map_err(io(&path))?;
    sync_parent(&path)
}
