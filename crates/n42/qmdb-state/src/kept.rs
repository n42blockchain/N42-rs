// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The entries of a canonical block, kept while the tree stands on another
//! branch.
//!
//! The entry file holds one branch: moving the tree back across a block cuts
//! the block's records off, and the next block writes its own in their place.
//! The database may still have the cut block as its head, and a start
//! rebuilds the tree at that head. So the records are first written to a file
//! of their own beside the entry file, `<entry file>.kept/<number>-<hash>`,
//! and made durable. [`put_back`] writes them into the entry file again when
//! a start finds the database at such a block.

use alloy_primitives::B256;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"N42KEPT1";
/// Magic, parent, where the records start in the entry file, the length and
/// hash of the record that ends there, and the block's state root.
const HEAD: usize = 8 + 32 + 8 + 4 + 32 + 32;

/// A block's records as its file holds them.
#[derive(Debug)]
struct Kept {
    parent: B256,
    start: u64,
    /// The length and hash of the record before `start`; a length of 0 when
    /// there is none in the entry file.
    before: (u32, B256),
    /// The root of the state after the block; zero when it was not known.
    root: B256,
    records: Vec<u8>,
}

fn dir(entries: &Path) -> PathBuf {
    entries.with_extension("kept")
}

fn file(entries: &Path, number: u64, hash: &B256) -> PathBuf {
    dir(entries).join(format!("{number}-{hash:x}"))
}

/// Reads `[start, end)` of the entry file.
fn part(file: &mut File, start: u64, end: u64) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::try_from(end.saturating_sub(start)).map_err(io::Error::other)?];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Keeps the bytes of `entries` from `start` to its end as the records of the
/// block `(number, hash)`. They are durable on return. `last` is where the
/// record before them starts, if it is in the file. A block is kept with the
/// same bytes every time it is applied, at the same place (compaction leaves
/// the main file's offsets alone); a file that says otherwise is replaced.
pub(crate) fn keep(
    entries: &Path,
    (number, hash): (u64, B256),
    parent: B256,
    start: u64,
    last: Option<u64>,
    root: B256,
) -> io::Result<()> {
    let path = file(entries, number, &hash);
    let mut from = File::open(entries)?;
    let before = part(&mut from, last.unwrap_or(start), start)?;
    from.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::with_capacity(HEAD + (from.metadata()?.len().saturating_sub(start)) as usize + 32);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(parent.as_slice());
    bytes.extend_from_slice(&start.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(before.len()).map_err(io::Error::other)?.to_le_bytes());
    bytes.extend_from_slice(alloy_primitives::keccak256(&before).as_slice());
    bytes.extend_from_slice(root.as_slice());
    from.read_to_end(&mut bytes)?;
    let sum = alloy_primitives::keccak256(&bytes);
    bytes.extend_from_slice(sum.as_slice());
    if std::fs::read(&path).is_ok_and(|held| held == bytes) {
        return Ok(());
    }
    let dir = dir(entries);
    std::fs::create_dir_all(&dir)?;
    let part = dir.join("part");
    let mut to = File::create(&part)?;
    to.write_all(&bytes)?;
    to.sync_all()?;
    std::fs::rename(&part, &path)?;
    File::open(&dir)?.sync_all()?;
    if let Some(above) = dir.parent() {
        File::open(above)?.sync_all()?;
    }
    Ok(())
}

/// Reads a kept block; `None` if there is none.
fn read(path: &Path) -> io::Result<Option<Kept>> {
    let mut bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let damaged = || io::Error::new(io::ErrorKind::InvalidData, format!("{} is damaged", path.display()));
    let end = bytes.len().checked_sub(32).filter(|end| *end >= HEAD).ok_or_else(damaged)?;
    if alloy_primitives::keccak256(&bytes[..end]).as_slice() != &bytes[end..] || &bytes[..8] != MAGIC {
        return Err(damaged());
    }
    let parent = B256::from_slice(&bytes[8..40]);
    let start = u64::from_le_bytes(bytes[40..48].try_into().map_err(|_| damaged())?);
    let length = u32::from_le_bytes(bytes[48..52].try_into().map_err(|_| damaged())?);
    let before = (length, B256::from_slice(&bytes[52..84]));
    let root = B256::from_slice(&bytes[84..HEAD]);
    bytes.truncate(end);
    bytes.drain(..HEAD);
    Ok(Some(Kept { parent, start, before, root, records: bytes }))
}

/// What [`put_back`] found and did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PutBack {
    /// How many blocks were written into the entry file.
    pub written: usize,
    /// The state root of the block, if it is kept and its root was known.
    pub root: Option<B256>,
}

/// Makes the entry file hold the records of the block `(number, hash)` again,
/// and those of the kept blocks below it, if they were cut off it. Nothing is
/// written when the block is not kept or its records stand in the file. The
/// file is not cut either when what stands before the kept records is not
/// what stood there. A kept block's records are durable in the file on return.
///
/// The kept files stay, so a start that ends in the middle of the writing is
/// followed by one that does it again.
pub fn put_back(entries: &Path, (mut number, mut hash): (u64, B256)) -> io::Result<PutBack> {
    let mut blocks = Vec::new();
    while let Some(kept) = read(&file(entries, number, &hash))? {
        hash = kept.parent;
        blocks.push(kept);
        let Some(below) = number.checked_sub(1) else { break };
        number = below;
    }
    let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidData, why.to_owned()));
    let Some(&Kept { start: lowest, before: (length, before), .. }) = blocks.last() else { return Ok(PutBack::default()) };
    let root = blocks.first().map(|kept| kept.root).filter(|root| !root.is_zero());
    let mut whole = Vec::new();
    for kept in blocks.iter().rev() {
        if kept.start != lowest + whole.len() as u64 {
            return refuse("the kept blocks do not follow one another");
        }
        whole.extend_from_slice(&kept.records);
    }
    let mut file = OpenOptions::new().read(true).write(true).open(entries)?;
    if file.metadata()?.len() < lowest {
        return refuse("the entry file ends before the kept blocks");
    }
    let Some(last) = lowest.checked_sub(length.into()) else { return refuse("the kept blocks name no place") };
    let stands = part(&mut file, last, lowest)?;
    // A compaction may have punched the record since: it reads as zeros.
    if alloy_primitives::keccak256(&stands) != before && stands.iter().any(|byte| *byte != 0) {
        return refuse("the entry file holds other records before the kept blocks");
    }
    file.seek(SeekFrom::Start(lowest))?;
    let mut held = Vec::with_capacity(whole.len());
    (&mut file).take(whole.len() as u64).read_to_end(&mut held)?;
    if held == whole {
        // They may be from a start that ended before it synced them.
        file.sync_all()?;
        return Ok(PutBack { written: 0, root });
    }
    file.set_len(lowest)?;
    file.seek(SeekFrom::Start(lowest))?;
    file.write_all(&whole)?;
    file.sync_all()?;
    Ok(PutBack { written: blocks.len(), root })
}

/// Drops the kept blocks below `number` (all of them with `u64::MAX`).
pub fn forget_below(entries: &Path, number: u64) -> io::Result<()> {
    let files = match std::fs::read_dir(dir(entries)) {
        Ok(files) => files,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for file in files {
        let file = file?;
        let name = file.file_name();
        let at = name.to_str().and_then(|name| name.split_once('-')).and_then(|(at, _)| at.parse::<u64>().ok());
        if at.is_some_and(|at| at < number) {
            std::fs::remove_file(file.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(byte: u8) -> B256 {
        B256::repeat_byte(byte)
    }

    /// An entry file of `one`, `two` and `three` with the last two kept as
    /// blocks 2 and 3 of the parent block 1.
    fn made(name: &str) -> (PathBuf, Vec<u8>) {
        let dir = std::env::temp_dir().join(format!("n42-kept-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let entries = dir.join("entries.log");
        std::fs::write(&entries, b"onetwothree").unwrap();
        keep(&entries, (3, h(3)), h(2), 6, Some(3), h(0x33)).unwrap();
        std::fs::write(&entries, b"onetwo").unwrap();
        keep(&entries, (2, h(2)), h(1), 3, Some(0), h(0x22)).unwrap();
        (entries, b"onetwothree".to_vec())
    }

    #[test]
    fn the_writing_back_ends_anywhere_and_is_done_again() {
        let (entries, whole) = made("again");
        // Another branch in the place; cut; and written up to any byte.
        let mut states = vec![b"oneANOTHERBRANCH".to_vec(), b"onetwoELSE".to_vec()];
        states.extend((3..whole.len()).map(|to| whole[..to].to_vec()));
        for state in states {
            std::fs::write(&entries, &state).unwrap();
            assert_eq!(put_back(&entries, (3, h(3))).unwrap(), PutBack { written: 2, root: Some(h(0x33)) }, "{state:?}");
            assert_eq!(std::fs::read(&entries).unwrap(), whole);
        }
        assert_eq!(put_back(&entries, (3, h(3))).unwrap(), PutBack { written: 0, root: Some(h(0x33)) }, "it stands");
        std::fs::write(&entries, b"onetwothreefour").unwrap();
        assert_eq!(put_back(&entries, (3, h(3))).unwrap().written, 0, "with more behind it");
        assert_eq!(put_back(&entries, (1, h(1))).unwrap(), PutBack::default(), "not kept");
        assert_eq!(std::fs::read(&entries).unwrap(), b"onetwothreefour");
        let _ = std::fs::remove_dir_all(entries.parent().unwrap());
    }

    #[test]
    fn a_file_that_does_not_fit_is_not_cut() {
        let (entries, _) = made("no-fit");
        for state in [&b"oXeANOTHERBRANCH"[..], b"on"] {
            std::fs::write(&entries, state).unwrap();
            assert!(put_back(&entries, (3, h(3))).is_err());
            assert_eq!(std::fs::read(&entries).unwrap(), state);
        }
        // The record before was punched by a compaction.
        std::fs::write(&entries, b"\0\0\0ANOTHER").unwrap();
        assert_eq!(put_back(&entries, (3, h(3))).unwrap().written, 2);
        assert_eq!(std::fs::read(&entries).unwrap(), b"\0\0\0twothree");
        // Kept blocks with a gap between them.
        std::fs::write(&entries, b"onetwothree").unwrap();
        keep(&entries, (2, h(2)), h(1), 9, None, h(0x22)).unwrap();
        std::fs::write(&entries, b"oneANOTHERBRANCH").unwrap();
        assert!(put_back(&entries, (3, h(3))).is_err());
        assert_eq!(std::fs::read(&entries).unwrap(), b"oneANOTHERBRANCH");
        let _ = std::fs::remove_dir_all(entries.parent().unwrap());
    }

    #[test]
    fn a_block_kept_with_other_bytes_or_another_place_is_replaced() {
        let (entries, _) = made("replaced");
        std::fs::write(&entries, b"ONE!two").unwrap();
        keep(&entries, (2, h(2)), h(1), 4, Some(0), B256::ZERO).unwrap();
        std::fs::write(&entries, b"ONE!other").unwrap();
        assert_eq!(put_back(&entries, (2, h(2))).unwrap(), PutBack { written: 1, root: None });
        assert_eq!(std::fs::read(&entries).unwrap(), b"ONE!two");
        let _ = std::fs::remove_dir_all(entries.parent().unwrap());
    }

    #[test]
    fn a_file_that_cannot_be_written_stays_and_the_next_start_does_it() {
        use std::os::unix::fs::PermissionsExt;
        let (entries, whole) = made("read-only");
        std::fs::write(&entries, b"oneANOTHERBRANCH").unwrap();
        std::fs::set_permissions(&entries, std::fs::Permissions::from_mode(0o400)).unwrap();
        // Root writes it all the same.
        if put_back(&entries, (3, h(3))).is_err() {
            assert_eq!(std::fs::read(&entries).unwrap(), b"oneANOTHERBRANCH");
        }
        std::fs::set_permissions(&entries, std::fs::Permissions::from_mode(0o600)).unwrap();
        put_back(&entries, (3, h(3))).unwrap();
        assert_eq!(std::fs::read(&entries).unwrap(), whole);
        let _ = std::fs::remove_dir_all(entries.parent().unwrap());
    }

    #[test]
    fn kept_blocks_below_a_number_go() {
        let (entries, _) = made("forget");
        forget_below(&entries, 3).unwrap();
        assert!(!file(&entries, 2, &h(2)).exists() && file(&entries, 3, &h(3)).exists());
        forget_below(&entries, u64::MAX).unwrap();
        assert!(!file(&entries, 3, &h(3)).exists());
        let _ = std::fs::remove_dir_all(entries.parent().unwrap());
    }
}
