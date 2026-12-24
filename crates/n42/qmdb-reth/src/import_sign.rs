// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The sign a state import (`n42-init-snapshot init`) keeps in the QMDB
//! directory: `unfinished` from before the first write to the datadir until
//! everything is written and checked, then `imported <number> <hash>` until
//! the node has recorded the root of a head of its own. A datadir whose
//! import is unfinished, or was refused, starts nothing, not even genesis.

use alloy_primitives::B256;
use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

/// The sign, inside the QMDB directory.
pub const SIGN_FILE: &str = "IMPORT-STATE";
/// Why an import refused this datadir, inside the QMDB directory.
pub const REFUSED_FILE: &str = "INIT-REFUSED";
const UNFINISHED: &str = "unfinished";
/// What to do with a datadir an import left unusable, and with the consensus
/// datadir beside it.
pub const WAY_OUT: &str = "import again into a new empty directory; take a new empty consensus directory as well, but \
                           only if the old one holds no vote-log.bin and no journal: one with a vote log is never \
                           emptied, ask first";

/// What [`SIGN_FILE`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSign {
    /// The import has not ended.
    Unfinished,
    /// The import ended at this head; the node has recorded none of its own.
    Imported(u64, B256),
}

/// Writes `path` whole or not at all, durably: a temporary file, synced,
/// renamed, and the directory synced.
pub fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    let mut file = fs::File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temp, path)?;
    path.parent().map_or(Ok(()), sync_dir)
}

/// Makes a directory's names durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Marks the datadir of `qmdb_dir` as under import, durably, the directories
/// made on the way included.
pub fn begin(qmdb_dir: &Path) -> io::Result<()> {
    let made: Vec<_> = qmdb_dir.ancestors().take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists()).collect();
    fs::create_dir_all(qmdb_dir)?;
    write_synced(&qmdb_dir.join(SIGN_FILE), format!("{UNFINISHED}\n").as_bytes())?;
    for dir in made {
        match dir.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => sync_dir(parent)?,
            _ => sync_dir(Path::new("."))?,
        }
    }
    Ok(())
}

/// The import's last step: everything is written and checked.
pub fn finish(qmdb_dir: &Path, head: (u64, B256)) -> io::Result<()> {
    write_synced(&qmdb_dir.join(SIGN_FILE), format!("imported {} {}\n", head.0, head.1).as_bytes())
}

/// The sign of `qmdb_dir`; a file that says neither thing is an error.
pub fn read(qmdb_dir: &Path) -> Result<Option<ImportSign>, String> {
    let text = match fs::read_to_string(qmdb_dir.join(SIGN_FILE)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{SIGN_FILE} could not be read: {error}")),
    };
    let words: Vec<_> = text.split_whitespace().collect();
    let sign = match words[..] {
        [UNFINISHED] => Some(ImportSign::Unfinished),
        ["imported", number, hash] => {
            number.parse().ok().zip(hash.parse().ok()).map(|(number, hash)| ImportSign::Imported(number, hash))
        }
        _ => None,
    };
    sign.map(Some).ok_or_else(|| format!("{SIGN_FILE} says {text:?}"))
}

/// Refuses a datadir an import left unfinished or refused, naming the way
/// out.
pub fn check_startable(qmdb_dir: &Path) -> Result<(), String> {
    let refused = qmdb_dir.join(REFUSED_FILE);
    if refused.try_exists().map_err(|error| format!("{}: {error}", refused.display()))? {
        return Err(format!("the import into this datadir was refused ({}); {WAY_OUT}", refused.display()));
    }
    match read(qmdb_dir) {
        Ok(None | Some(ImportSign::Imported(..))) => Ok(()),
        Ok(Some(ImportSign::Unfinished)) => Err(format!(
            "the import into this datadir did not finish ({}); {WAY_OUT}",
            qmdb_dir.join(SIGN_FILE).display()
        )),
        Err(reason) => Err(format!("{}: {reason}; {WAY_OUT}", qmdb_dir.display())),
    }
}
