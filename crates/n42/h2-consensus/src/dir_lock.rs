// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One writer for a validator's consensus directory: an exclusive advisory
//! lock on `consensus.lock` in it, held for as long as the [`DirLock`] lives.
//!
//! The lock belongs to the open file, so it ends with the process, however
//! that ends; the file itself stays and says nothing. It is no part of the
//! journal: it holds only the process id of the last holder, for the message
//! of a refused start. Never delete it while a validator runs: a new file has
//! a lock of its own.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::path::Path;

/// The lock file's name in the consensus directory.
pub const LOCK_FILE: &str = "consensus.lock";

/// The exclusive hold on a consensus directory.
#[derive(Debug)]
pub struct DirLock {
    file: File,
}

impl DirLock {
    /// Takes the lock of `dir`, which has to exist. An error of kind
    /// [`io::ErrorKind::WouldBlock`] names the holder; the directory is then
    /// unchanged. A file system that has no locks is an error too.
    pub fn take(dir: &Path) -> io::Result<Self> {
        let path = dir.join(LOCK_FILE);
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) => {
                let holder = std::fs::read_to_string(&path).ok().and_then(|text| text.trim().parse::<u32>().ok());
                let holder = holder.map_or_else(|| "another process".to_owned(), |pid| format!("process {pid}"));
                return Err(io::Error::new(io::ErrorKind::WouldBlock, holder));
            }
        }
        file.set_len(0)?;
        writeln!(file, "{}", std::process::id())?;
        Ok(Self { file })
    }
}

impl Drop for DirLock {
    /// Closing the file is not enough while a child that was just forked
    /// still has a copy of it.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
