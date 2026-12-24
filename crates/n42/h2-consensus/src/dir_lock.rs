// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One writer for a validator's consensus directory: exclusive advisory locks
//! on the directory itself and on `consensus.lock` in it, held for as long as
//! the [`DirLock`] lives.
//!
//! The locks belong to the open files, so they end with the process, however
//! that ends. The directory's own lock stands also when the file is deleted or
//! another one is put in its place. The file is no part of the journal: it
//! holds only the process id of its last holder, for the message of a refused
//! start, and that process may have ended long ago.
//!
//! Not covered:
//! - a network file system or a shared folder: its locks may hold on one host
//!   only, or not at all. The directory belongs on a local disk;
//! - a copy of the directory, which is another directory;
//! - a directory that is moved away while in use, with a new one at its path;
//! - a version that does not take these locks, beside one that does.
//!
//! Whoever may open the directory can lock it and so keep the validator from
//! starting: on a host with other users it is the validator's alone (0700).

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// The lock file's name in the consensus directory.
pub const LOCK_FILE: &str = "consensus.lock";

/// The exclusive hold on a consensus directory.
#[derive(Debug)]
pub struct DirLock {
    dir: File,
    file: File,
}

impl DirLock {
    /// Takes the locks of `dir`, which has to exist. An error of kind
    /// [`io::ErrorKind::WouldBlock`] names the last holder; the directory is
    /// then unchanged. A file system that has no locks is an error too.
    pub fn take(dir: &Path) -> io::Result<Self> {
        let path = dir.join(LOCK_FILE);
        // The directory first: a refused start makes no file.
        let dir = File::open(dir)?;
        try_lock(&dir, &path)?;
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(&path)?;
        try_lock(&file, &path)?;
        let mut held = Self { dir, file };
        held.file.set_len(0)?;
        writeln!(held.file, "{}", std::process::id())?;
        Ok(held)
    }
}

fn try_lock(file: &File, named_in: &Path) -> io::Result<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::Error(error)) => Err(error),
        Err(TryLockError::WouldBlock) => {
            let holder = std::fs::read_to_string(named_in).ok().and_then(|text| text.trim().parse::<u32>().ok());
            let holder = holder.map_or_else(|| "last holder not known".to_owned(), |pid| format!("last holder: process {pid}"));
            Err(io::Error::new(io::ErrorKind::WouldBlock, holder))
        }
    }
}

impl Drop for DirLock {
    /// Closing the files is not enough while a child that was just forked
    /// still has a copy of them.
    fn drop(&mut self) {
        let _ = self.file.unlock();
        let _ = self.dir.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn refused(dir: &Path) -> String {
        let error = DirLock::take(dir).expect_err("taken");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
        error.to_string()
    }

    /// The directory stays taken without its file, and with another one in its
    /// place; a refused hold makes no file.
    #[test]
    fn a_lock_file_that_is_deleted_or_replaced_frees_nothing() {
        let dir = tempfile::tempdir().expect("a dir");
        let path = dir.path().join(LOCK_FILE);
        let held = DirLock::take(dir.path()).expect("free");
        assert_eq!(path.metadata().expect("made").permissions().mode() & 0o777, 0o600);
        assert_eq!(refused(dir.path()), format!("last holder: process {}", std::process::id()));

        let other = dir.path().join("restored");
        std::fs::write(&other, "7\n").expect("written");
        std::fs::rename(&other, &path).expect("replaced");
        assert_eq!(refused(dir.path()), "last holder: process 7");
        assert_eq!(std::fs::read(&path).expect("read"), b"7\n", "unchanged");

        std::fs::remove_file(&path).expect("deleted");
        assert_eq!(refused(dir.path()), "last holder not known");
        assert!(!path.exists(), "a refused hold makes none");

        drop(held);
        DirLock::take(dir.path()).expect("free again");
    }

    /// The file's own lock counts too: a holder of it alone is a holder.
    #[test]
    fn a_lock_on_the_file_alone_refuses_too() {
        let dir = tempfile::tempdir().expect("a dir");
        let file = File::create(dir.path().join(LOCK_FILE)).expect("made");
        file.try_lock().expect("free");
        refused(dir.path());
        drop(file);
        DirLock::take(dir.path()).expect("free again");
    }

    /// The hold ends with its drop, also while copies of its descriptors are
    /// open, as a child has them between its fork and its exec.
    #[test]
    fn a_dropped_hold_is_free_while_its_descriptors_have_copies() {
        let dir = tempfile::tempdir().expect("a dir");
        let held = DirLock::take(dir.path()).expect("free");
        let copies = [held.dir.try_clone().expect("a copy"), held.file.try_clone().expect("a copy")];
        drop(held);
        DirLock::take(dir.path()).expect("free again");
        drop(copies);
    }
}
