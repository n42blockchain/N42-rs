// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The explorer node of a profile-1 chain: an execution layer without a
//! validator key that serves `debug` and `trace` (`--n42.explorer-node`).
//!
//! It builds nothing, its HTTP and WS listen on loopback only
//! ([`crate::profile1::refuse_flags`]), and only a validator started with
//! `--observer` may drive it. A member's directory is not turned into one.

use std::{
    io,
    path::{Path, PathBuf},
};

/// The execution layer's flag.
pub const FLAG: &str = "--n42.explorer-node";

/// The Engine API method that names the role ([`ROLE`]); an execution layer
/// without the flag does not have it.
pub const ROLE_METHOD: &str = "n42Engine_nodeRole";

/// What [`ROLE_METHOD`] answers.
pub const ROLE: &str = "explorer";

/// The record of the highest views a validator signed in. An observer keeps
/// one as well, with both views zero.
pub const VOTE_RECORD: &str = "vote-log.bin";

/// The files that show a member's directory, beside a [`VOTE_RECORD`] that
/// names a view: its halt files and its key.
pub const MEMBER_FILES: [&str; 9] = [
    "own-key.json",
    "own-key-halt.json",
    "safety-halt.json",
    "fork-evidence.json",
    "execution-halt.json",
    "refused-commit.json",
    "handover-halt.json",
    "handover-start.bin",
    "bls.key",
];

/// Whether the record at `path` can be a member's: anything but one that
/// starts with two views (`u64` each) of zero. `false` when there is none.
fn names_a_signature(path: &Path) -> io::Result<bool> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(false),
        Err(err) => return Err(io::Error::new(err.kind(), format!("{}: {err}", path.display()))),
    };
    let mut views = [0; 16];
    match io::Read::read_exact(&mut file, &mut views) {
        Ok(()) => Ok(views != [0; 16]),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(true),
        Err(err) => Err(io::Error::new(err.kind(), format!("{}: {err}", path.display()))),
    }
}

/// What shows that `dir` is a member's: its [`VOTE_RECORD`] or one of
/// [`MEMBER_FILES`]; `None` also when there is no such directory.
pub fn member_file_in(dir: &Path) -> io::Result<Option<PathBuf>> {
    let record = dir.join(VOTE_RECORD);
    if names_a_signature(&record)? {
        return Ok(Some(record));
    }
    for name in MEMBER_FILES {
        let path = dir.join(name);
        // A link counts whether or not it leads anywhere.
        match path.symlink_metadata() {
            Ok(_) => return Ok(Some(path)),
            Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
            Err(err) => return Err(io::Error::new(err.kind(), format!("{}: {err}", path.display()))),
        }
    }
    Ok(None)
}

/// The first such file ([`member_file_in`]) in an execution layer's `datadir`, in the
/// directory it lies in, or in one beside it, where the validator keeps its
/// own.
pub fn member_file_near(datadir: &Path) -> io::Result<Option<PathBuf>> {
    if let Some(found) = member_file_in(datadir)? {
        return Ok(Some(found));
    }
    let datadir = match datadir.canonicalize() {
        Ok(path) => path,
        Err(err) if err.kind() == io::ErrorKind::NotFound => std::path::absolute(datadir)?,
        Err(err) => return Err(err),
    };
    let Some(around) = datadir.parent() else { return Ok(None) };
    if let Some(found) = member_file_in(around)? {
        return Ok(Some(found));
    }
    let beside = match std::fs::read_dir(around) {
        Ok(beside) => beside,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io::Error::new(err.kind(), format!("{}: {err}", around.display()))),
    };
    for entry in beside {
        let path = entry?.path();
        if path.is_dir()
            && let Some(found) = member_file_in(&path)?
        {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// Whether a validator may be driven by an execution layer whose
/// [`ROLE_METHOD`] said `role`. `datadir` is the validator's own.
pub fn check_validator(role: Option<&str>, observer: bool, datadir: Option<&Path>) -> Result<(), String> {
    match role {
        None => return Ok(()),
        Some(ROLE) => {}
        Some(other) => return Err(format!("the execution layer has the role {other:?}, which this validator does not know")),
    }
    if !observer {
        return Err(format!("the execution layer runs with {FLAG}: only an --observer may use it"));
    }
    match datadir.map(member_file_in).transpose() {
        Ok(Some(Some(found))) => Err(format!(
            "the execution layer runs with {FLAG}, and this directory is a member's: {}",
            found.display()
        )),
        Ok(_) => Ok(()),
        Err(err) => Err(format!("the directory cannot be checked for a member's files: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_members_directory_is_known_by_each_of_its_files() {
        let root = tempfile::tempdir().unwrap();
        let el = root.path().join("m/el");
        let near = |path: &Path| member_file_near(path).unwrap();
        // Nothing there yet, then an empty layout.
        assert_eq!(near(&el), None);
        let consensus = root.path().join("m/consensus");
        for dir in [&el, &consensus] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(consensus.join("committed-head.bin"), b"x").unwrap();
        assert_eq!(near(&el), None);
        for name in MEMBER_FILES {
            for dir in [root.path().join("m"), el.clone(), consensus.clone()] {
                std::fs::write(dir.join(name), b"").unwrap();
                assert!(near(&el).is_some_and(|found| found.ends_with(name)), "{name} in {}", dir.display());
                std::fs::remove_file(dir.join(name)).unwrap();
            }
        }
        // An observer's record names no view; a member's does, and a torn one may.
        let record = consensus.join(VOTE_RECORD);
        std::fs::write(&record, [0; 64]).unwrap();
        assert_eq!(near(&el), None);
        for (at, name) in [(0, "a vote"), (15, "a timeout")] {
            let mut views = [0; 64];
            views[at] = 1;
            std::fs::write(&record, views).unwrap();
            assert_eq!(near(&el).as_deref(), Some(record.canonicalize().unwrap().as_path()), "{name}");
        }
        std::fs::write(&record, [0; 15]).unwrap();
        assert!(near(&el).is_some());
        std::fs::remove_file(&record).unwrap();
        // Another member further away is none of this node's.
        std::fs::create_dir_all(root.path().join("n")).unwrap();
        std::fs::write(root.path().join("n/vote-log.bin"), b"").unwrap();
        assert_eq!(near(&el), None);
    }

    #[test]
    fn only_an_observer_with_a_directory_of_its_own_may_use_it() {
        let dir = tempfile::tempdir().unwrap();
        for observer in [false, true] {
            check_validator(None, observer, Some(dir.path())).expect("any other execution layer");
        }
        assert!(check_validator(Some(ROLE), false, None).unwrap_err().contains("only an --observer"));
        check_validator(Some(ROLE), true, None).expect("in memory");
        check_validator(Some(ROLE), true, Some(dir.path())).expect("an empty directory");
        std::fs::write(dir.path().join("vote-log.bin"), b"").unwrap();
        assert!(check_validator(Some(ROLE), true, Some(dir.path())).unwrap_err().contains("vote-log.bin"));
        assert!(check_validator(Some("other"), true, None).is_err());
    }
}
