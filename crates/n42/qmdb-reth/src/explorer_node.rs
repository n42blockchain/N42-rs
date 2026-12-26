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

/// What an observer says in [`ROLE_METHOD`]'s first parameter. The layer takes
/// blocks and heads for [`OBSERVER_LEASE`] from then on and at no other time,
/// so a validator that signs cannot go on with a layer that came back in this
/// role, whichever build it is.
pub const OBSERVER: &str = "observer";

/// How long [`OBSERVER`] holds without being said again. It holds for the
/// layer, not for the caller: a layer has one validator.
pub const OBSERVER_LEASE: std::time::Duration = std::time::Duration::from_secs(10);

/// How often an observer says it.
pub const OBSERVER_REPEAT: std::time::Duration = std::time::Duration::from_secs(2);

/// The record of the highest views a validator signed in. An observer keeps
/// one as well, with both views zero.
pub const VOTE_RECORD: &str = "vote-log.bin";

/// The file of the vote floor and its state.
const VOTE_FLOOR: &str = "vote-floor.bin";

/// The states of [`VOTE_FLOOR`] an observer's start leaves: a record without a
/// floor, no floor, a start begun (`n42_h2_node::persistence`). In the last one
/// the record need not be there yet.
const OBSERVER_FLOOR_STATES: [u8; 3] = [9, 10, STATE_BEGUN];
const STATE_BEGUN: u8 = 11;

/// The files that show a member's directory, beside what [`records_of_a_member`]
/// reads: its halt files, its requests and its key (any `*.key` but
/// [`OTHER_KEY`]).
pub const MEMBER_FILES: [&str; 13] = [
    "vote-floor-request",
    "handed-over",
    "handed_over",
    "vote_log.bin",
    "handover-blocks",
    "own-key.json",
    "own-key-halt.json",
    "safety-halt.json",
    "fork-evidence.json",
    "execution-halt.json",
    "refused-commit.json",
    "handover-halt.json",
    "handover-start.bin",
];

/// The key of the network identity; it signs nothing for the chain.
const OTHER_KEY: &str = "node.key";

/// The file's content; `None` when there is none.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(content) => Ok(Some(content)),
        Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(None),
        Err(err) => Err(io::Error::new(err.kind(), format!("{}: {err}", path.display()))),
    }
}

/// The record in `dir` that an observer would not have: a [`VOTE_RECORD`] that
/// names a view (it starts with two of `u64`), a floor or a state of it that
/// is not an observer's, a floor's file whose record is gone, a checkpoint that
/// names a vote. What cannot be read as either counts as a member's.
fn records_of_a_member(dir: &Path) -> io::Result<Option<PathBuf>> {
    let path = dir.join(VOTE_RECORD);
    let record = read(&path)?;
    if record.as_ref().is_some_and(|record| record.get(..16) != Some(&[0; 16])) {
        return Ok(Some(path));
    }
    let path = dir.join(VOTE_FLOOR);
    if let Some(floor) = read(&path)? {
        // The tag, the state, the floor.
        let state = floor.get(8).copied().filter(|state| OBSERVER_FLOOR_STATES.contains(state));
        let observers = floor.starts_with(b"N42VFLR1")
            && floor.get(9..17) == Some(&[0; 8])
            && state.is_some_and(|state| state == STATE_BEGUN || record.is_some());
        if !observers {
            return Ok(Some(path));
        }
    }
    let path = dir.join("consensus-checkpoint.json");
    if let Some(checkpoint) = read(&path)? {
        let checkpoint: Option<serde_json::Value> = serde_json::from_slice(&checkpoint).ok();
        let votes_none = |name| checkpoint.as_ref().is_some_and(|it| it.get(name).and_then(|view| view.as_u64()) == Some(0));
        if !(votes_none("last_voted_view") && votes_none("last_commit_voted_view")) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// What shows that `dir` is a member's: its records, one of [`MEMBER_FILES`]
/// or a key; `None` also when there is no such directory.
pub fn member_file_in(dir: &Path) -> io::Result<Option<PathBuf>> {
    let named = |err: io::Error, path: &Path| io::Error::new(err.kind(), format!("{}: {err}", path.display()));
    if let Some(found) = records_of_a_member(dir)? {
        return Ok(Some(found));
    }
    for name in MEMBER_FILES {
        let path = dir.join(name);
        // A link counts whether or not it leads anywhere.
        match path.symlink_metadata() {
            Ok(_) => return Ok(Some(path)),
            Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
            Err(err) => return Err(named(err, &path)),
        }
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(None),
        Err(err) => return Err(named(err, dir)),
    };
    for entry in entries {
        let path = entry.map_err(|err| named(err, dir))?.path();
        if path.extension().is_some_and(|extension| extension == "key") && !path.ends_with(OTHER_KEY) {
            return Ok(Some(path));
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
            "the execution layer runs with {FLAG}, and this directory has a member's file or an earlier build's: {}; \
             give the observer a new directory",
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
        std::fs::write(consensus.join(OTHER_KEY), b"").unwrap();
        assert_eq!(near(&el), None);
        for name in MEMBER_FILES.into_iter().chain(["bls.key", "validator-2.key", "member2.key"]) {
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
        // The floor's file: an observer's states, with the record beside it.
        let floor = |state: u8, view: u64| {
            let mut file = b"N42VFLR1".to_vec();
            file.push(state);
            file.extend(view.to_le_bytes());
            file.extend([0; 4]);
            std::fs::write(consensus.join(VOTE_FLOOR), file).unwrap();
        };
        std::fs::write(&record, [0; 64]).unwrap();
        for state in 0..=20 {
            floor(state, 0);
            assert_eq!(near(&el).is_none(), OBSERVER_FLOOR_STATES.contains(&state), "state {state}");
        }
        floor(10, 7);
        assert!(near(&el).is_some());
        std::fs::remove_file(&record).unwrap();
        for state in OBSERVER_FLOOR_STATES {
            floor(state, 0);
            assert_eq!(near(&el).is_none(), state == STATE_BEGUN, "state {state} without its record");
        }
        std::fs::remove_file(consensus.join(VOTE_FLOOR)).unwrap();
        // The checkpoint: no vote named, one named, not to be read.
        let checkpoint = consensus.join("consensus-checkpoint.json");
        for (content, members) in [
            (r#"{"view":9,"last_voted_view":0,"last_commit_voted_view":0}"#, false),
            (r#"{"view":9,"last_voted_view":3,"last_commit_voted_view":0}"#, true),
            (r#"{"view":9,"last_voted_view":0,"last_commit_voted_view":3}"#, true),
            (r#"{"view":9}"#, true),
            ("", true),
        ] {
            std::fs::write(&checkpoint, content).unwrap();
            assert_eq!(near(&el).is_some(), members, "{content}");
        }
        std::fs::remove_file(&checkpoint).unwrap();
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
