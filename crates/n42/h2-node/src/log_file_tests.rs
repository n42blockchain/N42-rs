// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The bounded log file.

use super::*;
use std::io::Write;

fn args(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

/// A log over a stream of its own, and a writer to that stream.
fn log(dir: &Path, max_bytes: u64, max_files: Option<usize>) -> (LogFile, File) {
    let stream = tempfile::tempfile().expect("a file");
    let flags = LogFlags { path: dir.join("v.log"), max_bytes, max_files };
    (LogFile::open(flags, vec![stream.as_raw_fd()]).expect("opens"), stream)
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(dir).expect("reads").map(|entry| entry.expect("entry").file_name().into_string().expect("text")).collect();
    names.sort_unstable();
    names
}

#[test]
fn the_flags_are_read_and_wrong_ones_named() {
    assert_eq!(LogFlags::read(&args("--index 1")), Ok(None));
    let read = |line| LogFlags::read(&args(line));
    assert_eq!(
        read("--log.file /x/v.log --index 1"),
        Ok(Some(LogFlags { path: "/x/v.log".into(), max_bytes: MAX_MIB << 20, max_files: None }))
    );
    assert_eq!(
        read("--log.file.max-files 3 --log.file v.log --log.file.max-size 10"),
        Ok(Some(LogFlags { path: "v.log".into(), max_bytes: 10 << 20, max_files: Some(3) }))
    );
    for wrong in ["--log.file", "--log.file v --log.file.max-size 0", "--log.file v --log.file.max-files x", "--log.file.max-files 3", "--log.file --index 1"] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn no_line_is_lost_and_the_oldest_files_go() {
    let dir = tempfile::tempdir().expect("a directory");
    // What was there is kept, and what is not ours stays.
    std::fs::write(dir.path().join("v.log"), "before\n").expect("written");
    for other in ["v.log.gz", "v.log.1", "w.log.000001", "v.log.20261225"] {
        std::fs::write(dir.path().join(other), "").expect("written");
    }
    let (mut log, mut stream) = log(dir.path(), 100, Some(2));
    assert_eq!(log.look().expect("looks"), None);
    let mut fulls = Vec::new();
    for round in 0..4 {
        writeln!(stream, "round {round} {}", "x".repeat(100)).expect("written");
        let full = log.look().expect("looks").expect("full");
        fulls.push(full.file_name().expect("a name").to_str().expect("text").to_owned());
        assert_eq!(log.look().expect("looks"), None, "the new one is not full");
    }
    writeln!(stream, "last").expect("written");
    assert!(fulls.is_sorted_by(|a, b| a < b), "{fulls:?}");
    let mut left = ["v.log", "v.log.1", "v.log.20261225", "v.log.gz", "w.log.000001", &fulls[2], &fulls[3]];
    left.sort_unstable();
    assert_eq!(names(dir.path()), left);
    let text = |name: &str| std::fs::read_to_string(dir.path().join(name)).expect("reads");
    assert_eq!(text("v.log"), "last\n");
    assert!(text(&fulls[2]).starts_with("round 2") && text(&fulls[3]).starts_with("round 3"));
}

#[test]
fn a_file_that_was_moved_away_is_left_alone() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut log, mut stream) = log(dir.path(), 100, Some(2));
    let moved = dir.path().join("evidence");
    std::fs::rename(dir.path().join("v.log"), &moved).expect("moved");
    writeln!(stream, "still there").expect("written");
    assert_eq!(log.look().expect("looks"), None);
    writeln!(stream, "in the new one").expect("written");
    assert_eq!(std::fs::read_to_string(&moved).expect("reads"), "still there\n");
    assert_eq!(std::fs::read_to_string(dir.path().join("v.log")).expect("reads"), "in the new one\n");
}

#[test]
fn a_look_that_fails_loses_no_line() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut log, mut stream) = log(dir.path(), 10, Some(2));
    // The name is taken by a directory: nothing can be opened there.
    std::fs::rename(dir.path().join("v.log"), dir.path().join("old")).expect("moved");
    std::fs::create_dir(dir.path().join("v.log")).expect("made");
    assert!(log.look().is_err());
    writeln!(stream, "a line").expect("written");
    assert_eq!(std::fs::read_to_string(dir.path().join("old")).expect("reads"), "a line\n");
    std::fs::remove_dir(dir.path().join("v.log")).expect("gone");
    assert_eq!(log.look().expect("looks"), None);
    writeln!(stream, "another").expect("written");
    assert_eq!(std::fs::read_to_string(dir.path().join("v.log")).expect("reads"), "another\n");
}

#[test]
fn without_a_number_no_file_is_deleted() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut log, mut stream) = log(dir.path(), 1, None);
    for _ in 0..3 {
        writeln!(stream, "full").expect("written");
        assert!(log.look().expect("looks").is_some());
    }
    assert_eq!(names(dir.path()).len(), 4);
    // Moved to another place, their names do not come again.
    let old = names(dir.path()).split_off(1);
    for name in &old {
        std::fs::remove_file(dir.path().join(name)).expect("removed");
    }
    std::thread::sleep(std::time::Duration::from_secs(3));
    writeln!(stream, "full").expect("written");
    log.look().expect("looks").expect("full");
    assert!(names(dir.path()).split_off(1).iter().all(|name| !old.contains(name)));
}

#[test]
fn one_process_has_the_file_and_a_link_is_none() {
    let dir = tempfile::tempdir().expect("a directory");
    let (log, stream) = log(dir.path(), 100, None);
    let flags = log.flags.clone();
    let refused = LogFile::open(flags.clone(), Vec::new()).expect_err("in use");
    assert!(refused.to_string().contains("another process"), "{refused}");
    drop((log, stream));
    LogFile::open(flags, Vec::new()).expect("free again");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path().join("v.log"), &link).expect("made");
    LogFile::open(LogFlags { path: link, max_bytes: 1, max_files: None }, Vec::new()).expect_err("a link");
}
