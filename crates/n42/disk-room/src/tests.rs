// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

const MIB: u64 = 1 << 20;

fn places() -> Vec<PathBuf> {
    vec!["/a".into(), "/b".into()]
}

#[test]
fn the_place_with_the_least_room_decides() {
    let mut guard = Guard::with_probe(1024, places(), |path| Ok(if path == Path::new("/b") { 900 * MIB } else { 9000 * MIB }));
    let room = guard.look().expect("a reading");
    assert_eq!(room, Room { place: "/b".into(), free_bytes: 900 * MIB, limit_bytes: 1024 * MIB });
    assert!(room.is_too_little());
}

#[test]
fn the_limit_itself_is_enough() {
    let mut guard = Guard::with_probe(1024, places(), |_| Ok(1024 * MIB));
    assert!(!guard.look().expect("a reading").is_too_little());
    assert_eq!(guard.check_start(), Ok(()));
}

#[test]
fn a_disk_that_shrinks_is_seen_at_the_next_look() {
    let free = Arc::new(AtomicU64::new(5000 * MIB));
    let read = Arc::clone(&free);
    let mut guard = Guard::with_probe(1024, places(), move |_| Ok(read.load(Ordering::Relaxed)));
    assert!(!guard.look().expect("a reading").is_too_little());
    free.store(1024 * MIB - 1, Ordering::Relaxed);
    assert!(guard.look().expect("a reading").is_too_little());
}

#[test]
fn a_start_is_refused_for_too_little_room_and_for_a_disk_that_cannot_be_looked_at() {
    let little = Guard::with_probe(1024, places(), |_| Ok(1023 * MIB)).check_start().expect_err("refused");
    assert_eq!(little, "STOPPED: disk space: /a has 1023 MiB free, limit 1024 MiB; make room and start again, nothing else");
    let failed = Guard::with_probe(1024, places(), |path| if path == Path::new("/b") { Err(io::ErrorKind::PermissionDenied.into()) } else { Ok(u64::MAX) })
        .check_start()
        .expect_err("refused");
    assert!(failed.starts_with("STOPPED: disk space: /b can't be looked at"), "{failed}");
}

#[test]
fn a_disk_that_cannot_be_looked_at_while_running_ends_nothing_and_hides_no_other() {
    let mut guard = Guard::with_probe(1024, places(), |_| Err(io::ErrorKind::PermissionDenied.into()));
    assert_eq!(guard.look(), None);
    let said = guard.failed_said.expect("named");
    assert_eq!(guard.look(), None);
    assert_eq!(guard.failed_said, Some(said), "not named again within the minute");

    let mut guard = Guard::with_probe(1024, places(), |path| if path == Path::new("/a") { Err(io::ErrorKind::PermissionDenied.into()) } else { Ok(5 * MIB) });
    assert!(guard.look().expect("the other disk").is_too_little());
}

#[test]
fn zero_turns_it_off_and_a_limit_above_the_disk_refuses_on_a_real_one() {
    let here = std::env::temp_dir();
    assert!(Guard::new(0, [here.clone()]).is_none());
    let mut guard = Guard::new(u64::MAX, [here.clone()]).expect("a guard");
    assert!(guard.check_start().is_err());
    let mut guard = Guard::new(1, [here.join("not/there/yet")]).expect("a guard");
    assert_eq!(guard.check_start(), Ok(()), "a directory still to be made counts by the one above it");
}

#[test]
fn the_reason_file_holds_the_line_and_a_directory_that_takes_none_stops_nothing() {
    let dir = std::env::temp_dir().join(format!("n42-disk-room-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    std::fs::write(dir.join(REASON_FILE), "a longer reason of an earlier stop, much longer than the next\n".repeat(9)).expect("old");
    write_reason(&dir, "STOPPED: x");
    let text = std::fs::read_to_string(dir.join("stop_reason.txt")).expect("the file");
    assert!(text.starts_with("STOPPED: x\nat ") && text.lines().count() == 2, "{text}");
    std::fs::remove_dir_all(&dir).expect("gone");
    write_reason(&dir, "STOPPED: x");
}

#[test]
fn a_reading_goes_over_the_wire_by_these_names() {
    let guard = &mut Guard::with_probe(1, places(), |_| Ok(7));
    let room = guard.look().expect("a reading");
    assert_eq!((room.place.as_str(), room.free_bytes, room.limit_bytes), ("/a", 7, MIB));
}

#[test]
fn a_full_disk_of_the_debug_log_is_told_and_nothing_else() {
    for free in [Ok(0), Err(io::ErrorKind::PermissionDenied)] {
        let probe = move |path: &Path| if path == Path::new("/log") { free.map_err(io::Error::from) } else { Ok(9000 * MIB) };
        let mut guard = Guard::with_probe(1024, places(), probe).only_tell(Some("/log".into()));
        let line = guard.tell().expect("told");
        assert!(line.contains("/log") && line.contains("goes on"), "{line}");
        assert_eq!(guard.tell(), None, "not again within the minute");
        assert_eq!(guard.check_start(), Ok(()));
        let room = guard.look().expect("a reading");
        assert_eq!((room.place.as_str(), room.is_too_little()), ("/a", false), "the log is in no answer");
        assert_eq!(guard.failed_said, None);
    }
    let mut guard = Guard::with_probe(1024, places(), |_| Ok(9000 * MIB)).only_tell(Some("/log".into()));
    assert_eq!(guard.tell(), None, "there is room");
}

#[test]
fn an_output_is_named_by_the_path_of_its_file() {
    use std::os::fd::AsRawFd as _;
    let path = std::env::temp_dir().join(format!("n42-output-{}", std::process::id()));
    let file = std::fs::File::create(&path).expect("a file");
    let found = file_behind(file.as_raw_fd()).expect("a regular file");
    std::fs::remove_file(&path).expect("gone");
    assert_eq!(found.file_name(), path.file_name());
    assert_eq!(file_behind(std::fs::File::open("/dev/null").expect("a device").as_raw_fd()), None);
}

const CHILD: &str = "N42_TEST_ENDS_ON_FULL_PIPES";

/// Not a test of its own: the process that
/// [`a_full_pipe_nobody_reads_does_not_hold_the_end`] starts. It fills both its
/// outputs and ends.
#[test]
fn ends_on_full_pipes() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    for fd in [1, 2] {
        // SAFETY: the flags of an own descriptor, and writes from a live buffer.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            while libc::write(fd, [b'.'; 512].as_ptr().cast(), 512) > 0 {}
            while libc::write(fd, b".".as_ptr().cast(), 1) > 0 {}
            libc::fcntl(fd, libc::F_SETFL, flags);
        }
    }
    say_last("a line before the last one");
    end("STOPPED: x");
}

#[test]
fn a_full_pipe_nobody_reads_does_not_hold_the_end() {
    use std::process::{Command, Stdio};
    let mut child = Command::new(std::env::current_exe().expect("this program"))
        .args(["--exact", "tests::ends_on_full_pipes", "--nocapture"])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let since = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait().expect("a state") {
            break status.code();
        }
        if since.elapsed() > Duration::from_secs(20) {
            child.kill().expect("killed");
            child.wait().expect("reaped");
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(code, Some(NO_ROOM_EXIT_CODE), "it ends all the same");
}

#[test]
fn a_log_that_blocks_holds_no_look() {
    let (go_on, wait) = std::sync::mpsc::channel::<()>();
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        aside(move || {
            let _ = wait.recv();
        });
        aside(|| unreachable!("one at a time"));
        done.send(()).expect("the test waits");
    });
    ended.recv_timeout(Duration::from_secs(5)).expect("neither line holds the caller");
    drop(go_on);
}

#[test]
fn all_lines_of_one_look_go_together_and_the_failed_look_is_the_first() {
    let probe = |path: &Path| match path.to_str() {
        Some("/a") => Err(io::ErrorKind::PermissionDenied.into()),
        Some("/b") => Ok(3000 * MIB),
        _ => Ok(0),
    };
    let mut guard = Guard::with_probe(1024, places(), probe).only_tell(Some("/log".into()));
    let (room, lines) = guard.look_and_tell();
    assert_eq!(room.expect("a reading").place, "/b");
    let wanted = [(true, "can't look at how much room the disk of /a"), (true, "little room is left on the disk of /b"), (false, "/log")];
    assert_eq!(lines.len(), wanted.len(), "{lines:?}");
    for ((is_error, line), (wanted_error, part)) in lines.iter().zip(wanted) {
        assert!(*is_error == wanted_error && line.contains(part), "{part} in {line}");
    }
    let (_, lines) = guard.look_and_tell();
    assert!(lines.len() == 1 && lines[0].1.contains("/b"), "the others once a minute: {lines:?}");
}
