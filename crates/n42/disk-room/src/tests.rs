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
    assert_eq!(guard.check_start("n42"), Ok(()));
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
    let little = Guard::with_probe(1024, places(), |_| Ok(1023 * MIB)).check_start("h2_validator").expect_err("refused");
    for part in ["h2_validator", "1023 MiB", "/a", "1024 MiB", "--room", "nothing more is signed", "not started again until there is room"] {
        assert!(little.contains(part), "{part} in {little}");
    }
    let failed = Guard::with_probe(1024, places(), |path| if path == Path::new("/b") { Err(io::ErrorKind::PermissionDenied.into()) } else { Ok(u64::MAX) })
        .check_start("n42")
        .expect_err("refused");
    assert!(failed.contains("/b") && failed.contains("not started again until"), "{failed}");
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
    let guard = Guard::new(u64::MAX, [here.clone()]).expect("a guard");
    assert!(guard.check_start("n42").is_err());
    let guard = Guard::new(1, [here.join("not/there/yet")]).expect("a guard");
    assert_eq!(guard.check_start("n42"), Ok(()), "a directory still to be made counts by the one above it");
}

#[test]
fn a_reading_goes_over_the_wire_by_these_names() {
    let guard = &mut Guard::with_probe(1, places(), |_| Ok(7));
    let room = guard.look().expect("a reading");
    assert_eq!((room.place.as_str(), room.free_bytes, room.limit_bytes), ("/a", 7, MIB));
}
