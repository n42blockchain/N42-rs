// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

const MIB: u64 = 1 << 20;
const MS: Duration = Duration::from_millis(1);

/// A guard over a disk with `free` MiB, running with `quiet` and `limit`.
fn running(free: &Arc<AtomicU64>, quiet: Duration, limit: Duration) -> Arc<LayerRoom> {
    let free = Arc::clone(free);
    let guard = Guard::with_probe(1024, vec!["/layer".into()], move |_| Ok(free.load(Ordering::Relaxed) * MIB));
    let shared = Arc::new(LayerRoom::default());
    let (room, room_of_reason) = (Arc::clone(&shared), Arc::clone(&shared));
    std::thread::spawn(move || room.run(guard, move |line| assert!(line.starts_with("STOPPED: ") && room_of_reason.ended().is_none()), 5 * MS, quiet, limit));
    shared
}

async fn ends_within(room: &LayerRoom, limit: Duration) -> bool {
    tokio::time::timeout(limit, room.ends()).await.is_ok()
}

#[tokio::test]
async fn the_layer_goes_on_while_there_is_room_and_serves_its_last_look() {
    let free = Arc::new(AtomicU64::new(5000));
    let room = running(&free, 20 * MS, 100 * MS);
    assert!(!ends_within(&room, 200 * MS).await);
    assert_eq!(room.last(), Some(Room { place: "/layer".into(), free_bytes: 5000 * MIB, limit_bytes: 1024 * MIB }));
    assert_eq!(room.ended(), None);
}

#[tokio::test]
async fn the_validator_ends_first_and_the_layer_after_a_quiet_time() {
    let free = Arc::new(AtomicU64::new(1000));
    let room = running(&free, 300 * MS, 60_000 * MS);
    // A validator that still calls holds the layer, which says why it will end.
    for _ in 0..60 {
        room.called();
        assert!(!ends_within(&room, 10 * MS).await, "a validator still calls");
    }
    assert!(room.last().expect("a look").is_too_little());
    assert_eq!(room.ended(), None, "not ended yet");
    // Room that comes back changes nothing: the validator may have gone already.
    free.store(9000, Ordering::Relaxed);
    assert!(ends_within(&room, 5000 * MS).await, "nobody calls any more");
    assert!(room.ended().expect("why").contains("/layer has 1000 MiB free"));
}

#[tokio::test]
async fn a_layer_nobody_calls_still_waits_the_quiet_time() {
    let room = running(&Arc::new(AtomicU64::new(0)), 300 * MS, 60_000 * MS);
    assert!(!ends_within(&room, 100 * MS).await, "the validator may be about to look");
    assert!(ends_within(&room, 5000 * MS).await);
}

#[tokio::test]
async fn a_validator_that_never_stops_calling_holds_the_layer_for_the_limit_only() {
    let room = running(&Arc::new(AtomicU64::new(0)), 200 * MS, 400 * MS);
    let mut ended = false;
    for _ in 0..500 {
        room.called();
        ended = ends_within(&room, 10 * MS).await;
        if ended {
            break;
        }
    }
    assert!(ended);
}

#[test]
fn every_directory_of_its_own_disk_is_looked_at() {
    use clap::Parser;
    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        datadir: reth_node_core::args::DatadirArgs,
    }
    let line = Line::parse_from(["n42", "--datadir", "/d", "--datadir.static-files", "/s", "--datadir.rocksdb", "/r"]);
    let places = places(&line.datadir.resolve_datadir(reth_chainspec::Chain::from_id(94)), Some("/l".into()));
    for place in ["/d", "/d/db", "/s", "/r", "/d/qmdb", "/l"] {
        assert!(places.contains(&PathBuf::from(place)), "{place} in {places:?}");
    }
}
