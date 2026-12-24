// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use n42_h2_consensus::N42Header;
use n42_h2_execution::mock::MockExecutionLayer;
use n42_h2_execution::ChainBlock;

use super::*;

fn holder() -> Holder {
    Holder { chain_id: 94, genesis_hash: B256::repeat_byte(1), validator: "ab".to_owned() }
}

fn block_at(number: u64, timestamp: u64) -> ChainBlock {
    let header = N42Header::from(alloy_consensus::Header { number, timestamp, ..Default::default() });
    ChainBlock { header, transactions: Vec::new(), withdrawals: None }
}

fn refused_block(number: Option<u64>) -> RefusedCommit {
    RefusedCommit {
        holder: holder(),
        block: block_at(7, 1).header.hash_slow(),
        number,
        reason: "state root mismatch".to_owned(),
        own_block: false,
        commit_qc: None,
        halted_at_ms: 1,
    }
}

fn layer(blocks: &[(u64, u64)]) -> MockExecutionLayer {
    let el = MockExecutionLayer::new();
    for (number, timestamp) in blocks {
        el.hold_block(block_at(*number, *timestamp));
        el.note_executed(block_at(*number, *timestamp).header.hash_slow());
    }
    el
}

/// A directory with the halt on it as the running node leaves it.
fn halted(number: Option<u64>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a dir");
    persist(dir.path(), &refused_block(number)).expect("written");
    dir
}

/// The begun halt file is on the disk before the record: whichever write fails,
/// or is the last one, a start finds the halt and does not take the record
/// alone for a halt file that was moved.
#[tokio::test]
async fn a_halt_that_was_cut_off_stands() {
    for syncs in 0..3 {
        let dir = tempfile::tempdir().expect("a dir");
        let done = std::cell::Cell::new(0);
        let (record, halt) = (record_path(dir.path()), halt_path(dir.path()));
        let sync = |_: &Path| {
            let begun = halt.with_extension(TMP_EXTENSION);
            assert!(is_missing(&record) || !is_missing(&halt) || !is_missing(&begun), "a record alone");
            done.set(done.get() + 1);
            if done.get() > syncs { Err(std::io::Error::other("the disk")) } else { Ok(()) }
        };
        persist_with(dir.path(), &refused_block(Some(7)), sync).expect_err("cut off");
        assert!(stands(dir.path()), "after {syncs} syncs");
        let settled = settle_start(dir.path(), &holder(), &layer(&[(7, 1)])).await.expect("decided");
        assert_eq!(settled, Settled::Stands, "after {syncs} syncs");
    }
    let dir = halted(Some(7));
    assert!(files_there(dir.path()).iter().eq([&record_path(dir.path()), &halt_path(dir.path())]));
}

/// While the halt file is there the execution layer is not asked, whatever it
/// holds and whatever the file does.
#[tokio::test]
async fn the_halt_file_stands_whatever_the_layer_says() {
    let el = layer(&[(7, 1)]);
    for bytes in [&b""[..], b"{", b"{}"] {
        for name in [HALT_FILE.to_owned(), HALT_FILE.replace("json", TMP_EXTENSION)] {
            let dir = tempfile::tempdir().expect("a dir");
            persist(dir.path(), &refused_block(Some(7))).expect("written");
            std::fs::remove_file(halt_path(dir.path())).expect("removed");
            std::fs::write(dir.path().join(&name), bytes).expect("written");
            assert_eq!(settle_start(dir.path(), &holder(), &el).await.expect("decided"), Settled::Stands, "{name}");
            assert!(stands(dir.path()));
        }
    }
    // A record that is missing beside a whole halt file is written again.
    let dir = halted(Some(7));
    std::fs::remove_file(record_path(dir.path())).expect("removed");
    assert_eq!(settle_start(dir.path(), &holder(), &el).await.expect("decided"), Settled::Stands);
    assert_eq!(refused(dir.path(), &holder()), Ok(refused_block(Some(7))));
    assert!(!is_missing(&record_path(dir.path())));
}

/// The halt file was moved: the halt is over only where the layer has this very
/// block on its chain and has executed it.
#[tokio::test]
async fn a_moved_halt_file_has_the_block_looked_at_again() {
    for number in [Some(7), None] {
        for (blocks, over) in [(vec![(7, 1)], true), (vec![(7, 2)], false), (vec![(6, 1)], false), (vec![], false)] {
            let dir = halted(number);
            std::fs::remove_file(halt_path(dir.path())).expect("moved");
            let settled = settle_start(dir.path(), &holder(), &layer(&blocks)).await.expect("decided");
            match settled {
                Settled::Agrees(kept) => {
                    assert!(over, "{number:?}, {blocks:?}");
                    assert!(!stands(dir.path()), "it no longer halts");
                    assert_eq!(load(&kept, &holder()), Ok(refused_block(number)), "and is kept");
                    // The next one takes another name.
                    persist(dir.path(), &refused_block(number)).expect("written");
                    std::fs::remove_file(halt_path(dir.path())).expect("moved");
                    let again = settle_start(dir.path(), &holder(), &layer(&blocks)).await.expect("decided");
                    assert!(matches!(&again, Settled::Agrees(second) if *second != kept), "{again:?}");
                }
                Settled::HaltedAgain(_) => {
                    assert!(!over, "{number:?}, {blocks:?}");
                    assert_eq!(load(&halt_path(dir.path()), &holder()), Ok(refused_block(number)));
                    assert!(!is_missing(&record_path(dir.path())));
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

/// A layer that holds the block and tells of no execution of its own, or of one
/// that ended before the halt, was filled from elsewhere or is as it was: the halt
/// stands and says so, however often the file is moved.
#[tokio::test]
async fn a_layer_that_has_not_executed_the_block_since_ends_nothing() {
    let held = MockExecutionLayer::new();
    for number in [7, 8, 9] {
        held.hold_block(block_at(number, 1));
    }
    let later = RefusedCommit { halted_at_ms: now_ms() + 60_000, ..refused_block(Some(7)) };
    for (el, refused) in [(held, refused_block(Some(7))), (layer(&[(7, 1), (8, 1)]), later)] {
        let dir = tempfile::tempdir().expect("a dir");
        persist(dir.path(), &refused).expect("written");
        for _ in 0..2 {
            std::fs::remove_file(halt_path(dir.path())).expect("moved");
            let settled = settle_start(dir.path(), &holder(), &el).await.expect("decided");
            assert!(matches!(&settled, Settled::HaltedAgain(why) if why.contains("no execution of its own since the halt")), "{settled:?}");
            assert_eq!(load(&halt_path(dir.path()), &holder()), Ok(refused.clone()));
        }
    }
}

/// Where the layer does not say when it executed the block there is no start.
#[tokio::test]
async fn an_execution_that_is_not_told_decides_nothing() {
    let dir = halted(Some(7));
    std::fs::remove_file(halt_path(dir.path())).expect("moved");
    let el = layer(&[(7, 1)]);
    let mut behaviour = n42_h2_execution::mock::MockBehaviour::default();
    behaviour.executed_ago_error = Some("busy".into());
    el.set_behaviour(behaviour);
    let err = settle_start(dir.path(), &holder(), &el).await.expect_err("no answer");
    assert!(matches!(err, SettleError::NoAnswer { .. }), "{err}");
    assert!(is_missing(&halt_path(dir.path())) && !is_missing(&record_path(dir.path())), "nothing was changed");
}

/// A record that names no block of this member cannot be looked at: halted
/// again, with nothing asked.
#[tokio::test]
async fn a_record_of_no_use_halts_again() {
    let foreign = RefusedCommit { holder: Holder { chain_id: 95, ..holder() }, ..refused_block(Some(7)) };
    for bytes in [serde_json::to_vec(&foreign).expect("json"), b"{".to_vec(), Vec::new()] {
        let dir = tempfile::tempdir().expect("a dir");
        std::fs::write(record_path(dir.path()), bytes).expect("written");
        let settled = settle_start(dir.path(), &holder(), &layer(&[(7, 1)])).await.expect("decided");
        assert!(matches!(settled, Settled::HaltedAgain(_)), "{settled:?}");
        assert!(!is_missing(&halt_path(dir.path())));
    }
    let empty = tempfile::tempdir().expect("a dir");
    assert_eq!(settle_start(empty.path(), &holder(), &layer(&[])).await.expect("decided"), Settled::None);
}

/// Beside a safety halt nothing of this halt is changed, and where a file of the
/// safety halt cannot be read there is no answer at all.
#[tokio::test]
async fn a_safety_halt_comes_first() {
    let dir = halted(Some(7));
    std::fs::remove_file(halt_path(dir.path())).expect("moved");
    let store = ConsensusStore::open(dir.path()).expect("open");
    let safety = crate::safety_halt::evidence_path(dir.path());
    std::fs::write(&safety, b"{").expect("a halt");
    let el = layer(&[(7, 1)]);
    assert_eq!(store.settle_execution_halt(&holder(), &el).await.expect("decided"), Settled::Stands);
    assert!(is_missing(&halt_path(dir.path())) && !is_missing(&record_path(dir.path())), "as it was");

    std::fs::remove_file(&safety).expect("removed");
    std::fs::create_dir(&safety).expect("a directory of that name");
    let err = store.settle_execution_halt(&holder(), &el).await.expect_err("not read");
    assert!(matches!(err, SettleError::Store(StoreError::HaltNotRead { .. })), "{err}");
    assert!(!is_missing(&record_path(dir.path())), "as it was");
}
