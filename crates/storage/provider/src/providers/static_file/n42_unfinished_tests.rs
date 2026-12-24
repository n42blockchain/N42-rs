// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: a start after a kill between the data file and the `.conf` of a new
//! static file, and the states next to it that still have to be refused.

use crate::{
    providers::{
        static_file::manager::{StaticFileProviderBuilder, StaticFileWriter},
        StaticFileProvider,
    },
    ProviderResult,
};
use alloy_primitives::Address;
use reth_ethereum_primitives::EthPrimitives;
use reth_static_file_types::StaticFileSegment;
use reth_storage_api::TransactionsProvider;
use std::{collections::BTreeMap, path::Path};

type P = StaticFileProvider<EthPrimitives>;

const SENDERS: StaticFileSegment = StaticFileSegment::TransactionSenders;
/// The fresh `.off` file: the offset size and the first offset.
const FRESH_OFFSETS: &[u8] = &[8, 0, 0, 0, 0, 0, 0, 0, 0];

fn open(dir: &Path) -> ProviderResult<P> {
    StaticFileProviderBuilder::read_write(dir).with_blocks_per_file(10).build()
}

/// Blocks `first..=last`, one sender each, and receipts without a row.
fn write(p: &P, first: u64, last: u64) {
    let mut senders = p.get_writer(first, SENDERS).unwrap();
    let mut receipts = p.get_writer(first, StaticFileSegment::Receipts).unwrap();
    for block in first..=last {
        senders.increment_block(block).unwrap();
        senders.append_transaction_sender(block, &Address::with_last_byte(block as u8)).unwrap();
        receipts.increment_block(block).unwrap();
    }
    senders.commit().unwrap();
    receipts.commit().unwrap();
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_name() != "lock")
        .map(|e| (e.file_name().into_string().unwrap(), std::fs::read(e.path()).unwrap()))
        .collect()
}

fn assert_refused(dir: &Path) {
    let before = files(dir);
    let err = open(dir).expect_err("the start has to be refused").to_string();
    assert!(err.contains(".conf"), "{err}");
    assert_eq!(files(dir), before, "a refused start leaves the files alone");
}

#[test]
fn a_new_file_without_its_conf_is_set_aside() {
    // After the data file, after the empty `.off`, after its first bytes.
    for (round, offsets) in [None, Some(&b""[..]), Some(FRESH_OFFSETS)].into_iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        write(&open(dir.path()).unwrap(), 0, 9);
        let whole = files(dir.path());
        for name in ["static_file_transaction-senders_10_19", "static_file_receipts_10_19"] {
            std::fs::write(dir.path().join(name), b"").unwrap();
            if let Some(bytes) = offsets {
                std::fs::write(dir.path().join(format!("{name}.off")), bytes).unwrap();
            }
        }

        let p = open(dir.path()).unwrap_or_else(|err| panic!("round {round}: {err}"));
        let now = files(dir.path());
        assert!(whole.iter().all(|(name, bytes)| now.get(name) == Some(bytes)));
        for name in ["static_file_transaction-senders_10_19", "static_file_receipts_10_19"] {
            assert!(!now.contains_key(name) && !now.contains_key(&format!("{name}.off")));
            assert!(now.contains_key(&format!("{name}.aside")), "renamed, not deleted");
            assert_eq!(now.contains_key(&format!("{name}.off.aside")), offsets.is_some());
        }
        assert_eq!(p.get_highest_static_file_block(SENDERS), Some(9));

        // The next block makes the file anew, and the start after it finds everything.
        write(&p, 10, 12);
        drop(p);
        let p = open(dir.path()).unwrap();
        assert_eq!(p.get_highest_static_file_block(SENDERS), Some(12));
        assert_eq!(p.get_highest_static_file_block(StaticFileSegment::Receipts), Some(12));
        assert_eq!(p.transaction_sender(11).unwrap(), Some(Address::with_last_byte(11)));
        assert_eq!(p.transaction_sender(9).unwrap(), Some(Address::with_last_byte(9)));
    }
}

#[test]
fn a_second_kill_keeps_what_was_set_aside_before() {
    let dir = tempfile::tempdir().unwrap();
    write(&open(dir.path()).unwrap(), 0, 9);
    let name = dir.path().join("static_file_receipts_10_19");
    for _ in 0..2 {
        std::fs::write(&name, b"").unwrap();
        drop(open(dir.path()).unwrap());
    }
    let aside = files(dir.path()).into_keys().filter(|name| name.contains(".aside")).count();
    assert_eq!(aside, 2);
}

#[test]
fn any_other_file_without_its_conf_is_refused() {
    let senders = "static_file_transaction-senders";
    let lose = |dir: &Path, range: &str| {
        std::fs::remove_file(dir.join(format!("{senders}_{range}.conf"))).unwrap()
    };
    // The last file, with rows.
    let dir = tempfile::tempdir().unwrap();
    write(&open(dir.path()).unwrap(), 0, 14);
    lose(dir.path(), "10_19");
    assert_refused(dir.path());

    // The same without its `.off`.
    let offsets = dir.path().join(format!("{senders}_10_19.off"));
    let bytes = std::fs::read(&offsets).unwrap();
    std::fs::remove_file(&offsets).unwrap();
    assert_refused(dir.path());
    std::fs::write(&offsets, bytes).unwrap();

    // An empty data file, but offsets that speak of rows.
    std::fs::write(dir.path().join(format!("{senders}_10_19")), b"").unwrap();
    assert_refused(dir.path());

    // An empty file that is not the last one of its segment.
    let dir = tempfile::tempdir().unwrap();
    write(&open(dir.path()).unwrap(), 0, 24);
    lose(dir.path(), "10_19");
    std::fs::write(dir.path().join(format!("{senders}_10_19")), b"").unwrap();
    std::fs::write(dir.path().join(format!("{senders}_10_19.off")), FRESH_OFFSETS).unwrap();
    assert_refused(dir.path());

    // Two at once: only one can come from a kill.
    let dir = tempfile::tempdir().unwrap();
    write(&open(dir.path()).unwrap(), 0, 9);
    std::fs::write(dir.path().join(format!("{senders}_10_19")), b"").unwrap();
    std::fs::write(dir.path().join(format!("{senders}_20_29")), b"").unwrap();
    assert_refused(dir.path());
}

#[test]
fn a_read_only_open_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    write(&open(dir.path()).unwrap(), 0, 9);
    std::fs::write(dir.path().join("static_file_receipts_10_19"), b"").unwrap();
    let before = files(dir.path());
    // The file may be the one a running node is just making.
    assert!(StaticFileProviderBuilder::read_only(dir.path()).build::<EthPrimitives>().is_err());
    assert_eq!(files(dir.path()), before);
}
