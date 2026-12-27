// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: a start after a kill between the data file and the `.conf` of a new
//! static file, and the states next to it that still have to be refused.

use crate::{
    providers::{
        static_file::manager::{StaticFileProviderBuilder, StaticFileWriter},
        StaticFileProvider,
    },
    test_utils::create_test_provider_factory,
    ProviderResult,
};
use alloy_primitives::{Address, B256, U256};
use reth_db::{
    models::{AccountBeforeTx, StorageBeforeTx},
    tables,
};
use reth_db_api::{
    models::{StorageSettings, StoredBlockBodyIndices},
    transaction::DbTxMut,
};
use reth_ethereum_primitives::EthPrimitives;
use reth_stages_types::{StageCheckpoint, StageId};
use reth_static_file_types::StaticFileSegment;
use reth_storage_api::{
    ChangeSetReader, DBProvider, DatabaseProviderFactory, StageCheckpointWriter,
    StorageChangeSetReader, StorageSettingsCache, TransactionsProvider,
};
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

const ACCOUNTS: StaticFileSegment = StaticFileSegment::AccountChangeSets;
const STORAGES: StaticFileSegment = StaticFileSegment::StorageChangeSets;

/// Two changed accounts and one changed slot in `block`; `salt` tells two writings apart.
fn changes(block: u64, salt: u8) -> (Vec<AccountBeforeTx>, Vec<StorageBeforeTx>) {
    let account = |i| AccountBeforeTx { address: Address::new([i; 20]), info: None };
    let slot = StorageBeforeTx {
        address: Address::new([salt; 20]),
        key: B256::with_last_byte(block as u8),
        value: U256::from(block),
    };
    (vec![account(block as u8), account(100 + salt)], vec![slot])
}

fn write_changes(p: &P, first: u64, last: u64, salt: u8) {
    let mut accounts = p.get_writer(first, ACCOUNTS).unwrap();
    let mut storages = p.get_writer(first, STORAGES).unwrap();
    for block in first..=last {
        let (account, storage) = changes(block, salt);
        accounts.append_account_changeset(account, block).unwrap();
        storages.append_storage_changeset(storage, block).unwrap();
    }
    accounts.commit().unwrap();
    storages.commit().unwrap();
}

fn assert_changes(p: &P, first: u64, last: u64, salt: u8) {
    for block in first..=last {
        let (account, storage) = changes(block, salt);
        assert_eq!(p.account_block_changeset(block).unwrap(), account, "block {block}");
        let slots = p.storage_changeset(block).unwrap();
        let slots: Vec<_> =
            slots.into_iter().map(|(at, slot)| (at.address(), slot.key, slot.value)).collect();
        let want: Vec<_> =
            storage.iter().map(|slot| (slot.address, slot.key, slot.value)).collect();
        assert_eq!(slots, want, "block {block}");
    }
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
fn a_change_set_file_with_block_offsets_is_refused() {
    for segment in [ACCOUNTS, STORAGES] {
        let dir = tempfile::tempdir().unwrap();
        let p = open(dir.path()).unwrap();
        // Blocks without a change: no row, only the `.csoff` tells of them.
        for block in 0..13 {
            let mut writer = p.get_writer(block, segment).unwrap();
            match segment {
                ACCOUNTS => writer.append_account_changeset(vec![], block).unwrap(),
                _ => writer.append_storage_changeset(vec![], block).unwrap(),
            }
            writer.commit().unwrap();
        }
        drop(p);
        let name = dir.path().join(format!("static_file_{}_10_19", segment.as_str()));
        assert_eq!(std::fs::metadata(&name).unwrap().len(), 0);
        std::fs::remove_file(name.with_extension("conf")).unwrap();
        assert_refused(dir.path());

        // An empty `.csoff` tells of nothing.
        std::fs::write(name.with_extension("csoff"), b"").unwrap();
        assert_eq!(open(dir.path()).unwrap().get_highest_static_file_block(segment), Some(9));
    }
}

/// A delete that was killed before its last file leaves the `.conf` alone; a second kill, while
/// the file is made again, has to end in the state above and not in one that is refused.
#[test]
#[cfg(unix)]
fn a_kill_beside_the_conf_of_an_interrupted_delete_is_set_aside_too() {
    for segment in [SENDERS, ACCOUNTS, STORAGES] {
        let dir = tempfile::tempdir().unwrap();
        let p = open(dir.path()).unwrap();
        write(&p, 0, 14);
        write_changes(&p, 0, 14, 1);
        drop(p);
        let name = dir.path().join(format!("static_file_{}_10_19", segment.as_str()));
        std::fs::remove_file(&name).unwrap();
        std::fs::remove_file(name.with_extension("off")).unwrap();
        let _ = std::fs::remove_file(name.with_extension("csoff"));

        let p = open(dir.path()).unwrap();
        assert_eq!(p.get_highest_static_file_block(segment), Some(9));
        // It ends where the data file is made: here that fails, a kill leaves an empty one.
        std::os::unix::fs::symlink(dir.path().join("none/file"), &name).unwrap();
        assert!(p.get_writer(10, segment).is_err());
        drop(p);
        std::fs::remove_file(&name).unwrap();
        std::fs::write(&name, b"").unwrap();

        let p = open(dir.path()).unwrap_or_else(|err| panic!("{segment}: {err}"));
        assert_eq!(p.get_highest_static_file_block(segment), Some(9));
        assert!(files(dir.path()).keys().any(|name| name.ends_with("_10_19.aside")));
        match segment {
            SENDERS => {
                let mut senders = p.get_writer(10, segment).unwrap();
                senders.increment_block(10).unwrap();
                senders.append_transaction_sender(10, &Address::with_last_byte(77)).unwrap();
                senders.commit().unwrap();
            }
            ACCOUNTS => {
                let mut accounts = p.get_writer(10, segment).unwrap();
                accounts.append_account_changeset(changes(10, 2).0, 10).unwrap();
                accounts.commit().unwrap();
            }
            _ => {
                let mut storages = p.get_writer(10, segment).unwrap();
                storages.append_storage_changeset(changes(10, 2).1, 10).unwrap();
                storages.commit().unwrap();
            }
        }
        drop(p);
        let p = open(dir.path()).unwrap();
        assert_eq!(p.get_highest_static_file_block(segment), Some(10));
        match segment {
            SENDERS => {
                assert_eq!(p.transaction_sender(10).unwrap(), Some(Address::with_last_byte(77)))
            }
            ACCOUNTS => assert_eq!(p.account_block_changeset(10).unwrap(), changes(10, 2).0),
            _ => assert_eq!(p.storage_changeset(10).unwrap()[0].0.address(), Address::new([2; 20])),
        }
    }
}

#[test]
#[cfg(unix)]
fn a_file_that_cannot_be_looked_at_is_not_an_absent_one() {
    for extension in ["conf", "off", "csoff"] {
        let dir = tempfile::tempdir().unwrap();
        write_changes(&open(dir.path()).unwrap(), 0, 9, 1);
        let name = dir.path().join("static_file_account-change-sets_10_19");
        std::fs::write(&name, b"").unwrap();
        // A link to itself: every look at it fails, and not with "not found".
        let other = name.with_extension(extension);
        std::os::unix::fs::symlink(&other, &other).unwrap();
        assert!(open(dir.path()).is_err(), "{extension}");
        assert!(name.exists(), "nothing is moved: {extension}");
    }
}

#[test]
fn a_read_only_open_moves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    write(&open(dir.path()).unwrap(), 0, 9);
    std::fs::write(dir.path().join("static_file_receipts_10_19"), b"").unwrap();
    let before = files(dir.path());
    // The file may be the one a running node is just making.
    let reader = StaticFileProviderBuilder::read_only(dir.path()).build::<EthPrimitives>().unwrap();
    assert_eq!(reader.get_highest_static_file_block(StaticFileSegment::Receipts), Some(9));
    assert_eq!(files(dir.path()), before);
}

/// The state a kill at a file border leaves: the full files are ahead of the
/// database, which has the blocks to 7 only, and the next files are unfinished.
#[test]
fn a_start_with_the_database_behind_the_full_file_goes_on() {
    let all = [SENDERS, StaticFileSegment::Receipts, ACCOUNTS, STORAGES];
    let factory = create_test_provider_factory();
    factory.set_storage_settings_cache(StorageSettings::v2());
    let provider = factory.database_provider_rw().unwrap();
    for block in 0..=7 {
        let indices = StoredBlockBodyIndices { first_tx_num: block, tx_count: 1 };
        provider.tx_ref().put::<tables::BlockBodyIndices>(block, indices).unwrap();
    }
    for stage in [StageId::Execution, StageId::SenderRecovery] {
        provider.save_stage_checkpoint(stage, StageCheckpoint::new(7)).unwrap();
    }
    provider.commit().unwrap();
    let database = factory.provider().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let p = open(dir.path()).unwrap();
    write(&p, 0, 9);
    write_changes(&p, 0, 9, 1);
    drop(p);
    for segment in all {
        let name = dir.path().join(format!("static_file_{}_10_19", segment.as_str()));
        std::fs::write(&name, b"").unwrap();
        std::fs::write(name.with_extension("off"), FRESH_OFFSETS).unwrap();
        // The `.conf` is written under this name first.
        std::fs::write(name.with_extension("tmp"), b"half").unwrap();
    }

    let p = open(dir.path()).unwrap();
    assert!(all.iter().all(|segment| p.get_highest_static_file_block(*segment) == Some(9)));
    assert_eq!(p.check_consistency(&database).unwrap(), None, "no unwind is asked for");
    assert!(all.iter().all(|segment| p.get_highest_static_file_block(*segment) == Some(7)));

    // The same blocks again, with other changes, and on over the border.
    write(&p, 8, 9);
    write(&p, 10, 12);
    write_changes(&p, 8, 9, 2);
    write_changes(&p, 10, 12, 2);
    drop(p);
    let p = open(dir.path()).unwrap();
    assert!(all.iter().all(|segment| p.get_highest_static_file_block(*segment) == Some(12)));
    assert_changes(&p, 0, 7, 1);
    assert_changes(&p, 8, 12, 2);
    for tx in 0..=12 {
        assert_eq!(p.transaction_sender(tx).unwrap(), Some(Address::with_last_byte(tx as u8)));
    }
    let left = files(dir.path()).into_keys().filter(|name| name.ends_with(".tmp")).count();
    assert_eq!(left, 0, "the next `.conf` takes the place of the leftover");
}
