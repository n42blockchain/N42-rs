// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: an unwind on a QMDB chain neither computes nor writes Merkle-Patricia trie reverts, and
//! a block read back from the database carries no trie updates (`n42_state::qmdb_owns_state`).
//!
//! Its own test binary, so its own process: the QMDB reader registered here is process-wide and
//! would turn every other provider test into a QMDB one. The non-QMDB path is the provider's own
//! `unwind_restores_trie_nodes_masked_above_the_frontier`, in the library's test binary, where
//! no reader is registered.

#![allow(missing_docs)]

use alloy_eips::BlockNumHash;
use alloy_primitives::{keccak256, Address, BlockNumber, B256, U256};
use reth_chain_state::test_utils::TestBlockBuilder;
use reth_chainspec::MAINNET;
use reth_db_api::{
    cursor::DbCursorRO,
    models::{AccountBeforeTx, BlockNumberAddress},
    tables,
    transaction::{DbTx, DbTxMut},
};
use reth_primitives_traits::{Account, StorageEntry};
use reth_provider::{
    test_utils::{
        create_test_provider_factory, create_test_provider_factory_with_in_memory_state_writer,
    },
    BlockWriter, SaveBlocksInput, StageCheckpointWriter,
};
use reth_stages_types::{FinishCheckpoint, StageCheckpoint, StageId};
use reth_storage_api::n42_state::{self, N42StateReader};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

#[derive(Default)]
struct Unwinds(Mutex<Vec<BlockNumber>>);

#[derive(Clone, Default)]
struct Reader(Arc<Unwinds>);

impl N42StateReader for Reader {
    fn account(&self, _: &Address, _: BlockNumber) -> Option<Option<Account>> {
        None
    }
    fn storage(&self, _: &Address, _: &B256, _: BlockNumber) -> Option<Option<U256>> {
        None
    }
    fn on_state_persisted(&self, _: &[BlockNumHash]) {}
    fn on_state_unwound(&self, block: BlockNumber) {
        self.0 .0.lock().expect("unwinds").push(block);
    }
}

/// The process's reader, registered once, and a lock that runs this binary's tests one at a time
/// on it with its record cleared.
fn reader() -> (Reader, MutexGuard<'static, ()>) {
    static READER: OnceLock<Reader> = OnceLock::new();
    static SERIAL: Mutex<()> = Mutex::new(());
    let serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let reader = READER
        .get_or_init(|| {
            let reader = Reader::default();
            assert!(n42_state::register(Arc::new(reader.clone())), "first registration");
            reader
        })
        .clone();
    reader.0 .0.lock().expect("unwinds").clear();
    (reader, serial)
}

/// The provider's own masked-frontier fixture (`unwind_restores_trie_nodes_masked_above_the_
/// frontier`): eleven blocks, the last five in the overlay, a `Finish` checkpoint at 10 whose
/// trie frontier is 5, and block 9 changing an account and 257 of its slots. Without a QMDB
/// reader that unwind computes trie reverts from the database and writes `StoragesTrie` rows.
#[test]
fn a_qmdb_unwind_computes_and_writes_no_trie_reverts_and_still_unwinds_the_hashed_state() {
    let (reader, _serial) = reader();
    assert!(n42_state::qmdb_owns_state());

    let (factory, mut in_memory) =
        create_test_provider_factory_with_in_memory_state_writer(MAINNET.clone());
    let blocks = TestBlockBuilder::eth().get_executed_blocks(0..11).collect::<Vec<_>>();
    let provider = factory.provider_rw().unwrap();
    for block in &blocks {
        provider.insert_block(block.recovered_block()).unwrap();
    }
    for block in &blocks[6..] {
        in_memory.insert_executed(block.clone());
    }
    provider
        .save_stage_checkpoint(
            StageId::Finish,
            StageCheckpoint::new(10)
                .with_finish_stage_checkpoint(FinishCheckpoint { partial_state_trie: Some(5) }),
        )
        .unwrap();
    let address = Address::with_last_byte(1);
    let hashed = keccak256(address);
    provider
        .tx_ref()
        .put::<tables::AccountChangeSets>(
            9,
            AccountBeforeTx { address, info: Some(Account { nonce: 1, ..Default::default() }) },
        )
        .unwrap();
    // The account as block 9 left it, in the hashed table the unwind restores.
    provider
        .tx_ref()
        .put::<tables::HashedAccounts>(hashed, Account { nonce: 2, ..Default::default() })
        .unwrap();
    for slot in 0..257 {
        provider
            .tx_ref()
            .put::<tables::StorageChangeSets>(
                BlockNumberAddress((9, address)),
                StorageEntry { key: B256::from(U256::from(slot)), value: U256::from(1) },
            )
            .unwrap();
    }
    provider.commit().unwrap();

    let computes = n42_state::trie_revert_computes();
    let provider = factory.provider_rw().unwrap();
    provider.unwind_trie_state_from(9).unwrap();
    assert_eq!(n42_state::trie_revert_computes(), computes, "no trie reverts computed");
    assert_eq!(provider.tx_ref().entries::<tables::StoragesTrie>().unwrap(), 0, "none written");
    assert_eq!(provider.tx_ref().entries::<tables::AccountsTrie>().unwrap(), 0, "none written");
    // The rest of the unwind ran: the hashed state is block 8's (the reader is told at the
    // commit, below).
    assert_eq!(
        provider.tx_ref().get::<tables::HashedAccounts>(hashed).unwrap(),
        Some(Account { nonce: 1, ..Default::default() }),
        "the hashed account is unwound to block 8"
    );
    let mut slots = provider.tx_ref().cursor_dup_read::<tables::HashedStorages>().unwrap();
    let restored = slots.walk(None).unwrap().filter(|entry| entry.as_ref().is_ok_and(|(a, _)| *a == hashed)).count();
    assert_eq!(restored, 257, "and its slots are restored from the changesets");

    // A block read back from the database for a reorg carries no trie updates and costs no
    // root either.
    let updates = factory.overlay_manager().compute_block_trie_updates(&*provider, 9).unwrap();
    assert!(updates.account_nodes_ref().is_empty() && updates.storage_tries_ref().is_empty());
    assert_eq!(n42_state::trie_revert_computes(), computes, "no trie reverts computed for it");

    assert!(reader.0 .0.lock().unwrap().is_empty(), "the reader is not told before the commit");
    provider.commit().unwrap();
    assert_eq!(*reader.0 .0.lock().unwrap(), vec![8], "and is told once it commits");
}

/// The QMDB read view steps back only once the unwind has committed: an unwind that fails part
/// way, or one whose transaction is dropped uncommitted, rolls the database back and leaves the
/// view where it was. The view used to be told as the unwind started, so a failure after that
/// left it stepped back below a database that never moved, and the next persistence batch found
/// a gap and invalidated it.
#[test]
fn a_qmdb_view_is_not_stepped_back_by_an_unwind_that_does_not_commit() {
    let (reader, _serial) = reader();
    let factory = create_test_provider_factory();
    let blocks = TestBlockBuilder::eth().get_executed_blocks(0..11).collect::<Vec<_>>();
    let provider = factory.provider_rw().unwrap();
    for block in &blocks {
        provider.insert_block(block.recovered_block()).unwrap();
    }
    provider.commit().unwrap();

    // The error is injected after the hook point: without a `Finish` checkpoint the unwind fails
    // right after it, and the transaction is dropped.
    let provider = factory.provider_rw().unwrap();
    provider.tx_ref().delete::<tables::StageCheckpoints>(StageId::Finish.to_string(), None).unwrap();
    assert!(provider.unwind_trie_state_from(9).is_err(), "no Finish checkpoint: the unwind fails");
    drop(provider);
    assert!(reader.0 .0.lock().unwrap().is_empty(), "a failed unwind does not step the view back");

    // An unwind that succeeds but whose transaction is rolled back (dropped) does not either.
    let provider = factory.provider_rw().unwrap();
    provider.save_stage_checkpoint(StageId::Finish, StageCheckpoint::new(10)).unwrap();
    provider.unwind_trie_state_from(9).unwrap();
    drop(provider);
    assert!(reader.0 .0.lock().unwrap().is_empty(), "a rolled-back unwind does not step it back");

    // The same unwind committed does, once, to the lowest block it unwound to.
    let provider = factory.provider_rw().unwrap();
    provider.save_stage_checkpoint(StageId::Finish, StageCheckpoint::new(10)).unwrap();
    provider.unwind_trie_state_from(9).unwrap();
    provider.unwind_trie_state_from(7).unwrap();
    assert!(reader.0 .0.lock().unwrap().is_empty());
    provider.commit().unwrap();
    assert_eq!(*reader.0 .0.lock().unwrap(), vec![6], "stepped back to block 6 at the commit");
}

/// An overlay anchored below the database's `Finish` (the state a reorg's new branch executes on,
/// once the old head is persisted) computes no trie reverts from the database on a QMDB chain,
/// and still reverts the hashed state to the anchor. Its trie cursors are what asked for them.
#[test]
fn a_qmdb_overlay_below_the_persisted_head_computes_no_trie_reverts() {
    use reth_trie::{
        hashed_cursor::{HashedCursor, HashedCursorFactory},
        trie_cursor::TrieCursorFactory,
    };

    let (_reader, _serial) = reader();
    let factory = create_test_provider_factory();
    let blocks = TestBlockBuilder::eth().get_executed_blocks(0..11).collect::<Vec<_>>();
    let provider = factory.provider_rw().unwrap();
    for block in &blocks {
        provider.insert_block(block.recovered_block()).unwrap();
    }
    provider
        .save_stage_checkpoint(StageId::Finish, StageCheckpoint::new(10))
        .unwrap();
    let address = Address::with_last_byte(1);
    let hashed = keccak256(address);
    provider
        .tx_ref()
        .put::<tables::AccountChangeSets>(
            9,
            AccountBeforeTx { address, info: Some(Account { nonce: 1, ..Default::default() }) },
        )
        .unwrap();
    provider
        .tx_ref()
        .put::<tables::HashedAccounts>(hashed, Account { nonce: 2, ..Default::default() })
        .unwrap();
    provider.commit().unwrap();

    let computes = n42_state::trie_revert_computes();
    let overlays = factory.overlay_manager();
    let provider = overlays.in_memory_state().snapshot_during(|| factory.provider().unwrap());
    let overlay = overlays
        .overlay_builder(blocks[8].recovered_block().hash())
        .into_provider_ref(&provider);
    overlay.account_trie_cursor().unwrap();
    assert_eq!(n42_state::trie_revert_computes(), computes, "no trie reverts computed");
    let mut accounts = overlay.hashed_account_cursor().unwrap();
    assert_eq!(
        accounts.seek(hashed).unwrap(),
        Some((hashed, Account { nonce: 1, ..Default::default() })),
        "the hashed state is still reverted to block 8"
    );
}

/// Persisting state in the transaction of an unwind is refused on a QMDB chain: the view's step
/// back waits for the commit, and `on_state_persisted` (run before it) would advance the view
/// from the old head, which the step back would then undo below the persisted blocks. No caller
/// does both; the guard is an error, not a debug assertion, because release builds run.
#[test]
fn a_qmdb_unwind_and_a_state_persist_in_one_transaction_are_refused() {
    let (reader, _serial) = reader();
    let factory = create_test_provider_factory();
    let blocks = TestBlockBuilder::eth().get_executed_blocks(0..11).collect::<Vec<_>>();
    let provider = factory.provider_rw().unwrap();
    for block in &blocks[..=8] {
        provider.insert_block(block.recovered_block()).unwrap();
    }
    provider.save_stage_checkpoint(StageId::Finish, StageCheckpoint::new(8)).unwrap();
    provider.commit().unwrap();

    let provider = factory.provider_rw().unwrap();
    provider.unwind_trie_state_from(8).unwrap();
    let input = SaveBlocksInput::new(blocks[9..=10].to_vec(), 8, 8, 10, 10);
    let error = provider.save_blocks(&input).expect_err("refused");
    assert!(error.to_string().contains("commit the unwind first"), "{error}");
    drop(provider);
    assert!(reader.0 .0.lock().unwrap().is_empty(), "the rolled-back unwind told nothing");

    // Without the unwind the guard does not refuse the batch (this fixture has no receipts in
    // static files, so the batch fails later, on that).
    let provider = factory.provider_rw().unwrap();
    if let Err(error) = provider.save_blocks(&input) {
        assert!(!error.to_string().contains("commit the unwind first"), "{error}");
    }
}
