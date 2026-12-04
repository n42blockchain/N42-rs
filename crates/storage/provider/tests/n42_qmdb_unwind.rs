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
use reth_db_api::{
    cursor::DbCursorRO,
    models::{AccountBeforeTx, BlockNumberAddress},
    tables,
    transaction::{DbTx, DbTxMut},
};
use reth_primitives_traits::{Account, StorageEntry};
use reth_provider::{
    test_utils::create_test_provider_factory, BlockWriter, DBProvider, StageCheckpointWriter,
};
use reth_stages_types::{FinishCheckpoint, StageCheckpoint, StageId};
use reth_storage_api::n42_state::{self, N42StateReader};
use std::sync::{Arc, Mutex};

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

/// The provider's own masked-frontier fixture (`unwind_restores_trie_nodes_masked_above_the_
/// frontier`): eleven blocks, the last five in the overlay, a `Finish` checkpoint at 10 whose
/// trie frontier is 5, and block 9 changing an account and 257 of its slots. Without a QMDB
/// reader that unwind computes trie reverts from the database and writes `StoragesTrie` rows.
#[test]
fn a_qmdb_unwind_computes_and_writes_no_trie_reverts_and_still_unwinds_the_hashed_state() {
    let reader = Reader::default();
    assert!(n42_state::register(Arc::new(reader.clone())), "first registration in this process");
    assert!(n42_state::qmdb_owns_state());

    let factory = create_test_provider_factory();
    let blocks = TestBlockBuilder::eth().get_executed_blocks(0..11).collect::<Vec<_>>();
    let provider = factory.provider_rw().unwrap();
    for block in &blocks {
        provider.insert_block(block.recovered_block()).unwrap();
    }
    for block in &blocks[6..] {
        factory.overlay_manager().insert_block(block.clone());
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
    // The rest of the unwind ran: the reader was told, and the hashed state is block 8's.
    assert_eq!(*reader.0 .0.lock().unwrap(), vec![8]);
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
}
