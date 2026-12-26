// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The frame layout on disk, beside the block, on a chain whose transactions
//! roots commit it ([`crate::frame_blocks::layout_committed`]).
//!
//! Where and why there: `reth_storage_api::n42_frame_layout`. Persistence
//! writes it in the block's own transaction; this module hands persistence the
//! layouts this node holds and reads them back.

use alloy_consensus::{transaction::TxHashRef, BlockHeader as _};
use alloy_primitives::B256;
use n42_tx_types::FrameLayout;
use reth_provider::{DatabaseProviderFactory, HeaderProvider, MetadataProvider, TransactionsProvider};
use reth_storage_api::n42_frame_layout;

/// Stores the layout of every block persisted from now on, and lets a body
/// checked again after a restart find its own.
pub fn install<P>(provider: P)
where
    P: DatabaseProviderFactory<Provider: MetadataProvider + HeaderProvider> + Send + Sync + 'static,
{
    n42_frame_layout::set_source(crate::frame_blocks::committed_layout);
    crate::frame_blocks::set_stored_layout_reader(move |block| stored_layout(&provider, block).ok().flatten());
}

/// The transactions root of the stored block `block` and the layout stored
/// beside it, not checked against each other.
pub fn stored_layout<P>(provider: &P, block: &B256) -> Result<Option<(B256, Vec<u8>)>, String>
where
    P: DatabaseProviderFactory<Provider: MetadataProvider + HeaderProvider>,
{
    let db = provider.database_provider_ro().map_err(|err| err.to_string())?;
    let Some(bytes) = db.get_metadata(&n42_frame_layout::key(block)).map_err(|err| err.to_string())? else {
        return Ok(None);
    };
    let header = db.header(*block).map_err(|err| err.to_string())?;
    Ok(header.map(|header| (header.transactions_root(), bytes)))
}

/// Checks the stored body of `block` against its stored header by the layout
/// stored beside them, from disk alone.
pub fn check_stored_body<P>(provider: &P, block: &B256) -> Result<FrameLayout, String>
where
    P: DatabaseProviderFactory<Provider: MetadataProvider + HeaderProvider + TransactionsProvider>,
{
    let (root, bytes) =
        stored_layout(provider, block)?.ok_or_else(|| format!("block {block}: no header or no frame layout stored"))?;
    let db = provider.database_provider_ro().map_err(|err| err.to_string())?;
    let transactions = db
        .transactions_by_block((*block).into())
        .map_err(|err| err.to_string())?
        .ok_or_else(|| format!("block {block}: no body stored"))?;
    let hashes: Vec<B256> = transactions.iter().map(|tx| *tx.tx_hash()).collect();
    FrameLayout::check_body(&bytes, &hashes, root).map_err(|err| format!("block {block}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame_blocks::{committed_layout, forget_committed, recall_stored, root_for_body, seal_root, with_layout_committed};
    use alloy_consensus::{Header, Signed, TxLegacy};
    use alloy_primitives::{Address, Signature, U256};
    use reth_primitives_traits::{RecoveredBlock, SealedBlock};
    use reth_provider::{
        providers::{RocksDBBuilder, StaticFileProviderBuilder},
        test_utils::MockNodeTypesWithDB,
        BlockWriter, MetadataWriter, ProviderFactory,
    };
    use std::{path::Path, sync::Arc};

    type Factory = ProviderFactory<MockNodeTypesWithDB<Arc<reth_db::DatabaseEnv>>>;

    fn open(datadir: &Path) -> Factory {
        let statics = datadir.join("static_files");
        std::fs::create_dir_all(&statics).expect("static files directory");
        let db = reth_db::init_db(datadir.join("db"), reth_db::mdbx::DatabaseArguments::test()).expect("database");
        ProviderFactory::new(
            Arc::new(db),
            reth_chainspec::MAINNET.clone(),
            StaticFileProviderBuilder::read_write(statics).build().expect("static files"),
            RocksDBBuilder::new(&datadir.join("rocksdb")).with_default_tables().build().expect("rocksdb"),
            reth_tasks::Runtime::test(),
        )
        .expect("provider factory")
    }

    fn block(number: u64, parent_hash: B256, txs: u64, root: impl FnOnce(&[B256]) -> B256) -> RecoveredBlock<reth_ethereum_primitives::Block> {
        let transactions: Vec<reth_ethereum_primitives::TransactionSigned> = (0..txs)
            .map(|nonce| {
                let tx = TxLegacy { nonce, value: U256::from(number), ..Default::default() };
                Signed::new_unhashed(tx, Signature::test_signature()).into()
            })
            .collect();
        let hashes: Vec<B256> = transactions.iter().map(|tx| *tx.tx_hash()).collect();
        let header = Header { number, parent_hash, transactions_root: root(&hashes), ..Default::default() };
        let body = alloy_consensus::BlockBody { transactions, ..Default::default() };
        let senders = vec![Address::ZERO; txs as usize];
        RecoveredBlock::new_sealed(SealedBlock::seal_parts(header, body), senders)
    }

    /// The layout is written with the block and found after the database was
    /// closed and opened again; with it the stored body is checked against the
    /// stored header, and a changed layout never passes.
    #[test]
    fn a_restarted_node_finds_the_layout_and_checks_an_old_body_by_it() {
        let datadir = std::env::temp_dir().join(format!("n42-frame-layout-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&datadir);
        // A cut no rule would guess, known to this node only by its claim.
        let sizes = [2usize, 3, 1, 1];
        let mut hashes = Vec::new();
        let (one, two) = with_layout_committed(|| {
            let genesis = block(0, B256::ZERO, 0, |_| alloy_consensus::EMPTY_ROOT_HASH);
            let one = block(1, genesis.hash(), 7, |body| {
                hashes = body.to_vec();
                let layout: Vec<(B256, u32)> = sizes.iter().map(|size| (B256::ZERO, *size as u32)).collect();
                let root = crate::frame_blocks::root_of_hashes(body, &sizes).expect("covers");
                crate::frame_blocks::remember_claimed(B256::repeat_byte(0xc1), root, &layout);
                assert_eq!(root_for_body(Some(root), body, || panic!("no Ethereum root")), (root, true));
                root
            });
            // Not made of frames: sealed cut at the maximum.
            let two = block(2, one.hash(), 5, |body| seal_root(None, body, || panic!("no Ethereum root")));
            let factory = open(&datadir);
            install(factory.clone());
            let rw = factory.provider_rw().expect("provider");
            for block in [&genesis, &one, &two] {
                rw.insert_block(block).expect("inserted");
            }
            rw.commit().expect("committed");
            crate::frame_blocks::set_stored_layout_reader(|_| None);
            (one, two)
        });

        // The restart: nothing in memory, the database opened again.
        for block in [&one, &two] {
            forget_committed(&block.transactions_root());
            assert_eq!(committed_layout(&block.transactions_root()), None);
        }
        crate::frame_blocks::forget_claims(&one.transactions_root());
        let factory = open(&datadir);
        let runs = |hash| check_stored_body(&factory, &hash).map(|layout| layout.sizes());
        assert_eq!(runs(one.hash()), Ok(sizes.to_vec()));
        assert_eq!(runs(two.hash()), Ok(vec![5]));

        // The node's own check of the body finds it too, by the block's hash.
        with_layout_committed(|| {
            let root = one.transactions_root();
            assert!(!root_for_body(Some(root), &hashes, || panic!("no Ethereum root")).1, "not held in memory");
            install(factory.clone());
            assert_eq!(recall_stored(&one.hash(), Some(root)), Some(root));
            assert_eq!(root_for_body(Some(root), &hashes, || panic!("no Ethereum root")), (root, true));
            crate::frame_blocks::set_stored_layout_reader(|_| None);
            forget_committed(&root);
        });

        // A layout that covers nothing, another one of the same body, no block.
        let rw = factory.provider_rw().expect("provider");
        let key = n42_frame_layout::key(&one.hash());
        rw.write_metadata(&key, vec![0xc0]).expect("written");
        rw.commit().expect("committed");
        assert!(runs(one.hash()).is_err_and(|err| err.contains("does not cover")));
        let rw = factory.provider_rw().expect("provider");
        rw.write_metadata(&key, FrameLayout::from_sizes([3, 2, 1, 1]).expect("within the limits").encode()).expect("written");
        rw.commit().expect("committed");
        assert!(runs(one.hash()).is_err_and(|err| err.contains("not the header's")));
        assert!(runs(B256::repeat_byte(9)).is_err());

        // An unwind takes the layout with the block.
        let rw = factory.provider_rw().expect("provider");
        rw.remove_blocks_above(1).expect("unwound");
        rw.commit().expect("committed");
        let left = |hash| factory.provider().expect("provider").get_metadata(&n42_frame_layout::key(&hash)).expect("read");
        assert_eq!(left(two.hash()), None);
        assert!(left(one.hash()).is_some());
        drop(factory);
        let _ = std::fs::remove_dir_all(&datadir);
    }
}
