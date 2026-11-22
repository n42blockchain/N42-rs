// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: the `Transactions` static-file segment on 0x50 transfers.
//!
//! The tests write the same blocks through the serial path (one
//! `append_transaction` a row) and the parallel-encode path
//! (`N42_SF_PARALLEL_ENCODE=1`), then compare every file byte for byte, read
//! the rows back through the unmodified reader, unwind, heal after a crash
//! and mix both paths in one file.
//!
//! `bench_sf_transactions_200k` (ignored, run by hand) splits one 200k-transfer
//! block's segment write into its parts: encoding, the append loop, the sync,
//! and the raw cost of the same bytes; `bench_sf_transactions_batch` times a
//! five-block batch under each switch.

#[cfg(test)]
mod tests {
    use crate::providers::{
        static_file::{
            manager::{StaticFileProviderBuilder, StaticFileWriter},
            n42_sf::{append_block_transactions, append_blocks_transactions_pipelined, encode_parallel},
        },
        StaticFileProvider,
    };
    use alloy_primitives::{Address, Bytes, U256};
    use n42_tx_types::{
        alt_sig::{AltSigTx, TxAltSig, ALG_ED25519},
        envelope::N42TxEnvelope,
        primitives::N42Primitives,
    };
    use reth_codecs::Compact;
    use reth_static_file_types::StaticFileSegment;
    use reth_storage_api::TransactionsProvider;
    use std::{
        collections::BTreeMap,
        io::Write as _,
        path::{Path, PathBuf},
        time::Instant,
    };

    /// A 0x50 transfer of the flood's shape: random key, signature and
    /// recipient, so nothing in it is compressible. The hash is the real one
    /// (the storage decode checks it in debug builds).
    fn transfer(i: u64) -> N42TxEnvelope {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        let h = alloy_primitives::keccak256(seed);
        let h2 = alloy_primitives::keccak256(h);
        let h3 = alloy_primitives::keccak256(h2);
        let tx = TxAltSig {
            chain_id: 94,
            nonce: i % 1000,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 21_000,
            to: Address::from_slice(&h2[..20]),
            value: U256::from(1_000_000_000_000u64 + i),
            input: Bytes::new(),
            access_list: Default::default(),
            alg_type: ALG_ED25519,
            pubkey: Bytes::copy_from_slice(h.as_slice()),
        };
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(h2.as_slice());
        sig[32..].copy_from_slice(h3.as_slice());
        N42TxEnvelope::AltSig(AltSigTx::new(tx, Bytes::copy_from_slice(&sig)))
    }

    /// An Ethereum transaction (tag 0 rows), so a block mixes both row kinds.
    fn eth_tx(i: u64) -> N42TxEnvelope {
        use alloy_consensus::{Signed, TxEip1559};
        let tx = TxEip1559 {
            chain_id: 94,
            nonce: i,
            gas_limit: 21_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1,
            to: alloy_primitives::TxKind::Call(Address::with_last_byte(i as u8)),
            value: U256::from(i),
            input: Bytes::from(vec![i as u8; (i % 70) as usize]),
            ..Default::default()
        };
        let sig = alloy_primitives::Signature::test_signature();
        let signed = Signed::new_unhashed(tx, sig);
        N42TxEnvelope::Eth(reth_ethereum_primitives::TransactionSigned::from(signed))
    }

    /// Blocks of these sizes; transaction `k` overall is `make(k)`.
    fn blocks(sizes: &[usize]) -> Vec<Vec<N42TxEnvelope>> {
        let mut k = 0u64;
        sizes
            .iter()
            .map(|&n| {
                (0..n)
                    .map(|_| {
                        k += 1;
                        if k.is_multiple_of(7) {
                            eth_tx(k)
                        } else {
                            transfer(k)
                        }
                    })
                    .collect()
            })
            .collect()
    }

    fn provider(dir: &Path, blocks_per_file: u64) -> StaticFileProvider<N42Primitives> {
        StaticFileProviderBuilder::read_write(dir)
            .with_blocks_per_file(blocks_per_file)
            .build()
            .expect("static file provider")
    }

    /// Writes `blocks` from block `first_block` and tx number `first_tx`, block by
    /// block through `append_block_transactions`, then commits.
    fn write(
        p: &StaticFileProvider<N42Primitives>,
        blocks: &[Vec<N42TxEnvelope>],
        first_block: u64,
        first_tx: u64,
        parallel: bool,
        writeback: bool,
    ) {
        let mut w = p.get_writer(first_block, StaticFileSegment::Transactions).expect("writer");
        let mut tx = first_tx;
        for (i, txs) in blocks.iter().enumerate() {
            w.increment_block(first_block + i as u64).expect("increment");
            append_block_transactions(&mut w, txs, tx, parallel).expect("append");
            if writeback {
                w.n42_start_writeback();
            }
            tx += txs.len() as u64;
        }
        w.commit().expect("commit");
    }

    /// Every file of the segment directory, by name.
    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for entry in std::fs::read_dir(dir).expect("dir") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                let name = path.file_name().expect("name").to_string_lossy().to_string();
                if name.starts_with("static_file_transactions") {
                    out.insert(name, std::fs::read(&path).expect("read"));
                }
            }
        }
        out
    }

    fn assert_same_files(a: &Path, b: &Path) {
        let (fa, fb) = (files(a), files(b));
        assert!(!fa.is_empty(), "no transactions files in {a:?}");
        assert_eq!(fa.keys().collect::<Vec<_>>(), fb.keys().collect::<Vec<_>>());
        for (name, bytes) in &fa {
            assert!(bytes == &fb[name], "{name} differs ({} vs {} bytes)", bytes.len(), fb[name].len());
        }
    }

    fn assert_reads_back(p: &StaticFileProvider<N42Primitives>, blocks: &[Vec<N42TxEnvelope>]) {
        let all: Vec<_> = blocks.iter().flatten().collect();
        for (n, tx) in all.iter().enumerate() {
            let read = p.transaction_by_id(n as u64).expect("read").expect("present");
            assert_eq!(&read, *tx, "row {n}");
        }
        assert!(p.transaction_by_id(all.len() as u64).expect("read").is_none());
    }

    const SIZES: &[usize] = &[0, 3, 10_000, 1, 0, 20_000, 8_191, 8_192, 12_345];

    /// Writes `blocks` through `encode_parallel` and either append path.
    fn write_encoded(
        p: &StaticFileProvider<N42Primitives>,
        blocks: &[Vec<N42TxEnvelope>],
        bulk: bool,
    ) {
        let mut w = p.get_writer(0, StaticFileSegment::Transactions).expect("writer");
        let mut tx = 0u64;
        for (i, txs) in blocks.iter().enumerate() {
            w.increment_block(i as u64).expect("increment");
            for chunk in encode_parallel(txs) {
                w.n42_append_transactions_encoded_with(bulk, tx, &chunk.rows, &chunk.lens)
                    .expect("append");
                tx += chunk.lens.len() as u64;
            }
        }
        w.commit().expect("commit");
    }

    /// The bulk append leaves every file byte for byte as the per-row append does (the
    /// configuration file carries `rows` and `max_row_size`), including multi-chunk blocks
    /// and empty ones, and the rows read back.
    #[test]
    fn bulk_append_is_byte_identical_and_readable() {
        let blocks = blocks(SIZES);
        let (a, b) = (tempfile::tempdir().expect("tmp"), tempfile::tempdir().expect("tmp"));
        let (pa, pb) = (provider(a.path(), 4), provider(b.path(), 4));
        write_encoded(&pa, &blocks, false);
        write_encoded(&pb, &blocks, true);
        assert_same_files(a.path(), b.path());
        assert_reads_back(&pa, &blocks);
        assert_reads_back(&pb, &blocks);
    }

    #[test]
    fn parallel_encode_is_byte_identical_and_readable() {
        let blocks = blocks(SIZES);
        for writeback in [false, true] {
            let (a, b) = (tempfile::tempdir().expect("tmp"), tempfile::tempdir().expect("tmp"));
            let (pa, pb) = (provider(a.path(), 4), provider(b.path(), 4));
            write(&pa, &blocks, 0, 0, false, false);
            write(&pb, &blocks, 0, 0, true, writeback);
            assert_same_files(a.path(), b.path());
            assert_reads_back(&pa, &blocks);
            assert_reads_back(&pb, &blocks);
        }
    }

    /// Writes `blocks` from block `first_block` and tx number `first_tx` as one pipelined batch
    /// (`N42_SF_TX_PIPELINE=1`), then commits.
    fn write_pipelined(
        p: &StaticFileProvider<N42Primitives>,
        blocks: &[Vec<N42TxEnvelope>],
        first_block: u64,
        first_tx: u64,
        writeback: bool,
        pool: Option<&rayon::ThreadPool>,
    ) {
        write_pipelined_with(p, blocks, first_block, first_tx, writeback, pool, false);
    }

    /// [`write_pipelined`] with the direct write (`N42_SF_TX_DIRECT=1`) on or off; the blocks
    /// written by it and the ones that fell back.
    fn write_pipelined_with(
        p: &StaticFileProvider<N42Primitives>,
        blocks: &[Vec<N42TxEnvelope>],
        first_block: u64,
        first_tx: u64,
        writeback: bool,
        pool: Option<&rayon::ThreadPool>,
        direct: bool,
    ) -> (u64, u64) {
        let mut w = p.get_writer(first_block, StaticFileSegment::Transactions).expect("writer");
        let mut tx = first_tx;
        let list: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(i, txs)| {
                let entry = (first_block + i as u64, txs.as_slice(), tx);
                tx += txs.len() as u64;
                entry
            })
            .collect();
        let times =
            append_blocks_transactions_pipelined(&mut w, &list, writeback, pool, direct).expect("append");
        assert_eq!(times.blocks, blocks.len());
        assert_eq!(times.rows, tx - first_tx);
        if writeback && !blocks.is_empty() {
            assert!(times.writeback_hints >= 1);
        }
        let with_rows = blocks.iter().filter(|txs| !txs.is_empty()).count() as u64;
        if direct {
            assert_eq!(times.direct_blocks + times.fallback_blocks, with_rows);
        } else {
            assert_eq!((times.direct_blocks, times.fallback_blocks), (0, 0));
        }
        w.commit().expect("commit");
        (times.direct_blocks, times.fallback_blocks)
    }

    /// A directory for the direct-write tests: `N42_SF_DIRECT_TEST_DIR`, else the temporary
    /// directory (a tmpfs there takes no `O_DIRECT`, and the tests then check the fallback).
    fn direct_dir() -> tempfile::TempDir {
        match std::env::var("N42_SF_DIRECT_TEST_DIR") {
            Ok(base) => {
                std::fs::create_dir_all(&base).expect("direct test dir");
                tempfile::tempdir_in(base).expect("tmp")
            }
            Err(_) => tempfile::tempdir().expect("tmp"),
        }
    }

    /// Whether the run promised a file system with `O_DIRECT` (`N42_SF_EXPECT_DIRECT=1`).
    fn expect_direct() -> bool {
        std::env::var("N42_SF_EXPECT_DIRECT").is_ok_and(|v| v == "1")
    }

    /// The direct write (`N42_SF_TX_DIRECT=1`) leaves every file byte for byte as the
    /// block-by-block path does -- blocks of every size, so the rows start at every kind of
    /// offset within a page, several files (whose first block falls back), two batches, with and
    /// without the writeback helper and its own encode pool -- and the rows read back, also after
    /// a reopen.
    #[test]
    fn pipelined_direct_batch_is_byte_identical_and_readable() {
        let blocks = blocks(&[0, 3, 10_000, 1, 0, 20_000, 8_191, 8_192, 12_345, 5, 4_096, 1, 2, 9_000]);
        let tx_at = |n: usize| blocks[..n].iter().map(Vec::len).sum::<usize>() as u64;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(3).build().expect("pool");
        for (writeback, pool) in [(false, None), (true, Some(&pool))] {
            let reference = tempfile::tempdir().expect("tmp");
            write(&provider(reference.path(), 4), &blocks, 0, 0, false, false);
            let dir = direct_dir();
            let (mut direct, mut fallback) = (0, 0);
            {
                let p = provider(dir.path(), 4);
                for (from, to) in [(0, 6), (6, blocks.len())] {
                    let (d, f) =
                        write_pipelined_with(&p, &blocks[from..to], from as u64, tx_at(from), writeback, pool, true);
                    direct += d;
                    fallback += f;
                }
                assert_reads_back(&p, &blocks);
            }
            if expect_direct() {
                assert!(direct >= 6, "most blocks go out direct: {direct} direct, {fallback} fell back");
            }
            assert_same_files(reference.path(), dir.path());
            assert_reads_back(&provider(dir.path(), 4), &blocks);
        }
    }

    /// Direct and ordinary batches mix in one file in either order and across a reopen.
    #[test]
    fn direct_batches_mix_with_the_other_paths() {
        let blocks = blocks(SIZES);
        let tx_at = |n: usize| blocks[..n].iter().map(Vec::len).sum::<usize>() as u64;
        let reference = tempfile::tempdir().expect("tmp");
        write(&provider(reference.path(), 100), &blocks, 0, 0, false, false);
        let dir = direct_dir();
        {
            let p = provider(dir.path(), 100);
            write(&p, &blocks[..2], 0, 0, true, false);
            write_pipelined_with(&p, &blocks[2..4], 2, tx_at(2), true, None, true);
            write_pipelined_with(&p, &blocks[4..6], 4, tx_at(4), false, None, false);
        }
        let p = provider(dir.path(), 100);
        write_pipelined_with(&p, &blocks[6..], 6, tx_at(6), true, None, true);
        assert_same_files(reference.path(), dir.path());
        assert_reads_back(&p, &blocks);
    }

    /// A crash in a direct batch -- its rows written (whole pages by `O_DIRECT`, the tail through
    /// the page cache) and synced, the configuration not -- heals at the next open to the same
    /// files as the same crash on the block-by-block path, and the chain written on top reads
    /// back the same.
    #[test]
    fn crash_heal_after_a_direct_batch() {
        let blocks = blocks(SIZES);
        let committed = 3;
        let tx_at = |n: usize| blocks[..n].iter().map(Vec::len).sum::<usize>() as u64;
        let mut dirs = Vec::new();
        for direct in [false, true] {
            let dir = direct_dir();
            {
                let p = provider(dir.path(), 100);
                write(&p, &blocks[..committed], 0, 0, false, false);
                let mut w = p.latest_writer(StaticFileSegment::Transactions).expect("writer");
                let list: Vec<_> = (committed..blocks.len())
                    .map(|i| (i as u64, blocks[i].as_slice(), tx_at(i)))
                    .collect();
                if direct {
                    append_blocks_transactions_pipelined(&mut w, &list, true, None, true).expect("append");
                } else {
                    for &(number, txs, first_tx) in &list {
                        w.increment_block(number).expect("increment");
                        append_block_transactions(&mut w, txs, first_tx, false).expect("append");
                    }
                }
                // Data and offsets reach the disk; the configuration does not.
                w.sync_all().expect("sync");
            }
            let p = provider(dir.path(), 100);
            // Opening the writer runs the jar's consistency check (the heal).
            drop(p.latest_writer(StaticFileSegment::Transactions).expect("writer"));
            assert_reads_back(&p, &blocks[..committed]);
            write(&p, &blocks[committed..], committed as u64, tx_at(committed), false, false);
            assert_reads_back(&p, &blocks);
            dirs.push(dir);
        }
        assert_same_files(dirs[0].path(), dirs[1].path());
    }

    /// The pipelined batch leaves every file byte for byte as the block-by-block path does,
    /// across file boundaries, empty blocks and multi-chunk blocks, with and without the
    /// writeback helper, and the rows read back.
    #[test]
    fn pipelined_batch_is_byte_identical_and_readable() {
        let blocks = blocks(SIZES);
        for writeback in [false, true] {
            let (a, b) = (tempfile::tempdir().expect("tmp"), tempfile::tempdir().expect("tmp"));
            let (pa, pb) = (provider(a.path(), 4), provider(b.path(), 4));
            write(&pa, &blocks, 0, 0, false, false);
            write_pipelined(&pb, &blocks, 0, 0, writeback, None);
            assert_same_files(a.path(), b.path());
            assert_reads_back(&pb, &blocks);
        }
    }

    /// With the encoding on a pool of its own (`N42_SF_TX_ENCODE_THREADS`) the files are byte
    /// for byte those of the block-by-block path, with one thread and with several, and the rows
    /// read back.
    #[test]
    fn pipelined_batch_on_its_own_encode_pool_is_byte_identical() {
        let blocks = blocks(SIZES);
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("pool");
            let (a, b) = (tempfile::tempdir().expect("tmp"), tempfile::tempdir().expect("tmp"));
            let (pa, pb) = (provider(a.path(), 4), provider(b.path(), 4));
            write(&pa, &blocks, 0, 0, false, false);
            // Two batches, the second across the file boundary.
            let tx_at = |n: usize| blocks[..n].iter().map(Vec::len).sum::<usize>() as u64;
            write_pipelined(&pb, &blocks[..3], 0, 0, true, Some(&pool));
            write_pipelined(&pb, &blocks[3..], 3, tx_at(3), false, Some(&pool));
            assert_same_files(a.path(), b.path());
            assert_reads_back(&pb, &blocks);
        }
    }

    #[test]
    fn encode_threads_knob_parses() {
        use crate::providers::static_file::n42_sf::tx_encode_threads;
        assert_eq!(tx_encode_threads(None), 0);
        assert_eq!(tx_encode_threads(Some("")), 0);
        assert_eq!(tx_encode_threads(Some("x")), 0);
        assert_eq!(tx_encode_threads(Some("0")), 0);
        assert_eq!(tx_encode_threads(Some(" 8 ")), 8);
        assert_eq!(tx_encode_threads(Some("1000")), 64);
    }

    /// Pipelined batches follow block-by-block ones in one file and across a reopen, and a
    /// batch of one block or none works.
    #[test]
    fn pipelined_batches_mix_with_the_other_path() {
        let blocks = blocks(SIZES);
        let reference = tempfile::tempdir().expect("tmp");
        write(&provider(reference.path(), 4), &blocks, 0, 0, false, false);

        let dir = tempfile::tempdir().expect("tmp");
        let tx_at = |n: usize| blocks[..n].iter().map(Vec::len).sum::<usize>() as u64;
        {
            let p = provider(dir.path(), 4);
            write(&p, &blocks[..2], 0, 0, true, false);
            write_pipelined(&p, &blocks[2..3], 2, tx_at(2), true, None);
            write_pipelined(&p, &blocks[3..3], 3, tx_at(3), true, None);
        }
        let p = provider(dir.path(), 4);
        write_pipelined(&p, &blocks[3..], 3, tx_at(3), true, None);
        assert_same_files(reference.path(), dir.path());
        assert_reads_back(&p, &blocks);
    }

    /// An append that fails in the middle of a batch (a block numbered off its writer's next
    /// transaction, after earlier blocks of the batch were appended and this block's
    /// `increment_block` ran) fails the pipelined batch with the block-by-block path's error at
    /// the same point; with the writer dropped uncommitted, as a failed persistence leaves it, a
    /// reopen finds the same files, the same highest block and transaction, and the rest of the
    /// chain written on top reads back the same.
    #[test]
    fn pipelined_batch_failing_mid_batch_leaves_the_old_paths_state() {
        let blocks = blocks(SIZES);
        let tx_at = |n: usize| blocks[..n].iter().map(Vec::len).sum::<usize>() as u64;
        // Committed before the failing batch: blocks 0-1. The batch is blocks 2..; block 5
        // (after an empty block 4) is numbered one past its writer's next transaction.
        let (committed, bad) = (2usize, 5usize);
        let list: Vec<(u64, &[N42TxEnvelope], u64)> = (committed..blocks.len())
            .map(|i| (i as u64, blocks[i].as_slice(), tx_at(i) + u64::from(i == bad)))
            .collect();
        let run = |pipelined: bool, direct: bool| {
            let dir = if direct { direct_dir() } else { tempfile::tempdir().expect("tmp") };
            let error = {
                let p = provider(dir.path(), 4);
                write(&p, &blocks[..committed], 0, 0, true, false);
                let mut w =
                    p.get_writer(committed as u64, StaticFileSegment::Transactions).expect("writer");
                let failed = if pipelined {
                    append_blocks_transactions_pipelined(&mut w, &list, true, None, direct).map(|_| ())
                } else {
                    list.iter().try_for_each(|&(number, txs, first_tx)| {
                        w.increment_block(number)?;
                        append_block_transactions(&mut w, txs, first_tx, true)
                    })
                };
                format!("{:?}", failed.expect_err("block 5 is misnumbered"))
            };
            let p = provider(dir.path(), 4);
            let state = (
                p.get_highest_static_file_block(StaticFileSegment::Transactions),
                p.get_highest_static_file_tx(StaticFileSegment::Transactions),
            );
            (dir, error, state)
        };
        let (old, old_error, old_state) = run(false, false);
        for direct in [false, true] {
            let (new, new_error, new_state) = run(true, direct);
            assert_eq!(old_error, new_error, "direct={direct}");
            assert_eq!(old_state, new_state, "direct={direct}");
            assert_same_files(old.path(), new.path());
            // The rest of the chain from wherever the reopen stands.
            let next = old_state.0.map_or(0, |block| block as usize + 1);
            let p = provider(new.path(), 4);
            write(&p, &blocks[next..], next as u64, tx_at(next), true, false);
            assert_reads_back(&p, &blocks);
        }
        let next = old_state.0.map_or(0, |block| block as usize + 1);
        let p = provider(old.path(), 4);
        write(&p, &blocks[next..], next as u64, tx_at(next), true, false);
        assert_reads_back(&p, &blocks);
    }

    #[test]
    fn encode_parallel_chunks_are_the_serial_encoding() {
        let txs: Vec<_> = blocks(&[30_000]).remove(0);
        let mut serial = Vec::new();
        for tx in &txs {
            tx.to_compact(&mut serial);
        }
        let chunks = encode_parallel(&txs);
        assert!(chunks.len() > 1);
        assert_eq!(chunks.iter().map(|c| c.lens.len()).sum::<usize>(), txs.len());
        let joined: Vec<u8> = chunks.iter().flat_map(|c| c.rows.iter().copied()).collect();
        assert_eq!(joined, serial);
    }

    /// Both paths in one file, in either order, and a node reopening files the
    /// other path wrote.
    #[test]
    fn paths_mix_in_one_file_and_across_restarts() {
        let blocks = blocks(SIZES);
        let reference = tempfile::tempdir().expect("tmp");
        write(&provider(reference.path(), 4), &blocks, 0, 0, false, false);

        for fast_first in [true, false] {
            let dir = tempfile::tempdir().expect("tmp");
            let split = 4;
            let first_tx = blocks[..split].iter().map(Vec::len).sum::<usize>() as u64;
            {
                let p = provider(dir.path(), 4);
                write(&p, &blocks[..split], 0, 0, fast_first, false);
            }
            // A restart: a new provider opens the files the other path wrote.
            let p = provider(dir.path(), 4);
            write(&p, &blocks[split..], split as u64, first_tx, !fast_first, false);
            assert_same_files(reference.path(), dir.path());
            assert_reads_back(&p, &blocks);
        }
    }

    /// Unwinding rows the fast path wrote, then writing again, leaves what the
    /// serial path leaves.
    #[test]
    fn unwind_after_parallel_encode() {
        let blocks = blocks(SIZES);
        let total: usize = blocks.iter().map(Vec::len).sum();
        let last = blocks.len() - 1;
        let mut dirs = Vec::new();
        for parallel in [false, true] {
            let dir = tempfile::tempdir().expect("tmp");
            let p = provider(dir.path(), 100);
            write(&p, &blocks, 0, 0, parallel, false);
            // Unwind the last two blocks.
            let removed = blocks[last - 1].len() + blocks[last].len();
            {
                let mut w = p.latest_writer(StaticFileSegment::Transactions).expect("writer");
                w.prune_transactions(removed as u64, (last - 2) as u64).expect("prune");
                w.commit().expect("commit");
            }
            assert!(p.transaction_by_id((total - removed) as u64).expect("read").is_none());
            // And write them again.
            write(
                &p,
                &blocks[last - 1..],
                (last - 1) as u64,
                (total - removed) as u64,
                parallel,
                false,
            );
            assert_reads_back(&p, &blocks);
            dirs.push(dir);
        }
        assert_same_files(dirs[0].path(), dirs[1].path());
    }

    /// A crash after the rows were synced but before the configuration was
    /// written: the consistency check at the next open heals both paths' files
    /// to the same state.
    #[test]
    fn crash_heal_after_parallel_encode() {
        let blocks = blocks(SIZES);
        let committed = 5;
        let mut dirs = Vec::new();
        for parallel in [false, true] {
            let dir = tempfile::tempdir().expect("tmp");
            {
                let p = provider(dir.path(), 100);
                write(&p, &blocks[..committed], 0, 0, parallel, false);
                let first_tx = blocks[..committed].iter().map(Vec::len).sum::<usize>() as u64;
                let mut w = p.latest_writer(StaticFileSegment::Transactions).expect("writer");
                let mut tx = first_tx;
                for (i, txs) in blocks[committed..].iter().enumerate() {
                    w.increment_block((committed + i) as u64).expect("increment");
                    append_block_transactions(&mut w, txs, tx, parallel).expect("append");
                    tx += txs.len() as u64;
                }
                // Data and offsets reach the disk; the configuration does not.
                w.sync_all().expect("sync");
            }
            let p = provider(dir.path(), 100);
            // Opening the writer runs the jar's consistency check (the heal).
            drop(p.latest_writer(StaticFileSegment::Transactions).expect("writer"));
            assert_reads_back(&p, &blocks[..committed]);
            dirs.push(dir);
        }
        assert_same_files(dirs[0].path(), dirs[1].path());
    }

    fn bench_dir() -> PathBuf {
        let base = std::env::var("N42_SF_BENCH_DIR")
            .unwrap_or_else(|_| "/data/n42-build/agents/persist-sf/bench".to_string());
        let dir = PathBuf::from(base).join(format!("run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("bench dir");
        dir
    }

    fn ms(t: Instant) -> f64 {
        t.elapsed().as_secs_f64() * 1e3
    }

    #[test]
    #[ignore = "benchmark: writes ~40 MB to N42_SF_BENCH_DIR"]
    fn bench_sf_transactions_200k() {
        const N: u64 = 200_000;
        let txs: Vec<N42TxEnvelope> = (0..N).map(transfer).collect();
        let dir = bench_dir();

        for rep in 0..3 {
            // 1. Encoding alone, serial, into one buffer.
            let t = Instant::now();
            let mut all = Vec::with_capacity(48 << 20);
            let mut lens = Vec::with_capacity(N as usize);
            for tx in &txs {
                let before = all.len();
                tx.to_compact(&mut all);
                lens.push((all.len() - before) as u32);
            }
            let encode_ms = ms(t);
            let bytes = all.len();

            // 2. The same, in chunks on the global rayon pool.
            let t = Instant::now();
            let chunks = encode_parallel(&txs);
            let par_encode_ms = ms(t);
            assert_eq!(chunks.iter().map(|c| c.rows.len()).sum::<usize>(), bytes);

            // 3. The segment write as `write_transactions` does it, then its sync.
            let provider: StaticFileProvider<N42Primitives> =
                StaticFileProviderBuilder::read_write(dir.join(format!("sf-{rep}")))
                    .with_metrics()
                    .build()
                    .expect("sf");
            let t = Instant::now();
            let mut w = provider.get_writer(0, StaticFileSegment::Transactions).expect("writer");
            w.increment_block(0).expect("block");
            for (i, tx) in txs.iter().enumerate() {
                w.append_transaction(i as u64, tx).expect("append");
            }
            let append_ms = ms(t);
            let t = Instant::now();
            w.sync_all().expect("sync");
            let sync_ms = ms(t);
            drop(w);
            let t = Instant::now();
            provider.finalize().expect("finalize");
            let finalize_ms = ms(t);

            // 4. Pre-encoded rows through the writer's bulk append (per-row jar append).
            let provider2: StaticFileProvider<N42Primitives> =
                StaticFileProviderBuilder::read_write(dir.join(format!("pre-{rep}")))
                    .build()
                    .expect("sf");
            let mut w2 = provider2.get_writer(0, StaticFileSegment::Transactions).expect("writer");
            w2.increment_block(0).expect("block");
            let t = Instant::now();
            w2.append_transactions_encoded(0, &all, &lens).expect("append");
            let pre_append_ms = ms(t);
            let t = Instant::now();
            w2.sync_all().expect("sync");
            let pre_sync_ms = ms(t);
            drop(w2);

            // 5. Raw: a memcpy of the bytes, one write, one fsync.
            let t = Instant::now();
            let copy = all.clone();
            let memcpy_ms = ms(t);
            let t = Instant::now();
            let mut f = std::fs::File::create(dir.join(format!("raw-{rep}"))).expect("raw");
            f.write_all(&copy).expect("write");
            let raw_write_ms = ms(t);
            let t = Instant::now();
            f.sync_all().expect("fsync");
            let raw_sync_ms = ms(t);

            eprintln!(
                "rep {rep}: {N} txs, {bytes} B ({:.1} B/row) | encode serial {encode_ms:.1} ms, \
                 parallel {par_encode_ms:.1} ms | append_transaction loop {append_ms:.1} ms, \
                 sync_all {sync_ms:.1} ms, finalize {finalize_ms:.1} ms | pre-encoded bulk \
                 append {pre_append_ms:.1} ms, sync {pre_sync_ms:.1} ms | raw memcpy \
                 {memcpy_ms:.1} ms, one write {raw_write_ms:.1} ms, fsync {raw_sync_ms:.1} ms",
                bytes as f64 / N as f64
            );
        }
        if std::env::var("N42_SF_BENCH_KEEP").is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[ignore = "benchmark: writes ~190 MB a mode to N42_SF_BENCH_DIR"]
    fn bench_sf_transactions_batch() {
        const N: u64 = 200_000;
        // `N42_SF_BENCH_BLOCKS` (default 5): the batch size (the fleet's is ~36 at 28 blocks/s).
        let blocks: u64 = std::env::var("N42_SF_BENCH_BLOCKS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);
        let txs: Vec<N42TxEnvelope> = (0..N).map(transfer).collect();
        let dir = bench_dir();
        for rep in 0..2 {
            for (name, parallel, writeback) in [
                ("serial", false, false),
                ("parallel", true, false),
                ("serial+writeback", false, true),
                ("parallel+writeback", true, true),
                ("pipelined+writeback", true, true),
                ("pipelined+direct+writeback", true, true),
            ] {
                let p: StaticFileProvider<N42Primitives> =
                    StaticFileProviderBuilder::read_write(dir.join(format!("{name}-{rep}")))
                        .with_metrics()
                        .build()
                        .expect("sf");
                let start = Instant::now();
                let mut w = p.get_writer(0, StaticFileSegment::Transactions).expect("writer");
                let mut per_block = Vec::new();
                if name.starts_with("pipelined") {
                    let list: Vec<_> =
                        (0..blocks).map(|b| (b, txs.as_slice(), b * N)).collect();
                    let t = Instant::now();
                    let times =
                        append_blocks_transactions_pipelined(
                            &mut w,
                            &list,
                            writeback,
                            None,
                            name.contains("direct"),
                        )
                        .expect("append");
                    per_block.push(ms(t) / blocks as f64);
                    eprintln!("rep {rep} {name}: {times:?}");
                }
                for b in (0..blocks).filter(|_| !name.starts_with("pipelined")) {
                    let t = Instant::now();
                    w.increment_block(b).expect("block");
                    append_block_transactions(&mut w, &txs, b * N, parallel).expect("append");
                    if writeback {
                        w.n42_start_writeback();
                    }
                    per_block.push(ms(t));
                }
                let t = Instant::now();
                w.sync_all().expect("sync");
                let sync_ms = ms(t);
                let total_ms = ms(start);
                drop(w);
                p.finalize().expect("finalize");
                let appends: Vec<String> = per_block.iter().map(|v| format!("{v:.1}")).collect();
                eprintln!(
                    "rep {rep} {name:>26}: {blocks} x {N} txs | per block [{}] ms | sync_all \
                     {sync_ms:.1} ms | task {total_ms:.1} ms = {:.1} ms a block",
                    appends.join(", "),
                    total_ms / blocks as f64
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
