// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial re-execution of a stopped node's blocks, from genesis, with the
//! QMDB root recomputed from scratch and compared with what the chain's
//! headers commit (`/data/n42-build/perf/rs/SERIAL-PROOF.md`).
//!
//! Usage:
//! `serial_replay --datadir <kept el dir> --genesis <genesis.json>
//!   --genesis-datadir <a datadir `n42 init` made from the same genesis>
//!   [--full-blocks 256] [--min-compared 256] [--full-txs 100000]
//!   [--max-block N] [--tamper-at N] [--root-path small|pooled] [--tsv <file>]`
//!
//! What it trusts from the kept datadir: the canonical blocks (headers and
//! bodies) and nothing else. Every block is read, sealed again (its hash
//! must be the canonical hash and its parent link must hold), its senders
//! recovered from the signatures, and executed by the node's own EVM
//! configuration (`N42EvmConfig`, the plain block executor: no batches, no
//! pending fold, no fast-transfer handler unless `N42_FAST_TRANSFER=1`)
//! on one in-memory cache seeded from the genesis state of a separate
//! datadir. The block's leaf operations are built serially
//! (`changes_from_execution(..).ops()`) and applied to one in-memory QMDB
//! tree that started from the genesis alloc, with the parallel apply, the
//! fast apply, the parallel writes, the upper-dirty root and the ceiling
//! root skip forced off on the applying thread; by default the whole apply
//! stays on that thread (`--root-path small`). Nothing the replayed node
//! stored about state -- roots, changesets, QMDB files, receipts -- is read.
//!
//! Under deferred execution (`deferredExecutionDepth` D) header `n + D`
//! carries block `n`'s results (state root, receipts root, logs bloom, gas
//! used); headers `1..=D` carry the genesis root. Each executed block's
//! results are compared with the header that carries them. A block counts
//! as matched when all four fields agree. The run fails (exit 1) on the
//! first execution error, on any mismatch, or when fewer blocks than asked
//! were compared. `--tamper-at N` flips one byte of block N's computed root
//! before the comparison: the negative control, which must report N.

#![allow(missing_docs, clippy::print_stdout, clippy::print_stderr, unreachable_pub)]

use std::{collections::BTreeMap, io::Write as _, path::PathBuf, sync::Arc, time::Instant};

use alloy_consensus::BlockHeader as _;
use alloy_genesis::Genesis;
use alloy_primitives::{Bloom, B256};
use eyre::{ensure, eyre, Result};
use n42_engine_types::{gov5_receipt_root_bloom, N42EvmConfig, N42Node};
use n42_twig_core::qmdb_compat::{
    set_apply_fast_on_this_thread, set_ceiling_skip_root_on_this_thread, set_parallel_apply_on_this_thread,
    set_parallel_writes_on_this_thread, set_root_upper_dirty_on_this_thread, set_small_apply_ops, QmdbCompatTree,
};
use reth_db_api::{tables, transaction::DbTx};
use reth_evm::{database::StateProviderDatabase, execute::Executor as _, ConfigureEvm};
use reth_execution_types::BundleSource;
use reth_primitives_traits::SealedBlock;
use reth_provider::{
    providers::ReadOnlyConfig, BlockHashReader, BlockReader, DatabaseProviderFactory, StateProviderFactory,
};

/// The results a child header carries for a block under deferred execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fields {
    state_root: B256,
    receipts_root: B256,
    logs_bloom: Bloom,
    gas_used: u64,
}

#[derive(Debug)]
struct Args {
    datadir: PathBuf,
    genesis: PathBuf,
    genesis_datadir: PathBuf,
    full_blocks: u64,
    min_compared: u64,
    full_txs: usize,
    max_block: Option<u64>,
    tamper_at: Option<u64>,
    pooled_root: bool,
    tsv: Option<PathBuf>,
    max_mismatches: u64,
}

fn parse_args() -> Result<Args> {
    let mut args = Args {
        datadir: PathBuf::new(),
        genesis: PathBuf::new(),
        genesis_datadir: PathBuf::new(),
        full_blocks: 256,
        min_compared: 256,
        full_txs: 100_000,
        max_block: None,
        tamper_at: None,
        pooled_root: false,
        tsv: None,
        max_mismatches: 16,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| eyre!("{flag} needs a value"));
        match flag.as_str() {
            "--datadir" => args.datadir = PathBuf::from(value()?),
            "--genesis" => args.genesis = PathBuf::from(value()?),
            "--genesis-datadir" => args.genesis_datadir = PathBuf::from(value()?),
            "--full-blocks" => args.full_blocks = value()?.parse()?,
            "--min-compared" => args.min_compared = value()?.parse()?,
            "--full-txs" => args.full_txs = value()?.parse()?,
            "--max-block" => args.max_block = Some(value()?.parse()?),
            "--tamper-at" => args.tamper_at = Some(value()?.parse()?),
            "--max-mismatches" => args.max_mismatches = value()?.parse()?,
            "--tsv" => args.tsv = Some(PathBuf::from(value()?)),
            "--root-path" => {
                args.pooled_root = match value()?.as_str() {
                    "small" => false,
                    "pooled" => true,
                    other => return Err(eyre!("--root-path small|pooled, not {other}")),
                }
            }
            other => return Err(eyre!("unknown argument {other}")),
        }
    }
    ensure!(!args.datadir.as_os_str().is_empty(), "--datadir is required");
    ensure!(!args.genesis.as_os_str().is_empty(), "--genesis is required");
    ensure!(!args.genesis_datadir.as_os_str().is_empty(), "--genesis-datadir is required");
    Ok(args)
}

/// Forces every parallel or shortcut QMDB apply path off on this thread.
fn serial_root_thread() {
    set_parallel_apply_on_this_thread(Some(false));
    set_apply_fast_on_this_thread(Some(false));
    set_parallel_writes_on_this_thread(Some(false));
    set_root_upper_dirty_on_this_thread(Some(false));
    set_ceiling_skip_root_on_this_thread(Some(false));
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let genesis: Genesis = serde_json::from_slice(&std::fs::read(&args.genesis)?)?;
    let chain = Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis.clone())));
    let evm_config = N42EvmConfig::new(chain.clone());

    // The QMDB root: by default every apply on this thread ("small" path,
    // no hand-off to any pool); `pooled` runs the pooled path on a pool of
    // one thread. Either way the parallel / fast variants are forced off.
    let root_pool = if args.pooled_root {
        Some(rayon::ThreadPoolBuilder::new().num_threads(1).thread_name(|_| "serial-root".into()).build()?)
    } else {
        set_small_apply_ops(Some(usize::MAX));
        None
    };
    serial_root_thread();
    let apply = |tree: &mut QmdbCompatTree, ops: &n42_twig_core::qmdb_ops::QmdbOps| -> Result<B256> {
        let root = match &root_pool {
            Some(pool) => pool.install(|| {
                serial_root_thread();
                tree.apply_ops_phased(ops)
            }),
            None => tree.apply_ops_phased(ops),
        }
        .map_err(|err| eyre!("QMDB apply: {err}"))?;
        Ok(B256::from(root.0))
    };

    // The genesis tree, exactly as `QmdbForest::genesis` builds it.
    let mut tree = QmdbCompatTree::new();
    let genesis_root = B256::from(
        tree.apply_sorted_ops(n42_qmdb_reth::changes_from_alloc(&genesis.alloc).operations())
            .map_err(|err| eyre!("genesis apply: {err}"))?,
    );
    ensure!(
        genesis_root == n42_qmdb_reth::qmdb_genesis_root(&genesis).map_err(|err| eyre!("genesis root: {err}"))?,
        "the serial genesis tree disagrees with qmdb_genesis_root"
    );

    // The blocks: read-only, from the kept datadir.
    let kept = N42Node::provider_factory_builder().open_read_only(
        chain.clone(),
        ReadOnlyConfig::from_datadir(&args.datadir).disable_long_read_transaction_safety(),
        reth_tasks::Runtime::test(),
    )?;
    let durable = kept
        .database_provider_ro()?
        .tx_ref()
        .get::<tables::StageCheckpoints>("Finish".to_owned())?
        .ok_or_else(|| eyre!("kept datadir has no Finish checkpoint"))?
        .block_number;
    let last = args.max_block.map_or(durable, |max| max.min(durable));
    let header0 = kept
        .database_provider_ro()?
        .block_by_number(0)?
        .ok_or_else(|| eyre!("kept datadir has no genesis block"))?;
    ensure!(
        header0.header.state_root() == genesis_root,
        "kept genesis header root {} is not the genesis alloc's QMDB root {genesis_root}",
        header0.header.state_root()
    );

    // The execution state: the genesis state of a separate, freshly
    // initialised datadir, then the replay's own post-states in one cache.
    let fresh = N42Node::provider_factory_builder().open_read_only(
        chain.clone(),
        ReadOnlyConfig::from_datadir(&args.genesis_datadir).disable_long_read_transaction_safety(),
        reth_tasks::Runtime::test(),
    )?;
    ensure!(
        fresh.database_provider_ro()?.block_hash(0)? == Some(header0.header.hash_slow()),
        "the genesis datadir is not of the kept chain's genesis"
    );
    ensure!(
        fresh.database_provider_ro()?.block_hash(1)?.is_none(),
        "the genesis datadir holds blocks past genesis; it must be a fresh `n42 init`"
    );
    let genesis_state = fresh.latest()?;
    let mut db = evm2::evm::CacheDB::new(evm2::evm::Db::new(StateProviderDatabase::new(
        reth_provider::StateProvider::into_evm_state_provider(&genesis_state),
    )));

    let mut tsv = match &args.tsv {
        Some(path) => Some(std::io::BufWriter::new(std::fs::File::create(path)?)),
        None => None,
    };
    if let Some(out) = tsv.as_mut() {
        writeln!(out, "block\ttxs\tcarried_by\tcomputed_root\theader_root\tstate\treceipts\tbloom\tgas\texec_ms\troot_ms")?;
    }
    eprintln!(
        "serial-replay: datadir {} durable {durable}, replay through at most {last}; genesis root {genesis_root}; root path {}",
        args.datadir.display(),
        if args.pooled_root { "pooled (1 thread)" } else { "small (calling thread)" }
    );

    // Results per executed block, until the header that carries them is read.
    let mut pending: BTreeMap<u64, (Fields, usize, u64, u64)> = BTreeMap::new();
    let mut parent_hash = header0.header.hash_slow();
    let (mut executed, mut compared, mut matched, mut full_compared, mut genesis_checks) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut mismatches, mut state_mismatches) = (0u64, 0u64);
    let mut first_mismatch: Option<u64> = None;
    let started = Instant::now();
    let mut failure: Option<String> = None;

    for number in 1..=last {
        let provider = kept.database_provider_ro()?;
        let block = provider.block_by_number(number)?.ok_or_else(|| eyre!("kept datadir lacks block {number}"))?;
        let canonical = provider.block_hash(number)?.ok_or_else(|| eyre!("no canonical hash at {number}"))?;
        drop(provider);
        let sealed = SealedBlock::seal_slow(block);
        ensure!(sealed.hash() == canonical, "block {number}: sealed hash {} is not the canonical {canonical}", sealed.hash());
        ensure!(sealed.header().parent_hash() == parent_hash, "block {number}: parent link broken");
        parent_hash = sealed.hash();
        let timestamp = sealed.header().timestamp();
        let depth = n42_qmdb_reth::deferred_execution_depth_at(&genesis, timestamp);
        ensure!(
            n42_qmdb_reth::deferred_execution_active_at(&genesis, timestamp),
            "block {number}: this tool checks deferred-execution chains only"
        );

        // 1. What this header carries: the genesis root, or block
        //    `number - depth`'s results.
        let carried = Fields {
            state_root: sealed.header().state_root(),
            receipts_root: sealed.header().receipts_root(),
            logs_bloom: sealed.header().logs_bloom(),
            gas_used: sealed.header().gas_used(),
        };
        if number <= depth {
            genesis_checks += 1;
            if carried.state_root != genesis_root {
                failure = Some(format!("header {number} carries {} where the genesis root {genesis_root} is due", carried.state_root));
                first_mismatch.get_or_insert(0);
                break;
            }
        } else {
            let of = number - depth;
            let (mut ours, txs, exec_ms, root_ms) =
                pending.remove(&of).ok_or_else(|| eyre!("no executed result for block {of}"))?;
            if args.tamper_at == Some(of) {
                let mut bytes = ours.state_root.0;
                bytes[0] ^= 0x01;
                ours.state_root = B256::from(bytes);
            }
            let state_ok = ours.state_root == carried.state_root;
            let receipts_ok = ours.receipts_root == carried.receipts_root;
            let bloom_ok = ours.logs_bloom == carried.logs_bloom;
            let gas_ok = ours.gas_used == carried.gas_used;
            compared += 1;
            if txs >= args.full_txs {
                full_compared += 1;
            }
            if let Some(out) = tsv.as_mut() {
                writeln!(
                    out,
                    "{of}\t{txs}\t{number}\t{}\t{}\t{}\t{}\t{}\t{}\t{exec_ms}\t{root_ms}",
                    ours.state_root, carried.state_root, state_ok as u8, receipts_ok as u8, bloom_ok as u8, gas_ok as u8
                )?;
            }
            if state_ok && receipts_ok && bloom_ok && gas_ok {
                matched += 1;
            } else {
                mismatches += 1;
                if !state_ok {
                    state_mismatches += 1;
                }
                if first_mismatch.is_none() {
                    first_mismatch = Some(of);
                    eprintln!(
                        "serial-replay: MISMATCH at block {of} (carried by header {number}): state {} vs {}, receipts {} vs {}, gas {} vs {}, bloom equal {bloom_ok}",
                        ours.state_root, carried.state_root, ours.receipts_root, carried.receipts_root, ours.gas_used, carried.gas_used
                    );
                }
                if mismatches >= args.max_mismatches {
                    failure = Some(format!("{mismatches} mismatches; stopped"));
                    break;
                }
            }
            if compared % 64 == 0 {
                eprintln!(
                    "serial-replay: {compared} compared ({full_compared} full), {matched} matched, at block {of}, {:.0} s",
                    started.elapsed().as_secs_f64()
                );
            }
            if full_compared >= args.full_blocks && compared >= args.min_compared {
                break;
            }
        }

        // 2. Execute this block serially and file its results.
        let at = Instant::now();
        let recovered = match sealed.try_recover() {
            Ok(recovered) => recovered,
            Err(err) => {
                failure = Some(format!("block {number}: senders: {err}"));
                first_mismatch.get_or_insert(number);
                break;
            }
        };
        let txs = recovered.body().transactions.len();
        let output = match evm_config.executor(&mut db).execute(&recovered) {
            Ok(output) => output,
            Err(err) => {
                failure = Some(format!("block {number}: execution: {err}"));
                first_mismatch.get_or_insert(number);
                break;
            }
        };
        db.commit_source(&BundleSource(&output.state));
        let exec_ms = at.elapsed().as_millis() as u64;
        let at = Instant::now();
        let prague = n42_qmdb_reth::system_caller_leaf_at(&*chain, timestamp);
        let mut ops = n42_qmdb_reth::changes_from_execution(&output.state, prague).ops();
        ops.sort();
        let root = apply(&mut tree, &ops)?;
        let root_ms = at.elapsed().as_millis() as u64;
        let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&output.result.receipts);
        pending.insert(
            number,
            (Fields { state_root: root, receipts_root, logs_bloom, gas_used: output.result.gas_used }, txs, exec_ms, root_ms),
        );
        executed += 1;
    }
    if let Some(out) = tsv.as_mut() {
        out.flush()?;
    }
    if failure.is_none() && (full_compared < args.full_blocks || compared < args.min_compared) {
        failure = Some(format!(
            "the kept chain ran out: {compared} compared ({full_compared} full) of {} ({} full) asked, durable head {durable}",
            args.min_compared, args.full_blocks
        ));
    }
    println!(
        "serial-replay executed={executed} compared={compared} matched={matched} full_compared={full_compared} mismatches={mismatches} state_mismatches={state_mismatches} genesis_checks={genesis_checks} first_mismatch={} secs={:.0}",
        first_mismatch.map_or_else(|| "none".to_string(), |n| n.to_string()),
        started.elapsed().as_secs_f64()
    );
    if let Some(why) = failure {
        println!("serial-replay FAILED: {why}");
        std::process::exit(1);
    }
    if mismatches > 0 {
        std::process::exit(1);
    }
    Ok(())
}
