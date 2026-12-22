// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline equivalence of the persistence levers L1 and L2 on real blocks
//! (`/data/n42-build/perf/rs/DESIGN-persist-l1l2.md`).
//!
//! Usage:
//! `persist_equiv --datadir <copy of a kept el dir> --genesis <genesis.json>
//!   --genesis-datadir <copy of an `n42 init` datadir of that genesis>
//!   --scratch <empty dir> [--max-block N] [--min-tx-blocks 200]
//!   [--batches 2,3,7,6,1,10,4]`
//!
//! Every block of the kept chain from 1 is read (its hash must be the
//! canonical hash, its parent link must hold), its senders recovered, and
//! executed serially by the node's EVM configuration on one in-memory cache
//! seeded from the genesis datadir, as `serial_replay` does. Each block's
//! bundle reverts and QMDB leaf operations then go two ways each, in
//! persistence batches of the `--batches` sizes in turn:
//!
//! - L1 (`N42_PERSIST_BULK_CHANGESETS`): the `AccountChangeSets` segment is
//!   written into `<scratch>/off` along the knob-off path the legs run
//!   (plain-reverts conversion, parallel encode, one `append_column` a row)
//!   and into `<scratch>/on` along the knob-on path (straight from the bundle
//!   reverts, bulk append), one writer and one commit a batch, both starting
//!   from the genesis datadir's block-0 changeset. At the end every file of
//!   the two (data, offsets, changeset sidecar, configuration) must be equal
//!   byte for byte, and the data, offsets and sidecar of both must be a
//!   prefix of the kept datadir's own files -- the bytes the production node
//!   wrote for those blocks.
//! - L2 (`N42_PERSIST_QMDB_BATCH_ADVANCE`): each block's operations are
//!   appended as records to `<scratch>/entries.log` (the genesis alloc first),
//!   and two QMDB read views over that file advance through each batch, one
//!   block by block (`advance`), one in one pass (`advance_batch`). After
//!   every batch the two views' state digests (`state_fingerprint`: head,
//!   floors, every journal, the index's answer for every key the batch
//!   touched) must be equal. No persisted QMDB byte depends on L2: the view
//!   is the in-memory reader index.
//!
//! `--tx-segment` instead splits the `sf_transactions` part by step: the
//! kept blocks' bodies are written (no execution) into `<scratch>/tx` along
//! the legs' path (`N42_SF_TX_PIPELINE`, `N42_SF_TX_DIRECT`, early writeback,
//! an 8-thread encode pool) in `--batches` batches, each step timed
//! (`n42_write_transactions_batch`, `reth_nippy_jar::direct_times`), and the
//! file checked as a byte prefix of the kept node's own transactions file.
//! Run it with `N42_SF_DROP_CACHE=1` for the legs' `sync_all`.
//!
//! Nothing is written outside `--scratch`; the kept datadir is opened
//! read-only, and since a read-only open still creates `RocksDB` secondary
//! directories in it, pass a copy (`cp -a --reflink=always`), never the kept
//! directory itself. Exit 0 only when both proofs pass over at least
//! `--min-tx-blocks` blocks with transactions.

#![allow(missing_docs, clippy::print_stdout, clippy::print_stderr, unreachable_pub)]

use std::{
    collections::BTreeSet,
    io::{Read as _, Seek as _, Write as _},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use alloy_consensus::BlockHeader as _;
use alloy_genesis::Genesis;
use alloy_primitives::B256;
use eyre::{ensure, eyre, Result};
use n42_engine_types::{N42EvmConfig, N42Node};
use n42_qmdb_reth::QmdbReadView;
use n42_tx_types::primitives::N42Primitives;
use reth_db_api::{tables, transaction::DbTx};
use reth_evm::{database::StateProviderDatabase, execute::Executor as _, ConfigureEvm};
use reth_execution_types::BundleSource;
use reth_primitives_traits::SealedBlock;
use reth_provider::{
    providers::{
        n42_append_account_changeset_block, ReadOnlyConfig, StaticFileProvider, StaticFileProviderBuilder,
        N42ChangesetPath,
    },
    BlockHashReader, BlockReader, DatabaseProviderFactory, StaticFileWriter as _,
};
use reth_static_file_types::StaticFileSegment;

type Hash = [u8; 32];
type Changes = Vec<(Hash, Option<u64>)>;

const CHANGESETS: &str = "static_file_account-change-sets_0_499999";

#[derive(Debug)]
struct Args {
    datadir: PathBuf,
    genesis: PathBuf,
    genesis_datadir: PathBuf,
    scratch: PathBuf,
    max_block: Option<u64>,
    min_tx_blocks: u64,
    batches: Vec<usize>,
    tx_segment: bool,
}

fn parse_args() -> Result<Args> {
    let mut args = Args {
        datadir: PathBuf::new(),
        genesis: PathBuf::new(),
        genesis_datadir: PathBuf::new(),
        scratch: PathBuf::new(),
        max_block: None,
        min_tx_blocks: 200,
        batches: vec![2, 3, 7, 6, 1, 10, 4],
        tx_segment: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| eyre!("{flag} needs a value"));
        match flag.as_str() {
            "--datadir" => args.datadir = PathBuf::from(value()?),
            "--genesis" => args.genesis = PathBuf::from(value()?),
            "--genesis-datadir" => args.genesis_datadir = PathBuf::from(value()?),
            "--scratch" => args.scratch = PathBuf::from(value()?),
            "--max-block" => args.max_block = Some(value()?.parse()?),
            "--min-tx-blocks" => args.min_tx_blocks = value()?.parse()?,
            "--tx-segment" => args.tx_segment = true,
            "--batches" => {
                args.batches = value()?.split(',').map(str::parse).collect::<Result<_, _>>()?;
                ensure!(!args.batches.is_empty() && !args.batches.contains(&0), "--batches: sizes of at least 1");
            }
            other => return Err(eyre!("unknown argument {other}")),
        }
    }
    for (name, path) in [
        ("--datadir", &args.datadir),
        ("--genesis", &args.genesis),
        ("--genesis-datadir", &args.genesis_datadir),
        ("--scratch", &args.scratch),
    ] {
        ensure!(!path.as_os_str().is_empty(), "{name} is required");
    }
    Ok(args)
}

/// The entry file the two views read: gov5 records (key, `u32` length, value) appended in order.
struct Entries {
    file: std::io::BufWriter<std::fs::File>,
    end: u64,
}

impl Entries {
    fn put(&mut self, key: &Hash, value: &[u8]) -> Result<u64> {
        let at = self.end;
        self.file.write_all(key)?;
        self.file.write_all(&(value.len() as u32).to_le_bytes())?;
        self.file.write_all(value)?;
        self.end += 36 + value.len() as u64;
        Ok(at)
    }
}

/// One executed block waiting for its batch.
struct Pending {
    number: u64,
    hash: B256,
    reverts: reth_trie::bundle_state::Reverts,
    changes: Changes,
}

fn sf_provider(dir: &Path) -> Result<StaticFileProvider<N42Primitives>> {
    Ok(StaticFileProviderBuilder::read_write(dir).with_blocks_per_file(500_000).build()?)
}

/// Whether `prefix` is byte for byte the start of `whole`.
fn is_prefix_of(prefix: &Path, whole: &Path) -> Result<bool> {
    let (mut a, mut b) = (std::fs::File::open(prefix)?, std::fs::File::open(whole)?);
    let len = a.metadata()?.len();
    if b.metadata()?.len() < len {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 8 << 20], vec![0u8; 8 << 20]);
    let mut left = len;
    a.rewind()?;
    while left > 0 {
        let n = left.min(x.len() as u64) as usize;
        a.read_exact(&mut x[..n])?;
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

fn main() -> Result<()> {
    let args = parse_args()?;
    std::fs::create_dir_all(&args.scratch)?;
    ensure!(std::fs::read_dir(&args.scratch)?.next().is_none(), "--scratch must be an empty directory");
    let genesis: Genesis = serde_json::from_slice(&std::fs::read(&args.genesis)?)?;
    let chain = Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis.clone())));
    let evm_config = N42EvmConfig::new(chain.clone());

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
    let header0 = kept.database_provider_ro()?.block_by_number(0)?.ok_or_else(|| eyre!("no genesis block"))?;
    let fresh = N42Node::provider_factory_builder().open_read_only(
        chain.clone(),
        ReadOnlyConfig::from_datadir(&args.genesis_datadir).disable_long_read_transaction_safety(),
        reth_tasks::Runtime::test(),
    )?;
    ensure!(
        fresh.database_provider_ro()?.block_hash(0)? == Some(header0.header.hash_slow()),
        "the genesis datadir is not of the kept chain's genesis"
    );
    ensure!(fresh.database_provider_ro()?.block_hash(1)?.is_none(), "the genesis datadir must be a fresh `n42 init`");
    if args.tx_segment {
        return tx_segment(&args, &kept, last);
    }
    let genesis_state = fresh.latest()?;
    let mut db = evm2::evm::CacheDB::new(evm2::evm::Db::new(StateProviderDatabase::new(
        reth_provider::StateProvider::into_evm_state_provider(&genesis_state),
    )));

    // L1: both changeset dirs start from the genesis datadir's block-0 changeset.
    let (off_dir, on_dir) = (args.scratch.join("off"), args.scratch.join("on"));
    for dir in [&off_dir, &on_dir] {
        std::fs::create_dir_all(dir)?;
        for ext in ["", ".off", ".csoff", ".conf"] {
            let name = format!("{CHANGESETS}{ext}");
            std::fs::copy(args.genesis_datadir.join("static_files").join(&name), dir.join(&name))?;
        }
    }
    let (sf_off, sf_on) = (sf_provider(&off_dir)?, sf_provider(&on_dir)?);

    // L2: the entry file with the genesis alloc's records, and two views over it.
    let entries_path = args.scratch.join("entries.log");
    let mut entries = Entries { file: std::io::BufWriter::new(std::fs::File::create(&entries_path)?), end: 0 };
    let mut live = Vec::new();
    for op in n42_qmdb_reth::changes_from_alloc(&genesis.alloc).operations() {
        if let Some(value) = &op.value {
            live.push((op.key, entries.put(&op.key, value)?));
        }
    }
    entries.file.flush()?;
    let head0 = (0, header0.header.hash_slow());
    let serial = QmdbReadView::build(&entries_path, head0, live.clone())?;
    let batched = QmdbReadView::build(&entries_path, head0, live)?;

    eprintln!(
        "persist-equiv: datadir {} durable {durable}, replay through {last}; batches {:?}; scratch {}",
        args.datadir.display(),
        args.batches,
        args.scratch.display()
    );
    let started = Instant::now();
    let mut parent_hash = header0.header.hash_slow();
    let mut pending: Vec<Pending> = Vec::new();
    let (mut batch_at, mut batches_done, mut tx_blocks, mut revert_entries, mut view_blocks) = (0usize, 0u64, 0u64, 0u64, 0u64);
    let mut l1_secs = (0f64, 0f64);
    let mut l2_secs = (0f64, 0f64);

    for number in 1..=last {
        let provider = kept.database_provider_ro()?;
        let block = provider.block_by_number(number)?.ok_or_else(|| eyre!("kept datadir lacks block {number}"))?;
        let canonical = provider.block_hash(number)?.ok_or_else(|| eyre!("no canonical hash at {number}"))?;
        drop(provider);
        let sealed = SealedBlock::seal_slow(block);
        ensure!(sealed.hash() == canonical, "block {number}: sealed hash is not the canonical one");
        ensure!(sealed.header().parent_hash() == parent_hash, "block {number}: parent link broken");
        parent_hash = sealed.hash();
        let timestamp = sealed.header().timestamp();
        let block_hash = sealed.hash();
        let recovered = sealed.try_recover().map_err(|err| eyre!("block {number}: senders: {err}"))?;
        if !recovered.body().transactions.is_empty() {
            tx_blocks += 1;
        }
        let output = evm_config.executor(&mut db).execute(&recovered).map_err(|err| eyre!("block {number}: {err}"))?;
        db.commit_source(&BundleSource(&output.state));
        let prague = n42_qmdb_reth::system_caller_leaf_at(&*chain, timestamp);
        let mut ops = n42_qmdb_reth::changes_from_execution(&output.state, prague).ops();
        ops.sort();
        let mut changes: Changes = Vec::with_capacity(ops.len());
        for (key, value) in ops.iter() {
            changes.push((*key, match value {
                Some(value) => Some(entries.put(key, value)?),
                None => None,
            }));
        }
        revert_entries += output.state.reverts.iter().flatten().count() as u64;
        pending.push(Pending { number, hash: block_hash, reverts: output.state.reverts.clone(), changes });

        let size = args.batches[batch_at % args.batches.len()];
        if pending.len() < size && number < last {
            continue;
        }
        batch_at += 1;
        batches_done += 1;
        let batch = std::mem::take(&mut pending);
        let first = batch[0].number;

        // L1: one writer and one commit a batch on each side.
        for (provider, path, secs) in [
            (&sf_off, N42ChangesetPath::PlainParallel, &mut l1_secs.0),
            (&sf_on, N42ChangesetPath::DirectBulk, &mut l1_secs.1),
        ] {
            let at = Instant::now();
            let mut w = provider.get_writer(first, StaticFileSegment::AccountChangeSets)?;
            for block in &batch {
                n42_append_account_changeset_block(&mut w, &block.reverts, block.number, path)?;
            }
            w.commit()?;
            *secs += at.elapsed().as_secs_f64();
        }

        // L2: the batch's records are in the file before any floor is raised.
        entries.file.flush()?;
        let head = first - 1;
        serial.hold_journals_from(head);
        batched.hold_journals_from(head);
        let at = Instant::now();
        for block in &batch {
            let raised = serial.raise_floor(&block.changes);
            serial.advance(block.number, block.hash, &block.changes, raised);
        }
        l2_secs.0 += at.elapsed().as_secs_f64();
        let steps: Vec<_> = batch
            .iter()
            .map(|block| (block.number, block.hash, block.changes.clone(), batched.raise_floor(&block.changes)))
            .collect();
        let at = Instant::now();
        batched.advance_batch(&steps);
        l2_secs.1 += at.elapsed().as_secs_f64();
        view_blocks += batch.len() as u64;
        let keys: Vec<Hash> =
            batch.iter().flat_map(|block| block.changes.iter().map(|(key, _)| *key)).collect::<BTreeSet<_>>().into_iter().collect();
        let (a, b) = (serial.state_fingerprint(&keys), batched.state_fingerprint(&keys));
        ensure!(serial.is_valid() && batched.is_valid(), "batch {first}..={}: a view was invalidated", batch[batch.len() - 1].number);
        if a != b {
            println!(
                "persist-equiv FAILED: L2 view state differs after batch {first}..={} ({a} vs {b})",
                batch[batch.len() - 1].number
            );
            std::process::exit(1);
        }
        if batches_done % 32 == 0 {
            eprintln!(
                "persist-equiv: through block {number}, {tx_blocks} with transactions, {batches_done} batches, {:.0} s",
                started.elapsed().as_secs_f64()
            );
        }
    }
    drop(sf_off);
    drop(sf_on);

    // L1: the two scratch segments equal, and both a prefix of the kept files.
    let mut l1_files = 0;
    for ext in ["", ".off", ".csoff", ".conf"] {
        let name = format!("{CHANGESETS}{ext}");
        let (a, b) = (std::fs::read(off_dir.join(&name))?, std::fs::read(on_dir.join(&name))?);
        if a != b {
            println!("persist-equiv FAILED: L1 {name} differs between knob off and on ({} vs {} bytes)", a.len(), b.len());
            std::process::exit(1);
        }
        l1_files += 1;
    }
    let mut kept_prefix = 0;
    for ext in ["", ".off", ".csoff"] {
        let name = format!("{CHANGESETS}{ext}");
        let whole = args.datadir.join("static_files").join(&name);
        for dir in [&off_dir, &on_dir] {
            if !is_prefix_of(&dir.join(&name), &whole)? {
                println!("persist-equiv FAILED: L1 {} is not a prefix of the kept {name}", dir.join(&name).display());
                std::process::exit(1);
            }
        }
        kept_prefix += 1;
    }
    let data_bytes = std::fs::metadata(on_dir.join(CHANGESETS))?.len();
    println!(
        "persist-equiv PASS blocks=1..={last} tx_blocks={tx_blocks} batches={batches_done} \
         l1_revert_entries={revert_entries} l1_data_bytes={data_bytes} l1_files_equal={l1_files} l1_kept_prefix_files={kept_prefix} \
         l1_secs_off={:.1} l1_secs_on={:.1} l2_view_blocks={view_blocks} l2_digests_equal={batches_done} \
         l2_secs_serial={:.1} l2_secs_batch={:.1} secs={:.0}",
        l1_secs.0,
        l1_secs.1,
        l2_secs.0,
        l2_secs.1,
        started.elapsed().as_secs_f64()
    );
    if tx_blocks < args.min_tx_blocks {
        println!("persist-equiv FAILED: only {tx_blocks} blocks with transactions, {} asked", args.min_tx_blocks);
        std::process::exit(1);
    }
    Ok(())
}

/// `--tx-segment`: the transactions write of the kept blocks, step by step.
fn tx_segment<F>(args: &Args, kept: &F, last: u64) -> Result<()>
where
    F: DatabaseProviderFactory<Provider: BlockReader<Block = alloy_consensus::Block<n42_tx_types::N42TxEnvelope, n42_header::N42Header>>>,
{
    const TXS: &str = "static_file_transactions_0_499999";
    let dir = args.scratch.join("tx");
    std::fs::create_dir_all(&dir)?;
    for ext in ["", ".off", ".conf"] {
        let name = format!("{TXS}{ext}");
        std::fs::copy(args.genesis_datadir.join("static_files").join(&name), dir.join(&name))?;
    }
    let sf = sf_provider(&dir)?;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(8).thread_name(|i| format!("tx-enc-{i}")).build()?;
    let _ = reth_provider::providers::n42_direct_times::take();
    let mut sums = [0u64; 12];
    let mut direct = ([0u64; 4], 0u64);
    let (mut next_tx, mut batch_at, mut counted, mut all_rows) = (0u64, 0usize, 0u64, 0u64);
    let mut pending: Vec<(u64, Vec<n42_tx_types::N42TxEnvelope>, u64)> = Vec::new();
    let started = Instant::now();
    for number in 1..=last {
        let block = kept.database_provider_ro()?.block_by_number(number)?.ok_or_else(|| eyre!("no block {number}"))?;
        let txs = block.body.transactions;
        let first = next_tx;
        next_tx += txs.len() as u64;
        pending.push((number, txs, first));
        let size = args.batches[batch_at % args.batches.len()];
        if pending.len() < size && number < last {
            continue;
        }
        batch_at += 1;
        let batch = std::mem::take(&mut pending);
        let list: Vec<(u64, &[n42_tx_types::N42TxEnvelope], u64)> =
            batch.iter().map(|(n, txs, first)| (*n, txs.as_slice(), *first)).collect();
        let t = reth_provider::providers::n42_write_transactions_batch(&sf, &list, Some(&pool))?;
        let (steps, writes) = reth_provider::providers::n42_direct_times::take();
        all_rows += t.rows;
        if t.rows < 50_000 {
            continue;
        }
        counted += 1;
        for (sum, v) in sums.iter_mut().zip([
            t.rows,
            t.bytes,
            t.open_us,
            t.first_encode_us,
            t.layout_us,
            t.append_us,
            t.encode_wait_us,
            t.helper_join_us,
            t.sync_us,
            t.total_us,
            t.direct_blocks,
            t.fallback_blocks,
        ]) {
            *sum += v;
        }
        for (sum, v) in direct.0.iter_mut().zip(steps) {
            *sum += v;
        }
        direct.1 += writes;
    }
    drop(sf);
    let rows = sums[0].max(1) as f64;
    let per = |us: u64| us as f64 / rows * 200_000.0 / 1000.0;
    let per_ns = |ns: u64| ns as f64 / rows * 200_000.0 / 1e6;
    let other = sums[9].saturating_sub(sums[2] + sums[3] + sums[5] + sums[6] + sums[7] + sums[8]);
    println!(
        "persist-equiv tx-segment blocks=1..={last} batches_counted={counted} rows={} bytes_per_row={:.1} \
         ms_per_200k: total={:.2} open={:.2} first_encode={:.2} append={:.2} encode_wait={:.2} helper_join={:.2} \
         sync_all={:.2} other={:.2} | layout(overlapped)={:.2} | append split: flush={:.2} lead_read={:.2} \
         direct_write={:.2} tail={:.2} direct_writes={} direct_blocks={} fallback_blocks={} | direct_write_rate={:.2} GB/s secs={:.0}",
        sums[0],
        sums[1] as f64 / rows,
        per(sums[9]),
        per(sums[2]),
        per(sums[3]),
        per(sums[5]),
        per(sums[6]),
        per(sums[7]),
        per(sums[8]),
        per(other),
        per(sums[4]),
        per_ns(direct.0[0]),
        per_ns(direct.0[1]),
        per_ns(direct.0[2]),
        per_ns(direct.0[3]),
        direct.1,
        sums[10],
        sums[11],
        sums[1] as f64 / (direct.0[2].max(1) as f64),
        started.elapsed().as_secs_f64()
    );
    let name = args.scratch.join("tx").join(TXS);
    let whole = args.datadir.join("static_files").join(TXS);
    println!("tx-segment kept-prefix data={} rows_written={all_rows}", is_prefix_of(&name, &whole)?);
    Ok(())
}
