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
//!   [--max-block N] [--tamper-at N] [--root-path small|pooled] [--tsv <file>]
//!   [--max-mismatches 16] [--frame-sizes 500[,n...]] [--layouts <file>]
//!   [--entry-file <new file>] [--queries <file> --query-blocks <from>-<to> [--query-count 1000] [--query-seed n]]`
//!
//! What it trusts from the kept datadir: the canonical blocks (headers and
//! bodies) and nothing else. Every block is read, sealed again (its hash
//! must be the canonical hash and its parent link must hold), its senders
//! recovered from the signatures, and executed by the node's own EVM
//! configuration (`N42EvmConfig`, the plain block executor: no batches, no
//! pending fold, no fast-transfer handler) on one in-memory cache seeded
//! from the genesis state of a separate datadir. The block's leaf
//! operations are built serially (`changes_from_execution(..).ops()`) and
//! applied to one in-memory QMDB tree that started from the genesis alloc,
//! with the parallel apply, the fast apply, the parallel writes, the
//! upper-dirty root and the ceiling root skip forced off on the applying
//! thread. By default every apply is a "small" apply on the calling thread
//! (`--root-path small`; the twigs a block dirtied are rehashed by range on
//! that thread). A small apply refreshes the cached upper tree from the
//! dirty twigs whatever `N42_ROOT_UPPER_DIRTY` says (`qmdb_compat.rs`
//! `root_after_apply`), which is the production path x22 turns on; so after
//! every apply the root is also folded from zero over every twig root
//! (`QmdbCompatTree::root_full`) and a difference fails the run
//! (`upper_full`). Nothing the replayed node stored about state -- roots,
//! changesets, QMDB files, receipts -- is read.
//!
//! Per block it compares:
//! - carried by header `n + D` under deferred execution (`deferredExecutionDepth`
//!   D; headers `1..=D` carry the genesis result): state root, receipts root
//!   (gov5's, `gov5_receipt_root_bloom`), logs bloom, gas used, and on a
//!   profile-1 chain the EIP-7685 requests hash (AM25,
//!   `hotstuff_consensus::executed_requests_hash` against
//!   `executed_fields::fields_from_child_header_deferring_requests`);
//! - in the block's own header: the transactions root (the MPT root of the
//!   body, or on a `frameBlocks` chain the frame tree over the body under a
//!   uniform layout of `--frame-sizes` transactions, the last frame cut, by
//!   `n42_tx_types::frame_tree_root_of`; a body with a duplicate hash is never
//!   matched by a frame tree), the withdrawals root (the node's rule of
//!   `HotStuffConsensus::validate_body_against_header`: the gov5 rewards
//!   commitment, or off profile 1 also the withdrawals trie root), and off
//!   profile 1 the block's own requests hash (Prague on).
//!
//! On a `frameLayoutCommitted` chain the layout is stored beside the block and
//! the header's root commits it: root, layout and body must agree
//! (`FrameLayout::check_body`), and nothing is searched.
//!
//! `--entry-file <new file>` keeps the tree's entries there and not in
//! memory, for a long chain (about 11 MB a block of 326,000 transfers).
//!
//! `--queries <file>` writes what this replay knows of accounts at block
//! starts, a sample drawn by the seed over the changes of `--query-blocks`,
//! for `history_index_check answers`: one line `<block> <address> <nonce>
//! <balance> <changed in>`, `-` for nonce and balance of an account that did
//! not exist. The account changed in the last block named and not since the
//! start of the first.
//!
//! Without that rule a frame layout is not stored in the block or the datadir. When no uniform
//! layout reproduces the root, a layout of full frames with one short frame
//! at any place is tried (the last frame of a transaction source that ran
//! dry, followed by full frames of other sources). It is found by the root
//! itself, so a match binds the body as a uniform one does. A root neither
//! reproduces counts as a transactions-root mismatch (`tx_unresolved`), so
//! the body is never taken as bound. With `--layouts <frame-layouts.log>` the
//! frame lengths a node recorded are tried last. They are a hint and nothing
//! more: the frame tree is computed from the body's own hashes and must give
//! the header's root. `--tx-root-only <block,…>` checks the
//! transactions roots of the named blocks alone and executes nothing.
//!
//! A block counts as matched when every field agrees. The run fails with
//! exit 1 on the first execution error, on any mismatch, when fewer blocks than
//! asked were compared, or when any shortcut path ran in this process
//! (`fast_handler::hits`, `direct_transfer::hits`, `parallel_apply_runs`,
//! `parallel_writes_runs`, `apply_fast_runs` must all stay 0). It refuses to
//! start (exit 2) when `N42_FAST_TRANSFER`, `N42_PROFILE`,
//! `N42_QMDB_SMALL_APPLY_OPS` or any `N42_CEILING_SKIP_*` is set in its
//! environment, whatever the value.
//!
//! Negative controls. `--tamper-at N` flips one byte of block N's computed
//! root before the comparison: it only proves the comparison and exit-code
//! plumbing. The real ones replay a chain produced with a bench-only
//! shortcut that makes the chain disagree with plain execution
//! (`/data/n42-build/perf/rs/serial-proof-negctl.sh`):
//! - `N42_CEILING_SKIP_ROOT=1` on every node: every block apply's root is a
//!   stand-in (`qmdb_compat.rs` `ceiling_stand_in`); the replay must report a
//!   state-root mismatch at block 1, the first block whose result a header
//!   carries.
//! - `N42_CEILING_SKIP_EXEC=1` on every node: the batches' direct transfers
//!   read stand-in balances (`direct_transfer.rs` `ceiling_skip_exec`); the
//!   replay must match every block before the first block with transactions
//!   and report a state-root mismatch at that block.
//!
//! The boundary, printed on every result line: this proves the parallel-only
//! code against the shared serial core. The EVM, the receipts root, the QMDB
//! key/value encoding and the tree core (leaf and twig hashing, the batch
//! apply body) are the same code on both sides; they are covered only by
//! gov5's vectors and mixed production.

#![allow(missing_docs, clippy::print_stdout, clippy::print_stderr, unreachable_pub)]

use std::{collections::BTreeMap, io::Write as _, path::PathBuf, sync::Arc, time::Instant};

use alloy_consensus::{transaction::TxHashRef as _, BlockHeader as _, Transaction as _};
use alloy_eips::eip2718::{Decodable2718 as _, Encodable2718 as _};
use alloy_genesis::Genesis;
use alloy_primitives::{keccak256, Address, Bloom, B256, U256};
use eyre::{ensure, eyre, Result};
use n42_engine_types::{
    direct_transfer, executed_fields, fast_handler, gov5_receipt_root_bloom, hotstuff_consensus, N42EvmConfig, N42Node,
};
use n42_tx_types::FrameLayout;
use n42_twig_core::qmdb_compat::{
    apply_fast_runs, parallel_apply_runs, parallel_writes_runs, set_apply_fast_on_this_thread,
    set_ceiling_skip_root_on_this_thread, set_parallel_apply_on_this_thread, set_parallel_writes_on_this_thread,
    set_root_upper_dirty_on_this_thread, set_small_apply_ops, QmdbCompatTree,
};
use reth_chainspec::EthereumHardforks as _;
use reth_db_api::{tables, transaction::DbTx};
use reth_evm::{database::StateProviderDatabase, execute::Executor as _, ConfigureEvm};
use reth_execution_types::BundleSource;
use reth_primitives_traits::{BlockBody as _, SealedBlock};
use reth_provider::{
    providers::ReadOnlyConfig, BlockHashReader, BlockReader, DatabaseProviderFactory, MetadataProvider,
};

/// Appended to every result line: what a pass does and does not prove.
const BOUNDARY: &str = "proves parallel-only code against the shared serial core; EVM, receipts root, QMDB key/value encoding and tree core are shared and are covered only by gov5 vectors and mixed production";

/// Variables the tool refuses to run under, whatever their value: each one
/// selects a shortcut or a profile of defaults in code this process links.
const REFUSED_ENV: [&str; 3] = ["N42_FAST_TRANSFER", "N42_PROFILE", "N42_QMDB_SMALL_APPLY_OPS"];
/// Every variable with this prefix is refused too (`N42_CEILING_SKIP_EXEC`,
/// `N42_CEILING_SKIP_ROOT`, and any added later).
const REFUSED_PREFIX: &str = "N42_CEILING_SKIP_";

/// The results a child header carries for a block under deferred execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fields {
    state_root: B256,
    receipts_root: B256,
    logs_bloom: Bloom,
    gas_used: u64,
    /// The EIP-7685 requests hash on a profile-1 chain (AM25), else the
    /// neutral `NO_REQUESTS_HASH` on both sides.
    requests_hash: B256,
}

/// How a block's own transactions root was reproduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxRoot {
    /// The layout stored beside the block, committed by the root: its frames.
    Stored(usize),
    /// The frame tree under a layout from `--layouts`, of this many frames.
    Listed(usize),
    /// The MPT root over the body.
    Mpt,
    /// The frame tree over the body, uniform frames of this many transactions.
    Frame(usize),
    /// The frame tree over the body: frames of `size`, but the frame at
    /// index `at` holds `short` transactions.
    ShortFrame { size: usize, short: usize, at: usize },
    /// Neither: a mismatch.
    Unresolved,
}

impl std::fmt::Display for TxRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mpt => write!(f, "mpt"),
            Self::Frame(size) => write!(f, "frame{size}"),
            Self::ShortFrame { size, short, at } => write!(f, "frame{size}-short{short}@{at}"),
            Self::Stored(frames) => write!(f, "stored{frames}"),
            Self::Listed(frames) => write!(f, "listed{frames}"),
            Self::Unresolved => write!(f, "MISMATCH"),
        }
    }
}

/// The checks of a block against its own header, made when it is executed.
#[derive(Debug, Clone, Copy)]
struct Own {
    tx_root: TxRoot,
    withdrawals_ok: bool,
    /// Off profile 1, the header's own requests hash; else always true.
    requests_ok: bool,
    /// The cached upper tree's root equals the fold from zero.
    upper_full_ok: bool,
}

/// One executed block, until the header that carries its results is read.
#[derive(Debug, Clone, Copy)]
struct Executed {
    fields: Fields,
    own: Own,
    txs: usize,
    exec_ms: u64,
    root_ms: u64,
    full_ms: u64,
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
    frame_sizes: Vec<usize>,
    tx_root_only: Vec<u64>,
    layouts: Layouts,
    /// Where the tree keeps its entries, instead of in memory.
    entry_file: Option<PathBuf>,
    queries: Option<PathBuf>,
    query_blocks: (u64, u64),
    query_count: usize,
    query_seed: u64,
}

/// Frame lengths by transactions root, as a node recorded them.
type Layouts = BTreeMap<B256, Vec<Vec<usize>>>;

/// Reads a node's `frame-layouts.log` (`n42_engine_types::frame_blocks`,
/// "sidecar"). Its checksums are not verified: a layout counts only when the
/// root it gives over the body is the header's.
fn read_layouts(path: &std::path::Path) -> Result<Layouts> {
    let bytes = std::fs::read(path)?;
    let (mut rest, mut layouts) = (bytes.as_slice(), Layouts::new());
    while let Some((head, tail)) = rest.split_at_checked(8) {
        let length = u32::from_le_bytes(head[..4].try_into()?) as usize;
        let Some((record, next)) = tail.split_at_checked(length) else { break };
        ensure!(length >= 86, "{}: a record of {length} bytes", path.display());
        let frames: Vec<usize> = record[86..]
            .chunks_exact(36)
            .map(|frame| Ok(u32::from_le_bytes(frame[32..].try_into()?) as usize))
            .collect::<Result<_>>()?;
        let known = layouts.entry(B256::from_slice(&record[41..73])).or_default();
        if !known.contains(&frames) {
            known.push(frames);
        }
        rest = next;
    }
    Ok(layouts)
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
        frame_sizes: vec![500],
        tx_root_only: Vec::new(),
        layouts: Layouts::new(),
        entry_file: None,
        queries: None,
        query_blocks: (0, 0),
        query_count: 1_000,
        query_seed: 20_261_226,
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
            "--frame-sizes" => {
                args.frame_sizes = value()?.split(',').map(str::parse).collect::<Result<_, _>>()?;
                ensure!(!args.frame_sizes.contains(&0), "--frame-sizes: a frame holds at least one transaction");
            }
            "--tx-root-only" => {
                args.tx_root_only = value()?.split(',').map(str::parse).collect::<Result<_, _>>()?;
            }
            "--entry-file" => args.entry_file = Some(PathBuf::from(value()?)),
            "--queries" => args.queries = Some(PathBuf::from(value()?)),
            "--query-blocks" => {
                let blocks = value()?;
                let (from, to) = blocks.split_once('-').ok_or_else(|| eyre!("--query-blocks <from>-<to>"))?;
                args.query_blocks = (from.parse()?, to.parse()?);
            }
            "--query-count" => args.query_count = value()?.parse()?,
            "--query-seed" => args.query_seed = value()?.parse()?,
            "--layouts" => args.layouts = read_layouts(&PathBuf::from(value()?))?,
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
    let (from, to) = args.query_blocks;
    ensure!(
        args.queries.is_none() || (0 < from && from <= to && args.query_count > 0),
        "--queries needs --query-blocks <from>-<to>, from 1 on"
    );
    ensure!(!args.genesis.as_os_str().is_empty(), "--genesis is required");
    ensure!(!args.genesis_datadir.as_os_str().is_empty(), "--genesis-datadir is required");
    Ok(args)
}

/// `--tx-root-only`: the transactions roots of the named blocks and, as
/// controls, that none is found once one byte of one transaction is changed,
/// two transactions are exchanged, or one frame boundary is moved by one.
/// A short frame's transactions go to `short-frame-<block>.bin` as raw bytes,
/// so that they can be found in their source.
fn check_tx_roots(
    args: &Args,
    block: impl Fn(u64) -> Result<Option<(n42_tx_types::Block, Option<Vec<u8>>)>>,
    frames: bool,
) -> Result<()> {
    let mut bad = 0u64;
    for &number in &args.tx_root_only {
        let (block, stored) = block(number)?.ok_or_else(|| eyre!("kept datadir lacks block {number}"))?;
        let stored = stored.as_deref();
        let root = block.header.transactions_root();
        let total = block.body.transactions.len();
        ensure!(total >= 2, "block {number}: the controls need two transactions");
        let own = transactions_root(root, &block.body, frames, args, stored);
        let refused = |body: &n42_tx_types::BlockBody| {
            transactions_root(root, body, frames, args, stored) == TxRoot::Unresolved
        };
        // One bit of the recipient of the middle transaction, in its bytes.
        let mut changed = block.body.clone();
        let mut raw = changed.transactions[total / 2].encoded_2718();
        let to = changed.transactions[total / 2].to().ok_or_else(|| eyre!("the changed transaction has no recipient"))?;
        let at = raw.windows(20).position(|w| w == to.as_slice()).ok_or_else(|| eyre!("recipient not in the bytes"))?;
        raw[at + 19] ^= 1;
        changed.transactions[total / 2] = n42_tx_types::N42TxEnvelope::decode_2718_exact(&raw)?;
        let byte = refused(&changed);
        let mut swapped = block.body.clone();
        swapped.transactions.swap(0, 1);
        let swap = refused(&swapped);
        let hashes: Vec<B256> = block.body.transactions.iter().map(|tx| *tx.tx_hash()).collect();
        let (layout, boundary) = match own {
            TxRoot::Stored(_) => (FrameLayout::decode(stored.unwrap_or_default(), total)?.sizes(), true),
            TxRoot::Frame(size) => (uniform_layout(total, size), true),
            TxRoot::ShortFrame { size, short, at } => {
                let mut layout = vec![size; total / size];
                layout.insert(at, short);
                (layout, true)
            }
            TxRoot::Listed(_) => {
                let given = |layout: &&Vec<usize>| n42_tx_types::frame_tree_root_of(&hashes, layout) == Some(root);
                (args.layouts[&root].iter().find(given).cloned().unwrap_or_default(), true)
            }
            _ => (Vec::new(), false),
        };
        // The same function must give the root for the layout found, and must
        // not for a boundary moved by one either way (at the short frame, or
        // the first one).
        let moved = boundary && layout.len() > 1 && {
            let at = match own {
                TxRoot::ShortFrame { at, .. } => at.min(layout.len() - 2),
                _ => 0,
            };
            let mut up = layout.clone();
            up[at] += 1;
            up[at + 1] -= 1;
            let mut down = layout.clone();
            down[at] -= 1;
            down[at + 1] += 1;
            let gives = |layout: &[usize]| match own {
                TxRoot::Stored(_) => FrameLayout::from_sizes(layout.iter().copied().filter(|size| *size > 0))
                    .and_then(|layout| layout.root_over(&hashes))
                    .is_ok_and(|own| own == root),
                _ => n42_tx_types::frame_tree_root_of(&hashes, layout) == Some(root),
            };
            gives(&layout) && !gives(&up) && !gives(&down)
        };
        bad += u64::from(own == TxRoot::Unresolved || !byte || !swap || !moved);
        println!("block {number} txs {total} header_root {root} tx_root {own} refused: changed_byte {byte} swapped {swap} moved_boundary {moved}");
        if let TxRoot::ShortFrame { size, short, at } = own {
            let raws: Vec<Vec<u8>> =
                block.body.transactions[at * size..at * size + short].iter().map(|tx| tx.encoded_2718()).collect();
            let file = format!("short-frame-{number}.bin");
            std::fs::write(&file, raws.concat())?;
            println!("block {number} short_frame from {} txs {short} raw bytes in {file}", at * size);
        }
    }
    if bad > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// The refused variables set in this process's environment, sorted.
fn refused_environment() -> Vec<String> {
    let mut found: Vec<String> = std::env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter(|key| REFUSED_ENV.contains(&key.as_str()) || key.starts_with(REFUSED_PREFIX))
        .collect();
    found.sort();
    found
}

/// How many times each shortcut path ran in this process: all must be 0.
/// There is no counter of a ceiling-skip apply; both ceiling knobs are
/// refused at start and the root skip is forced off on the applying thread.
fn shortcut_counters() -> [(&'static str, u64); 5] {
    [
        ("fast_handler_hits", fast_handler::hits()),
        ("direct_transfer_hits", direct_transfer::hits()),
        ("parallel_apply_runs", parallel_apply_runs()),
        ("parallel_writes_runs", parallel_writes_runs()),
        ("apply_fast_runs", apply_fast_runs()),
    ]
}

/// Forces every parallel or shortcut QMDB apply path off on this thread.
fn serial_root_thread() {
    set_parallel_apply_on_this_thread(Some(false));
    set_apply_fast_on_this_thread(Some(false));
    set_parallel_writes_on_this_thread(Some(false));
    set_root_upper_dirty_on_this_thread(Some(false));
    set_ceiling_skip_root_on_this_thread(Some(false));
}

/// `total` transactions as uniform frames of `size`, the last one cut.
fn uniform_layout(total: usize, size: usize) -> Vec<usize> {
    let mut layout = vec![size; total / size];
    if !total.is_multiple_of(size) {
        layout.push(total % size);
    }
    layout
}

/// The index at which one short frame of `hashes.len() % size` transactions
/// among full frames of `size` gives `root`, if any. The frames before the
/// place are cut from the front and those after it from the back, so both
/// sets of frame roots are computed once.
fn short_frame_place(root: B256, hashes: &[B256], size: usize) -> Option<usize> {
    let (full, short) = (hashes.len() / size, hashes.len() % size);
    if short == 0 {
        return None;
    }
    let before: Vec<B256> = hashes.chunks_exact(size).map(n42_tx_types::frame_root).collect();
    let after: Vec<B256> = hashes[short..].chunks_exact(size).map(n42_tx_types::frame_root).collect();
    (0..=full).find(|&at| {
        let mut roots = before[..at].to_vec();
        roots.push(n42_tx_types::frame_root(&hashes[at * size..at * size + short]));
        roots.extend_from_slice(&after[at..]);
        n42_tx_types::frame_tree_root(&roots) == root
    })
}

/// The block's own transactions root, reproduced from its body: on a
/// `frameBlocks` chain first the frame tree under each uniform layout (a
/// body with a duplicate hash never matches one, as in
/// `frame_blocks::root_for_body`), then the MPT root.
/// `stored`: the layout stored beside the block, on a chain that commits it.
fn transactions_root(
    header_root: B256,
    body: &n42_tx_types::BlockBody,
    frames: bool,
    args: &Args,
    stored: Option<&[u8]>,
) -> TxRoot {
    let (sizes, layouts) = (&args.frame_sizes, &args.layouts);
    if let Some(stored) = stored.filter(|_| !body.transactions.is_empty()) {
        let hashes: Vec<B256> = body.transactions.iter().map(|tx| *tx.tx_hash()).collect();
        return match FrameLayout::check_body(stored, &hashes, header_root) {
            Ok(layout) if !n42_tx_types::has_duplicate_hash(&hashes) => TxRoot::Stored(layout.sizes().len()),
            _ => TxRoot::Unresolved,
        };
    }
    if frames && !body.transactions.is_empty() {
        let hashes: Vec<B256> = body.transactions.iter().map(|tx| *tx.tx_hash()).collect();
        if !n42_tx_types::has_duplicate_hash(&hashes) {
            for &size in sizes {
                if n42_tx_types::frame_tree_root_of(&hashes, &uniform_layout(hashes.len(), size)) == Some(header_root) {
                    return TxRoot::Frame(size);
                }
            }
            for &size in sizes {
                if let Some(at) = short_frame_place(header_root, &hashes, size) {
                    return TxRoot::ShortFrame { size, short: hashes.len() % size, at };
                }
            }
            for layout in layouts.get(&header_root).into_iter().flatten() {
                if layout.iter().sum::<usize>() == hashes.len()
                    && n42_tx_types::frame_tree_root_of(&hashes, layout) == Some(header_root)
                {
                    return TxRoot::Listed(layout.len());
                }
            }
        }
    }
    if body.calculate_tx_root() == header_root {
        TxRoot::Mpt
    } else {
        TxRoot::Unresolved
    }
}

/// The node's withdrawals-root rule (`HotStuffConsensus::validate_body_against_header`):
/// gov5's rewards commitment of the body's withdrawals, or off profile 1 also
/// the withdrawals trie root; presence must agree.
fn withdrawals_root_ok(header_root: Option<B256>, body: &n42_tx_types::BlockBody, profile1: bool) -> bool {
    match (header_root, body.withdrawals.as_ref()) {
        (Some(header_root), Some(withdrawals)) => {
            let trie_ok = !profile1 && Some(header_root) == body.calculate_withdrawals_root();
            trie_ok
                || header_root
                    == n42_h2_consensus::gov5_rewards_root(n42_h2_consensus::withdrawals_to_rewards(withdrawals.as_slice()))
        }
        (None, None) => true,
        _ => false,
    }
}

/// The layout stored beside a block; an error when the chain commits layouts
/// and none is there.
fn stored_layout(provider: &impl MetadataProvider, committed: bool, block: &B256) -> Result<Option<Vec<u8>>> {
    if !committed {
        return Ok(None);
    }
    // An empty block has none; its root is Ethereum's empty root.
    Ok(Some(provider.get_metadata(&reth_storage_api::n42_frame_layout::key(block))?.unwrap_or_default()))
}

/// An account at a block's start, by the replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Query {
    block: u64,
    address: Address,
    before: Option<(u64, U256)>,
    changed_in: u64,
}

/// A sample of the changes the replay made: every change of the followed
/// accounts has the same chance to be kept.
#[derive(Debug)]
struct Queries {
    blocks: (u64, u64),
    count: usize,
    seed: u64,
    /// The block each followed account last changed in; one account in
    /// [`FOLLOWED`], by its address.
    last: std::collections::HashMap<Address, u64>,
    seen: u64,
    kept: Vec<Query>,
}

/// One account in this many is followed.
const FOLLOWED: u64 = 64;

impl Queries {
    fn new(args: &Args) -> Self {
        Self {
            blocks: args.query_blocks,
            count: args.query_count,
            seed: args.query_seed,
            last: Default::default(),
            seen: 0,
            kept: Vec::new(),
        }
    }

    /// A number below `below`, drawn by the seed for this change.
    fn draw(&self, what: u8, block: u64, address: &Address, below: u64) -> u64 {
        let mut bytes = [0u8; 37];
        bytes[..8].copy_from_slice(&self.seed.to_be_bytes());
        bytes[8..16].copy_from_slice(&block.to_be_bytes());
        bytes[16..36].copy_from_slice(address.as_slice());
        bytes[36] = what;
        let drawn = keccak256(bytes);
        (U256::from_be_bytes(drawn.0) % U256::from(below.max(1))).to()
    }

    /// `address` changed in `number` from `before`.
    fn changed(&mut self, number: u64, address: Address, before: Option<(u64, U256)>) {
        if self.draw(0, 0, &address, FOLLOWED) != 0 {
            return;
        }
        let since = self.last.insert(address, number).unwrap_or(0);
        if !(self.blocks.0..=self.blocks.1).contains(&number) {
            return;
        }
        self.seen += 1;
        // Half at the block that changed it, half at any start since the change before.
        let block = match self.draw(1, number, &address, 2) {
            0 => number,
            _ => since + 1 + self.draw(2, number, &address, number - since),
        };
        let query = Query { block, address, before, changed_in: number };
        if self.kept.len() < self.count {
            self.kept.push(query);
        } else {
            let at = self.draw(3, number, &address, self.seen) as usize;
            if let Some(kept) = self.kept.get_mut(at) {
                *kept = query;
            }
        }
    }

    fn write(&self, path: &std::path::Path) -> Result<()> {
        ensure!(self.kept.len() == self.count, "only {} of {} drawn", self.kept.len(), self.count);
        let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
        for Query { block, address, before, changed_in } in &self.kept {
            match before {
                Some((nonce, balance)) => writeln!(out, "{block} {address} {nonce} {balance} {changed_in}")?,
                None => writeln!(out, "{block} {address} - - {changed_in}")?,
            }
        }
        out.flush()?;
        Ok(())
    }
}

fn main() -> Result<()> {
    let refused = refused_environment();
    if !refused.is_empty() {
        println!(
            "serial-replay REFUSED: {} set in the environment; unset (not 0) every one of {} and {REFUSED_PREFIX}* -- {BOUNDARY}",
            refused.join(","),
            REFUSED_ENV.join(",")
        );
        std::process::exit(2);
    }
    let args = parse_args()?;
    let genesis: Genesis = serde_json::from_slice(&std::fs::read(&args.genesis)?)?;
    let chain = Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis.clone())));
    let evm_config = N42EvmConfig::new(chain.clone());
    let profile1 = hotstuff_consensus::requests_hash_deferred(&genesis);
    let frames = reth_chainspec::qmdb::frame_blocks_enabled(&genesis);
    let committed = reth_chainspec::qmdb::frame_layout_committed(&genesis).map_err(|err| eyre!(err))?;

    // The QMDB root: by default every apply on this thread ("small" path,
    // no hand-off to any pool); `pooled` runs the pooled path on a pool of
    // one thread. Either way the parallel / fast variants are forced off.
    // `usize::MAX` is the setter's "follow the environment" value, so the
    // bound that makes every apply small is one below it.
    let root_pool = if args.pooled_root {
        Some(rayon::ThreadPoolBuilder::new().num_threads(1).thread_name(|_| "serial-root".into()).build()?)
    } else {
        set_small_apply_ops(Some(usize::MAX - 1));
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
    ensure!(B256::from(tree.root_full()) == genesis_root, "the genesis tree's full fold disagrees with its root");
    if let Some(path) = &args.entry_file {
        ensure!(!path.exists(), "--entry-file {} exists", path.display());
        tree.set_entry_file(path)?;
    }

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

    if !args.tx_root_only.is_empty() {
        let block = |number| {
            let provider = kept.database_provider_ro()?;
            let Some(block) = provider.block_by_number(number)? else { return Ok(None) };
            let stored = stored_layout(&provider, committed, &block.header.hash_slow())?;
            Ok(Some((block, stored)))
        };
        return check_tx_roots(&args, block, frames);
    }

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
        writeln!(
            out,
            "block\ttxs\tcarried_by\tcomputed_root\theader_root\tstate\treceipts\tbloom\tgas\texec_ms\troot_ms\ttx_root\twithdrawals\trequests\tupper_full\tfull_ms"
        )?;
    }
    eprintln!(
        "serial-replay: datadir {} durable {durable}, replay through at most {last}; genesis root {genesis_root}; root path {}; profile1 {profile1}; frameBlocks {frames} (uniform frame sizes {:?})",
        args.datadir.display(),
        if args.pooled_root { "pooled (1 thread)" } else { "small (calling thread)" },
        args.frame_sizes
    );

    let mut pending: BTreeMap<u64, Executed> = BTreeMap::new();
    let mut parent_hash = header0.header.hash_slow();
    let (mut executed, mut compared, mut matched, mut full_compared, mut genesis_checks) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut mismatches, mut state_mismatches) = (0u64, 0u64);
    let (mut tx_mpt, mut tx_frame, mut tx_short_frame, mut tx_listed, mut tx_unresolved) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut tx_stored = 0u64;
    let mut queries = args.queries.is_some().then(|| Queries::new(&args));
    let (mut withdrawals_mismatches, mut requests_mismatches, mut upper_full_mismatches) = (0u64, 0u64, 0u64);
    let mut first_mismatch: Option<u64> = None;
    let started = Instant::now();
    let mut failure: Option<String> = None;

    for number in 1..=last {
        let provider = kept.database_provider_ro()?;
        let block = provider.block_by_number(number)?.ok_or_else(|| eyre!("kept datadir lacks block {number}"))?;
        let canonical = provider.block_hash(number)?.ok_or_else(|| eyre!("no canonical hash at {number}"))?;
        let stored = stored_layout(&provider, committed, &canonical)?;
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

        // 1. What this header carries: the genesis result, or block
        //    `number - depth`'s results.
        let carried = Fields {
            state_root: sealed.header().state_root(),
            receipts_root: sealed.header().receipts_root(),
            logs_bloom: sealed.header().logs_bloom(),
            gas_used: sealed.header().gas_used(),
            requests_hash: if profile1 {
                executed_fields::fields_from_child_header_deferring_requests(&sealed.header().inner, true).requests_hash
            } else {
                executed_fields::NO_REQUESTS_HASH
            },
        };
        if number <= depth {
            genesis_checks += 1;
            // Headers 1..=D carry the genesis result; its requests hash is
            // the genesis header's at depth 1 (`ancestor_executed_fields`)
            // and the neutral one at depth >= 2 (`deferred_depth::expected_fields`
            // over `fields_from_child_header`).
            let genesis_requests = match (profile1, depth) {
                (true, 1) => {
                    executed_fields::fields_from_child_header_deferring_requests(&header0.header.inner, true).requests_hash
                }
                _ => executed_fields::NO_REQUESTS_HASH,
            };
            if carried.state_root != genesis_root || carried.requests_hash != genesis_requests {
                failure = Some(format!(
                    "header {number} carries state root {} / requests hash {} where the genesis {genesis_root} / {genesis_requests} is due",
                    carried.state_root, carried.requests_hash
                ));
                first_mismatch.get_or_insert(0);
                break;
            }
        } else {
            let of = number - depth;
            let Executed { fields: mut ours, own, txs, exec_ms, root_ms, full_ms } =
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
            let requests_ok = ours.requests_hash == carried.requests_hash && own.requests_ok;
            let tx_ok = own.tx_root != TxRoot::Unresolved;
            compared += 1;
            if txs >= args.full_txs {
                full_compared += 1;
            }
            match own.tx_root {
                TxRoot::Mpt => tx_mpt += 1,
                TxRoot::Frame(_) => tx_frame += 1,
                TxRoot::Stored(_) => {
                    tx_frame += 1;
                    tx_stored += 1;
                }
                TxRoot::Listed(_) => {
                    tx_frame += 1;
                    tx_listed += 1;
                }
                TxRoot::ShortFrame { .. } => {
                    tx_frame += 1;
                    tx_short_frame += 1;
                }
                TxRoot::Unresolved => tx_unresolved += 1,
            }
            if let Some(out) = tsv.as_mut() {
                writeln!(
                    out,
                    "{of}\t{txs}\t{number}\t{}\t{}\t{}\t{}\t{}\t{}\t{exec_ms}\t{root_ms}\t{}\t{}\t{}\t{}\t{full_ms}",
                    ours.state_root,
                    carried.state_root,
                    state_ok as u8,
                    receipts_ok as u8,
                    bloom_ok as u8,
                    gas_ok as u8,
                    own.tx_root,
                    own.withdrawals_ok as u8,
                    requests_ok as u8,
                    own.upper_full_ok as u8
                )?;
            }
            if state_ok && receipts_ok && bloom_ok && gas_ok && requests_ok && tx_ok && own.withdrawals_ok && own.upper_full_ok {
                matched += 1;
            } else {
                mismatches += 1;
                state_mismatches += u64::from(!state_ok);
                withdrawals_mismatches += u64::from(!own.withdrawals_ok);
                requests_mismatches += u64::from(!requests_ok);
                upper_full_mismatches += u64::from(!own.upper_full_ok);
                if first_mismatch.is_none() {
                    first_mismatch = Some(of);
                    eprintln!(
                        "serial-replay: MISMATCH at block {of} (carried by header {number}): state {} vs {}, receipts {} vs {}, gas {} vs {}, bloom equal {bloom_ok}, requests hash {} vs {} (own {}), tx root {}, withdrawals root ok {}, upper tree equals full fold {} -- {BOUNDARY}",
                        ours.state_root,
                        carried.state_root,
                        ours.receipts_root,
                        carried.receipts_root,
                        ours.gas_used,
                        carried.gas_used,
                        ours.requests_hash,
                        carried.requests_hash,
                        own.requests_ok,
                        own.tx_root,
                        own.withdrawals_ok,
                        own.upper_full_ok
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

        // 2. Check this block's body against its own header, execute it
        //    serially and file its results.
        let at = Instant::now();
        let tx_root = transactions_root(sealed.header().transactions_root(), sealed.body(), frames, &args, stored.as_deref());
        let withdrawals_ok = withdrawals_root_ok(sealed.header().withdrawals_root(), sealed.body(), profile1);
        let own_requests_header = sealed.header().requests_hash();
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
        if let Some(queries) = queries.as_mut() {
            for (address, account) in &output.state.state {
                let of = |info: &Option<evm2::evm::AccountInfo>| info.as_ref().map(|info| (info.nonce, info.balance, info.code_hash));
                let before = of(&account.original_info);
                if before != of(&account.info) {
                    queries.changed(number, *address, before.map(|(nonce, balance, _)| (nonce, balance)));
                }
            }
        }
        db.commit_source(&BundleSource(&output.state));
        let exec_ms = at.elapsed().as_millis() as u64;
        let at = Instant::now();
        let prague = n42_qmdb_reth::system_caller_leaf_at(&*chain, timestamp);
        let mut ops = n42_qmdb_reth::changes_from_execution(&output.state, prague).ops();
        ops.sort();
        let root = apply(&mut tree, &ops)?;
        let root_ms = at.elapsed().as_millis() as u64;
        // The upper tree folded from zero over every twig root: independent
        // of the cached upper tree the apply refreshed (dirty twigs only on
        // a small apply). It reads the twig roots the apply left, so the twig
        // rehash itself is not checked here.
        let at = Instant::now();
        let upper_full_ok = B256::from(tree.root_full()) == root;
        let full_ms = at.elapsed().as_millis() as u64;
        // A full twig's leaf nodes are never read again here: nothing is
        // rewound and nothing proved. The roots need its root and bits only.
        tree.evict_twig_nodes(tree.next_slot());
        let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&output.result.receipts);
        let requests_ok = profile1
            || own_requests_header
                == chain.is_prague_active_at_timestamp(timestamp).then(|| output.result.requests.requests_hash());
        pending.insert(
            number,
            Executed {
                fields: Fields {
                    state_root: root,
                    receipts_root,
                    logs_bloom,
                    gas_used: output.result.gas_used,
                    requests_hash: hotstuff_consensus::executed_requests_hash(&genesis, &output.result.requests),
                },
                own: Own { tx_root, withdrawals_ok, requests_ok, upper_full_ok },
                txs,
                exec_ms,
                root_ms,
                full_ms,
            },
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
    // Only of a replay without a difference: the lines are its own values.
    if let (Some(path), Some(queries), None, 0) = (&args.queries, &queries, &failure, mismatches) {
        match queries.write(path) {
            Ok(()) => println!("queries: {} of {} changes seen, in {}", queries.kept.len(), queries.seen, path.display()),
            Err(err) => failure = Some(format!("queries: {err}")),
        }
    }
    let counters = shortcut_counters();
    let ran: Vec<String> =
        counters.iter().filter(|(_, count)| *count > 0).map(|(name, count)| format!("{name}={count}")).collect();
    if failure.is_none() && !ran.is_empty() {
        failure = Some(format!("a shortcut path ran in the replay: {}", ran.join(" ")));
    }
    println!(
        "serial-replay executed={executed} compared={compared} matched={matched} full_compared={full_compared} mismatches={mismatches} state_mismatches={state_mismatches} tx_mpt={tx_mpt} tx_frame={tx_frame} tx_short_frame={tx_short_frame} tx_listed={tx_listed} tx_stored={tx_stored} tx_unresolved={tx_unresolved} withdrawals_mismatches={withdrawals_mismatches} requests_mismatches={requests_mismatches} upper_full_mismatches={upper_full_mismatches} genesis_checks={genesis_checks} {} first_mismatch={} secs={:.0} -- {BOUNDARY}",
        counters.iter().map(|(name, count)| format!("{name}={count}")).collect::<Vec<_>>().join(" "),
        first_mismatch.map_or_else(|| "none".to_string(), |n| n.to_string()),
        started.elapsed().as_secs_f64()
    );
    if let Some(why) = failure {
        println!("serial-replay FAILED: {why} -- {BOUNDARY}");
        std::process::exit(1);
    }
    if mismatches > 0 {
        std::process::exit(1);
    }
    Ok(())
}
