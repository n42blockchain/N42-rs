// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Builder replay: re-builds a kept leg's blocks with this binary's own
//! leader block builder and prints, per block, the built header hash and a
//! digest of the built block's execution, beside the original's
//! (`/data/n42-build/perf/rs/BUILDER-REPLAY.md`).
//!
//! Usage:
//! `builder_replay --datadir <scratch copy of a kept el dir> --genesis <genesis.json>
//!   --from N --to M [--out <file>]`
//!
//! What it runs. For every block `N` in `from..=to` the production builder,
//! `n42_engine_types::default_n42_payload` (the function a leader's payload
//! job and its build-on-own path both call), is given:
//! - the parent: block `N - 1`'s header as the kept chain sealed it;
//! - the payload attributes block `N`'s header and body name (timestamp,
//!   beneficiary, prev_randao, withdrawals, parent beacon root, slot number,
//!   mobile registry root), the desired gas limit = block `N`'s gas limit;
//! - the transactions: block `N`'s exact list, in block order, as pool
//!   transactions from a listed iterator (a refused sender's later
//!   transactions are dropped, as the pool's iterator does);
//! - the parent's post-state: an in-memory plain state built from the genesis
//!   alloc and advanced by executing every original block `1..N-1` with the
//!   node's own executor (`N42EvmConfig`), checked block by block against
//!   what the chain's headers carry (state root of an in-memory QMDB tree,
//!   gov5 receipts root, logs bloom, gas used, requests hash: any difference
//!   stops the run, exit 1);
//! - the carried fields block `N`'s header must hold under deferred execution
//!   (block `N - D`'s results), filed from the kept chain's headers.
//!
//! The builder runs with whatever `N42_*` knobs are in the environment (the
//! parallel step, its build pool `N42_PARALLEL_BUILD_THREADS`, the batches,
//! the fold at finish, `N42_PARALLEL_CONTRACTS` on a branch that has it). It
//! runs without a QMDB node state and without an early seal: the leader's
//! seal-at-exec / output-shards / QMDB-root-job tail is not exercised; the
//! block is finished by the builder's ordinary finish (with the fold of the
//! parallel step's merge, or the serial rebuild on a refused fold).
//!
//! Per built block, one line on stdout:
//! `block=N txs=.. built_txs=.. built=<header hash> exec=<digest> orig=<hash>
//!  orig_exec=<digest> body_eq= exec_eq= orig_repro= refused= build_ms= step=..`
//! - `exec` is keccak over the built block's sorted QMDB leaf operations
//!   (the exact input of its state root), its gov5 receipts root, logs bloom,
//!   gas used and requests hash; `orig_exec` the same over the original's
//!   serial execution. `exec_eq=1`: the built block's post-state and
//!   receipts equal the chain's.
//! - `orig_repro=1`: the built header, given the original's `extraData`
//!   (the view and seal the validator stamps after the build) and, when the
//!   bodies are equal, the original's transactions root (the frame-tree root,
//!   whose layout comes from the leader's queue and is not stored), hashes to
//!   the original block hash, the withdrawals root also taken as gov5's
//!   rewards commitment of the built withdrawals when the original carries
//!   that. Otherwise `orig_diff=` names the fields.
//! - `step=` the builder's own "parallel step" log fields for the build
//!   (parallel, txs, batches, refused, the contract counters where the binary
//!   logs them, fold refusals and serial rebuilds, process totals).
//!
//! Two runs are compared line by line on `built` and `exec`
//! (`builder-replay.sh`). Exit 0 when every block in the range was built;
//! 1 on a build error, an execution error or a state check mismatch; 2 on
//! bad arguments or a refused environment (`N42_CORE_LAYOUT*` would pin
//! threads to cores, `N42_PROFILE` would fill knobs).

#![allow(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::needless_update, unreachable_pub)]

use std::{
    collections::HashSet,
    io::Write as _,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use alloy_consensus::{transaction::TxHashRef as _, BlockHeader as _, Transaction as _};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_genesis::Genesis;
use alloy_primitives::{
    keccak256,
    map::{AddressMap, B256Map},
    Address, BlockNumber, Bloom, Bytes, Keccak256, StorageKey, StorageValue, B256, U256,
};
use eyre::{ensure, eyre, Result};
use n42_engine_types::{
    built_executions, default_n42_payload, executed_fields, frame_blocks, gov5_receipt_root_bloom, hotstuff_consensus,
    HotStuffConsensus, N42EvmConfig, N42Node, N42PooledTransaction,
};
use n42_twig_core::qmdb_compat::{
    set_apply_fast_on_this_thread, set_ceiling_skip_root_on_this_thread, set_parallel_apply_on_this_thread,
    set_parallel_writes_on_this_thread, set_root_upper_dirty_on_this_thread, set_small_apply_ops, QmdbCompatTree,
};
use reth_basic_payload_builder::{BuildArguments, PayloadConfig};
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_ethereum_payload_builder::EthereumBuilderConfig;
use reth_evm::{database::StateProviderDatabase, execute::Executor as _, ConfigureEvm};
use reth_primitives_traits::{Account, Bytecode, Recovered, SealedBlock, SealedHeader};
use reth_db_api::transaction::DbTx as _;
use reth_provider::{providers::ReadOnlyConfig, BlockReader, DatabaseProviderFactory, ProviderError, ProviderResult};
use reth_storage_api::{
    AccountReader, BlockHashReader, BytecodeReader, HashedPostStateProvider, StateProofProvider, StateProvider,
    StateProviderBox, StateRootProvider, StorageRootProvider,
};
use reth_transaction_pool::{
    error::InvalidPoolTransactionError,
    identifier::{SenderId, TransactionId},
    noop::NoopTransactionPool,
    BestTransactions, TransactionOrigin, ValidPoolTransaction,
};
use reth_trie::{
    bundle_state::{BundleState, OriginalValuesKnown},
    updates::TrieUpdates,
    AccountProof, DecodedMultiProofV2, ExecutionWitnessMode, HashedPostState, HashedStorage, MultiProof,
    MultiProofTargets, MultiProofTargetsV2, StorageMultiProof, StorageProof, TrieInput,
};
use tracing_subscriber::{filter::LevelFilter, layer::SubscriberExt as _, util::SubscriberInitExt as _, Layer as _};

/// Variables the tool refuses to run under, whatever their value.
const REFUSED_PREFIXES: [&str; 2] = ["N42_CORE_LAYOUT", "N42_PROFILE"];

// ---------------------------------------------------------------------------
// The parent's post-state: plain accounts, storage and code in memory.

/// The plain state after the last block applied, as reth's plain tables
/// hold it (an account's storage survives its deletion unless wiped).
#[derive(Debug, Default, Clone)]
struct Plain {
    accounts: AddressMap<Account>,
    storage: AddressMap<B256Map<U256>>,
    codes: B256Map<Bytecode>,
    /// Canonical hashes by number, for `BLOCKHASH`.
    hashes: Vec<B256>,
}

impl Plain {
    fn from_genesis(genesis: &Genesis, genesis_hash: B256) -> Self {
        let mut plain = Self::default();
        for (address, account) in &genesis.alloc {
            let bytecode_hash = account.code.as_ref().filter(|code| !code.is_empty()).map(|code| {
                let hash = keccak256(code);
                plain.codes.insert(hash, Bytecode::new_raw(code.clone()));
                hash
            });
            plain.accounts.insert(
                *address,
                Account {
                    nonce: account.nonce.unwrap_or_default(),
                    balance: account.balance,
                    bytecode_hash,
                    ..Default::default()
                },
            );
            if let Some(storage) = &account.storage {
                let slots = plain.storage.entry(*address).or_default();
                for (key, value) in storage {
                    let value = U256::from_be_bytes(value.0);
                    if !value.is_zero() {
                        slots.insert(*key, value);
                    }
                }
            }
        }
        plain.hashes.push(genesis_hash);
        plain
    }

    /// Applies a block's bundle as reth's plain-state writer does
    /// (`write_state_changes`).
    fn apply(&mut self, bundle: &BundleState) {
        let changes = bundle.to_plain_state(OriginalValuesKnown::Yes);
        for (address, info) in changes.accounts {
            match info {
                Some(info) => {
                    self.accounts.insert(address, Account::from(info));
                }
                None => {
                    self.accounts.remove(&address);
                }
            }
        }
        for change in changes.storage {
            if change.wipe_storage {
                self.storage.remove(&change.address);
            }
            let slots = self.storage.entry(change.address).or_default();
            for (key, value) in change.storage {
                let key = B256::from(key);
                if value.is_zero() {
                    slots.remove(&key);
                } else {
                    slots.insert(key, value);
                }
            }
        }
        for (hash, code) in changes.contracts {
            self.codes.insert(hash, Bytecode(code));
        }
    }
}

/// A read-only view of one [`Plain`], what the builder and the executor read.
#[derive(Debug, Clone)]
struct ReplayState(Arc<Plain>);

fn unsupported<T>() -> ProviderResult<T> {
    Err(ProviderError::UnsupportedProvider)
}

impl BlockHashReader for ReplayState {
    fn block_hash(&self, number: BlockNumber) -> ProviderResult<Option<B256>> {
        Ok(usize::try_from(number).ok().and_then(|n| self.0.hashes.get(n)).copied())
    }

    fn canonical_hashes_range(&self, start: BlockNumber, end: BlockNumber) -> ProviderResult<Vec<B256>> {
        Ok((start..end).filter_map(|n| usize::try_from(n).ok().and_then(|n| self.0.hashes.get(n)).copied()).collect())
    }
}

impl AccountReader for ReplayState {
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        Ok(self.0.accounts.get(address).cloned())
    }
}

impl BytecodeReader for ReplayState {
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        Ok(self.0.codes.get(code_hash).cloned())
    }
}

/// The builder is never given a QMDB state here, so reth's finish asks for a
/// state root: zero, which the deferred header replaces with the carried one.
/// Everything else about roots and proofs is refused loudly.
impl StateRootProvider for ReplayState {
    fn state_root(&self, _hashed_state: HashedPostState) -> ProviderResult<B256> {
        unsupported()
    }

    fn state_root_from_nodes(&self, _input: TrieInput) -> ProviderResult<B256> {
        unsupported()
    }

    fn state_root_with_updates(&self, _hashed_state: HashedPostState) -> ProviderResult<(B256, TrieUpdates)> {
        Ok((B256::ZERO, TrieUpdates::default()))
    }

    fn state_root_from_nodes_with_updates(&self, _input: TrieInput) -> ProviderResult<(B256, TrieUpdates)> {
        unsupported()
    }
}

impl StorageRootProvider for ReplayState {
    fn storage_root(&self, _address: Address, _hashed_storage: HashedStorage) -> ProviderResult<B256> {
        unsupported()
    }

    fn storage_proof(&self, _address: Address, _slot: B256, _hashed_storage: HashedStorage) -> ProviderResult<StorageProof> {
        unsupported()
    }

    fn storage_multiproof(
        &self,
        _address: Address,
        _slots: &[B256],
        _hashed_storage: HashedStorage,
    ) -> ProviderResult<StorageMultiProof> {
        unsupported()
    }
}

impl StateProofProvider for ReplayState {
    fn proof(&self, _input: TrieInput, _address: Address, _slots: &[B256]) -> ProviderResult<AccountProof> {
        unsupported()
    }

    fn multiproof(&self, _input: TrieInput, _targets: MultiProofTargets) -> ProviderResult<MultiProof> {
        unsupported()
    }

    fn multiproof_v2(&self, _targets: MultiProofTargetsV2, _requires_masks: bool) -> ProviderResult<DecodedMultiProofV2> {
        unsupported()
    }

    fn witness(&self, _input: TrieInput, _target: HashedPostState, _mode: ExecutionWitnessMode) -> ProviderResult<Vec<Bytes>> {
        unsupported()
    }
}

/// The hashed post-state is only kept beside the built execution; the
/// QMDB chain does not use it (`N42_HASHED_TABLES=off` on the legs).
impl HashedPostStateProvider for ReplayState {
    fn hashed_post_state(&self, _bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
        Ok(HashedPostState::default())
    }
}

impl StateProvider for ReplayState {
    fn storage(&self, account: Address, storage_key: StorageKey) -> ProviderResult<Option<StorageValue>> {
        Ok(self.0.storage.get(&account).and_then(|slots| slots.get(&storage_key)).copied())
    }
}

// ---------------------------------------------------------------------------
// The block's transactions, as the pool's best-transactions iterator.

type Candidate = Arc<ValidPoolTransaction<N42PooledTransaction>>;

struct Listed {
    txs: std::collections::VecDeque<Candidate>,
    refused: HashSet<Address>,
    refusals: Arc<AtomicU64>,
}

impl Iterator for Listed {
    type Item = Candidate;
    fn next(&mut self) -> Option<Candidate> {
        loop {
            let tx = self.txs.pop_front()?;
            if !self.refused.contains(&tx.sender()) {
                return Some(tx);
            }
        }
    }
}

impl BestTransactions for Listed {
    fn mark_invalid(&mut self, transaction: &Candidate, _kind: InvalidPoolTransactionError) {
        self.refusals.fetch_add(1, Ordering::Relaxed);
        self.refused.insert(transaction.sender());
    }
    fn no_updates(&mut self) {}
    fn skip_blobs(&mut self) {}
    fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
}

// ---------------------------------------------------------------------------
// The builder's "parallel step" line, captured from its own log event.

static STEP: Mutex<Vec<Vec<(String, String)>>> = Mutex::new(Vec::new());

#[derive(Default)]
struct StepFields {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl tracing::field::Visit for StepFields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push((field.name().to_owned(), format!("{value:?}")));
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push((field.name().to_owned(), value.to_owned()));
        }
    }
}

struct StepCapture;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for StepCapture {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "n42::parallel_build" {
            return;
        }
        let mut visitor = StepFields::default();
        event.record(&mut visitor);
        if visitor.message.as_deref() == Some("parallel step") {
            STEP.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(visitor.fields);
        }
    }
}

/// The step fields worth a column, in this order, where the binary logs them.
const STEP_KEYS: [&str; 13] = [
    "parallel",
    "txs",
    "skipped",
    "batches",
    "refused",
    "contract_txs_batched",
    "conflicts",
    "lost_suffix_txs",
    "serial_tail_txs",
    "guard_trips",
    "fold_refused_total",
    "serial_rebuilds_total",
    "sharded_total",
];

fn take_steps() -> String {
    let steps = std::mem::take(&mut *STEP.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    if steps.is_empty() {
        return "none".to_owned();
    }
    steps
        .iter()
        .map(|fields| {
            STEP_KEYS
                .iter()
                .filter_map(|key| fields.iter().find(|(name, _)| name == key).map(|(_, v)| format!("{key}:{}", v.replace(' ', "_"))))
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect::<Vec<_>>()
        .join("|")
}

// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Args {
    datadir: PathBuf,
    genesis: PathBuf,
    from: u64,
    to: u64,
    out: Option<PathBuf>,
    /// `--path leader --qmdb-dir <new dir>`: the leader's finish (QMDB node
    /// state, early seal, output shards, root job) instead of the plain finish.
    leader: bool,
    qmdb_dir: Option<PathBuf>,
}

fn parse_args() -> Result<Args> {
    let mut args =
        Args { datadir: PathBuf::new(), genesis: PathBuf::new(), from: 0, to: 0, out: None, leader: false, qmdb_dir: None };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| eyre!("{flag} needs a value"));
        match flag.as_str() {
            "--datadir" => args.datadir = PathBuf::from(value()?),
            "--genesis" => args.genesis = PathBuf::from(value()?),
            "--from" => args.from = value()?.parse()?,
            "--to" => args.to = value()?.parse()?,
            "--out" => args.out = Some(PathBuf::from(value()?)),
            "--qmdb-dir" => args.qmdb_dir = Some(PathBuf::from(value()?)),
            "--path" => {
                args.leader = match value()?.as_str() {
                    "plain" => false,
                    "leader" => true,
                    other => return Err(eyre!("--path plain|leader, not {other}")),
                }
            }
            other => return Err(eyre!("unknown argument {other}")),
        }
    }
    ensure!(!args.datadir.as_os_str().is_empty(), "--datadir is required");
    ensure!(!args.genesis.as_os_str().is_empty(), "--genesis is required");
    ensure!(args.from >= 1 && args.from <= args.to, "--from N --to M with 1 <= N <= M");
    ensure!(args.leader == args.qmdb_dir.is_some(), "--path leader needs --qmdb-dir <new dir>, and only it");
    Ok(args)
}

/// Forces every parallel or shortcut QMDB apply path off on this thread (the
/// check tree only; the builder's threads are not touched).
fn serial_root_thread() {
    set_parallel_apply_on_this_thread(Some(false));
    set_apply_fast_on_this_thread(Some(false));
    set_parallel_writes_on_this_thread(Some(false));
    set_root_upper_dirty_on_this_thread(Some(false));
    set_ceiling_skip_root_on_this_thread(Some(false));
}

/// keccak over a block's sorted QMDB leaf operations.
fn ops_digest(ops: &n42_twig_core::qmdb_ops::QmdbOps) -> B256 {
    let mut hasher = Keccak256::new();
    hasher.update((ops.len() as u64).to_be_bytes());
    for (key, value) in ops.iter() {
        hasher.update(key);
        match value {
            Some(value) => {
                hasher.update([1u8]);
                hasher.update((value.len() as u64).to_be_bytes());
                hasher.update(value);
            }
            None => hasher.update([0u8]),
        }
    }
    hasher.finalize()
}

/// A block's execution as the chain commits to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Exec {
    /// The sorted leaf operations' digest (plain path), else zero.
    ops: B256,
    /// The QMDB root (leader path: the root job's, and the node state's for
    /// the original), else zero.
    root: B256,
    receipts_root: B256,
    logs_bloom: Bloom,
    gas_used: u64,
    requests_hash: B256,
}

impl Exec {
    fn digest(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(self.ops);
        hasher.update(self.root);
        hasher.update(self.receipts_root);
        hasher.update(self.logs_bloom);
        hasher.update(self.gas_used.to_be_bytes());
        hasher.update(self.requests_hash);
        hasher.finalize()
    }
}

/// The header fields that differ, by name.
fn header_diff(a: &n42_header::N42Header, b: &n42_header::N42Header) -> String {
    let mut out = Vec::new();
    macro_rules! cmp {
        ($($field:ident),*) => {$(
            if a.inner.$field != b.inner.$field {
                out.push(stringify!($field));
            }
        )*};
    }
    cmp!(
        parent_hash, ommers_hash, beneficiary, state_root, transactions_root, receipts_root, logs_bloom, difficulty, number,
        gas_limit, gas_used, timestamp, extra_data, mix_hash, nonce, base_fee_per_gas, withdrawals_root, blob_gas_used,
        excess_blob_gas, parent_beacon_block_root, requests_hash
    );
    if a.mobile_registry_root != b.mobile_registry_root {
        out.push("mobile_registry_root");
    }
    if out.is_empty() {
        "other".to_owned()
    } else {
        out.join(",")
    }
}

/// Unique access to the plain state once the builder's threads let go of it
/// (a copy after 10 s, counted).
fn plain_mut<'a>(state: &'a mut Arc<Plain>, copies: &mut u64) -> &'a mut Plain {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Arc::strong_count(state) > 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if Arc::strong_count(state) > 1 {
        *copies += 1;
        eprintln!("builder-replay: the parent state is still shared after 10 s; copying it");
    }
    Arc::make_mut(state)
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<()> {
    let refused: Vec<String> = std::env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter(|key| REFUSED_PREFIXES.iter().any(|prefix| key.starts_with(prefix)))
        .collect();
    if !refused.is_empty() {
        println!("builder-replay REFUSED: {} set in the environment", refused.join(","));
        std::process::exit(2);
    }
    let args = parse_args()?;

    tracing_subscriber::registry()
        .with(StepCapture.with_filter(tracing_subscriber::filter::Targets::new().with_target("n42::parallel_build", tracing::Level::INFO)))
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr).with_ansi(false).with_filter(LevelFilter::WARN))
        .init();

    let genesis: Genesis = serde_json::from_slice(&std::fs::read(&args.genesis)?)?;
    let chain = Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis.clone())));
    let evm_config = N42EvmConfig::new(chain.clone());
    let profile1 = hotstuff_consensus::requests_hash_deferred(&genesis);
    let frames = frame_blocks::init(reth_chainspec::qmdb::frame_blocks_enabled(&genesis)).map_err(|err| eyre!(err))?;

    // The check tree: every original block's QMDB root, on this thread.
    set_small_apply_ops(Some(usize::MAX - 1));
    serial_root_thread();
    let mut tree = QmdbCompatTree::new();
    let genesis_root = B256::from(
        tree.apply_sorted_ops(n42_qmdb_reth::changes_from_alloc(&genesis.alloc).operations())
            .map_err(|err| eyre!("genesis apply: {err}"))?,
    );
    ensure!(
        genesis_root == n42_qmdb_reth::qmdb_genesis_root(&genesis).map_err(|err| eyre!("genesis root: {err}"))?,
        "the check tree's genesis root disagrees with qmdb_genesis_root"
    );

    // The blocks: read-only, from the (scratch copy of the) kept datadir.
    let kept = N42Node::provider_factory_builder().open_read_only(
        chain.clone(),
        ReadOnlyConfig::from_datadir(&args.datadir).disable_long_read_transaction_safety(),
        reth_tasks::Runtime::test(),
    )?;
    let durable = kept
        .database_provider_ro()?
        .tx_ref()
        .get::<reth_db_api::tables::StageCheckpoints>("Finish".to_owned())?
        .ok_or_else(|| eyre!("kept datadir has no Finish checkpoint"))?
        .block_number;
    ensure!(args.to <= durable, "--to {} is past the kept chain's durable head {durable}", args.to);
    let read_block = |number: u64| -> Result<SealedBlock<n42_tx_types::Block>> {
        let provider = kept.database_provider_ro()?;
        let block = provider.block_by_number(number)?.ok_or_else(|| eyre!("kept datadir lacks block {number}"))?;
        let canonical = BlockHashReader::block_hash(&provider, number)?
            .ok_or_else(|| eyre!("no canonical hash at {number}"))?;
        let sealed = SealedBlock::seal_slow(block);
        ensure!(sealed.hash() == canonical, "block {number}: sealed hash {} is not the canonical {canonical}", sealed.hash());
        Ok(sealed)
    };
    let block0 = read_block(0)?;
    ensure!(block0.header().state_root() == genesis_root, "kept genesis header root is not the genesis alloc's QMDB root");

    let mut plain = Arc::new(Plain::from_genesis(&genesis, block0.hash()));
    let client = reth_provider::test_utils::MockEthProvider::default().with_chain_spec((*chain).clone());
    let cons = Arc::new(HotStuffConsensus::new(chain.clone()));
    // The leader path: a QMDB node state of its own, seeded at genesis and
    // advanced by the original blocks through the node's own insert and
    // canonical calls (the kept datadir's forest stands at its durable head
    // and keeps only its last blocks, so it cannot serve an old parent).
    let qmdb = match &args.qmdb_dir {
        Some(dir) => {
            ensure!(!dir.exists(), "--qmdb-dir {} exists; give a new directory", dir.display());
            let spec = n42_qmdb_reth::with_declared_state_scheme(reth_chainspec::ChainSpec::from(genesis.clone()))
                .map_err(|err| eyre!("state scheme: {err}"))?;
            let state = n42_qmdb_reth::QmdbNodeState::new(Arc::new(spec), dir.clone());
            state.initialize((0, block0.hash())).map_err(|err| eyre!("QMDB initialise: {err}"))?;
            ensure!(state.root_of(&block0.hash()) == Some(genesis_root), "the node state's genesis root is not the alloc's");
            Some(state)
        }
        None => None,
    };
    // The root job's results of the built blocks: what the next headers carry.
    let mut built_fields: std::collections::BTreeMap<u64, executed_fields::ExecutedFields> = Default::default();
    let (mut sealed_early_n, mut built_root_eq_n) = (0u64, 0u64);
    let mut sender_ids: AddressMap<u64> = AddressMap::default();
    let mut out: Box<dyn std::io::Write> = match &args.out {
        Some(path) => Box::new(std::io::BufWriter::new(std::fs::File::create(path)?)),
        None => Box::new(std::io::stdout()),
    };
    eprintln!(
        "builder-replay: datadir {} durable {durable}, build {}..={}; genesis root {genesis_root}; profile1 {profile1}; frameBlocks {frames}; build threads {}; parallel contracts {}",
        args.datadir.display(),
        args.from,
        args.to,
        std::env::var("N42_PARALLEL_BUILD_THREADS").unwrap_or_else(|_| "default".into()),
        std::env::var("N42_PARALLEL_CONTRACTS").unwrap_or_else(|_| "unset".into()),
    );

    // Executed results waiting for the header that carries them.
    let mut pending: std::collections::BTreeMap<u64, Exec> = Default::default();
    let mut roots: std::collections::BTreeMap<u64, B256> = Default::default();
    let mut parent = block0;
    let started = Instant::now();
    let (mut built_blocks, mut copies, mut checked) = (0u64, 0u64, 0u64);
    let (mut body_eq_n, mut exec_eq_n, mut repro_n) = (0u64, 0u64, 0u64);
    let mut failure: Option<String> = None;

    let last = (args.to + 2).min(durable);
    'blocks: for number in 1..=last {
        let sealed = read_block(number)?;
        ensure!(sealed.header().parent_hash() == parent.hash(), "block {number}: parent link broken");
        let timestamp = sealed.header().timestamp();
        let depth = n42_qmdb_reth::deferred_execution_depth_at(&genesis, timestamp);
        ensure!(
            n42_qmdb_reth::deferred_execution_active_at(&genesis, timestamp),
            "block {number}: this tool replays deferred-execution chains only"
        );

        // 1. What this header carries: file it for the builder, and check
        //    this tool's own execution of that block against it.
        let carried = executed_fields::fields_from_child_header_deferring_requests(&sealed.header().inner, profile1);
        if number > depth {
            let of = number - depth;
            // On the leader path a built block's own results (the root job's
            // root, its receipts) are what its descendants' headers carry:
            // nothing of the original's header is substituted for them.
            let filed = built_fields.remove(&of).unwrap_or(carried);
            executed_fields::remember(Plain::hash_at(&plain, of)?, filed);
            if let Some(ours) = pending.remove(&of) {
                let root = roots.remove(&of).unwrap_or_default();
                checked += 1;
                if root != carried.state_root
                    || ours.receipts_root != carried.receipts_root
                    || ours.logs_bloom != carried.logs_bloom
                    || ours.gas_used != carried.gas_used
                    || ours.requests_hash != carried.requests_hash
                {
                    failure = Some(format!(
                        "state check: block {of} (carried by header {number}): root {root} vs {}, receipts {} vs {}, gas {} vs {}, bloom equal {}, requests {} vs {}",
                        carried.state_root,
                        ours.receipts_root,
                        carried.receipts_root,
                        ours.gas_used,
                        carried.gas_used,
                        ours.logs_bloom == carried.logs_bloom,
                        ours.requests_hash,
                        carried.requests_hash
                    ));
                    break 'blocks;
                }
            }
        }
        if number > args.to {
            parent = sealed;
            continue;
        }

        let recovered = sealed.clone().try_recover().map_err(|err| eyre!("block {number}: senders: {err}"))?;
        let prague = n42_qmdb_reth::system_caller_leaf_at(&*chain, timestamp);

        // 2. The build, on the parent's post-state.
        let mut line = None;
        if number >= args.from {
            let txs: std::collections::VecDeque<Candidate> = recovered
                .transactions_with_sender()
                .map(|(sender, tx)| {
                    let next = sender_ids.len() as u64;
                    let id = *sender_ids.entry(*sender).or_insert(next);
                    let encoded = tx.encode_2718_len();
                    Arc::new(ValidPoolTransaction {
                        transaction: N42PooledTransaction::new(Recovered::new_unchecked(tx.clone(), *sender), encoded),
                        transaction_id: TransactionId::new(SenderId::from(id), tx.nonce()),
                        propagate: false,
                        timestamp: Instant::now(),
                        origin: TransactionOrigin::External,
                        authority_ids: None,
                    })
                })
                .collect();
            let refusals = Arc::new(AtomicU64::new(0));
            let listed = Listed { txs, refused: HashSet::new(), refusals: refusals.clone() };
            let header = &sealed.header().inner;
            let attributes = EthPayloadAttributes {
                timestamp: header.timestamp,
                prev_randao: header.mix_hash,
                suggested_fee_recipient: header.beneficiary,
                withdrawals: sealed.body().withdrawals.as_ref().map(|w| w.to_vec()),
                parent_beacon_block_root: header.parent_beacon_block_root,
                slot_number: header.slot_number,
                target_gas_limit: None,
                mobile_registry_root: sealed.header().mobile_registry_root,
            };
            let config = PayloadConfig {
                parent_header: Arc::new(SealedHeader::new(parent.header().clone(), parent.hash())),
                parent_block_info: None,
                attributes,
                payload_id: Default::default(),
            };
            let build_args = BuildArguments::new(Default::default(), None, None, config, Default::default(), None);
            let view = ReplayState(plain.clone());
            let opener: n42_engine_types::direct_build::ParentStateOpener =
                Arc::new(move || Ok(Box::new(view.clone()) as StateProviderBox));
            let _ = take_steps();
            let at = Instant::now();
            let gas_limit = header.gas_limit;
            let select = move |_| Box::new(listed) as Box<dyn BestTransactions<Item = Candidate>>;
            // The leader path runs as `build_on_own` does: the build on a
            // thread of its own with an early seal whose hook takes the sealed
            // payload; the thread finishes the block behind the seal (merge,
            // root job, filing) and is joined before anything is read.
            let (hooked, outcome) = if let Some(state) = &qmdb {
                let (sealed_tx, sealed_rx) = std::sync::mpsc::sync_channel::<n42_engine_types::N42BuiltPayload>(1);
                let early = n42_engine_types::EarlySeal {
                    hook: Box::new(move |payload| {
                        let _ = sealed_tx.send(payload);
                    }),
                    parent_built: None,
                };
                let (evm_config, client, cons, state) = (evm_config.clone(), client.clone(), cons.clone(), state.clone());
                let worker = std::thread::Builder::new().name("build-on-own".into()).spawn(move || {
                    default_n42_payload(
                        evm_config,
                        client,
                        NoopTransactionPool::<N42PooledTransaction>::new(),
                        EthereumBuilderConfig::new().with_gas_limit(gas_limit),
                        build_args,
                        select,
                        cons,
                        Some(state),
                        Some(opener),
                        Some(early),
                    )
                })?;
                let outcome = worker.join().map_err(|_| eyre!("block {number}: the build thread panicked"))?;
                (sealed_rx.try_recv().ok(), outcome)
            } else {
                let outcome = default_n42_payload(
                    evm_config.clone(),
                    client.clone(),
                    NoopTransactionPool::<N42PooledTransaction>::new(),
                    EthereumBuilderConfig::new().with_gas_limit(gas_limit),
                    build_args,
                    select,
                    cons.clone(),
                    None,
                    Some(opener),
                    None,
                );
                (None, outcome)
            };
            let build_ms = at.elapsed().as_millis();
            let steps = take_steps();
            let sealed_early = hooked.is_some();
            sealed_early_n += u64::from(sealed_early);
            let payload = match (hooked, outcome) {
                (_, Err(err)) => {
                    failure = Some(format!("block {number}: build: {err}"));
                    break 'blocks;
                }
                (Some(payload), Ok(_)) => payload,
                (None, Ok(outcome)) => match outcome.into_payload() {
                    Some(payload) => payload,
                    None => {
                        failure = Some(format!("block {number}: the build produced no payload"));
                        break 'blocks;
                    }
                },
            };
            let built = payload.recovered_block();
            let built_hash = built.hash();
            let built_header = built.header().clone();
            let built_hashes: Vec<B256> = built.body().transactions.iter().map(|tx| *tx.tx_hash()).collect();
            // gov5's rewards commitment of the built withdrawals: what the chain's
            // header carries in place of the withdrawals trie root the builder assembled.
            let built_rewards_root = built.body().withdrawals.as_ref().map(|withdrawals| {
                n42_h2_consensus::gov5_rewards_root(n42_h2_consensus::withdrawals_to_rewards(withdrawals.as_slice()))
            });
            drop(payload);
            let Some((_, execution)) = built_executions::take_by_hash(built_hash) else {
                failure = Some(format!("block {number}: the built execution {built_hash} was not filed"));
                break 'blocks;
            };
            let built_exec = if qmdb.is_some() {
                // What the leader's finish filed: the root job's root and the
                // receipts' fields, under the built hash. The output itself may
                // be the shards' (a merge elided), so it is not re-read here.
                let Some(fields) = executed_fields::wait_for(&built_hash, Duration::from_secs(60)) else {
                    failure = Some(format!("block {number}: no executed fields filed for the built block {built_hash}"));
                    break 'blocks;
                };
                built_fields.insert(number, fields);
                Exec {
                    ops: B256::ZERO,
                    root: fields.state_root,
                    receipts_root: fields.receipts_root,
                    logs_bloom: fields.logs_bloom,
                    gas_used: fields.gas_used,
                    requests_hash: fields.requests_hash,
                }
            } else {
                let mut ops = n42_qmdb_reth::changes_from_execution(&execution.execution_output.state, prague).ops();
                ops.sort();
                let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&execution.execution_output.result.receipts);
                Exec {
                    ops: ops_digest(&ops),
                    root: B256::ZERO,
                    receipts_root,
                    logs_bloom,
                    gas_used: execution.execution_output.result.gas_used,
                    requests_hash: hotstuff_consensus::executed_requests_hash(&genesis, &execution.execution_output.result.requests),
                }
            };
            drop(execution);
            line = Some((built_hash, built_header, built_hashes, built_rewards_root, built_exec, refusals.load(Ordering::Relaxed), build_ms, steps, sealed_early));
            built_blocks += 1;
        }

        // 3. The original, executed by the node's executor on the same
        //    post-state; its results advance the state and the check tree.
        let output = {
            let mut db = evm2::evm::CacheDB::new(evm2::evm::Db::new(StateProviderDatabase::new(
                StateProvider::into_evm_state_provider(ReplayState(plain.clone())),
            )));
            match evm_config.executor(&mut db).execute(&recovered) {
                Ok(output) => output,
                Err(err) => {
                    failure = Some(format!("block {number}: execution of the original: {err}"));
                    break 'blocks;
                }
            }
        };
        let mut ops = n42_qmdb_reth::changes_from_execution(&output.state, prague).ops();
        ops.sort();
        let leader = qmdb.is_some();
        let root = match &qmdb {
            // The node's own path for a block it imports: root, file, canonical.
            Some(state) => {
                let root = state
                    .insert_block_operations(parent.hash(), sealed.hash(), number, ops.clone())
                    .map_err(|err| eyre!("block {number}: QMDB insert: {err}"))?;
                state.on_canonical(sealed.hash()).map_err(|err| eyre!("block {number}: QMDB canonical: {err}"))?;
                root
            }
            None => B256::from(tree.apply_ops_phased(&ops).map_err(|err| eyre!("block {number}: QMDB apply: {err}"))?.0),
        };
        let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&output.result.receipts);
        let orig_exec = Exec {
            ops: if leader { B256::ZERO } else { ops_digest(&ops) },
            root: if leader { root } else { B256::ZERO },
            receipts_root,
            logs_bloom,
            gas_used: output.result.gas_used,
            requests_hash: hotstuff_consensus::executed_requests_hash(&genesis, &output.result.requests),
        };
        drop(ops);
        pending.insert(number, orig_exec);
        roots.insert(number, root);
        {
            let state = plain_mut(&mut plain, &mut copies);
            state.apply(&output.state);
            state.hashes.push(sealed.hash());
        }
        drop(output);

        if let Some((built_hash, mut built_header, built_hashes, built_rewards_root, built_exec, refusals, build_ms, steps, sealed_early)) =
            line
        {
            built_root_eq_n += u64::from(leader && built_exec.root == root);
            let orig_hashes: Vec<B256> = sealed.body().transactions.iter().map(|tx| *tx.tx_hash()).collect();
            let body_eq = built_hashes == orig_hashes;
            let exec_eq = built_exec == orig_exec;
            built_header.inner.extra_data = sealed.header().inner.extra_data.clone();
            if body_eq {
                built_header.inner.transactions_root = sealed.header().inner.transactions_root;
            }
            if built_rewards_root.is_some() && sealed.header().inner.withdrawals_root == built_rewards_root {
                built_header.inner.withdrawals_root = built_rewards_root;
            }
            let repro = SealedHeader::seal_slow(built_header.clone()).hash() == sealed.hash();
            body_eq_n += u64::from(body_eq);
            exec_eq_n += u64::from(exec_eq);
            repro_n += u64::from(repro);
            writeln!(
                out,
                "block={number} txs={} built_txs={} built={built_hash} exec={} root={} orig={} orig_exec={} body_eq={} exec_eq={} orig_repro={}{} sealed_early={} refused={refusals} build_ms={build_ms} step={steps}",
                orig_hashes.len(),
                built_hashes.len(),
                built_exec.digest(),
                built_exec.root,
                sealed.hash(),
                orig_exec.digest(),
                u8::from(body_eq),
                u8::from(exec_eq),
                u8::from(repro),
                if repro { String::new() } else { format!(" orig_diff={}", header_diff(&built_header, sealed.header())) },
                u8::from(sealed_early),
            )?;
            out.flush()?;
        }
        parent = sealed;
    }
    out.flush()?;
    let summary = format!(
        "builder-replay path={} built={built_blocks} of {} body_eq={body_eq_n} exec_eq={exec_eq_n} orig_repro={repro_n} sealed_early={sealed_early_n} root_job_eq={built_root_eq_n} state_checked={checked} state_copies={copies} secs={:.0}",
        if qmdb.is_some() { "leader" } else { "plain" },
        args.to - args.from + 1,
        started.elapsed().as_secs_f64()
    );
    match failure {
        Some(why) => {
            println!("{summary} FAILED: {why}");
            std::process::exit(1);
        }
        None if built_blocks != args.to - args.from + 1 => {
            println!("{summary} FAILED: not every block in the range was built");
            std::process::exit(1);
        }
        None => println!("{summary} OK"),
    }
    Ok(())
}

impl Plain {
    /// The canonical hash at `number`, which the state has passed.
    fn hash_at(plain: &Arc<Plain>, number: u64) -> Result<B256> {
        usize::try_from(number)
            .ok()
            .and_then(|n| plain.hashes.get(n))
            .copied()
            .ok_or_else(|| eyre!("no hash recorded at {number}"))
    }
}
