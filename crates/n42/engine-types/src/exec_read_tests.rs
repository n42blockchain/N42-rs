// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The leader's execution reads (`N42_EXEC_READ_BATCH`, perf/exec-read-prefetch):
//! the fleet7 X22 read stack without the fleet -- a QMDB read view seeded with
//! the flood's recipients and aged by root jobs, an engine overlay of
//! in-memory blocks with their address filters, and the leader's kept layers
//! (index-mode output shards with their residuals) -- built by executing
//! 200,000-transfer blocks on it. [`exec_read_profile`] splits a read into its
//! steps and times the batches with and without the bulk read;
//! the other tests check that the bulk read changes no answer and no block.

use crate::{
    direct_build::{executed_from_output, leader_layers, ExecutedParent},
    direct_transfer::DirectTransfers,
    n42_evm::N42EvmConfig,
    output_shards::{FrozenShards, OutputShards},
    parallel_build::{execute_batches_resolved, ParallelRun, ResolveAccounts},
    parallel_common::{build_pool, Dispatch},
};
use alloy_consensus::{BlockHeader as _, Signed, TxEip1559};
use alloy_primitives::{Address, Bytes, Signature, TxKind, B256, U256};
use n42_qmdb_reth::read_view::QmdbReadView;
use n42_qmdb_state::QmdbForest;
use n42_twig_core::qmdb_compat::{encode_gov5_account_value, gov5_account_key, QmdbCompatTree, QmdbOps};
use n42_tx_types::N42TxEnvelope;
use reth_evm::{database::StateProviderDatabase, ConfigureEvm as _};
use reth_primitives_traits::{Account, Bytecode, Recovered, SealedHeader};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_storage_api::{
    errors::ProviderResult, AccountReader, BlockHashReader, BytecodeReader, EvmStateProviderAdapter,
    HashedPostStateProvider, StateProofProvider, StateProvider, StateProviderBox, StateProviderFactory,
    StateRootProvider, StorageRootProvider,
};
use reth_trie::{
    bundle_state::{AccountStatus, BundleAccount, BundleState},
    updates::TrieUpdates,
    AccountProof, ExecutionWitnessMode, HashedPostState, HashedStorage, MultiProof, MultiProofTargets,
    StorageMultiProof, StorageProof, TrieInput,
};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};

type Config = N42EvmConfig<n42_header::N42ChainSpec>;
type Db = StateProviderDatabase<EvmStateProviderAdapter<StateProviderBox>>;

/// Prague, as the fleet's Osaka chain for a plain transfer.
fn config() -> Config {
    let spec = reth_chainspec::ChainSpecBuilder::mainnet().prague_activated().build();
    N42EvmConfig::new(Arc::new(n42_header::N42ChainSpec::from(spec)))
}

/// An address spread over the whole key space (`par_exec_profile`'s).
fn spread(i: u64) -> Address {
    let mut a = [0u8; 20];
    a[..8].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
    a[12..].copy_from_slice(&i.to_be_bytes());
    Address::from(a)
}

/// A deterministic xorshift.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// The QMDB view as the bottom of the stack: what the latest provider asks
/// the registered reader at the database's version (a declined read is an
/// error here: the stack has no database under it). Everything but accounts
/// goes to `rest`.
struct ViewBottom {
    view: Arc<QmdbReadView>,
    at: u64,
    rest: StateProviderBox,
}

impl ViewBottom {
    fn as_ref(&self) -> &(dyn StateProvider + Send + 'static) {
        &*self.rest
    }
}

impl AccountReader for ViewBottom {
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        self.view
            .account(address, self.at)
            .ok_or_else(|| reth_storage_api::errors::provider::ProviderError::other(std::io::Error::other("declined")))
    }

    fn n42_basic_accounts(&self, addresses: &[Address], out: &mut [Option<Option<Account>>]) {
        self.view.accounts(addresses, self.at, out);
        for (address, slot) in addresses.iter().zip(out.iter_mut()) {
            if slot.is_none()
                && let Ok(answer) = self.basic_account(address)
            {
                *slot = Some(answer);
            }
        }
    }
}

impl StateProvider for ViewBottom {
    fn storage(&self, account: Address, storage_key: alloy_primitives::StorageKey) -> ProviderResult<Option<alloy_primitives::StorageValue>> {
        self.rest.storage(account, storage_key)
    }
}

impl BytecodeReader for ViewBottom {
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        self.rest.bytecode_by_hash(code_hash)
    }
}

reth_storage_api::macros::delegate_impls_to_as_ref!(
    for ViewBottom =>
    BlockHashReader {
        fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>>;
        fn canonical_hashes_range(&self, start: alloy_primitives::BlockNumber, end: alloy_primitives::BlockNumber) -> ProviderResult<Vec<B256>>;
    }
    StateRootProvider {
        fn state_root(&self, state: HashedPostState) -> ProviderResult<B256>;
        fn state_root_from_nodes(&self, input: TrieInput) -> ProviderResult<B256>;
        fn state_root_with_updates(&self, state: HashedPostState) -> ProviderResult<(B256, TrieUpdates)>;
        fn state_root_from_nodes_with_updates(&self, input: TrieInput) -> ProviderResult<(B256, TrieUpdates)>;
    }
    StorageRootProvider {
        fn storage_root(&self, address: Address, storage: HashedStorage) -> ProviderResult<B256>;
        fn storage_proof(&self, address: Address, slot: B256, storage: HashedStorage) -> ProviderResult<StorageProof>;
        fn storage_multiproof(&self, address: Address, slots: &[B256], storage: HashedStorage) -> ProviderResult<StorageMultiProof>;
    }
    StateProofProvider {
        fn proof(&self, input: TrieInput, address: Address, slots: &[B256]) -> ProviderResult<AccountProof>;
        fn multiproof(&self, input: TrieInput, targets: MultiProofTargets) -> ProviderResult<MultiProof>;
        fn multiproof_v2(&self, targets: reth_trie::MultiProofTargetsV2, requires_masks: bool) -> ProviderResult<reth_trie::DecodedMultiProofV2>;
        fn witness(&self, input: TrieInput, target: HashedPostState, mode: ExecutionWitnessMode) -> ProviderResult<Vec<Bytes>>;
    }
    HashedPostStateProvider {
        fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState>;
    }
);

/// What the stack is made of: the view, the engine's in-memory blocks (newest
/// first) and the leader's kept layers (newest first).
struct Stack {
    view: Arc<QmdbReadView>,
    at: u64,
    client: MockEthProvider,
    engine: Vec<ExecutedParent>,
    layers: Vec<leader_layers::Layer>,
}

impl Stack {
    fn bottom(&self) -> StateProviderBox {
        let rest = self.client.state_by_block_hash(B256::ZERO).expect("the mock's state");
        Box::new(ViewBottom { view: Arc::clone(&self.view), at: self.at, rest })
    }

    /// The engine's overlay over the view.
    fn engine(&self) -> StateProviderBox {
        Box::new(reth_provider::MemoryOverlayStateProvider::<n42_tx_types::N42Primitives>::new(self.bottom(), self.engine.clone()))
    }

    /// The whole stack: the kept layers over the engine's overlay.
    fn open(&self) -> StateProviderBox {
        leader_layers::open_on(self.engine(), &self.layers)
    }

    fn db(&self) -> Db {
        StateProviderDatabase::new(StateProvider::into_evm_state_provider(self.open()))
    }
}

/// The leader's resolver (`payload.rs`).
fn resolver() -> impl Fn(&Db, &[Address], &mut [Option<Option<evm2::evm::AccountInfo>>]) + Sync {
    |db: &Db, addresses: &[Address], out: &mut [Option<Option<evm2::evm::AccountInfo>>]| {
        let mut read: Vec<Option<Option<Account>>> = vec![None; addresses.len()];
        AccountReader::n42_basic_accounts(&*db.0 .0, addresses, &mut read);
        for (slot, answer) in out.iter_mut().zip(read) {
            if let Some(answer) = answer {
                *slot = Some(answer.map(Into::into));
            }
        }
    }
}

fn gov5_value(nonce: u64, balance: U256) -> Vec<u8> {
    encode_gov5_account_value(nonce, &balance.to_be_bytes::<32>(), &alloy_primitives::KECCAK256_EMPTY.0)
}

/// A forest holding `accounts` in an entry file under `dir`, aged by `age`
/// blocks of `touched` changed accounts each drawn from `pool`, and the view
/// at its head.
fn seeded_view(
    accounts: &[(Address, u64, U256)],
    pool: &[Address],
    age: u64,
    touched: usize,
    dir: &std::path::Path,
) -> (Arc<QmdbReadView>, u64, std::path::PathBuf) {
    let mut tree = QmdbCompatTree::new();
    for chunk in accounts.chunks(250_000) {
        let mut ops = QmdbOps::new();
        for (address, nonce, balance) in chunk {
            ops.push(gov5_account_key(&address.0 .0), Some(&gov5_value(*nonce, *balance)));
        }
        ops.sort();
        tree.apply_ops_phased(&ops).expect("seed");
    }
    std::fs::create_dir_all(dir).expect("entry dir");
    let path = dir.join(format!("exec-read-{}-{}.entries", std::process::id(), accounts.len()));
    let mut forest = QmdbForest::from_tree(0, B256::with_last_byte(1), tree).with_entry_file(&path).expect("entry file");
    let mut parent = B256::with_last_byte(1);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for block in 1..=age {
        let changed: Vec<(Address, BundleAccount)> = (0..touched.min(pool.len()))
            .map(|_| pool[(rng.next() % pool.len() as u64) as usize])
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|address| {
                let info = |balance: u64| evm2::evm::AccountInfo { balance: U256::from(balance), ..Default::default() };
                (address, BundleAccount::new(Some(info(1)), Some(info(1 + block)), Default::default(), AccountStatus::Changed))
            })
            .collect();
        let refs: Vec<(&Address, &BundleAccount)> = changed.iter().map(|(a, b)| (a, b)).collect();
        let ahead = n42_qmdb_reth::operations_ahead(&refs, true);
        let none: &[(&Address, &BundleAccount)] = &[];
        let mut ops = ahead.finish(none, none, true);
        let leaves = n42_qmdb_reth::sort_and_hash_leaves(&mut ops);
        let mut lease = forest.lease_tree(parent).expect("lease");
        let computed = lease.compute_with_leaves(ops, leaves.as_ref());
        let (prepared, _) = forest.return_tree(lease, computed).expect("return");
        let hash = B256::from(U256::from(block + 1));
        forest.insert(hash, block, prepared).expect("insert");
        forest.set_canonical(hash).expect("canonical");
        parent = hash;
    }
    forest.flush_entries_for_sync().expect("flush");
    let live = forest.live_entry_offsets().expect("entry file");
    let view = QmdbReadView::build(&path, (age, parent), live).expect("view");
    drop(forest);
    (view, age, path)
}

/// A block of `senders x per` transfers from `sender(s)` (nonces from 0) to
/// recipients drawn by `recipient`.
fn transfers(
    senders: &[Address],
    start: u64,
    per: u64,
    mut recipient: impl FnMut(Address, u64) -> Address,
    value: impl Fn(Address, u64) -> u64,
) -> Vec<Recovered<N42TxEnvelope>> {
    let mut txs = Vec::with_capacity(senders.len() * per as usize);
    for &sender in senders {
        for k in start..start + per {
            let inner = TxEip1559 {
                chain_id: 1,
                nonce: k,
                gas_limit: 21_000,
                max_fee_per_gas: 10_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                to: TxKind::Call(recipient(sender, k)),
                value: U256::from(value(sender, k)),
                input: Bytes::new(),
                ..Default::default()
            };
            let signed = Signed::new_unchecked(inner, Signature::test_signature(), B256::random());
            txs.push(Recovered::new_unchecked(N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::from(signed)), sender));
        }
    }
    txs
}

fn header(number: u64, beneficiary: Address, txs: usize) -> SealedHeader<n42_header::N42Header> {
    let header = alloy_consensus::Header {
        number,
        beneficiary,
        gas_limit: 21_000 * (txs as u64 + 1),
        base_fee_per_gas: Some(1_000_000_000),
        timestamp: 1_800_000_000 + number,
        parent_beacon_block_root: Some(B256::ZERO),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    };
    SealedHeader::seal_slow(n42_header::N42Header::from(header))
}

/// One block's batches over `stack`, its output into index-mode shards, with
/// the bulk read or without.
fn run_block(
    c: &Config,
    stack: &Stack,
    txs: &[Recovered<N42TxEnvelope>],
    head: &SealedHeader<n42_header::N42Header>,
    bulk: bool,
) -> (ParallelRun<Config>, FrozenShards, u64) {
    let env = c.evm_env(head.header()).expect("env");
    let direct = DirectTransfers::of_env(&env, crate::direct_transfer::shape_of).expect("a direct path");
    let keys: Vec<(Address, Address)> = txs
        .iter()
        .map(|t| (t.signer(), alloy_consensus::Transaction::to(t.inner()).unwrap_or_default()))
        .collect();
    let convert = |i: usize| Recovered::new_unchecked(n42_tx_types::evm::evm_tx_of(txs[i].inner()), txs[i].signer());
    let open = || Some(stack.db());
    let tip_of = |i: usize| alloy_consensus::Transaction::effective_tip_per_gas(txs[i].inner(), 1_000_000_000).unwrap_or_default();
    let beneficiary = head.header().beneficiary();
    let shards = OutputShards::with_index(beneficiary, keys.len(), 16, true);
    let sink = |bundle: BundleState| shards.add(bundle);
    let resolve = resolver();
    let resolve = bulk.then_some(&resolve as &ResolveAccounts<Db>);
    let at = Instant::now();
    let run = execute_batches_resolved(
        c, &env, &keys, None, &convert, &open, None, beneficiary, Dispatch::from_env(), Some(&sink), &[], Some(&direct), Some(&tip_of), resolve,
    )
    .expect("the batches run");
    let us = at.elapsed().as_micros() as u64;
    (run, shards.freeze(), us)
}

/// What one block's parts the batches made look like, comparably: per
/// candidate result, skipped, gas, fees, and the block's output (shards with
/// an empty residual) as a bundle and as its QMDB operations.
type BlockParts = (Vec<String>, Vec<usize>, u64, Option<U256>, BundleState, Vec<n42_twig_core::qmdb_compat::QmdbOperation>);

fn block_of(run: &ParallelRun<Config>, frozen: &FrozenShards) -> BlockParts {
    let results = run.executed.iter().map(|e| format!("{} {:?}", e.index, e.result)).collect();
    let bundle = frozen.merged(&BundleState::default());
    let accounts: Vec<(&Address, &BundleAccount)> = bundle.state.iter().collect();
    let none: &[(&Address, &BundleAccount)] = &[];
    let mut ops = n42_qmdb_reth::operations_ahead(&accounts, true).finish(none, none, true);
    let _ = n42_qmdb_reth::sort_and_hash_leaves(&mut ops);
    let mut skipped = run.skipped.clone();
    skipped.sort_unstable();
    (results, skipped, run.gas, run.fees, bundle, ops.to_operations())
}

/// The block's post-state as the next block's layer: an empty residual over
/// its shards (the beneficiary's credit is left out: nothing here reads it
/// for more than its existence).
fn layer_of(head: &SealedHeader<n42_header::N42Header>, frozen: FrozenShards) -> leader_layers::Layer {
    let executed = executed_from_output(head, Arc::new(reth_execution_types::BlockExecutionOutput { result: Default::default(), state: BundleState::default() }));
    (executed, Some(Arc::new(frozen)))
}

/// A kept layer pushed out of the leader's stack as the engine holds it: one
/// block with the full bundle, its filter built.
fn engine_block_of(layer: &leader_layers::Layer) -> ExecutedParent {
    let (executed, shards) = layer;
    let state = match shards {
        Some(shards) => shards.merged(&executed.execution_output.state),
        None => executed.execution_output.state.clone(),
    };
    let block = executed_from_output(
        &SealedHeader::new(executed.recovered_block.header().clone(), executed.recovered_block.hash()),
        Arc::new(reth_execution_types::BlockExecutionOutput { result: Default::default(), state }),
    );
    let _ = reth_provider::providers::overlay_filter::filter_now(&block.execution_output);
    block
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// `perf stat --control fifo:<XR_PERF_CTL>`: enables or disables the
/// counters around the phase `XR_PERF_PHASE` names.
fn perf_ctl(phase: &str, command: &str) {
    if std::env::var("XR_PERF_PHASE").as_deref() != Ok(phase) {
        return;
    }
    if let Ok(path) = std::env::var("XR_PERF_CTL") {
        use std::io::Write as _;
        if let Ok(mut fifo) = std::fs::OpenOptions::new().write(true).open(path) {
            let _ = writeln!(fifo, "{command}");
        }
    }
}

/// Profile bench: the read stack at the X22 shape (`XR_RECIPIENTS` seeded
/// recipients, default 2,000,000; `XR_LAYERS` kept layers, default 6;
/// `XR_ENGINE` engine blocks, default 8; `XR_AGE` root jobs of aging,
/// default 16; `XR_SENDERS` x `XR_PER` transfers a block, default 400 x 500;
/// `XR_ROUNDS` timed blocks, default 8; entry file under `XR_DIR`). Per
/// timed block: a read of each recipient on the build pool split into its
/// steps (key derivation, index probe, view read, engine overlay, the whole
/// stack, the whole stack in bulk), then the block's batches without and with
/// the bulk read, alternating which runs first, checked equal.
///
/// ```text
/// N42_PARALLEL_BUILD_THREADS=32 cargo test --profile profiling -p n42-engine-types --lib \
///   exec_read_profile -- --ignored --nocapture
/// ```
#[test]
#[ignore = "timing"]
fn exec_read_profile() {
    let recipients: u64 = env_or("XR_RECIPIENTS", 2_000_000);
    let layers: usize = env_or("XR_LAYERS", 6);
    let engine: usize = env_or("XR_ENGINE", 8);
    let age: u64 = env_or("XR_AGE", 16);
    let rounds: usize = env_or("XR_ROUNDS", 8);
    let senders: u64 = env_or("XR_SENDERS", 400);
    let per: u64 = env_or("XR_PER", 500);
    let sweep_mb: usize = env_or("XR_SWEEP_MB", 0);
    let dir = std::path::PathBuf::from(std::env::var("XR_DIR").unwrap_or_else(|_| "/data/n42-build/scratch".into()));
    let blocks = layers + engine + rounds;
    let recipient = |j: u64| spread(1_000_000 + j);
    let sender = |b: u64, s: u64| spread(1u64 << 40 | (b * senders + s));
    let beneficiary = spread(1);
    let fund = U256::from(10u128.pow(24));
    let seeded_at = Instant::now();
    let mut accounts: Vec<(Address, u64, U256)> = Vec::with_capacity((recipients + blocks as u64 * senders + 1) as usize);
    accounts.push((beneficiary, 0, U256::from(1u64)));
    accounts.extend((0..recipients).map(|j| (recipient(j), 0, U256::from(1u64))));
    for b in 0..blocks as u64 {
        accounts.extend((0..senders).map(|s| (sender(b, s), 0, fund)));
    }
    let pool: Vec<Address> = (0..recipients).map(recipient).collect();
    let (view, at, path) = seeded_view(&accounts, &pool, age, 190_000, &dir);
    drop(accounts);
    eprintln!("seeded {} keys, aged {age} blocks in {} ms", view.len(), seeded_at.elapsed().as_millis());
    let c = config();
    let mut stack = Stack { view: Arc::clone(&view), at, client: MockEthProvider::default(), engine: Vec::new(), layers: Vec::new() };
    let pool_threads = build_pool();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut sweep = vec![0u64; sweep_mb << 17];
    let mut do_sweep = |sweep: &mut Vec<u64>| {
        use rayon::prelude::*;
        if !sweep.is_empty() {
            sweep.par_chunks_mut(1 << 16).for_each(|chunk| chunk.iter_mut().for_each(|w| *w = w.wrapping_add(1)));
        }
    };
    #[derive(Default, Clone)]
    struct Row {
        key: f64,
        index: f64,
        view: f64,
        view_bulk: f64,
        engine: f64,
        full: f64,
        full_bulk: f64,
        exec_old: u64,
        exec_bulk: u64,
        reads_old: f64,
        reads_bulk: f64,
        resolve_bulk: u64,
        cpu_old: u64,
        cpu_bulk: u64,
        left: u64,
    }
    let mut rows: Vec<Row> = Vec::new();
    for b in 0..blocks as u64 {
        let timed = b as usize >= layers + engine;
        let block_senders: Vec<Address> = (0..senders).map(|s| sender(b, s)).collect();
        let txs = transfers(&block_senders, 0, per, |_, _| recipient(rng.next() % recipients), |_, k| 1_000 + k);
        let head = header(20_000_000 + b, beneficiary, txs.len());
        let mut row = Row::default();
        if timed {
            let addresses: Vec<Address> = txs.iter().map(|t| alloy_consensus::Transaction::to(t.inner()).unwrap_or_default()).collect();
            // ns a read, summed over the pool's threads, a chunk a batch.
            let probe = |name: &str, read: &(dyn Fn(&[Address]) -> u64 + Sync)| -> f64 {
                let busy = AtomicU64::new(0);
                perf_ctl(name, "enable");
                pool_threads.scope(|scope| {
                    for chunk in addresses.chunks(addresses.len().div_ceil(128)) {
                        let busy = &busy;
                        scope.spawn(move |_| {
                            let at = Instant::now();
                            std::hint::black_box(read(chunk));
                            busy.fetch_add(at.elapsed().as_nanos() as u64, Ordering::Relaxed);
                        });
                    }
                });
                perf_ctl(name, "disable");
                busy.load(Ordering::Relaxed) as f64 / addresses.len() as f64
            };
            let found = |answer: Option<Option<Account>>| u64::from(answer.is_some_and(|a| a.is_some()));
            do_sweep(&mut sweep);
            row.key = probe("key", &|chunk| chunk.iter().map(|a| u64::from(gov5_account_key(&a.0 .0)[0])).sum());
            do_sweep(&mut sweep);
            row.index = probe("index", &|chunk| chunk.iter().map(|a| u64::from(view.locate_account(a).is_some())).sum());
            do_sweep(&mut sweep);
            row.view = probe("view", &|chunk| chunk.iter().map(|a| found(view.account(a, at))).sum());
            do_sweep(&mut sweep);
            row.view_bulk = probe("view_bulk", &|chunk| {
                let mut out = vec![None; chunk.len()];
                view.accounts(chunk, at, &mut out);
                out.into_iter().map(found).sum()
            });
            let stack = &stack;
            do_sweep(&mut sweep);
            row.engine = probe("engine", &|chunk| {
                let state = stack.engine();
                chunk.iter().map(|a| found(state.basic_account(a).ok())).sum()
            });
            do_sweep(&mut sweep);
            row.full = probe("full", &|chunk| {
                let state = stack.open();
                chunk.iter().map(|a| found(state.basic_account(a).ok())).sum()
            });
            do_sweep(&mut sweep);
            row.full_bulk = probe("full_bulk", &|chunk| {
                let state = stack.open();
                let mut out = vec![None; chunk.len()];
                state.n42_basic_accounts(chunk, &mut out);
                out.into_iter().map(found).sum()
            });
        }
        // The block itself: without the bulk read, and when timed with it
        // too (the order alternating), the two checked equal.
        let order: &[bool] = if !timed { &[false] } else if b % 2 == 0 { &[false, true] } else { &[true, false] };
        let mut kept = None;
        let mut seen: Vec<(bool, _)> = Vec::new();
        for &bulk in order {
            do_sweep(&mut sweep);
            perf_ctl(if bulk { "exec_bulk" } else { "exec_old" }, "enable");
            let (run, frozen, us) = run_block(&c, &stack, &txs, &head, bulk);
            perf_ctl(if bulk { "exec_bulk" } else { "exec_old" }, "disable");
            assert_eq!(run.executed.len(), txs.len(), "skipped {}", run.skipped.len());
            let reads = run.inside.reads_us as f64 * 1000.0 / txs.len() as f64;
            let cpu = run.spans.cpu_sum_us;
            if bulk {
                (row.exec_bulk, row.reads_bulk, row.resolve_bulk, row.cpu_bulk, row.left) = (us, reads, run.inside.resolve_us, cpu, run.inside.resolve_left);
            } else {
                (row.exec_old, row.reads_old, row.cpu_old) = (us, reads, cpu);
            }
            if timed {
                seen.push((bulk, block_of(&run, &frozen)));
            }
            if kept.is_none() {
                kept = Some(layer_of(&head, frozen));
            }
        }
        if let [(_, first), (_, second)] = seen.as_slice() {
            assert!(first == second, "block {b}: the bulk read changed the block");
        }
        if timed {
            eprintln!(
                "block {b}: ns/read key={:.0} index={:.0} view={:.0} view_bulk={:.0} engine={:.0} full={:.0} full_bulk={:.0} | exec_us old={} bulk={} | reads ns/tx old={:.0} bulk={:.0} resolve_us={} left={} | cpu_us old={} bulk={}",
                row.key, row.index, row.view, row.view_bulk, row.engine, row.full, row.full_bulk, row.exec_old, row.exec_bulk, row.reads_old, row.reads_bulk, row.resolve_bulk, row.left, row.cpu_old, row.cpu_bulk,
            );
            rows.push(row);
        }
        stack.layers.insert(0, kept.expect("a run"));
        if stack.layers.len() > layers {
            let out = stack.layers.pop().expect("a layer");
            stack.engine.insert(0, engine_block_of(&out));
            stack.engine.truncate(engine);
        }
    }
    let median = |f: &dyn Fn(&Row) -> f64| {
        let mut v: Vec<f64> = rows.iter().map(f).collect();
        v.sort_by(f64::total_cmp);
        v.get(v.len() / 2).copied().unwrap_or(0.0)
    };
    eprintln!(
        "exec_read_profile medians over {} blocks, threads {}: ns/read key={:.0} index={:.0} view={:.0} view_bulk={:.0} engine={:.0} full={:.0} full_bulk={:.0} | exec_ms old={:.2} bulk={:.2} | reads ns/tx old={:.0} bulk={:.0} | resolve_ms(sum)={:.1} | cpu_ms old={:.1} bulk={:.1}",
        rows.len(),
        pool_threads.current_num_threads(),
        median(&|r| r.key),
        median(&|r| r.index),
        median(&|r| r.view),
        median(&|r| r.view_bulk),
        median(&|r| r.engine),
        median(&|r| r.full),
        median(&|r| r.full_bulk),
        median(&|r| r.exec_old as f64) / 1e3,
        median(&|r| r.exec_bulk as f64) / 1e3,
        median(&|r| r.reads_old),
        median(&|r| r.reads_bulk),
        median(&|r| r.resolve_bulk as f64) / 1e3,
        median(&|r| r.cpu_old as f64) / 1e3,
        median(&|r| r.cpu_bulk as f64) / 1e3,
    );
    drop(stack);
    drop(view);
    let _ = std::fs::remove_file(path);
}

/// A small stack for the equality tests: `seeded` accounts in the view (every
/// third one aged), `blocks` executed blocks of `senders x per` transfers as
/// layers (the oldest `engine` of them moved to the engine's overlay), and
/// what the blocks touched.
struct Small {
    stack: Stack,
    path: std::path::PathBuf,
    touched: Vec<Address>,
    next_sender: u64,
}

const SMALL_SEEDED: u64 = 3_000;
const POOR: u64 = 900_000;

fn small_sender(n: u64) -> Address {
    spread(1u64 << 41 | n)
}

fn small_stack(seed: u64, blocks: u64, layers: usize, engine: usize, name: &str) -> Small {
    let fund = U256::from(10u128.pow(24));
    let mut accounts: Vec<(Address, u64, U256)> = (0..SMALL_SEEDED).map(|j| (spread(1_000_000 + j), j % 3, U256::from(1_000 + j))).collect();
    accounts.extend((0..200).map(|n| (small_sender(n), 0, fund)));
    // Senders that can pay one transfer's fee and value at most.
    accounts.extend((0..20).map(|n| (small_sender(POOR + n), 0, U256::from(25_000u64 * 10_000_000_000))));
    accounts.push((spread(1), 0, U256::from(1u64)));
    let pool: Vec<Address> = (0..SMALL_SEEDED).step_by(3).map(|j| spread(1_000_000 + j)).collect();
    let dir = std::env::temp_dir().join(format!("n42-exec-read-{}-{name}", std::process::id()));
    let (view, at, path) = seeded_view(&accounts, &pool, 3, pool.len() / 2, &dir);
    let mut small = Small {
        stack: Stack { view, at, client: MockEthProvider::default(), engine: Vec::new(), layers: Vec::new() },
        path,
        touched: Vec::new(),
        next_sender: 0,
    };
    let c = config();
    let mut rng = Rng(seed | 1);
    for b in 0..blocks {
        let senders: Vec<Address> = (0..10).map(|n| small_sender(small.next_sender + n)).collect();
        small.next_sender += 10;
        let txs = transfers(&senders, 0, 3, |_, _| spread(1_000_000 + rng.next() % (SMALL_SEEDED + 500)), |_, k| 1 + k);
        let head = header(10 + b, spread(1), txs.len());
        let (_, frozen, _) = run_block(&c, &small.stack, &txs, &head, false);
        small.touched.extend(txs.iter().map(|t| alloy_consensus::Transaction::to(t.inner()).unwrap_or_default()));
        small.touched.extend(senders);
        small.stack.layers.insert(0, layer_of(&head, frozen));
        if small.stack.layers.len() > layers {
            let out = small.stack.layers.pop().expect("a layer");
            small.stack.engine.insert(0, engine_block_of(&out));
            small.stack.engine.truncate(engine);
        }
    }
    small
}

impl Drop for Small {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Every layer's bulk read answers what its single read answers: the view
/// (present, aged and absent keys), the engine's overlay (filters built) and
/// the whole stack (kept layers over it), for addresses in each layer, in
/// several, in none, and repeated; entries already answered are left alone.
#[test]
fn bulk_reads_answer_as_single_reads() {
    let small = small_stack(7, 6, 2, 3, "answers");
    let stack = &small.stack;
    assert_eq!((stack.layers.len(), stack.engine.len()), (2, 3));
    let mut rng = Rng(11);
    let mut addresses: Vec<Address> = small.touched.clone();
    addresses.extend((0..400).map(|_| spread(1_000_000 + rng.next() % (SMALL_SEEDED * 2))));
    addresses.extend((0..50).map(|n| small_sender(n)));
    addresses.extend((0..20).map(|n| small_sender(POOR + n)));
    addresses.push(spread(1));
    addresses.extend_from_slice(&small.touched[..20]);
    let present = |slot: &Option<Option<Account>>| slot.as_ref().is_some_and(Option::is_some);
    let check = |name: &str, state: &dyn AccountReader| {
        let mut bulk = vec![None; addresses.len()];
        // One entry answered ahead with a marker the bulk read must keep.
        let marker = Some(Some(Account { nonce: 77, ..Default::default() }));
        bulk[3] = marker;
        state.n42_basic_accounts(&addresses, &mut bulk);
        assert_eq!(bulk[3], marker, "{name}: an answered entry was overwritten");
        for (i, address) in addresses.iter().enumerate() {
            if i == 3 {
                continue;
            }
            let single = state.basic_account(address).expect("a single read");
            assert_eq!(bulk[i], Some(single), "{name}: {address} (entry {i})");
        }
        bulk.iter().filter(|slot| present(slot)).count()
    };
    let in_view = check("view", &ViewBottom { view: Arc::clone(&stack.view), at: stack.at, rest: stack.client.state_by_block_hash(B256::ZERO).expect("state") });
    let in_engine = check("engine", &*stack.engine());
    let in_stack = check("stack", &*stack.open());
    assert!(in_view > 100 && in_engine >= in_view && in_stack >= in_engine, "{in_view} {in_engine} {in_stack}");
    // The view on its own, as the reader answers it.
    let mut bulk = vec![None; addresses.len()];
    stack.view.accounts(&addresses, stack.at, &mut bulk);
    for (address, answer) in addresses.iter().zip(&bulk) {
        assert_eq!(*answer, stack.view.account(address, stack.at), "{address}");
    }
    // A version the view cannot answer leaves every entry unanswered.
    let mut ahead = vec![None; addresses.len()];
    stack.view.accounts(&addresses, stack.at + 1, &mut ahead);
    assert!(ahead.iter().all(Option::is_none));
}

/// A batch run on bulk reads makes the block the plain run makes, on random
/// blocks over a stack of kept layers and engine blocks: per-transaction
/// results, skipped transactions, gas, fees, the output shards' bundle and
/// its QMDB operations. The blocks hold runs of one sender, transfers to the
/// sender itself (left to evm2), recipients that do
/// not exist, recipients and senders the kept layers and the engine's blocks
/// changed, and senders whose balance runs out.
#[test]
fn a_batch_on_bulk_reads_makes_the_plain_block() {
    for seed in [3u64, 5, 9, 17] {
        let small = small_stack(seed, 7, 3, 3, &format!("blocks-{seed}"));
        let c = config();
        let mut rng = Rng(seed * 31 + 1);
        let touched = &small.touched;
        let fresh: Vec<Address> = (0..12).map(|n| small_sender(small.next_sender + n)).chain((0..4).map(|n| small_sender(POOR + n))).collect();
        // Senders the kept layers and the engine's blocks already moved
        // (three transfers each).
        let moved: Vec<Address> = (0..6).map(|n| small_sender(small.next_sender - 1 - n * 7)).collect();
        let beneficiary = spread(1);
        // No transfer pays the beneficiary: the parallel build refuses such
        // a block (`TouchesBeneficiary`) before any batch runs.
        let mut recipient = |sender: Address, k: u64| match rng.next() % 10 {
            0 | 1 => sender,
            2 => spread(7_000_000 + rng.next() % 1_000_000),
            3 | 4 => touched[(rng.next() % touched.len() as u64) as usize],
            _ => spread(1_000_000 + (rng.next() + k) % (SMALL_SEEDED + 500)),
        };
        let value = |_: Address, k: u64| 1_000 + (k % 3) * 1_000_000_000_000_000_000;
        let mut txs = transfers(&fresh, 0, 4, &mut recipient, value);
        txs.extend(transfers(&moved, 3, 4, &mut recipient, value));
        let head = header(100, beneficiary, txs.len());
        let (plain, plain_frozen, _) = run_block(&c, &small.stack, &txs, &head, false);
        let (bulk, bulk_frozen, _) = run_block(&c, &small.stack, &txs, &head, true);
        assert!(!plain.skipped.is_empty(), "seed {seed}: some transfers are refused");
        assert!(plain.inside.direct_delegated > 0, "seed {seed}: some transfers go to evm2");
        assert_eq!(bulk.inside.resolve_left, 0, "seed {seed}: every account read ahead");
        let (plain, bulk) = (block_of(&plain, &plain_frozen), block_of(&bulk, &bulk_frozen));
        assert_eq!(plain.0, bulk.0, "seed {seed}: results");
        assert_eq!(plain.1, bulk.1, "seed {seed}: skipped");
        assert_eq!((plain.2, plain.3), (bulk.2, bulk.3), "seed {seed}: gas and fees");
        assert!(plain.4 == bulk.4, "seed {seed}: the output's bundle");
        assert_eq!(plain.5, bulk.5, "seed {seed}: the output's QMDB operations");
    }
}
