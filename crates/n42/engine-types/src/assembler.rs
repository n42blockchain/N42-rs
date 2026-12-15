// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The block assembler the payload builder uses, with the roots it does not
//! need left out and the one it does computed in parallel.
//!
//! reth's assembler computes three things over the whole block before it can
//! hand a header back: the transactions root (a trie over every transaction's
//! encoding), the receipts root (a trie over every receipt) and the logs
//! bloom. Timed in the payload builder at the 163,000-transaction tier, that
//! step was 262-286 ms of a 650-780 ms build -- the largest single phase, ahead
//! of executing the transactions (184-273 ms).
//!
//! Two of the three are waste on a HotStuff chain. Its header profile is
//! gov5's, whose receipts root is a keccak over the receipts rather than a
//! trie, and the payload builder overwrites the field a moment after this
//! computes it; the bloom is kept. The transactions root is real, and half of
//! its cost is encoding 163,000 transactions one after another, which is what
//! the worker pool is for. The trie itself stays sequential.

use alloy_consensus::{proofs::calculate_receipt_root, Block, TxReceipt};
use n42_header::N42Header;
use alloy_eips::Encodable2718;
use alloy_primitives::B256;
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use reth_evm::{
    execute::{BlockAssembler, BlockAssemblerInput, BlockExecutionError},
    BlockExecutorFactory, EvmEnv as _,
};
use reth_evm_ethereum::{EthBlockAssembler, EthBlockExecutionCtx};
use reth_primitives_traits::{Receipt, SignedTransaction};
use std::sync::{Arc, Mutex};

/// The QMDB root, computed while the transactions trie is.
///
/// The root is over the execution's bundle, which the assembler is handed,
/// and it used to be computed by the payload builder *after* assembly: 63-113
/// ms at the 163,000-transaction tier, one after the other with a
/// transactions trie of about the same size. The two are independent, so the
/// assembler runs them side by side and leaves the result here for the
/// payload builder to collect.
pub struct QmdbRootJob {
    /// The forest to compute against.
    pub state: n42_qmdb_reth::QmdbNodeState,
    /// The block's parent, which the tree is computed on top of.
    pub parent: alloy_primitives::B256,
    /// Whether the block writes the system caller's leaf
    /// (`n42_qmdb_reth::system_caller_leaf_at`: Prague active, Glamsterdam
    /// not), which changes how the bundle is read.
    pub prague: bool,
    /// Where the result goes. `None` until the assembler has run.
    pub out: Arc<Mutex<Option<Result<n42_qmdb_reth::PreparedBlock, String>>>>,
}

impl std::fmt::Debug for QmdbRootJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QmdbRootJob").field("parent", &self.parent).field("prague", &self.prague).finish_non_exhaustive()
    }
}

/// [`EthBlockAssembler`], with the roots precomputed the way described in the
/// module documentation.
#[derive(Debug)]
pub struct N42BlockAssembler<ChainSpec> {
    inner: EthBlockAssembler<ChainSpec>,
    /// Whether the chain's header profile replaces the receipts root, so the
    /// trie need not be built.
    hotstuff: bool,
    /// The QMDB root to compute alongside, on a QMDB chain.
    qmdb: Option<QmdbRootJob>,
    /// The mobile-verification registry root the leader named in its payload
    /// attributes, stamped into `mobileRegistryRoot` where the chain's
    /// schedule puts it in the header.
    mobile_registry_root: Option<B256>,
}

impl<ChainSpec> N42BlockAssembler<ChainSpec> {
    /// Wraps reth's assembler. `hotstuff` says the receipts root will be
    /// replaced by the payload builder and need not be computed.
    pub const fn new(inner: EthBlockAssembler<ChainSpec>, hotstuff: bool) -> Self {
        Self { inner, hotstuff, qmdb: None, mobile_registry_root: None }
    }

    /// The registry root to stamp under the `mobileRegistryRoot` gate (from
    /// the payload attributes); ignored where the gate is off.
    pub const fn with_mobile_registry_root(mut self, root: Option<B256>) -> Self {
        self.mobile_registry_root = root;
        self
    }

    /// Computes the QMDB root during assembly as well. See [`QmdbRootJob`].
    pub fn with_qmdb_root(mut self, job: QmdbRootJob) -> Self {
        self.qmdb = Some(job);
        self
    }
}

/// The transactions root, with the encodings produced in parallel and the
/// trie built in parallel.
///
/// Identical to `alloy_consensus::proofs::calculate_transaction_root`: the
/// trie is over each transaction's EIP-2718 encoding, keyed by index.
/// [`parallel_transaction_root`] over recovered transactions.
pub fn parallel_transaction_root_recovered<T: Encodable2718 + Sync>(transactions: &[reth_primitives_traits::Recovered<T>]) -> B256 {
    use rayon::prelude::*;
    with_transaction_root_pool(|| {
        let encoded: Vec<Vec<u8>> = transactions.par_iter().map(|tx| tx.inner().encoded_2718()).collect();
        parallel_ordered_trie_root_inner(&encoded)
    })
}

/// [`parallel_transaction_root`] over `len` transactions that are not laid
/// out as a slice: `encode(i)` is the EIP-2718 encoding of the `i`-th. The
/// seal at the execution's end (`N42_SEAL_AT_EXEC=1`) computes the root this
/// way over the pulled candidates, beside the parallel step, before the
/// block's body exists.
pub fn parallel_transaction_root_by(len: usize, encode: impl Fn(usize) -> Vec<u8> + Sync) -> B256 {
    use rayon::prelude::*;
    with_transaction_root_pool(|| {
        let encoded: Vec<Vec<u8>> = (0..len).into_par_iter().map(&encode).collect();
        parallel_ordered_trie_root_inner(&encoded)
    })
}

/// The block's transactions root by the chain's rule -- the one place that
/// decides between the two constructions (`docs/BREAKTHROUGH_DESIGN.md`
/// step 1).
///
/// `frame_blocks` is the chain's `frameBlocks` genesis flag
/// (`reth_chainspec::qmdb::frame_blocks_enabled`); `frame_layout` is the
/// body's frames, each frame's length in body order, when the body is laid
/// out as frames. With the flag on and a layout that covers the body exactly
/// (whole frames in order, the last one possibly truncated to a prefix) the
/// root is the frame tree: the binary Merkle root over each frame's root,
/// the truncated last frame rooted over its prefix's hashes alone
/// ([`n42_tx_types::frame_tree_root_of`]). Anything else -- the flag off, no
/// layout, a layout that does not cover the body -- is the ordered MPT root,
/// byte for byte what [`parallel_transaction_root`] gives.
///
/// That the layout's frames are the frames the block's description names
/// (each whole frame's root equal to its id, the last one a prefix of its
/// frame) is the caller's check, not this function's.
pub fn transactions_root_by_rule<T: Encodable2718 + Sync>(
    frame_blocks: bool,
    frame_layout: Option<&[usize]>,
    transactions: &[T],
) -> B256 {
    if frame_blocks
        && let Some(layout) = frame_layout {
            use rayon::prelude::*;
            let hashes: Vec<B256> = transactions.par_iter().map(|tx| tx.trie_hash()).collect();
            if let Some(root) = n42_tx_types::frame_tree_root_of(&hashes, layout) {
                return root;
            }
        }
    parallel_transaction_root(transactions)
}

pub fn parallel_transaction_root<T: Encodable2718 + Sync>(transactions: &[T]) -> B256 {
    use rayon::prelude::*;
    with_transaction_root_pool(|| {
        let encoded: Vec<Vec<u8>> = transactions.par_iter().map(|tx| tx.encoded_2718()).collect();
        parallel_ordered_trie_root_inner(&encoded)
    })
}

/// Below this many items the sequential builder is used: the split's
/// bookkeeping is not worth it, and every ordinary Ethereum block is here.
const PARALLEL_TRIE_MIN_ITEMS: usize = 2_048;

/// The root of the ordered trie over `items` -- what `ordered_trie_root`
/// computes -- with the subtries built on the worker pool.
///
/// The keys are `rlp(index)`, so every key of the same byte length shares
/// its length byte and the items split naturally by all but their last
/// byte: 256 leaves under each such prefix. Each group's subtrie is built by
/// its own `HashBuilder` over the keys with the prefix stripped, and the
/// top-level builder is handed the group's root as a branch at that prefix,
/// which is how reth's own parallel state root joins its pieces. A group's
/// root is always a hashed node rather than an inlined one because the
/// values here are transactions, far past the 32-byte inline limit; a caller
/// with shorter values gets the sequential builder instead.
///
/// At the 163,000-transaction tier the sequential trie was ~80 ms of every
/// follower's import and ~110 ms of every leader's build; it is on both
/// critical paths, and nothing else in either overlaps with it.
pub fn parallel_ordered_trie_root<T: AsRef<[u8]> + Sync>(items: &[T]) -> B256 {
    with_transaction_root_pool(|| parallel_ordered_trie_root_inner(items))
}

// Signature verification and root encoding otherwise share Rayon's global
// queue. Opt-in isolation retains the same ordered-MPT algorithm and values.
fn with_transaction_root_pool(operation: impl FnOnce() -> B256 + Send) -> B256 {
    static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    let pool = POOL.get_or_init(|| {
        let threads = std::env::var("N42_TX_ROOT_THREADS").ok()?.parse::<usize>().ok()?;
        if !(1..=128).contains(&threads) { return None; }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("n42-tx-root-{index}"))
            .build().expect("transaction root worker pool");
        tracing::info!(target: "n42.tx_root", threads, "dedicated transaction root worker pool enabled");
        Some(pool)
    });
    match pool {
        Some(pool) => pool.install(operation),
        None => operation(),
    }
}

fn parallel_ordered_trie_root_inner<T: AsRef<[u8]> + Sync>(items: &[T]) -> B256 {
    use alloy_trie::{HashBuilder, Nibbles};
    use rayon::prelude::*;

    let sequential = || {
        alloy_trie::root::ordered_trie_root_with_encoder(items, |item, buf| buf.extend_from_slice(item.as_ref()))
    };
    if items.len() < PARALLEL_TRIE_MIN_ITEMS || items.iter().any(|v| v.as_ref().len() < 32) {
        return sequential();
    }

    // Every key, in the trie's order. `adjust_index_for_rlp` is the
    // permutation that yields `rlp(index)` keys in lexicographic order
    // directly (what alloy's own ordered root uses), so the keys need no
    // sort: 6.5 ms of the 16-24 ms this took hot at 163,000 items.
    let keyed: Vec<(Nibbles, usize)> = (0..items.len())
        .map(|i| {
            let index = alloy_trie::root::adjust_index_for_rlp(i, items.len());
            (Nibbles::unpack(alloy_rlp::encode_fixed_size(&index)), index)
        })
        .collect();
    debug_assert!(keyed.windows(2).all(|w| w[0].0 < w[1].0));

    // Groups: keys of four nibbles or more, by all but their last two
    // nibbles; shorter keys stand alone as leaves.
    enum Piece {
        Leaf(Nibbles, usize),
        Group(Nibbles, Vec<(Nibbles, usize)>),
    }
    let mut pieces: Vec<Piece> = Vec::new();
    for (key, index) in keyed {
        if key.len() < 4 {
            pieces.push(Piece::Leaf(key, index));
            continue;
        }
        let prefix = key.slice(..key.len() - 2);
        match pieces.last_mut() {
            Some(Piece::Group(p, members)) if *p == prefix => members.push((key, index)),
            _ => pieces.push(Piece::Group(prefix, vec![(key, index)])),
        }
    }

    // Subtrie roots, in parallel. A group's root is handed up as a branch
    // node at its prefix, so it has to *be* one: its members must diverge at
    // the first nibble past the prefix. A group whose members all share that
    // nibble -- the last, partial group when the item count is 2 to 16 past
    // a multiple of 256 -- has an extension node for a root, and the parent
    // would put a second extension in front of it: block 319 of round
    // direct1, 8,200 transactions, sealed a root no follower could
    // reproduce. Such a group's few members go to the top-level builder as
    // leaves instead.
    let roots: Vec<Option<B256>> = pieces
        .par_iter()
        .map(|piece| match piece {
            Piece::Leaf(..) => None,
            Piece::Group(prefix, members) if members.len() > 1 => {
                let first = members[0].0.get(prefix.len());
                if members.iter().all(|(key, _)| key.get(prefix.len()) == first) {
                    return None;
                }
                let mut hb = HashBuilder::default();
                for (key, index) in members {
                    hb.add_leaf(key.slice(prefix.len()..), items[*index].as_ref());
                }
                Some(hb.root())
            }
            Piece::Group(..) => None,
        })
        .collect();

    let mut hb = HashBuilder::default();
    for (piece, root) in pieces.iter().zip(roots) {
        match (piece, root) {
            (Piece::Leaf(key, index), _) => hb.add_leaf(*key, items[*index].as_ref()),
            (Piece::Group(_, members), None) => {
                for (key, index) in members {
                    hb.add_leaf(*key, items[*index].as_ref());
                }
            }
            (Piece::Group(prefix, _), Some(root)) => hb.add_branch(*prefix, root, false),
        }
    }
    hb.root()
}

/// Assembles an [`N42Header`] block with reth's Ethereum assembler.
///
/// reth's assembler is written for alloy's header: its input names the
/// parent as one and its block carries one. The parent is handed over as its
/// Ethereum view (the excess blob gas is all it reads) and the block comes
/// back without a registry root. A chain whose schedule puts
/// `mobileRegistryRoot` in the header at this block's time gets
/// `mobile_registry_root` stamped there -- the root the leader's validator
/// read from its mobile-verification registry and named in the payload
/// attributes, as gov5's leader stamps `registry.Root()` -- and is refused
/// when the leader named none: a header without it would be one the chain's
/// other members refuse (`docs/HEADER_FIELD_PARITY.md` section 7.1, gap 6).
/// Outside the gate the root is ignored.
pub fn assemble_n42_block<F, ChainSpec>(
    inner: &EthBlockAssembler<ChainSpec>,
    input: BlockAssemblerInput<'_, '_, F, N42Header>,
    transactions_root: Option<B256>,
    receipts_root: Option<B256>,
    logs_bloom: Option<alloy_primitives::Bloom>,
    mobile_registry_root: Option<B256>,
) -> Result<Block<F::Transaction, N42Header>, BlockExecutionError>
where
    F: for<'a> BlockExecutorFactory<
        ExecutionCtx<'a> = EthBlockExecutionCtx<'a>,
        Transaction: SignedTransaction,
        Receipt: Receipt,
    > + 'static,
    ChainSpec: EthChainSpec + EthereumHardforks,
{
    let timestamp: u64 = input.evm_env.block_env().timestamp.saturating_to();
    let stamp = registry_root_for_header(
        reth_chainspec::qmdb::mobile_registry_root_in_header_at(inner.chain_spec.genesis(), timestamp),
        mobile_registry_root,
    )
    .ok_or_else(|| {
        BlockExecutionError::msg(format!(
            "a header at {timestamp} carries mobileRegistryRoot, and the payload attributes named none"
        ))
    })?;
    let BlockAssemblerInput {
        evm_env,
        execution_ctx,
        parent,
        transactions,
        output,
        execution_state,
        state_provider,
        state_root,
        block_access_list_hash,
        ..
    } = input;
    let parent = n42_header::seal_to_alloy(parent);
    let input = BlockAssemblerInput::<F, alloy_consensus::Header>::new(
        evm_env,
        execution_ctx,
        &parent,
        transactions,
        output,
        execution_state,
        state_provider,
        state_root,
        block_access_list_hash,
    );
    let block = inner.assemble_block(input, transactions_root, receipts_root, logs_bloom)?;
    Ok(block.map_header(|header| {
        let mut header = N42Header::from(header);
        header.mobile_registry_root = stamp;
        header
    }))
}

/// What a header's `mobileRegistryRoot` is: the attributes' root where the
/// chain's schedule carries the field (`gated`), nothing elsewhere. `None`
/// where the field is due and no root was named (the header cannot be built).
pub const fn registry_root_for_header(gated: bool, named: Option<B256>) -> Option<Option<B256>> {
    match (gated, named) {
        (true, Some(root)) => Some(Some(root)),
        (true, None) => None,
        (false, _) => Some(None),
    }
}

/// reth's [`EthBlockAssembler`] producing [`N42Header`] blocks
/// ([`assemble_n42_block`]): the node's EVM configuration's assembler.
#[derive(Debug, Clone)]
pub struct N42HeaderAssembler<ChainSpec>(pub EthBlockAssembler<ChainSpec>);

impl<ChainSpec> N42HeaderAssembler<ChainSpec> {
    /// The assembler for `chain_spec`.
    pub const fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self(EthBlockAssembler::new(chain_spec))
    }
}

impl<F, ChainSpec> BlockAssembler<F> for N42HeaderAssembler<ChainSpec>
where
    F: for<'a> BlockExecutorFactory<
        ExecutionCtx<'a> = EthBlockExecutionCtx<'a>,
        Transaction: SignedTransaction,
        Receipt: Receipt,
    > + 'static,
    ChainSpec: EthChainSpec + EthereumHardforks,
{
    type Block = Block<F::Transaction, N42Header>;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, F, N42Header>,
    ) -> Result<Self::Block, BlockExecutionError> {
        assemble_n42_block(&self.0, input, None, None, None, None)
    }
}

impl<F, ChainSpec> BlockAssembler<F> for N42BlockAssembler<ChainSpec>
where
    F: for<'a> BlockExecutorFactory<
        ExecutionCtx<'a> = EthBlockExecutionCtx<'a>,
        Transaction: SignedTransaction,
        Receipt: Receipt,
    > + 'static,
    ChainSpec: EthChainSpec + EthereumHardforks,
{
    type Block = Block<F::Transaction, N42Header>;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, F, N42Header>,
    ) -> Result<Self::Block, BlockExecutionError> {
        crate::build_split::mark(crate::build_split::Mark::AssembleStart);
        let receipts = &input.output.receipts;
        let hotstuff = self.hotstuff;
        let bundle = input.execution_state;
        let assembling = std::time::Instant::now();
        let tx_root_ms = std::sync::atomic::AtomicU64::new(0);
        let qmdb_ms = std::sync::atomic::AtomicU64::new(0);
        let bloom_ms = std::sync::atomic::AtomicU64::new(0);
        // The QMDB root on a thread of its own, never as a rayon job. The
        // forest's mutex is held for the whole computation, whose hashing
        // waits on the worker pool -- and a rayon worker that waits steals
        // other jobs. With two assemblies in flight (a build on the sealed
        // block beside the payload service's, loop113's stack dump) the worker
        // holding the lock stole the other assembly's root job, which then
        // waited for the lock its own thread held: the "finishing" hang. A
        // plain thread that waits on the pool injects its work and blocks; it
        // steals nothing, so nothing it holds can be wanted by what it runs.
        let (transactions_root, (receipts_root, bloom)) = std::thread::scope(|scope| {
            let qmdb = self.qmdb.as_ref().and_then(|job| {
                let qmdb_ms = &qmdb_ms;
                let spawned = std::thread::Builder::new()
                    .name("qmdb-root".into())
                    .spawn_scoped(scope, move || {
                        let at = std::time::Instant::now();
                        let prepared = if parallel_state_commit() {
                            let ops = n42_qmdb_reth::sorted_operations_from_execution(bundle, job.prague);
                            job.state.compute_operations(job.parent, ops).map_err(|e| e.to_string())
                        } else {
                            let changes = n42_qmdb_reth::changes_from_execution(bundle, job.prague);
                            job.state.compute_build(job.parent, &changes).map_err(|e| e.to_string())
                        };
                        *job.out.lock().unwrap_or_else(|p| p.into_inner()) = Some(prepared);
                        qmdb_ms.store(at.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
                    });
                match spawned {
                    Ok(handle) => Some(handle),
                    // No thread (EAGAIN under pressure): the builder reads
                    // this error from `job.out` and fails this one build.
                    Err(err) => {
                        *job.out.lock().unwrap_or_else(|p| p.into_inner()) =
                            Some(Err(format!("no thread for the QMDB root: {err}")));
                        None
                    }
                }
            });
            let roots = rayon::join(
                || {
                    let at = std::time::Instant::now();
                    let root = parallel_transaction_root(&input.transactions);
                    tx_root_ms.store(at.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
                    root
                },
                || {
                    let at = std::time::Instant::now();
                    // Chunked on the pool: on a 70k-receipt contract block
                    // the serial bloom was the join's longest leg (64 ms).
                    // The payload builder reads it back from the header
                    // instead of computing it again.
                    let bloom = crate::receipt_roots::parallel_logs_bloom(receipts);
                    bloom_ms.store(at.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
                    // Replaced by gov5's keccak-of-receipts in the payload builder;
                    // a placeholder here is never seen by anyone.
                    let root = if hotstuff {
                        B256::ZERO
                    } else {
                        calculate_receipt_root(
                            &receipts.iter().map(|r| r.with_bloom_ref()).collect::<Vec<_>>(),
                        )
                    };
                    (root, bloom)
                },
            );
            if let Some(handle) = qmdb {
                // A panic in the root job surfaces where the builder reads
                // `job.out` (still `None`): it is reported there, not here.
                let _ = handle.join();
            }
            roots
        });
        let roots_ms = assembling.elapsed().as_millis() as u64;
        let tx_count = input.transactions.len();
        let block = assemble_n42_block(
            &self.inner,
            input,
            Some(transactions_root),
            Some(receipts_root),
            Some(bloom),
            self.mobile_registry_root,
        );
        if tx_count > 10_000 {
            tracing::info!(
                target: "n42.assembler",
                txs = tx_count,
                tx_root_ms = tx_root_ms.into_inner(),
                qmdb_ms = qmdb_ms.into_inner(),
                bloom_ms = bloom_ms.into_inner(),
                roots_ms,
                inner_ms = assembling.elapsed().as_millis() as u64 - roots_ms,
                "assembly phases"
            );
        }
        crate::build_split::mark(crate::build_split::Mark::AssembleEnd);
        block
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Signed, TxEip1559, TxEnvelope, TxLegacy};
    use alloy_primitives::{Address, Signature, TxKind, U256};

    /// Assembles an empty block at timestamp 10 on a chain whose genesis
    /// says `config`, through the EVM configuration's assembler path with
    /// `root` named in the attributes.
    fn assemble_with(config: &str, root: Option<B256>) -> Result<N42Header, BlockExecutionError> {
        assemble_receipts(config, root, Vec::new(), false)
    }

    /// [`assemble_with`] for a block whose execution produced `receipts`,
    /// on a chain whose profile is gov5's (`hotstuff`) or not.
    fn assemble_receipts(
        config: &str,
        root: Option<B256>,
        receipts: Vec<reth_ethereum_primitives::Receipt>,
        hotstuff: bool,
    ) -> Result<N42Header, BlockExecutionError> {
        type Factory = <reth_evm_ethereum::EthEvmConfig as reth_evm::ConfigureEvm>::BlockExecutorFactory;
        let genesis: alloy_genesis::Genesis =
            serde_json::from_str(&format!(r#"{{"config":{{"chainId":1143{config}}},"alloc":{{}}}}"#)).expect("genesis");
        let spec = Arc::new(reth_chainspec::ChainSpec::from_genesis(genesis));
        let parent = reth_primitives_traits::SealedHeader::seal_slow(N42Header::from(alloy_consensus::Header::default()));
        let mut evm_env: reth_evm_ethereum::EthEvmEnv = Default::default();
        evm_env.block.timestamp = U256::from(10);
        evm_env.block.number = U256::from(1);
        let ctx = reth_evm_ethereum::EthBlockExecutionCtx {
            parent_hash: parent.hash(),
            parent_beacon_block_root: None,
            ommers: &[],
            withdrawals: None,
            extra_data: Default::default(),
            tx_count_hint: None,
            slot_number: None,
        };
        let output =
            reth_execution_types::BlockExecutionResult::<reth_ethereum_primitives::Receipt> { receipts, ..Default::default() };
        let bundle = reth_evm::BundleState::default();
        let provider = reth_storage_api::noop::NoopProvider::default();
        let input = BlockAssemblerInput::<Factory, N42Header>::new(
            evm_env, ctx, &parent, Vec::new(), &output, &bundle, &provider, B256::ZERO, None,
        );
        N42BlockAssembler::new(EthBlockAssembler::new(spec), hotstuff)
            .with_mobile_registry_root(root)
            .assemble_block(input)
            .map(|block| block.header)
    }

    /// The header's bloom is the serial bloom of the receipts, and the
    /// builder's own fields (gov5's root plus that header bloom) are what
    /// `gov5_receipt_root_bloom` computed serially before: for a block with
    /// tens of thousands of logs, one just past a chunk, and an empty one.
    /// Off the gov5 profile the receipts root is still alloy's trie root.
    #[test]
    fn header_bloom_and_receipts_root_equal_the_serial_path() {
        use crate::receipt_roots::tests::{receipts_with_logs, serial_bloom, serial_root};
        for n in [0usize, 1, 1_025, 30_000] {
            let receipts = receipts_with_logs::<alloy_consensus::TxType>(n);
            for hotstuff in [true, false] {
                let header = assemble_receipts("", None, receipts.clone(), hotstuff).expect("builds");
                assert_eq!(header.logs_bloom, serial_bloom(&receipts), "bloom, {n} receipts, hotstuff {hotstuff}");
                if hotstuff {
                    let own = crate::receipt_roots::gov5_root_with_assembled_bloom(&receipts, header.logs_bloom);
                    assert_eq!(own, (serial_root(&receipts), serial_bloom(&receipts)), "{n} receipts");
                } else {
                    let want = calculate_receipt_root(&receipts.iter().map(|r| r.with_bloom_ref()).collect::<Vec<_>>());
                    assert_eq!(header.receipts_root, want, "trie root, {n} receipts");
                }
            }
        }
        let n42_receipts = receipts_with_logs::<n42_tx_types::N42TxType>(30_000);
        assert_eq!(
            crate::hotstuff_consensus::gov5_receipt_root_bloom(&n42_receipts),
            (serial_root(&n42_receipts), serial_bloom(&n42_receipts))
        );
        assert_eq!(crate::hotstuff_consensus::gov5_receipt_root_bloom(&[]), (alloy_primitives::keccak256([]), alloy_primitives::Bloom::ZERO));
    }

    /// gov5 `worker.go`: under MobileAnchor + Glamsterdam the leader stamps
    /// `registry.Root()`; the builder takes it from the attributes, refuses
    /// without one, and ignores one where the gate is off.
    #[test]
    fn the_registry_root_is_stamped_under_the_gate_only() {
        let root = B256::repeat_byte(0x24);
        let gated = r#","glamsterdamTime":0,"mobileAnchorTime":0"#;
        assert_eq!(assemble_with(gated, Some(root)).expect("builds").mobile_registry_root, Some(root));
        let refused = assemble_with(gated, None).expect_err("no root under the gate");
        assert!(refused.to_string().contains("mobileRegistryRoot"), "{refused}");
        // Off the gate (the devnet's schedule): the root is ignored.
        assert_eq!(assemble_with("", Some(root)).expect("builds").mobile_registry_root, None);
        assert_eq!(assemble_with(r#","mobileAnchorTime":0"#, Some(root)).expect("builds").mobile_registry_root, None);
        assert_eq!(registry_root_for_header(false, None), Some(None));
    }

    /// The parallel trie is alloy's ordered trie, at every size where the
    /// key shape changes: one byte, two, three and four bytes of index, and
    /// the boundaries between them.
    #[test]
    fn parallel_ordered_trie_is_alloys_at_every_key_shape() {
        // 163,000 -- a full bench-tier block -- is rooted twice here and is
        // most of this test's cost in a debug build; it is covered in the
        // `#[ignore]` sweep beside this one, and 70,000 already exercises
        // four-byte keys past the boundary.
        for n in [0usize, 1, 2, 3, 127, 128, 129, 255, 256, 257, 2_047, 2_048, 2_049, 4_096, 4_097, 65_535, 65_536, 65_537, 70_000] {
            let items: Vec<Vec<u8>> = (0..n)
                .map(|i| {
                    let len = 40 + (i * 7) % 90;
                    (0..len).map(|j| ((i * 31 + j * 17) % 251) as u8).collect()
                })
                .collect();
            let want = alloy_trie::root::ordered_trie_root_with_encoder(&items, |item, buf| buf.extend_from_slice(item));
            assert_eq!(parallel_ordered_trie_root(&items), want, "n = {n}");
        }
    }

    /// The items block 319's sweep is run over: a transfer's encoded length,
    /// and a different byte pattern per size.
    fn residue_items(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| {
                let len = 108 + (i * 7) % 12;
                (0..len).map(|j| ((i * 31 + j * 17 + n) % 251) as u8).collect()
            })
            .collect()
    }

    fn assert_parallel_root_is_alloys(n: usize) {
        let items = residue_items(n);
        let want = alloy_trie::root::ordered_trie_root_with_encoder(&items, |item, buf| buf.extend_from_slice(item));
        assert_eq!(parallel_ordered_trie_root(&items), want, "n = {n}");
    }

    /// Block 319 of round direct1 (8,200 transfers) sealed a transactions root
    /// no follower could reproduce. Every size around it, at a transfer's
    /// encoded length.
    ///
    /// Every residue of the item count modulo 256 -- the size of a full
    /// group -- is covered at three-byte keys, where a size costs
    /// milliseconds. At four-byte keys only the boundary itself is swept
    /// here: 300 sizes of 65,536 items, each rooted twice, is nine minutes
    /// of a debug build, and the runner's pre-claim test stage pays it on
    /// every branch. The exhaustive four-byte sweep is the `#[ignore]` test
    /// below and is the one to run when this code is touched.
    #[test]
    fn parallel_ordered_trie_is_alloys_at_every_residue_mod_256() {
        for n in (2_048..2_048 + 300).chain(8_150..8_250).chain(65_536 - 4..65_536 + 4) {
            assert_parallel_root_is_alloys(n);
        }
    }

    /// The same sweep at four-byte keys, exhaustively: every residue mod 256
    /// from the boundary up. `cargo test -p n42-engine-types --release --
    /// --ignored parallel_ordered_trie_is_alloys_at_four_byte_keys`.
    #[test]
    #[ignore = "slow: 320 roots of 65,000 items, each computed twice"]
    fn parallel_ordered_trie_is_alloys_at_four_byte_keys() {
        for n in 65_536 - 20..65_536 + 300 {
            assert_parallel_root_is_alloys(n);
        }
    }

    /// The parallel root is the sequential one, on typed and legacy
    /// transactions alike.
    #[test]
    fn parallel_root_matches_alloy() {
        let txs: Vec<TxEnvelope> = (0..500u64)
            .map(|n| {
                if n % 3 == 0 {
                    let tx = TxLegacy { chain_id: Some(1), nonce: n, gas_price: 10, gas_limit: 21_000, to: TxKind::Call(Address::repeat_byte(3)), value: U256::from(n), ..Default::default() };
                    TxEnvelope::Legacy(Signed::new_unchecked(tx, Signature::test_signature(), Default::default()))
                } else {
                    let tx = TxEip1559 { chain_id: 1, nonce: n, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(2)), value: U256::from(n), ..Default::default() };
                    TxEnvelope::Eip1559(Signed::new_unchecked(tx, Signature::test_signature(), Default::default()))
                }
            })
            .collect();
        assert_eq!(parallel_transaction_root(&txs), alloy_consensus::proofs::calculate_transaction_root(&txs));
        assert_eq!(parallel_transaction_root::<TxEnvelope>(&[]), alloy_consensus::proofs::calculate_transaction_root::<TxEnvelope>(&[]));
    }

    fn transfers(n: u64) -> Vec<TxEnvelope> {
        (0..n)
            .map(|n| {
                let tx = TxEip1559 { chain_id: 1, nonce: n, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(2)), value: U256::from(n), ..Default::default() };
                TxEnvelope::Eip1559(Signed::new_unchecked(tx, Signature::test_signature(), Default::default()))
            })
            .collect()
    }

    /// Three whole frames and a two-transaction prefix of a fourth: with
    /// the flag on the rule's root is the frame tree (the prefix rooted over
    /// its own hashes); with the flag off, or without a layout, or with a
    /// layout that does not cover the body, it is the MPT root.
    #[test]
    fn the_root_rule_is_the_frame_tree_only_for_a_frame_aligned_body_on_a_frame_chain() {
        let body = transfers(3 * 5 + 2);
        let layout = [5usize, 5, 5, 2];
        let hashes: Vec<B256> = body.iter().map(|tx| tx.trie_hash()).collect();
        let frames = [
            n42_tx_types::frame_root(&hashes[0..5]),
            n42_tx_types::frame_root(&hashes[5..10]),
            n42_tx_types::frame_root(&hashes[10..15]),
            n42_tx_types::frame_root(&hashes[15..17]),
        ];
        let tree = n42_tx_types::frame_tree_root(&frames);
        let mpt = alloy_consensus::proofs::calculate_transaction_root(&body);
        assert_ne!(tree, mpt);
        assert_eq!(transactions_root_by_rule(true, Some(&layout), &body), tree);
        assert_eq!(transactions_root_by_rule(false, Some(&layout), &body), mpt);
        assert_eq!(transactions_root_by_rule(true, None, &body), mpt);
        assert_eq!(transactions_root_by_rule(true, Some(&[5, 5, 5]), &body), mpt);
    }
}

#[cfg(test)]
mod trie_bench {
    /// `cargo test -p n42-engine-types --release -- --ignored bench_parallel_trie_root --nocapture`
    #[test]
    #[ignore]
    fn bench_parallel_trie_root() {
        // Also the place a full block's root is checked against alloy's,
        // since the default run no longer does it at this size.
        let items: Vec<Vec<u8>> = (0..163_000u32).map(|i| { let mut v = vec![0xb8u8; 110]; v[..4].copy_from_slice(&i.to_be_bytes()); v }).collect();
        for round in 0..3 {
            let at = std::time::Instant::now();
            let root = super::parallel_ordered_trie_root(&items);
            let par = at.elapsed();
            let at = std::time::Instant::now();
            let seq = alloy_trie::root::ordered_trie_root_with_encoder(&items, |item, buf| buf.extend_from_slice(item));
            let sq = at.elapsed();
            assert_eq!(root, seq);
            // The serial prologue alone: keys and their sort.
            let at = std::time::Instant::now();
            let mut keyed: Vec<(alloy_trie::Nibbles, usize)> = (0..items.len())
                .map(|i| (alloy_trie::Nibbles::unpack(alloy_rlp::encode_fixed_size(&i)), i))
                .collect();
            let keys = at.elapsed();
            keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            let sorted = at.elapsed();
            std::hint::black_box(&keyed);
            eprintln!("round {round}: parallel {:?} sequential {:?} keys {:?} +sort {:?} (rayon threads {})", par, sq, keys, sorted - keys, rayon::current_num_threads());
        }
    }
}

/// Whether the parallel state commit is on (default; `=0` turns it off; see the follower import):
/// the builder's QMDB root job then keys, encodes and sorts the leaves on
/// the worker pool instead of through the change set.
pub fn parallel_state_commit() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // On by default since round 43's loop82 (223-228k against 189-201k on
    // window 1 at 147,000 accounts a block, the follower's import 488-562 ms
    // against 605-690); `N42_PARALLEL_STATE_COMMIT=0` is the serial path.
    *ON.get_or_init(|| n42_env::flag("N42_PARALLEL_STATE_COMMIT", true))
}
