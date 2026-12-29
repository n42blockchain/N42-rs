// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ethereum Node types config.

//pub use crate::{payload::EthereumPayloadBuilder, EthereumEngineValidator};
//use crate::{EthEngineTypes, EthEvmConfig};
//use n42_engine_primitives::{N42PayloadAttributes, N42PayloadBuilderAttributes};
use alloy_eips::{eip7840::BlobParams, merge::EPOCH_SLOTS};
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use n42_header::{N42ChainSpec, N42Header};
use n42_qmdb_reth::{QmdbEngineValidatorBuilder, QmdbNodeState};
//use reth_ethereum_consensus::EthBeaconConsensus;
use crate::consensus::N42ConsensusBuilder;
use crate::network::N42NetworkBuilder;
//use crate::{N42EngineTypes, N42NodeAddOns, N42PayloadServiceBuilder};
use crate::N42PayloadServiceBuilder;
use crate::engine_types::{N42BuiltPayload, N42EngineTypes};
use crate::n42_evm::N42EvmConfig;
use crate::pool::{N42PooledTransaction, N42TransactionPool};
use crate::rpc::N42EthApiBuilder;
use n42_tx_types::{N42Primitives, N42TxEnvelope};
use reth_ethereum_engine_primitives::EthPayloadAttributes;
use reth_evm::{ConfigureEvm, NextBlockEnvAttributes};
use reth_network::{NetworkHandle, PeersInfo};
use reth_node_api::{FullNodeComponents, NodeAddOns, PrimitivesTy, TxTy};
use reth_node_builder::{
    components::{
        ComponentsBuilder, ExecutorBuilder,
        NetworkBuilder, PoolBuilder,
    },
    node::{FullNodeTypes, NodeTypes},
    rpc::{
        BasicEngineApiBuilder, BasicEngineValidatorBuilder, EngineValidatorAddOn, EthApiBuilder,
        PayloadValidatorBuilder, RethRpcAddOns, RpcAddOns, RpcHandle,
    },
    BuilderContext, DebugNode, Node, NodeAdapter, PayloadTypes,
};
use reth_provider::{providers::ProviderFactoryBuilder, CanonStateSubscriptions, EthStorage};
use reth_rpc_eth_types::{error::FromEvmError, EthApiError};
use reth_tracing::tracing::{debug, info};
use reth_transaction_pool::{
    blobstore::{DiskFileBlobStore, DiskFileBlobStoreConfig},
    CoinbaseTipOrdering, PoolTransaction, TransactionPool, TransactionValidationTaskExecutor,
};
use std::{default::Default, sync::Arc, time::SystemTime};

/// Type configuration for a regular Ethereum node.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct N42Node {
    /// The QMDB state this node commits to, on a chain that declares it.
    ///
    /// Shared by the payload builder and the engine validator, which is the
    /// point: a block this node builds is validated by this node next, and the
    /// two must read the same trees.
    qmdb: Option<QmdbNodeState>,
}

impl N42Node {
    /// A node committing to `qmdb`, or to reth's Merkle-Patricia trie when `None`.
    pub const fn with_qmdb(qmdb: Option<QmdbNodeState>) -> Self {
        Self { qmdb }
    }

    /// The QMDB state, if this node commits to one.
    pub const fn qmdb(&self) -> Option<&QmdbNodeState> {
        self.qmdb.as_ref()
    }

    /// Returns a [`ComponentsBuilder`] configured for a regular Ethereum node.
    pub fn components<Node>() -> ComponentsBuilder<
        Node,
        EthereumPoolBuilder,
        N42PayloadServiceBuilder<N42ConsensusBuilder>,
        N42NetworkBuilder,
        EthereumExecutorBuilder,
        N42ConsensusBuilder,
    >
    where
        Node: FullNodeTypes<Types: NodeTypes<ChainSpec = N42ChainSpec, Primitives = N42Primitives>>,
        <Node::Types as NodeTypes>::Payload: PayloadTypes<
            BuiltPayload = N42BuiltPayload,
            PayloadAttributes = EthPayloadAttributes,
        >,
    {
        Self::components_with(None)
    }

    /// Like [`Self::components`], with built blocks committing to `qmdb`.
    pub fn components_with<Node>(qmdb: Option<QmdbNodeState>) -> ComponentsBuilder<
        Node,
        EthereumPoolBuilder,
        N42PayloadServiceBuilder<N42ConsensusBuilder>,
        N42NetworkBuilder,
        EthereumExecutorBuilder,
        N42ConsensusBuilder,
    >
    where
        Node: FullNodeTypes<Types: NodeTypes<ChainSpec = N42ChainSpec, Primitives = N42Primitives>>,
        <Node::Types as NodeTypes>::Payload: PayloadTypes<
            BuiltPayload = N42BuiltPayload,
            PayloadAttributes = EthPayloadAttributes,
        >,
    {
        ComponentsBuilder::default()
            .node_types::<Node>()
            .pool(EthereumPoolBuilder::default())
            .executor(EthereumExecutorBuilder::default())
            .consensus(N42ConsensusBuilder)
            .payload(
                N42PayloadServiceBuilder::new(N42ConsensusBuilder).with_qmdb(qmdb),
            )
            .network(N42NetworkBuilder::default())
    }

    /// Instantiates the [`ProviderFactoryBuilder`] for an ethereum node.
    ///
    /// # Open a Providerfactory in read-only mode from a datadir
    ///
    /// See also: [`ProviderFactoryBuilder`] and
    /// [`ReadOnlyConfig`](reth_provider::providers::ReadOnlyConfig).
    ///
    /// ```ignore
    /// use reth_chainspec::MAINNET;
    /// use n42_engine_types::N42Node;
    ///
    /// let factory = N42Node::provider_factory_builder()
    ///     .open_read_only(MAINNET.clone(), "datadir")
    ///     .unwrap();
    /// ```
    ///
    /// # Open a Providerfactory manually with all required components
    ///
    /// ```ignore
    /// use reth_chainspec::ChainSpecBuilder;
    /// use reth_db::open_db_read_only;
    /// use n42_engine_types::N42Node;
    /// use reth_provider::providers::StaticFileProvider;
    /// use std::sync::Arc;
    ///
    /// let factory = N42Node::provider_factory_builder()
    ///     .db(Arc::new(open_db_read_only("db", Default::default()).unwrap()))
    ///     .chainspec(ChainSpecBuilder::mainnet().build().into())
    ///     .static_file(StaticFileProvider::read_only("db/static_files", false).unwrap())
    ///     .build_provider_factory();
    /// ```
    pub fn provider_factory_builder() -> ProviderFactoryBuilder<Self> {
        ProviderFactoryBuilder::default()
    }
}

impl NodeTypes for N42Node {
    type Primitives = N42Primitives;
    type ChainSpec = N42ChainSpec;
    type Storage = EthStorage<N42TxEnvelope, N42Header>;
    type Payload = N42EngineTypes;
}

/// Add-ons w.r.t. l1 ethereum.
///
/// `ValB` is the engine validator builder. reth's stock one is the default;
/// this node installs [`QmdbEngineValidatorBuilder`] so block validation checks
/// QMDB roots on a chain that declares them.
#[derive(Debug)]
pub struct EthereumAddOns<
    N: FullNodeComponents,
    EthB: EthApiBuilder<N>,
    PVB,
    ValB = BasicEngineValidatorBuilder<PVB>,
> {
    inner: RpcAddOns<N, EthB, PVB, BasicEngineApiBuilder<PVB>, ValB, crate::rpc_batch::ConcurrentBatchLayer>,
}

impl<N: FullNodeComponents, EthB: EthApiBuilder<N>, PVB, ValB> EthereumAddOns<N, EthB, PVB, ValB> {
    /// Create new add-ons with given RPC add-ons; batches of the RPC server
    /// run as [`crate::rpc_batch::ConcurrentBatchLayer`] says.
    pub fn new(
        inner: RpcAddOns<N, EthB, PVB, BasicEngineApiBuilder<PVB>, ValB>,
        batches: crate::rpc_batch::ConcurrentBatchLayer,
    ) -> Self {
        Self { inner: inner.with_rpc_middleware(batches) }
    }
}

impl<N, EthB, PVB, ValB> NodeAddOns<N> for EthereumAddOns<N, EthB, PVB, ValB>
where
    N: FullNodeComponents<
        Types: NodeTypes<
            ChainSpec: EthChainSpec + EthereumHardforks,
            Primitives = N42Primitives,
            Payload: reth_engine_primitives::EngineTypes<
                ExecutionData = alloy_rpc_types_engine::ExecutionData,
            >,
        >,
        Evm: ConfigureEvm<NextBlockEnvCtx = NextBlockEnvAttributes>,
    >,
    EthB: EthApiBuilder<N>,
    PVB: PayloadValidatorBuilder<N> + Clone,
    ValB: reth_node_builder::rpc::EngineValidatorBuilder<N>,
    BasicEngineApiBuilder<PVB>: reth_node_builder::rpc::EngineApiBuilder<N>,
    EthApiError: FromEvmError<N::Evm>,
{
    type Handle = RpcHandle<N, EthB::EthApi>;

    async fn launch_add_ons(
        self,
        ctx: reth_node_api::AddOnsContext<'_, N>,
    ) -> eyre::Result<Self::Handle> {
        self.inner.launch_add_ons(ctx).await
    }
}

impl<N, EthB, PVB, ValB> RethRpcAddOns<N> for EthereumAddOns<N, EthB, PVB, ValB>
where
    N: FullNodeComponents<
        Types: NodeTypes<
            ChainSpec: EthChainSpec + EthereumHardforks,
            Primitives = N42Primitives,
            Payload: reth_engine_primitives::EngineTypes<
                ExecutionData = alloy_rpc_types_engine::ExecutionData,
            >,
        >,
        Evm: ConfigureEvm<NextBlockEnvCtx = NextBlockEnvAttributes>,
    >,
    EthB: EthApiBuilder<N>,
    PVB: PayloadValidatorBuilder<N> + Clone,
    ValB: reth_node_builder::rpc::EngineValidatorBuilder<N>,
    BasicEngineApiBuilder<PVB>: reth_node_builder::rpc::EngineApiBuilder<N>,
    EthApiError: FromEvmError<N::Evm>,
{
    type EthApi = EthB::EthApi;

    fn hooks_mut(&mut self) -> &mut reth_node_builder::rpc::RpcHooks<N, Self::EthApi> {
        self.inner.hooks_mut()
    }
}

impl<N, EthB, PVB, ValB> EngineValidatorAddOn<N> for EthereumAddOns<N, EthB, PVB, ValB>
where
    N: FullNodeComponents,
    EthB: EthApiBuilder<N>,
    PVB: Send,
    BasicEngineApiBuilder<PVB>: reth_node_builder::rpc::EngineApiBuilder<N>,
    ValB: reth_node_builder::rpc::EngineValidatorBuilder<N>,
{
    type ValidatorBuilder = ValB;

    fn engine_validator_builder(&self) -> Self::ValidatorBuilder {
        self.inner.engine_validator_builder()
    }
}

impl<N> Node<N> for N42Node
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        EthereumPoolBuilder,
        N42PayloadServiceBuilder<N42ConsensusBuilder>,
        N42NetworkBuilder,
        EthereumExecutorBuilder,
        N42ConsensusBuilder,
    >;

    type AddOns = EthereumAddOns<
        NodeAdapter<N>,
        N42EthApiBuilder,
        crate::engine_validator::N42EngineValidatorBuilder,
        QmdbEngineValidatorBuilder<crate::engine_validator::N42EngineValidatorBuilder>,
    >;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        Self::components_with(self.qmdb.clone())
    }

    fn add_ons(&self) -> Self::AddOns {
        EthereumAddOns::new(RpcAddOns::new(
            N42EthApiBuilder,
            crate::engine_validator::N42EngineValidatorBuilder,
            BasicEngineApiBuilder::default(),
            QmdbEngineValidatorBuilder::new(self.qmdb.clone()),
            Default::default(),
            Default::default(),
        ), crate::rpc_batch::ConcurrentBatchLayer::from_process())
    }
}

impl<N: FullNodeComponents<Types = Self>> DebugNode<N> for N42Node {
    type RpcBlock = alloy_rpc_types_eth::Block<
        alloy_rpc_types_eth::Transaction<N42TxEnvelope>,
        alloy_rpc_types_eth::Header<N42Header>,
    >;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> n42_tx_types::Block {
        let alloy_rpc_types_eth::Block { header, transactions, withdrawals, .. } = rpc_block;
        alloy_consensus::Block {
            header: header.inner,
            body: alloy_consensus::BlockBody {
                transactions: transactions.into_transactions_vec().into_iter().map(|tx| tx.inner.into_inner()).collect(),
                ommers: Vec::new(),
                withdrawals,
            },
        }
    }

    fn local_payload_attributes_builder(
        chain_spec: &Self::ChainSpec,
    ) -> impl reth_node_api::PayloadAttributesBuilder<
        <Self::Payload as PayloadTypes>::PayloadAttributes,
        reth_node_api::HeaderTy<Self>,
    > {
        n42_engine_primitives::N42PayloadAttributesBuilder::new(Arc::new(chain_spec.clone()))
    }
}

/// A regular ethereum evm and executor builder.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct EthereumExecutorBuilder;

impl<Types, Node> ExecutorBuilder<Node> for EthereumExecutorBuilder
where
    Types: NodeTypes<ChainSpec = N42ChainSpec, Primitives = N42Primitives>,
    Node: FullNodeTypes<Types = Types>,
{
    type EVM = N42EvmConfig<N42ChainSpec>;

    async fn build_evm(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::EVM> {
        // The sender-recovery cache, as upstream's Ethereum node attaches it.
        // This builder never did, which is why `--engine.sender-recovery-cache`
        // measured inert twice on the seven-node fleet: reth consults the
        // cache on the EVM config at import, and this config had none, so
        // every transaction was recovered again on the worker pool -- the
        // same pool the ingest and the prewarmer recover on.
        // reth's evm2 factory; the plain transfer (`N42_FAST_TRANSFER`) is an
        // evm2 registry handler (`crate::fast_handler`).
        let mut evm_config = N42EvmConfig::new(ctx.chain_spec());
        if let Some(cache) = ctx.sender_recovery_cache() {
            evm_config = evm_config.with_sender_recovery_cache(cache.clone());
        }
        Ok(evm_config)
    }
}

/// A basic ethereum transaction pool.
///
/// This contains various settings that can be configured and take precedence over the node's
/// config.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct EthereumPoolBuilder {
    // TODO add options for txpool args
}

impl<Types, Node> PoolBuilder<Node, N42EvmConfig<N42ChainSpec>> for EthereumPoolBuilder
where
    Types: NodeTypes<ChainSpec = N42ChainSpec, Primitives = N42Primitives>,
    Node: FullNodeTypes<Types = Types>,
{
    type Pool = N42TransactionPool<Node::Provider, DiskFileBlobStore, N42EvmConfig<N42ChainSpec>>;

    async fn build_pool(self, ctx: &BuilderContext<Node>, evm_config: N42EvmConfig<N42ChainSpec>) -> eyre::Result<Self::Pool> {
        let data_dir = ctx.config().datadir();
        let pool_config = ctx.pool_config();

        let blob_cache_size = if let Some(blob_cache_size) = pool_config.blob_cache_size {
            blob_cache_size
        } else {
            // get the current blob params for the current timestamp, fallback to default Cancun
            // params
            let current_timestamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            let blob_params = ctx
                .chain_spec()
                .blob_params_at_timestamp(current_timestamp)
                .unwrap_or_else(BlobParams::cancun);

            // Derive the blob cache size from the target blob count, to auto scale it by
            // multiplying it with the slot count for 2 epochs: 384 for pectra
            (blob_params.target_blob_count * EPOCH_SLOTS * 2) as u32
        };

        let custom_config =
            DiskFileBlobStoreConfig::default().with_max_cached_entries(blob_cache_size);

        let blob_store = DiskFileBlobStore::open(data_dir.blobstore(), custom_config)?;
        // The 0x50 alternative-signature transaction, on a chain whose
        // genesis enables it; elsewhere the pool refuses the type.
        let alt_sig = reth_chainspec::qmdb::alt_sig_tx_enabled(ctx.chain_spec().genesis());
        n42_tx_types::set_alt_sig_enabled(alt_sig);
        // The 0x05 Falcon-512 transaction: admitted once the next block's
        // height reaches the genesis' `pqTxBlock` (`P1AdmissionValidator`).
        let pq_tx_block = reth_chainspec::qmdb::pq_tx_block(ctx.chain_spec().genesis())
            .map_err(|err| eyre::eyre!("refusing to start: {err}"))?;
        n42_tx_types::set_pq_tx_block(pq_tx_block);
        n42_tx_types::set_pq_tx_head(reth_provider::BlockNumReader::best_block_number(ctx.provider())?);
        // An N42-native chain admits no blob transaction at any fork, and
        // its pool, like gov5's, has no EIP-3860 initcode cap of its own
        // (`docs/PROTOCOL_CONFORMANCE_2026_11.md` D4, D5;
        // `N42PooledTransaction::ensure_max_init_code_size`).
        let native = reth_chainspec::qmdb::is_n42_native(ctx.chain_spec().genesis());
        n42_tx_types::set_n42_native(native);
        let profile1 = reth_chainspec::qmdb::is_profile1(ctx.chain_spec().genesis());
        n42_tx_types::p1_admission::set_profile1(profile1);
        // Profile 1's pool judges by the next block, one interval past the head.
        let evm_config = match n42_qmdb_reth::profile1::profile1(ctx.chain_spec().genesis())? {
            Some(config) => evm_config.ahead_by(config.block_interval_ms.div_ceil(1_000)),
            None => evm_config,
        };
        let mut validator = TransactionValidationTaskExecutor::eth_builder(ctx.provider().clone(), evm_config);
        if alt_sig {
            validator = validator.with_custom_tx_type(n42_tx_types::ALT_SIG_TX_TYPE_ID);
        }
        if pq_tx_block.is_some() {
            validator = validator.with_custom_tx_type(n42_tx_types::FALCON_TX_TYPE_ID);
        }
        if native {
            validator = validator.no_eip4844();
        }
        let validator = validator
            .kzg_settings(ctx.kzg_settings()?)
            .with_local_transactions_config(pool_config.local_transactions_config.clone())
            .set_tx_fee_cap(ctx.config().rpc.rpc_tx_fee_cap)
            .with_additional_tasks(ctx.config().txpool.additional_validation_tasks)
            .build_with_tasks::<N42PooledTransaction, _>(ctx.task_executor().clone(), blob_store.clone())
            // Profile 1: a type-4 transaction whose authority list recovers
            // to its own sender (stage 3, `authority_is_sender`), a legacy
            // transaction without a chain id (`chain_id`) and one whose
            // sender has code or a delegation (`sender_code`) are never
            // includable, so the pool refuses them on every path into it,
            // the reload of the persisted pool and the re-injection after a
            // reorg included (`crate::p1_admission`).
            .map(|validator| crate::p1_admission::P1AdmissionValidator::new(validator, profile1));

        let transaction_pool =
            reth_transaction_pool::Pool::new(validator, CoinbaseTipOrdering::default(), blob_store, pool_config);
        info!(target: "reth::cli", "Transaction pool initialized");

        // spawn txpool maintenance task
        {
            let pool = transaction_pool.clone();
            // The same stream `canonical_state_stream()` would give, over a
            // receiver whose backlog is visible: a follower's heap held the
            // decoded transactions of every block of a flood (4.2 GB), and
            // tokio's broadcast keeps a value for its slowest receiver. This
            // says when the maintenance task is that receiver.
            let chain_events = {
                let rx = ctx.provider().subscribe_to_canonical_state();
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    loop {
                        match rx.recv().await {
                            Ok(notification) => {
                                let behind = rx.len();
                                if behind > 8 {
                                    tracing::warn!(target: "reth::cli", behind, "canonical subscriber lag: txpool maintenance");
                                }
                                return Some((notification, rx));
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(target: "reth::cli", skipped, "txpool maintenance fell behind canonical notifications");
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                });
                // Profile 1, round 7 item 8: a sender whose delegation lands
                // in a canonical block loses its pooled transactions just
                // before the maintenance task sees that block
                // (`crate::p1_admission::evict_on_delegation`).
                let stream = crate::p1_admission::evict_on_delegation(
                    Box::pin(stream),
                    transaction_pool.clone(),
                    ctx.provider().clone(),
                    profile1,
                );
                futures_util::StreamExt::boxed(stream)
            };
            let client = ctx.provider().clone();
            // Only spawn backup task if not disabled
            if !ctx.config().txpool.disable_transactions_backup {
                // Use configured backup path or default to data dir
                let transactions_path = ctx
                    .config()
                    .txpool
                    .transactions_backup_path
                    .clone()
                    .unwrap_or_else(|| data_dir.txpool_transactions());

                let transactions_backup_config =
                    reth_transaction_pool::maintain::LocalTransactionBackupConfig::with_local_txs_backup(transactions_path);

                ctx.task_executor()
                    .spawn_critical_with_graceful_shutdown_signal(
                        "local transactions backup task",
                        |shutdown| {
                            reth_transaction_pool::maintain::backup_local_transactions_task(
                                shutdown,
                                pool.clone(),
                                transactions_backup_config,
                            )
                        },
                    );
            }

            // The gossiped ones, which the task above leaves out.
            if profile1 && !ctx.config().txpool.disable_transactions_backup {
                let file = data_dir.txpool_transactions().with_file_name(crate::gossip_backup::FILE);
                let pool = pool.clone();
                ctx.task_executor().spawn_critical_with_graceful_shutdown_signal("gossiped transactions backup task", |shutdown| {
                    crate::gossip_backup::keep(shutdown, pool, file, crate::gossip_backup::EVERY)
                });
            }

            // spawn the maintenance task
            ctx.task_executor().spawn_critical_task(
                "txpool maintenance task",
                reth_transaction_pool::maintain::maintain_transaction_pool_future(
                    client,
                    pool,
                    chain_events,
                    ctx.task_executor().clone(),
                    reth_transaction_pool::maintain::MaintainPoolConfig {
                        max_tx_lifetime: transaction_pool.config().max_queued_lifetime,
                        no_local_exemptions: transaction_pool
                            .config()
                            .local_transactions_config
                            .no_exemptions,
                        ..Default::default()
                    },
                ),
            );
            debug!(target: "reth::cli", "Spawned txpool maintenance task");
        }

        Ok(transaction_pool)
    }
}

/// A basic ethereum network builder.
#[derive(Debug, Default, Clone, Copy)]
#[allow(dead_code)] // kept as the stock network builder; not constructed today
pub struct EthereumNetworkBuilder {
    // TODO add closure to modify network
}

impl<Node, Pool> NetworkBuilder<Node, Pool> for EthereumNetworkBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec: reth_chainspec::Hardforks>>,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TxTy<Node::Types>>>
        + Unpin
        + 'static,
{
    type Network = NetworkHandle<
        reth_eth_wire_types::BasicNetworkPrimitives<
            PrimitivesTy<Node::Types>,
            reth_transaction_pool::PoolPooledTx<Pool>,
        >,
    >;

    async fn build_network(
        self,
        ctx: &BuilderContext<Node>,
        pool: Pool,
    ) -> eyre::Result<Self::Network> {
        let network = ctx.network_builder().await?;
        let handle = ctx.start_network(network, pool);
        info!(target: "reth::cli", enode=%handle.local_node_record(), "P2P networking initialized");
        Ok(handle)
    }
}

