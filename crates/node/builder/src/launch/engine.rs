//! Engine node related functionality.

use crate::{
    common::{Attached, LaunchContextWith, WithConfigs},
    hooks::NodeHooks,
    rpc::{EngineShutdown, EngineValidatorAddOn, EngineValidatorBuilder, RethRpcAddOns, RpcHandle},
    setup::build_networked_pipeline,
    sync::{BackfillClientFor, BackfillContext, BackfillSyncBuilder, PipelineBackfill},
    AddOns, AddOnsContext, FullNode, LaunchContext, LaunchNode, Node, NodeAdapter,
    NodeBuilderWithComponents, NodeComponents, NodeComponentsBuilder, NodeHandle, NodeTypesAdapter,
    RethFullAdapter,
};
use alloy_consensus::BlockHeader;
use futures::{stream::FusedStream, stream_select, FutureExt, StreamExt};
use reth_chain_state::{CanonicalInMemoryStateWriter, InMemoryState};
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use reth_db::{database_metrics::DatabaseMetrics, Database};
use reth_engine_tree::{
    chain::{ChainEvent, FromOrchestrator},
    engine::{EngineApiKind, EngineApiRequest, EngineRequestHandler},
    launch::EngineOrchestratorBuilder,
    tree::TreeConfig,
};
use reth_engine_util::EngineMessageStreamExt;
use reth_exex::ExExManagerHandle;
use reth_network::{types::BlockRangeUpdate, NetworkSyncUpdater, SyncState};
use reth_network_api::BlockDownloaderProvider;
use reth_node_api::{
    BuiltPayload, ConsensusEngineHandle, FullNodeTypes, NodeTypes, NodeTypesWithDBAdapter,
};
use reth_node_core::{
    args::PruneConfigKind,
    dirs::{ChainPath, DataDirPath},
    exit::NodeExitFuture,
    primitives::Head,
};
use reth_node_events::node;
use reth_node_metrics::recorder::install_prometheus_recorder;
use reth_provider::{
    providers::{BlockchainProvider, NodeTypesForProvider},
    BlockNumReader, StorageSettingsCache,
};
use reth_rpc_layer::JwtSecret;
use reth_storage_overlay::OverlayManager;
use reth_tasks::TaskExecutor;
use reth_tokio_util::EventSender;
use reth_tracing::tracing::{debug, error, info, warn};
use std::{future::Future, pin::Pin, sync::Arc};
use tokio::sync::{mpsc::unbounded_channel, oneshot};
use tokio_stream::wrappers::UnboundedReceiverStream;

/// The engine node launcher.
///
/// `B` builds the engine's backfill, the staged pipeline unless set with
/// [`Self::with_backfill`].
#[derive(Debug)]
pub struct EngineNodeLauncher<B = PipelineBackfill> {
    /// The task executor for the node.
    pub ctx: LaunchContext,

    /// Temporary configuration for engine tree.
    /// After engine is stabilized, this should be configured through node builder.
    pub engine_tree_config: TreeConfig,

    // Builds the backfill the engine runs while far behind the chain.
    backfill: B,
}

impl EngineNodeLauncher {
    /// Create a new instance of the ethereum node launcher.
    pub const fn new(
        task_executor: TaskExecutor,
        data_dir: ChainPath<DataDirPath>,
        engine_tree_config: TreeConfig,
    ) -> Self {
        Self {
            ctx: LaunchContext::new(task_executor, data_dir),
            engine_tree_config,
            backfill: PipelineBackfill,
        }
    }
}

impl<B> EngineNodeLauncher<B> {
    async fn launch_node<N, DB, T, CB, AO>(
        self,
        target: NodeBuilderWithComponents<T, CB, AO>,
    ) -> eyre::Result<NodeHandle<NodeAdapter<T, CB::Components>, AO>>
    where
        N: Node<RethFullAdapter<DB, N>> + NodeTypesForProvider,
        DB: Database + DatabaseMetrics + Clone + Unpin + 'static,
        T: FullNodeTypes<
            Types = N,
            Provider = BlockchainProvider<NodeTypesWithDBAdapter<N, DB>>,
            DB = DB,
        >,
        CB: NodeComponentsBuilder<T>,
        AO: RethRpcAddOns<NodeAdapter<T, CB::Components>>
            + EngineValidatorAddOn<NodeAdapter<T, CB::Components>>,
        B: BackfillSyncBuilder<NodeTypesWithDBAdapter<N, DB>, BackfillClientFor<T, CB::Components>>,
    {
        let Self { ctx, engine_tree_config, mut backfill } = self;
        let NodeBuilderWithComponents {
            adapter: NodeTypesAdapter { database },
            rocksdb_provider,
            components_builder,
            add_ons: AddOns { hooks, exexs: installed_exex, add_ons },
            config,
        } = target;
        let NodeHooks { on_component_initialized, on_node_started, .. } = hooks;

        // Install the recorder before creating anything that registers metrics: metrics registered
        // earlier stay no-ops, and derived metrics cache their first instance for the process.
        install_prometheus_recorder();

        // Create the in-memory state of this node with the writer of its blocks, and the overlay
        // manager that will be shared across the provider and engine.
        let (in_memory_state, in_memory_state_writer) = InMemoryState::<N::Primitives>::new();
        // N42: `--engine.state-trie-overlay` (default off on a QMDB chain) chooses a manager
        // without the `state-ovly` worker pool, whose state reads walk the in-memory blocks.
        let state_trie_overlay = config.engine.state_trie_overlay_enabled(config.chain.genesis());
        let overlay_manager = if state_trie_overlay {
            OverlayManager::<N::Primitives>::with_worker_pool(
                in_memory_state,
                ctx.task_executor.state_trie_overlay_worker_pool(),
            )
        } else {
            OverlayManager::<N::Primitives>::without_state_trie_overlay(in_memory_state)
        };
        info!(target: "reth::cli", state_trie_overlay, "Overlay manager created");
        let disabled_stages = N::disabled_stages();

        // setup the launch context
        let ctx = ctx
            .with_configured_globals(engine_tree_config.reserved_cpu_cores())
            // load the toml config
            .with_loaded_toml_config(config)?
            // add resolved peers
            .with_resolved_peers()?
            // attach the database
            .attach(database.clone())
            // ensure certain settings take effect
            .with_adjusted_configs()
            // Create the provider factory with the shared overlay manager, letting the backfill
            // finish writes an earlier run left half-committed before the consistency check
            .with_provider_factory_and_recovery::<_, <CB::Components as NodeComponents<T>>::Evm>(
                overlay_manager.clone(),
                rocksdb_provider,
                disabled_stages,
                |factory| backfill.recover(factory),
            )
            .await?
            .inspect(|_| {
                info!(target: "reth::cli", "Database opened");
            })
            .with_prometheus_server().await?
            .inspect(|this| {
                debug!(target: "reth::cli", chain=%this.chain_id(), genesis=?this.genesis_hash(), "Initializing genesis");
            })
            .with_genesis()?
            .inspect(|this: &LaunchContextWith<Attached<WithConfigs<<T::Types as NodeTypes>::ChainSpec>, _>>| {
                info!(target: "reth::cli", "\n{}", this.chain_spec().display_hardforks());
                let settings = this.provider_factory().cached_storage_settings();
                let pruning_mode =
                    PruneConfigKind::from_config(&this.prune_config(), this.chain_spec().as_ref()).as_str();
                info!(target: "reth::cli", ?settings, ?pruning_mode, "Loaded storage settings");
            })
            .with_metrics_task();

        // Create the writer of the canonical in-memory state, starting from the headers stored in
        // the database, and the blockchain provider that reads that state. The engine changes it
        // through the writer.
        let canonical_in_memory_state_writer = CanonicalInMemoryStateWriter::new(
            ctx.provider_factory().chain_info_headers()?,
            in_memory_state_writer,
        );
        let blockchain_db = BlockchainProvider::with_canonical_in_memory_state(
            ctx.provider_factory().clone(),
            canonical_in_memory_state_writer.canonical_in_memory_state().clone(),
        );

        let ctx = ctx
            // passing FullNodeTypes as type parameter here so that we can build
            // later the components.
            .with_blockchain_db::<T, _>(move |_| Ok(blockchain_db))?
            .with_components(components_builder, on_component_initialized)
            .await?;

        // spawn exexs if any
        let maybe_exex_manager_handle = ctx.launch_exex(installed_exex).await?;

        // create pipeline
        let network_handle = ctx.components().network().clone();
        let network_client = network_handle.fetch_client().await?;
        let (consensus_engine_tx, consensus_engine_rx) = unbounded_channel();

        let node_config = ctx.node_config();

        // We always assume that node is syncing after a restart
        network_handle.update_sync_state(SyncState::Syncing);

        let max_block = ctx.max_block(network_client.clone()).await?;

        let static_file_producer = ctx.static_file_producer();
        let static_file_producer_events = static_file_producer.lock().events();
        info!(target: "reth::cli", "StaticFileProducer initialized");

        let consensus = Arc::new(ctx.components().consensus().clone());

        let pipeline = build_networked_pipeline(
            &ctx.toml_config().stages,
            network_client.clone(),
            consensus.clone(),
            ctx.provider_factory().clone(),
            ctx.task_executor(),
            ctx.sync_metrics_tx(),
            ctx.prune_config(),
            max_block,
            static_file_producer,
            ctx.components().evm_config().clone(),
            maybe_exex_manager_handle.clone().unwrap_or_else(ExExManagerHandle::empty),
            ctx.era_import_source(),
            disabled_stages,
        )?;

        // The new engine writes directly to static files. This ensures that they're up to the tip.
        pipeline.move_to_static_files()?;

        let pipeline_events = pipeline.events();

        let mut pruner_builder = ctx.pruner_builder();
        if let Some(exex_manager_handle) = &maybe_exex_manager_handle {
            pruner_builder =
                pruner_builder.finished_exex_height(exex_manager_handle.finished_height());
        }
        let pruner = pruner_builder.build_with_provider_factory(ctx.provider_factory().clone());
        let pruner_events = pruner.events();
        info!(target: "reth::cli", prune_config=?ctx.prune_config(), "Pruner initialized");

        let event_sender = EventSender::default();

        let beacon_engine_handle = ConsensusEngineHandle::new(consensus_engine_tx.clone());

        // The JWT secret is only used by the auth server, so don't read or create it when the auth
        // server is disabled.
        let jwt_secret = if ctx.node_config().rpc.disable_auth_server {
            JwtSecret::random()
        } else {
            ctx.auth_jwt_secret()?
        };

        let add_ons_ctx = AddOnsContext {
            node: ctx.node_adapter().clone(),
            config: ctx.node_config(),
            beacon_engine_handle: beacon_engine_handle.clone(),
            jwt_secret,
            engine_events: event_sender.clone(),
            sender_recovery_cache: ctx.sender_recovery_cache().cloned(),
        };
        let validator_builder = add_ons.engine_validator_builder();

        // Build the engine validator with all required components
        let engine_validator = validator_builder
            .clone()
            .build_tree_validator(&add_ons_ctx, engine_tree_config.clone(), overlay_manager.clone())
            .await?;

        // Create the consensus engine stream with optional reorg
        let reorg_overlay_manager = overlay_manager.clone();
        let consensus_engine_stream = UnboundedReceiverStream::from(consensus_engine_rx)
            .maybe_skip_fcu(node_config.debug.skip_fcu)
            .maybe_skip_new_payload(node_config.debug.skip_new_payload)
            .maybe_reorg(
                ctx.blockchain_db().clone(),
                ctx.components().evm_config().clone(),
                || async {
                    validator_builder
                        .build_tree_validator(
                            &add_ons_ctx,
                            engine_tree_config.clone(),
                            reorg_overlay_manager.clone(),
                        )
                        .await
                },
                node_config.debug.reorg_frequency,
                node_config.debug.reorg_depth,
            )
            .await?
            // Store messages _after_ skipping so that `replay-engine` command
            // would replay only the messages that were observed by the engine
            // during this run.
            .maybe_store_messages(node_config.debug.engine_api_store.clone());
        // N42: `N42_ENGINE_MESSAGE_TRACE=1` logs every engine message as the
        // engine's handler takes it off this stream. The leader's stall at a
        // tenure change (docs/FLEET7_PATH_AUDIT.md section 9) holds a newPayload
        // and a forkchoice for 8-11 s; beside the tree's own "Received new
        // payload" and "Forkchoice updated" lines this says whether they waited
        // before this stream was polled or inside the tree.
        let trace_engine_messages = std::env::var("N42_ENGINE_MESSAGE_TRACE").is_ok_and(|v| v == "1");
        let consensus_engine_stream = consensus_engine_stream.inspect(move |message| {
            if trace_engine_messages {
                info!(target: "reth::cli", %message, "engine message taken off the stream");
            }
        });
        // N42: `N42_STATE_READY_WITHOUT_MERGE` answers an own block before its
        // executed insert is sent (`executed_inserts::pending`). A forkchoice
        // naming such a block, or a payload on top of it, waits here until the
        // insert has been forwarded, so the tree holds the block first. The
        // stream stays in order: whatever follows a held message waits behind
        // it. Nothing is pending with the switch off.
        let consensus_engine_stream = consensus_engine_stream.then(|message| async move {
            let needs = match &message {
                reth_engine_primitives::BeaconEngineMessage::ForkchoiceUpdated { state, .. } => state.head_block_hash,
                reth_engine_primitives::BeaconEngineMessage::NewPayload { payload, .. } |
                reth_engine_primitives::BeaconEngineMessage::RethNewPayload { payload, .. } => {
                    reth_engine_primitives::ExecutionPayload::parent_hash(payload)
                }
            };
            if let Some(waited) = super::executed_inserts::pending::wait_for_insert(needs).await {
                debug!(target: "reth::cli", hash = %needs, waited_us = waited.as_micros() as u64, "engine message held for an own block's executed insert");
            }
            message
        });

        let engine_kind = if ctx.chain_spec().is_optimism() {
            EngineApiKind::OpStack
        } else {
            EngineApiKind::Ethereum
        };

        let (backfill_client, backfill_factory) =
            (network_client.clone(), ctx.provider_factory().clone());
        let mut orchestrator = EngineOrchestratorBuilder {
            engine_kind,
            consensus: Arc::new(super::invalid_latch::LatchingConsensus::new(
                consensus,
                super::invalid_latch::global(),
            )),
            client: network_client,
            incoming_requests: Box::pin(consensus_engine_stream),
            pipeline,
            pipeline_task_spawner: ctx.task_executor().clone(),
            provider: ctx.provider_factory().clone(),
            blockchain_db: ctx.blockchain_db().clone(),
            canonical_in_memory_state_writer,
            pruner,
            payload_builder: ctx.components().payload_builder_handle().clone(),
            // N42: the tree's validator and consensus set the invalid-header
            // latch before any first write to the tree's invalid-header cache
            // (`invalid_latch`); the backfill sets it when one is started.
            payload_validator: super::invalid_latch::LatchingValidator::new(
                engine_validator,
                super::invalid_latch::global(),
            ),
            overlay_manager,
            tree_config: engine_tree_config,
            sync_metrics_tx: ctx.sync_metrics_tx(),
            evm_config: ctx.components().evm_config().clone(),
            runtime: ctx.task_executor().clone(),
        }
        .build_with_backfill(|pipeline, runtime| {
            backfill
                .build(BackfillContext::new(pipeline, backfill_client, backfill_factory, runtime))
                .map(|backfill| {
                    super::invalid_latch::LatchingBackfill::new(
                        backfill,
                        super::invalid_latch::global(),
                    )
                })
        })?;

        info!(target: "reth::cli", "Consensus engine initialized");

        #[expect(clippy::needless_continue)]
        let events = stream_select!(
            event_sender.new_listener().map(Into::into),
            pipeline_events.map(Into::into),
            ctx.consensus_layer_events(),
            pruner_events.map(Into::into),
            static_file_producer_events.map(Into::into),
        );

        ctx.task_executor().spawn_critical_task(
            "events task",
            node::handle_events(
                Some(Box::new(ctx.components().network().clone())),
                Some(ctx.head().number),
                events,
            ),
        );

        let RpcHandle {
            rpc_server_handles,
            rpc_registry,
            engine_events,
            beacon_engine_handle,
            engine_shutdown: _,
        } = add_ons.launch_add_ons(add_ons_ctx).await?;

        // Create engine shutdown handle
        let (engine_shutdown, shutdown_rx) = EngineShutdown::new();

        // Run consensus engine to completion
        let initial_target = ctx.initial_backfill_target(disabled_stages)?;
        let mut built_payloads = ctx
            .components()
            .payload_builder_handle()
            .subscribe()
            .await
            .map_err(|e| eyre::eyre!("Failed to subscribe to payload builder events: {:?}", e))?
            .into_built_payload_stream()
            .fuse();

        let chainspec = ctx.chain_spec();
        let provider = ctx.blockchain_db().clone();
        let (exit, rx) = oneshot::channel();
        let terminate_after_backfill = ctx.terminate_after_initial_backfill();
        let startup_sync_state_idle = ctx.node_config().debug.startup_sync_state_idle;

        info!(target: "reth::cli", "Starting consensus engine");
        let consensus_engine = move |mut on_graceful_shutdown| async move {
            if let Some(initial_target) = initial_target {
                debug!(target: "reth::cli", %initial_target,  "start backfill sync");
                // network_handle's sync state is already initialized at Syncing
                orchestrator.start_backfill_sync(initial_target);
            } else if startup_sync_state_idle {
                network_handle.update_sync_state(SyncState::Idle);
            }

            let mut res = Ok(());
            let mut shutdown_rx = shutdown_rx.fuse();
            // N42: blocks the node executed itself, to insert without re-executing.
            let mut executed_inserts = super::executed_inserts::take_receiver();

            // advance the chain and await payloads built locally to add into the engine api
            // tree handler to prevent re-execution if that block is received as payload from
            // the CL
            // N42: the engine's messages reach the tree only through this loop. A
            // leader's own-block newPayload has sat 7-10 s between the handle and
            // the tree while the tree idled (loop147-148, a stack dump each): every
            // branch is timed, a slow one is a warning, and a tick guarantees the
            // orchestrator is polled again within a quarter second whatever woke
            // or failed to wake the task.
            let mut service_tick = tokio::time::interval(std::time::Duration::from_millis(250));
            service_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_branch_done = std::time::Instant::now();
            let mut last_tick = std::time::Instant::now();
            let mut loop_stats = EngineLoopStats::new();
            let slow_branch = |name: &str, started: std::time::Instant, since_previous: std::time::Duration| {
                let took = started.elapsed();
                if took > std::time::Duration::from_millis(300) || since_previous > std::time::Duration::from_secs(3) {
                    warn!(target: "reth::cli", branch = name, took_ms = took.as_millis() as u64, idle_before_ms = since_previous.as_millis() as u64, "engine service loop: a slow branch or a long idle");
                }
            };
            loop {
                tokio::select! {
                    _ = service_tick.tick() => {
                        // Nothing to do: the next iteration polls the orchestrator.
                        // A tick that comes late says the task itself was not
                        // polled for that long, whatever it was waiting on.
                        let gap = last_tick.elapsed();
                        if gap > std::time::Duration::from_secs(1) {
                            warn!(target: "reth::cli", gap_ms = gap.as_millis() as u64, "engine service loop: the tick came late; the task was not polled");
                        }
                        last_tick = std::time::Instant::now();
                        loop_stats.maybe_summarize();
                    }
                    event = orchestrator.next() => {
                        let branch_started = std::time::Instant::now();
                        let idle_before = branch_started.duration_since(last_branch_done);
                        let Some(event) = event else { break };
                        debug!(target: "reth::cli", "Event: {event}");
                        match event {
                            ChainEvent::BackfillSyncFinished => {
                                if terminate_after_backfill {
                                    debug!(target: "reth::cli", "Terminating after initial backfill");
                                    break
                                }
                                if startup_sync_state_idle {
                                    network_handle.update_sync_state(SyncState::Idle);
                                }
                            }
                            ChainEvent::BackfillSyncStarted => {
                                network_handle.update_sync_state(SyncState::Syncing);
                            }
                            ChainEvent::FatalError => {
                                error!(target: "reth::cli", "Fatal error in consensus engine");
                                res = Err(eyre::eyre!("Fatal error in consensus engine"));
                                break
                            }
                            ChainEvent::Handler(ev) => {
                                if let Some(head) = ev.canonical_header() {
                                    // Once we're progressing via live sync, we can consider the node is not syncing anymore
                                    network_handle.update_sync_state(SyncState::Idle);
                                    let head_block = Head {
                                        number: head.number(),
                                        hash: head.hash(),
                                        difficulty: head.difficulty(),
                                        timestamp: head.timestamp(),
                                        total_difficulty: chainspec.final_paris_total_difficulty()
                                            .filter(|_| chainspec.is_paris_active_at_block(head.number()))
                                            .unwrap_or_default(),
                                    };
                                    network_handle.update_status(head_block);

                                    let updated = BlockRangeUpdate {
                                        earliest: provider.earliest_block_number().unwrap_or_default(),
                                        latest: head.number(),
                                        latest_hash: head.hash(),
                                    };
                                    network_handle.update_block_range(updated);
                                }
                                event_sender.notify(ev);
                            }
                        }
                        loop_stats.record(0, branch_started.elapsed(), idle_before, None);
                        slow_branch("orchestrator", branch_started, idle_before);
                        last_branch_done = std::time::Instant::now();
                    }
                    Some(payload) = built_payloads.next(), if !built_payloads.is_terminated() => {
                        let branch_started = std::time::Instant::now();
                        let idle_before = branch_started.duration_since(last_branch_done);
                        let mut detail = None;
                        if let Some(executed_block) = payload.executed_block() {
                            detail = Some(executed_block.recovered_block.num_hash());
                            debug!(target: "reth::cli", block=?executed_block.recovered_block.num_hash(),  "inserting built payload");
                            orchestrator.handler_mut().handler_mut().on_event(EngineApiRequest::InsertExecutedBlock(executed_block).into());
                        }
                        loop_stats.record(1, branch_started.elapsed(), idle_before, detail.as_ref().map(|d| d as &dyn std::fmt::Debug));
                        slow_branch("built_payloads", branch_started, idle_before);
                        last_branch_done = std::time::Instant::now();
                    }
                    insert = async {
                        match executed_inserts.as_mut() {
                            Some(receiver) => receiver.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let branch_started = std::time::Instant::now();
                        let idle_before = branch_started.duration_since(last_branch_done);
                        match insert {
                            Some(insert) => {
                                let handed = match insert.block.downcast() {
                                    Ok(block) => {
                                        orchestrator.handler_mut().handler_mut().on_event(EngineApiRequest::InsertExecutedBlock(*block).into());
                                        true
                                    }
                                    Err(_) => false,
                                };
                                let _ = insert.done.send(handed);
                            }
                            // Every sender gone: nothing more will come this way.
                            None => executed_inserts = None,
                        }
                        loop_stats.record(2, branch_started.elapsed(), idle_before, None);
                        slow_branch("executed_insert", branch_started, idle_before);
                        last_branch_done = std::time::Instant::now();
                    }
                    shutdown_req = &mut shutdown_rx => {
                        if let Ok(req) = shutdown_req {
                            debug!(target: "reth::cli", "received engine shutdown request");
                            orchestrator.handler_mut().handler_mut().on_event(
                                FromOrchestrator::Terminate { tx: req.done_tx }.into()
                            );
                        }
                    }
                    _guard = &mut on_graceful_shutdown => {
                        // Shutdown signal received.
                        // Send Terminate so the engine OS thread can exit cleanly before we
                        // drop the orchestrator.
                        debug!(target: "reth::cli", "shutdown signal received, terminating engine");
                        let (done_tx, done_rx) = oneshot::channel();
                        orchestrator.handler_mut().handler_mut().on_event(
                            FromOrchestrator::Terminate { tx: done_tx }.into()
                        );
                        let _ = done_rx.await;
                        break;
                    }
                }
            }

            let _ = exit.send(res);
        };
        ctx.task_executor()
            .spawn_critical_with_graceful_shutdown_signal("consensus engine", consensus_engine);

        let engine_events_for_ethstats = engine_events.new_listener();

        let full_node = FullNode {
            evm_config: ctx.components().evm_config().clone(),
            pool: ctx.components().pool().clone(),
            network: ctx.components().network().clone(),
            provider: ctx.node_adapter().provider.clone(),
            payload_builder_handle: ctx.components().payload_builder_handle().clone(),
            task_executor: ctx.task_executor().clone(),
            config: ctx.node_config().clone(),
            data_dir: ctx.data_dir().clone(),
            add_ons_handle: RpcHandle {
                rpc_server_handles,
                rpc_registry,
                engine_events,
                beacon_engine_handle,
                engine_shutdown,
            },
        };
        // Notify on node started
        on_node_started.on_event(FullNode::clone(&full_node))?;

        ctx.spawn_ethstats(engine_events_for_ethstats).await?;

        let handle = NodeHandle {
            node_exit_future: NodeExitFuture::new(async { rx.await? }),
            node: full_node,
        };

        Ok(handle)
    }

    /// Returns this launcher with the engine's backfill built by `backfill`.
    pub fn with_backfill<B2>(self, backfill: B2) -> EngineNodeLauncher<B2> {
        let Self { ctx, engine_tree_config, .. } = self;
        EngineNodeLauncher { ctx, engine_tree_config, backfill }
    }
}

impl<N, DB, T, CB, AO, B> LaunchNode<NodeBuilderWithComponents<T, CB, AO>> for EngineNodeLauncher<B>
where
    T: FullNodeTypes<
        Types = N,
        DB = DB,
        Provider = BlockchainProvider<NodeTypesWithDBAdapter<N, DB>>,
    >,
    N: Node<RethFullAdapter<DB, N>> + NodeTypesForProvider,
    DB: Database + DatabaseMetrics + Clone + Unpin + 'static,
    CB: NodeComponentsBuilder<T> + 'static,
    AO: RethRpcAddOns<NodeAdapter<T, CB::Components>>
        + EngineValidatorAddOn<NodeAdapter<T, CB::Components>>
        + 'static,
    B: BackfillSyncBuilder<NodeTypesWithDBAdapter<N, DB>, BackfillClientFor<T, CB::Components>>
        + 'static,
{
    type Node = NodeHandle<NodeAdapter<T, CB::Components>, AO>;
    type Future = Pin<Box<dyn Future<Output = eyre::Result<Self::Node>> + Send>>;

    fn launch_node(self, target: NodeBuilderWithComponents<T, CB, AO>) -> Self::Future {
        Box::pin(self.launch_node(target))
    }
}

/// N42: the kinds of message the consensus engine loop handles, as logged.
const LOOP_KINDS: [&str; 3] = ["orchestrator", "built_payloads", "executed_insert"];

/// N42: per-message timing of the consensus engine loop (`n42.engine.loop`).
///
/// Fixed arrays only, no allocation in the hot path. A message at or above
/// `trace_ms` is logged on its own; every five seconds a summary line per kind
/// is logged. Observability only: nothing here changes what the loop does.
#[derive(Debug)]
struct EngineLoopStats {
    /// Messages at or above this many milliseconds are logged (0 = all).
    trace_ms: u64,
    /// Start of the current summary window.
    window_start: std::time::Instant,
    /// Messages handled in the window, per kind.
    count: [u64; 3],
    /// Total handling time in the window, per kind, in microseconds.
    total_us: [u64; 3],
    /// Longest handling time in the window, per kind, in microseconds.
    max_us: [u64; 3],
}

impl EngineLoopStats {
    /// Reads `N42_ENGINE_LOOP_TRACE_MS` (default 5).
    fn new() -> Self {
        let trace_ms = std::env::var("N42_ENGINE_LOOP_TRACE_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
        Self {
            trace_ms,
            window_start: std::time::Instant::now(),
            count: [0; 3],
            total_us: [0; 3],
            max_us: [0; 3],
        }
    }

    /// Records one handled message of `kind` (an index into `LOOP_KINDS`).
    fn record(
        &mut self,
        kind: usize,
        took: std::time::Duration,
        idle_before: std::time::Duration,
        detail: Option<&dyn std::fmt::Debug>,
    ) {
        let took_us = took.as_micros() as u64;
        self.count[kind] += 1;
        self.total_us[kind] += took_us;
        self.max_us[kind] = self.max_us[kind].max(took_us);
        let took_ms = took_us / 1000;
        if took_ms >= self.trace_ms {
            info!(
                target: "n42.engine.loop",
                kind = LOOP_KINDS[kind],
                took_ms,
                idle_before_ms = idle_before.as_millis() as u64,
                block = ?detail,
                "engine loop message"
            );
        }
        self.maybe_summarize();
    }

    /// Logs and resets the window once five seconds have passed.
    fn maybe_summarize(&mut self) {
        let window = self.window_start.elapsed();
        if window < std::time::Duration::from_secs(5) {
            return;
        }
        let window_us = (window.as_micros() as u64).max(1);
        let busy_us: u64 = self.total_us.iter().sum();
        let pct = |us: u64| us as f64 * 100.0 / window_us as f64;
        info!(
            target: "n42.engine.loop",
            window_s = 5,
            orchestrator_count = self.count[0],
            orchestrator_total_ms = self.total_us[0] / 1000,
            orchestrator_max_ms = self.max_us[0] / 1000,
            built_payloads_count = self.count[1],
            built_payloads_total_ms = self.total_us[1] / 1000,
            built_payloads_max_ms = self.max_us[1] / 1000,
            executed_insert_count = self.count[2],
            executed_insert_total_ms = self.total_us[2] / 1000,
            executed_insert_max_ms = self.max_us[2] / 1000,
            busy_pct = format!("{:.1}", pct(busy_us)),
            idle_pct = format!("{:.1}", 100.0 - pct(busy_us)),
            "engine loop summary"
        );
        self.window_start = std::time::Instant::now();
        self.count = [0; 3];
        self.total_us = [0; 3];
        self.max_us = [0; 3];
    }
}
