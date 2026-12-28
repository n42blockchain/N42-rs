#![allow(missing_docs)]

#[global_allocator]
static ALLOC: reth_cli_util::allocator::Allocator = reth_cli_util::allocator::new_allocator();

use alloy_signer_local::PrivateKeySigner;
use clap::Parser;
use consensus_client::migrate::N42Migrate;
use consensus_client::miner::N42Miner;
use n42::engine_ext::{N42EngineApiServer, N42EngineExt};
use n42::consensus_ext::{
    ConsensusBeaconExt, ConsensusBeaconExtApiServer, ConsensusExt, ConsensusExtApiServer,
};
use n42::cli::Cli;
use n42_clique::UnverifiedBlock;
use n42_engine_primitives::N42PayloadAttributesBuilder;
use n42_engine_types::N42Node;
use n42_primitives::BLSPubkey;
use pubsub_mem::{publish, router_loop, Event, RouterMsg};
use n42_qmdb_reth::{state_scheme, N42ChainSpecParser, QmdbNodeState, StateScheme};
use reth_provider::{BlockHashReader, BlockNumReader, CanonStateSubscriptions};
use reth_node_builder::{FullNodeComponents, NodeHandle};
use reth_node_core::primitives::AlloyBlockHeader;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, error, info, warn};

const DEFAULT_BLOCK_TIME_SECS: u64 = 8;

/// N42's own `node` flags, beside reth's.
#[derive(Debug, Clone, Copy, clap::Args)]
struct N42Args {
    /// End in good order, with exit code 6, once a disk this node writes to
    /// has less than this many MiB free; its validator ends before it. 0
    /// turns it off.
    #[arg(long = "room", value_name = "MIB", default_value_t = n42_disk_room::DEFAULT_ROOM_MIB)]
    room: u64,
    /// Keep QMDB state history so `n42_getProof` proves past blocks: a
    /// block count (`N`, the last N persisted blocks), `all`, or `off`.
    /// Overrides `N42_QMDB_HISTORY`; an invalid value refuses to start.
    /// Needs a QMDB chain with the entry file (`docs/QMDB_HISTORY.md`).
    #[arg(long = "qmdb.history", value_name = "N|all|off", value_parser = parse_history_mode)]
    qmdb_history: Option<n42_qmdb_reth::history::HistoryMode>,
    /// Profile 1: run without a validator, for an explorer. Serves `debug`
    /// (reading only) and `trace` when --http.api or --ws.api name them,
    /// builds no block, listens for HTTP and WS on loopback only, and is
    /// driven by an `h2_validator --observer`, one validator to a layer, whose
    /// directory is a new one. Refused in a member's directory:
    /// with vote records, a halt file or a key (`*.key` but `node.key`) in the
    /// datadir, beside it or in a directory beside it.
    #[arg(long = "n42.explorer-node")]
    explorer_node: bool,
    /// TEST ONLY: with `N42_TEST_QMDB_MISLABEL_AT=<block>`, file that
    /// block's QMDB root with one bit flipped, once (a test chain only;
    /// `n42_qmdb_reth::test_mislabel`). Exists only in a `test-hooks` build.
    #[cfg(feature = "test-hooks")]
    #[arg(long = "test-qmdb-mislabel", hide = true)]
    test_qmdb_mislabel: bool,
}

/// The CLI's chain spec parser with the node's chain spec type
/// ([`n42_header::N42ChainSpec`], whose genesis header is an `N42Header`).
#[derive(Debug, Clone, Copy, Default)]
struct N42HeaderChainSpecParser;

impl reth_cli::chainspec::ChainSpecParser for N42HeaderChainSpecParser {
    type ChainSpec = n42_header::N42ChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = N42ChainSpecParser::SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<Self::ChainSpec>> {
        Ok(Arc::new(n42_header::N42ChainSpec::new(N42ChainSpecParser::parse(s)?)))
    }
}

/// `n42 init` on the node's own types ([`N42Node`]: `N42Header` storage), so
/// the genesis header written is the one the node serves and hashes.
fn profile1_init() -> eyre::Result<()> {
    n42::rpc_defaults::init_rpc_server_defaults();
    let mut cli = Cli::<N42HeaderChainSpecParser, N42Args>::parse();
    let runner = reth_cli_runner::CliRunner::try_default_runtime()?;
    let _guards = cli.init_tracing(&runner, reth_tracing::Layers::new())?;
    let n42::cli::Commands::Init(command) = cli.command else {
        return Err(eyre::eyre!("profile1_init runs only the init command"));
    };
    let runtime = runner.runtime();
    runner.run_blocking_until_ctrl_c(command.execute::<N42Node>(runtime))
}

fn parse_history_mode(raw: &str) -> Result<n42_qmdb_reth::history::HistoryMode, String> {
    n42_qmdb_reth::history::HistoryMode::parse(raw)
}

#[allow(clippy::iter_with_drain)] // the batch buffer is reused, so it is drained rather than consumed
fn main() {
    // Profile 1 checks the environment this process was exec'd with, before
    // this binary writes anything into it (`N42_PROFILE`'s knobs, the memory
    // defaults, RUST_BACKTRACE, RAYON_NUM_THREADS) or restarts itself for the
    // allocator: captured first. The restarted image sees the MALLOC_CONF it
    // set itself, which is the one form the check accepts.
    let exec_env = n42_qmdb_reth::profile1::ExecEnv::capture()
        .with_own_malloc_conf(Some(n42_qmdb_reth::profile1_memory::profile1_malloc_conf()));
    let process_args = n42::profile1_memory::process_args();
    // On a profile-1 genesis (`--chain` names one) the environment allowlist
    // and the flag rules hold before anything is applied: `N42_PROFILE` is
    // refused here, never applied. Checked again on the parsed chain below.
    if let Err(err) = n42_qmdb_reth::profile1::refuse_start(&exec_env, &process_args) {
        eprintln!("error: {err}");
        std::process::exit(2);
    }
    // Profile 1 sizes the allocator, its thread pools and caches for
    // 8-second blocks (docs/P1_MEMORY.md). jemalloc reads its options before
    // `main`, so a member started without them restarts itself once with
    // them in MALLOC_CONF (same pid and arguments), before anything else
    // runs. A flag or variable the operator set wins; `N42_P1_MEMORY=0`
    // turns all of it off; a chain without `n42Profile` is untouched.
    let p1_memory = n42_qmdb_reth::profile1_memory::MemoryDefaults::for_args(&process_args);
    if let Some(defaults) = &p1_memory
        && let Some(err) = n42_qmdb_reth::profile1_memory::reexec_with_malloc_conf(defaults)
    {
        eprintln!("n42: profile 1: could not restart with the allocator's options ({err}); keeping its defaults");
    }
    // `N42_PROFILE=x22`: the adopted knob set, for every knob the operator
    // left unset. First, before any knob is read (they are cached in
    // `OnceLock`s at first use) and before any thread exists.
    // SAFETY: no thread this program starts exists yet (the profile-1 check
    // above reads a file and the environment only), and nothing else reads
    // or writes the environment concurrently (the allocator read its
    // configuration before `main`; its background threads, on profile 1,
    // only return pages).
    unsafe { n42_env::profile::apply_or_exit("n42") };
    // Enable backtraces unless a RUST_BACKTRACE value has already been
    // explicitly provided. First, before this process spawns any thread or
    // moves the allocator's (`n42_core_layout::init` below).
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        // SAFETY: the first statement of `main`: no thread this program
        // starts exists yet, and nothing else in the process reads or writes
        // the environment concurrently (the allocator reads its
        // configuration once, at its own initialisation, before `main`).
        unsafe { std::env::set_var("RUST_BACKTRACE", "1") };
    }
    // 8 MiB of stack for every thread, unless RUST_MIN_STACK is set.
    if std::env::var_os("RUST_MIN_STACK").is_none() {
        // SAFETY: as above, no thread of this program exists yet.
        unsafe { std::env::set_var("RUST_MIN_STACK", "8388608") };
    }
    // `--cpu-cores N` sizes reth's runtime (tokio workers and every reth
    // pool); it sizes rayon's global pool too (QMDB roots, hashed state,
    // the chain parser's genesis root), unless RAYON_NUM_THREADS is set. Read
    // from the raw arguments: the parse below can already start that pool.
    // On a many-core box a sync or profile-1 node that leaves every pool at
    // the machine's size spends its time handing tiny tasks across all of
    // them (`docs/P1_CATCHUP_PERF.md`, step 5).
    if std::env::var_os("RAYON_NUM_THREADS").is_none()
        && let Some(cores) = n42::cpu_cores_arg(std::env::args())
    {
        // SAFETY: as above, no thread of this program exists yet.
        unsafe { std::env::set_var("RAYON_NUM_THREADS", cores.to_string()) };
    }
    // The command line, chain spec included (clap runs the chain parser
    // here), before any knob of the profile is read: the knobs a profile set
    // that need a genesis feature this chain lacks (`frameBlocks`) are
    // withdrawn again, so the profile never forces a chain feature. A
    // command without a chain withdraws them too. An operator's own
    // `N42_FRAME_BLOCKS=1` is left for `frame_blocks::init` to refuse.
    // Before it, profile 1's pool sizes and QMDB prefault knobs go into the
    // environment (rayon's pools follow RAYON_NUM_THREADS, and the chain
    // parser starts the global one); reth's pools and caches are set on the
    // parsed command.
    let mut p1_memory_set: Vec<String> = Vec::new();
    if let Some(defaults) = &p1_memory {
        // SAFETY: before any thread this program starts and before any of
        // the variables is read (the chain parser below is the first reader).
        p1_memory_set.extend(unsafe { n42_qmdb_reth::profile1_memory::set_env_defaults(defaults) });
        p1_memory_set.extend(std::env::var("MALLOC_CONF").ok().map(|conf| format!("MALLOC_CONF={conf}")));
    }
    // The node's RPC flag defaults (gzip/deflate request bodies), before
    // clap reads them.
    n42::rpc_defaults::init_rpc_server_defaults();
    let mut cli = Cli::<N42ChainSpecParser, N42Args>::parse();
    if let Some(defaults) = &p1_memory
        && let Some(node) = cli.as_node_command_mut()
    {
        p1_memory_set.extend(n42::profile1_memory::apply_to_node_command(
            defaults,
            &process_args,
            &mut node.engine,
            &mut node.db,
            &mut node.rpc.rpc_state_cache,
        ));
    }
    // Profile 1's pool limits, where the operator gave none.
    let pool_chain = cli.command.chain_spec().is_some_and(|spec| reth_chainspec::qmdb::is_profile1(&spec.genesis));
    if let Some(node) = cli.as_node_command_mut() {
        let set = n42::pool_defaults::apply_to_node_command(pool_chain, &process_args, &mut node.txpool);
        if !set.is_empty() {
            eprintln!("n42: profile 1 pool defaults: {}", set.join(", "));
        }
        if let Some(notice) = n42::pool_defaults::sender_limit_notice(pool_chain, &node.txpool) {
            eprintln!("n42: profile 1: {notice}");
        }
    }
    if let Some(cores) = p1_memory.as_ref().and_then(|defaults| defaults.cores) {
        // blst's verification pool (committee evidence in every header) is
        // one thread per CPU and has no setting: make it first, at this size.
        match n42_h2_primitives::bls::pool::size_verification_pool(cores) {
            Ok(threads) => p1_memory_set.push(format!("blst pool {threads}")),
            Err(err) => eprintln!("n42: profile 1: blst's pool keeps its size ({err})"),
        }
    }
    if !p1_memory_set.is_empty() {
        eprintln!("n42: profile 1 memory defaults: {} (N42_P1_MEMORY=0 turns them off)", p1_memory_set.join(", "));
    }
    let features = n42_env::profile::ChainFeatures {
        frame_blocks: cli
            .command
            .chain_spec()
            .is_some_and(|spec| reth_chainspec::qmdb::frame_blocks_enabled(&spec.genesis)),
    };
    // SAFETY: no thread of this program reads or writes the environment
    // concurrently. Parsing the command line is not thread-free on a QMDB
    // chain: the chain parser computes the genesis root, which can start
    // rayon's global pool (`N42_QMDB_PARALLEL_APPLY`), but those workers run
    // only the tree's hashing and are idle here; Rust's own environment
    // accesses are serialised by std's lock, and no C library code on them
    // calls `getenv` (audit 2026-10 E-9).
    unsafe { n42_env::profile::reconcile_and_report("n42", features) };
    // Profile 1 of the mixed production standard: the genesis is the only
    // source of consensus-visible values, so a variable or flag that could
    // change one refuses the start (every command with a chain: `node`,
    // `init`, ...); the block size bound is the genesis's `maxBlockBytes`.
    if let Some(spec) = cli.command.chain_spec() {
        if let Err(err) = n42_qmdb_reth::profile1::refuse_process_overrides(&spec.genesis, &exec_env) {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
        if let Some(bytes) = n42_qmdb_reth::profile1::max_block_bytes(&spec.genesis)
            && let Err(cap) = n42_engine_types::byte_budget::set_wire_cap(bytes)
        {
            eprintln!(
                "error: the block size cap was fixed at {cap} bytes before the genesis's maxBlockBytes {bytes} was read"
            );
            std::process::exit(2);
        }
    }
    // Every command that can create a datadir.
    if matches!(
        cli.command,
        n42::cli::Commands::Init(_)
            | n42::cli::Commands::InitState(_)
            | n42::cli::Commands::Node(_)
            | n42::cli::Commands::Import(_)
            | n42::cli::Commands::ImportEra(_)
            | n42::cli::Commands::Download(_)
            | n42::cli::Commands::Stage(_)
            | n42::cli::Commands::Prune(_)
    ) && let Some(spec) = cli.command.chain_spec()
        && reth_chainspec::qmdb::is_ethereum_network(spec)
    {
        eprintln!("error: chain {} is an Ethereum network; run it with the `reth` program", spec.chain);
        std::process::exit(2);
    }
    // AM39: on a profile-1 chain the genesis extraData must be the
    // configDigest of its config. `init`, `init-state` and every `node`
    // start refuse anything else (an empty extraData included) here, before
    // any datadir is opened; the parser above already refused a non-empty
    // wrong one. A started node also checks the stored genesis header.
    if matches!(
        cli.command,
        n42::cli::Commands::Init(_) | n42::cli::Commands::InitState(_) | n42::cli::Commands::Node(_)
    ) && let Some(spec) = cli.command.chain_spec()
        && let Err(err) = n42_qmdb_reth::profile1_digest::check_genesis_config_digest(&spec.genesis)
    {
        eprintln!("error: profile-1 genesis refused: {err}");
        std::process::exit(2);
    }
    if let n42::cli::Commands::Node(node) = &cli.command
        && node.engine.allow_unwind_canonical_header
    {
        eprintln!("error: --engine.allow-unwind-canonical-header is only for the `reth` program");
        std::process::exit(2);
    }
    // `init` on a profile-1 chain writes the genesis as the node stores it:
    // reth's `init` runs on Ethereum's node types, whose header has no
    // element 24, so the stored genesis would lack the zero
    // `mobileRegistryRoot` its hash covers (gov5 vector V1).
    if matches!(cli.command, n42::cli::Commands::Init(_))
        && cli.command.chain_spec().is_some_and(|spec| reth_chainspec::qmdb::is_profile1(&spec.genesis))
    {
        if let Err(err) = profile1_init() {
            eprintln!("Error: {err:?}");
            std::process::exit(1);
        }
        return;
    }
    // `N42_INGEST_VERIFY=shard` without a well-formed `N42_INGEST_SHARD=<i>/<n>`
    // would silently verify everything (or nothing); refuse to start instead.
    let ingest_mode = match n42_tx_types::ingest_verify_mode() {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };
    // `leader`, `shard` and frame gateways take a frame's word for a sender,
    // and the direct ingest skips the pool's checks: benchmark probes, refused
    // unless the operator acknowledges them with N42_BENCH_UNSAFE=1.
    let bench_unsafe = std::env::var("N42_BENCH_UNSAFE").ok();
    let gateways = std::env::var_os("N42_FRAME_GATEWAYS").is_some();
    let direct = n42_env::flag("N42_TX_INGEST_DIRECT", false);
    if let Some(refusal) = n42_tx_types::trusting_mode_refusal(ingest_mode, bench_unsafe.as_deref())
        .or_else(|| n42_tx_types::frame_gateways_refusal(gateways, bench_unsafe.as_deref()))
        .or_else(|| n42_tx_types::ingest_direct_refusal(direct, bench_unsafe.as_deref()))
    {
        eprintln!("error: {refusal}");
        std::process::exit(2);
    }
    let trusting_knobs = n42_tx_types::trusting_ingest_knobs(ingest_mode, direct, gateways);
    // `N42_CORE_LAYOUT=isolate`: split the node's affinity mask into the
    // build, critical and background sets before any thread is spawned, and
    // move this thread (and any the allocator already has) to the background
    // set, so tokio, reth's rayon pools, persistence and the engine inherit
    // it. The critical pools pin their own threads. Logged once tracing is up.
    // rayon's global pool is started here, before the split, so the sweep
    // puts its workers on the background set whatever the chain: started
    // lazily later, its workers inherit the mask of whichever thread uses it
    // first (a pinned build or critical thread) and compete with that set.
    // The genesis root used to start it during the parse above; a small
    // genesis root now stays on the calling thread (`small_apply_ops`), and
    // the E=1 bench lost 15% when it did.
    if n42_core_layout::layout().is_some() {
        let _ = rayon::current_num_threads();
    }
    let _ = n42_core_layout::init();
    // `N42_THP_DISABLE=1`: no transparent huge pages for this process. With
    // the box's THP at `always`, a fleet allocating ~45 GB of anonymous
    // memory drove 5.8M direct-compaction stalls that tore the page cache
    // out from under the importers' reads (round 39: the "first leg"
    // collapses, 0.7-0.8 s cycles, millions of major faults at 70 GB free).
    #[cfg(target_os = "linux")]
    if std::env::var("N42_THP_DISABLE").is_ok_and(|v| v == "1") {
        // SAFETY: prctl with PR_SET_THP_DISABLE takes no pointers.
        let rc = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1u64, 0u64, 0u64, 0u64) };
        if rc != 0 {
            eprintln!("could not disable transparent huge pages: {}", std::io::Error::last_os_error());
        }
    }
    reth_cli_util::sigsegv_handler::install();

    // A member's directory does not become an explorer node's.
    if let Some(node) = cli.as_node_command_mut().filter(|node| node.ext.explorer_node) {
        let datadir = node.datadir.clone().resolve_datadir(node.chain.chain());
        let refusal = match n42_qmdb_reth::explorer_node::member_file_near(datadir.data_dir()) {
            Ok(None) => None,
            Ok(Some(found)) => Some(format!("this is a member's directory, or an earlier build's: {}", found.display())),
            Err(err) => Some(format!("the directory cannot be checked for a member's files: {err}")),
        };
        if let Some(why) = refusal {
            eprintln!("error: {} refused: {why}", n42_qmdb_reth::explorer_node::FLAG);
            std::process::exit(2);
        }
    }

    // Too little room on a disk refuses the start before a database is opened.
    let log_dir = (cli.logs.log_file_max_files != Some(0)).then(|| cli.logs.log_file_directory.as_ref().to_path_buf());
    let mut room_guard = cli.as_node_command_mut().and_then(|node| {
        let datadir = node.datadir.clone().resolve_datadir(node.chain.chain());
        let guard = n42_disk_room::Guard::new(node.ext.room, n42::room::places(&datadir))?.only_tell(log_dir);
        Some((guard, datadir.data_dir().to_path_buf()))
    });
    if let Some(Err(line)) = room_guard.as_mut().map(|(guard, _)| guard.check_start()) {
        n42_disk_room::end(&line);
    }
    let layer_room = Arc::new(n42::room::LayerRoom::default());
    let node_room = Arc::clone(&layer_room);

    let (verification_tx, verification_rx) = mpsc::channel(100);
    let (broadcast_tx, _broadcast_rx) = broadcast::channel::<(UnverifiedBlock, Arc<Vec<BLSPubkey>>)>(100);
    let broadcast_tx_clone_for_miner = broadcast_tx.clone();

    // Create router channel for pubsub
    let (router_tx, router_rx) = mpsc::channel::<RouterMsg<UnverifiedBlock>>(100);
    let router_tx_clone = router_tx.clone();
    let router_tx_for_bridge = router_tx;
    let broadcast_rx_for_bridge = broadcast_tx.subscribe();

    // Shared consensus instance holder
    let consensus_holder: std::sync::Arc<
        std::sync::Mutex<
            Option<
                std::sync::Arc<
                    dyn reth_consensus::FullConsensus<n42_tx_types::N42Primitives>
                        + Send
                        + Sync,
                >,
            >,
        >,
    > = std::sync::Arc::new(std::sync::Mutex::new(None));
    let consensus_holder_clone = consensus_holder.clone();

    if let Err(err) =
        cli.run(async move |builder, n42_args: N42Args| {
            info!(target: "reth::cli", "Launching node");
            let looks = room_guard.is_some();
            if let Some((guard, datadir)) = room_guard.take() {
                n42::room::spawn(guard, datadir, &node_room)?;
            }
            let port_room = looks.then(|| Arc::clone(&node_room));
            for knob in &trusting_knobs {
                warn!(target: "reth::cli", knob = *knob, "trusting ingest mode accepted: this node admits transactions on a frame's word (benchmark only)");
            }
            // The own-build and follower stores are process-global queues
            // keyed by hash with fixed caps; a cap below the leader's layers
            // plus the build in flight and the one ahead means entries are
            // evicted while a later build may still look for them (the
            // fallback is a re-execution, not a fault, so this warns).
            //
            // On profile 1 the genesis fixes the leader schedule, and a build
            // chains on an own block only within one leader's tenure: the
            // layers that can be in flight are bounded by it (tenure 1: one),
            // not by the knob's default of 2.
            {
                let mut depth = n42_engine_types::direct_build::leader_layers::depth();
                if let Ok(Some(profile)) = n42_qmdb_reth::profile1::profile1(builder.config().chain.genesis()) {
                    depth = n42_engine_types::built_executions::scheduled_layer_depth(
                        depth,
                        profile.leader_tenure,
                        profile.validators.len(),
                    );
                }
                let mut caps = n42_engine_types::built_executions::store_caps();
                caps.extend(n42::follower_import::store_caps());
                for line in n42_engine_types::built_executions::undersized_stores(depth, &caps) {
                    warn!(target: "reth::cli", depth, "{line}");
                }
            }

            let genesis = builder.config().chain.genesis();
            if reth_chainspec::qmdb::is_n42_native(genesis) {
                for address in n42_qmdb_reth::storage_without_code(&genesis.alloc) {
                    warn!(target: "reth::cli", %address, "the genesis has an account with storage, nonce 0 and no code");
                }
            }

            // `--rpc.forwarder` on a HotStuff chain would answer the
            // forwarder's hash whatever the local pool said; refused
            // (`n42::rpc_forwarder`).
            n42::rpc_forwarder::check(
                builder.config().rpc.rpc_forwarder.as_ref().map(|url| url.as_str()),
                builder.config().chain.genesis(),
            )
            .map_err(|err| eyre::eyre!(err))?;

            // `deferredExecutionDepth` (docs/DEFERRED_DEPTH_2_DESIGN.md): a
            // malformed value or a depth this node does not run is refused here,
            // never read as depth 1 -- a depth-1 member of a depth-2 fleet
            // refuses every header.
            {
                let genesis = builder.config().chain.genesis();
                let depth = reth_chainspec::qmdb::check_deferred_execution_depth(genesis)
                    .map_err(|err| eyre::eyre!("genesis: {err}"))?;
                if let Some(at) = reth_chainspec::qmdb::deferred_execution_time(genesis) {
                    info!(target: "reth::cli", deferred_from = at, depth, "deferred execution: a header carries the result of its ancestor {depth} blocks back");
                }
            }

            // Start the pubsub router loop (must be inside async context)
            tokio::spawn(async move {
                debug!(target: "reth::cli", "Starting pubsub router loop");
                router_loop(router_rx).await;
            });

            // Bridge: forward messages from broadcast channel to pubsub router
            let mut broadcast_rx_for_bridge = broadcast_rx_for_bridge;
            tokio::spawn(async move {
                debug!(target: "reth::cli", "Starting broadcast-to-pubsub bridge");
                while let Ok((unverified_block, target_pubkeys)) = broadcast_rx_for_bridge.recv().await {
                    debug!(
                        target: "reth::cli",
                        block_number = unverified_block.blockbody.header().number(),
                        num_validators = target_pubkeys.len(),
                        "Broadcasting block to validators"
                    );
                    // Send to each validator's topic (pubkey hex)
                    for pubkey in target_pubkeys.iter() {
                        let topic = hex::encode(pubkey);
                        let event = Event {
                            topic: topic.clone(),
                            payload: unverified_block.clone(),
                        };
                        publish(&router_tx_for_bridge, event).await;
                        debug!(target: "reth::cli", ?topic, "Published block to validator topic");
                    }
                }
                debug!(target: "reth::cli", "Broadcast-to-pubsub bridge ended");
            });

            // Which state commitment this chain uses is declared in its genesis,
            // the same way gov5 reads it. A QMDB chain gets one forest, shared by
            // the payload builder and the engine validator, and persisted under
            // the datadir so a restart continues the same append history.
            let chain = builder.config().chain.clone();
            // TEST ONLY: the mislabel injector needs a `test-hooks` build,
            // the variable, the flag and a test chain; anything less refuses
            // the start (the variable is never quietly ignored).
            #[cfg(feature = "test-hooks")]
            let test_mislabel = n42_qmdb_reth::test_mislabel::configure(
                std::env::var(n42_qmdb_reth::test_mislabel::ENV).ok().as_deref(),
                n42_args.test_qmdb_mislabel,
                reth_chainspec::EthChainSpec::chain_id(&*chain),
            )
            .map_err(|err| eyre::eyre!(err))?;
            #[cfg(not(feature = "test-hooks"))]
            let test_mislabel: Option<u64> = match std::env::var_os(n42_qmdb_reth::test_mislabel::ENV) {
                Some(_) => {
                    return Err(eyre::eyre!(
                        "{} is set, but this binary was built without the test-hooks feature and has no injector",
                        n42_qmdb_reth::test_mislabel::ENV
                    ))
                }
                None => None,
            };
            let qmdb = match state_scheme(&chain.genesis) {
                StateScheme::Qmdb => {
                    let dir = builder.config().datadir().data_dir().join("qmdb");
                    info!(target: "reth::cli", dir = %dir.display(), "chain declares the QMDB state commitment");
                    // Before the launch writes a genesis: a datadir whose
                    // import did not finish, or was refused, starts nothing.
                    n42_qmdb_reth::import_sign::check_startable(&dir).map_err(|err| eyre::eyre!(err))?;
                    let state = QmdbNodeState::new(chain, dir);
                    // `--qmdb.history` overrides `N42_QMDB_HISTORY` (an
                    // invalid value of either refuses to start).
                    if let Some(mode) = n42_args.qmdb_history {
                        info!(target: "reth::cli", %mode, "QMDB history set on the command line");
                        state.set_history_mode(mode);
                    }
                    #[cfg(feature = "test-hooks")]
                    if let Some(block) = test_mislabel {
                        warn!(
                            target: "reth::cli", block, marker = n42_qmdb_reth::test_mislabel::MARKER_FILE,
                            "TEST ONLY: the QMDB mislabel injector is armed: this block's root will be filed with one bit flipped",
                        );
                        state.arm_test_mislabel(block);
                    }
                    Some(state)
                }
                StateScheme::Mpt => {
                    if test_mislabel.is_some() {
                        return Err(eyre::eyre!("the QMDB mislabel injector needs a QMDB chain"));
                    }
                    if n42_args.qmdb_history.is_some_and(|mode| mode.is_on()) {
                        return Err(eyre::eyre!("--qmdb.history needs a QMDB chain; this chain's genesis declares the MPT state commitment"));
                    }
                    None
                }
            };
            // Beside the rest of the start; waited for before the engine opens.
            let start_tables = n42_engine_types::start_tables::build_point_evaluation_tables()?;
            let qmdb_for_startup = qmdb.clone();
            let qmdb_before_launch = qmdb.clone();
            let qmdb_for_rpc = qmdb.clone();

            let NodeHandle {
                node,
                node_exit_future,
            } = builder
                // The node's header is `N42Header`; its chain spec wraps the
                // parsed one (same genesis hash) over that header.
                .map_chainspec(n42_header::N42ChainSpec::from)
                .node(N42Node::with_qmdb(qmdb))
                // Restore state and deferred results before engine/RPC launch.
                // A cold checkpoint can take seconds to read; an early payload
                // must not be permanently marked invalid while it is loading.
                .on_component_initialized(move |node| {
                    use reth_provider::ChainSpecProvider;
                    // AM39: the stored header 0 is this config's profile-1
                    // genesis (its hash) and its extraData is the config's
                    // configDigest. This hook runs once the database is open
                    // and before the engine and RPC launch, so an error here
                    // aborts the launch.
                    {
                        use reth_chainspec::EthChainSpec as _;
                        use reth_provider::HeaderProvider;
                        let chain_spec = node.provider.chain_spec();
                        let genesis = chain_spec.genesis().clone();
                        if reth_chainspec::qmdb::is_profile1(&genesis) {
                            // Profile 1's includability check on every block
                            // the engine executes, for the validator's Round-1
                            // gate (`n42Engine_includability`); before the
                            // engine launches.
                            if !n42_engine_types::p1_includability::install_observer(chain_spec.chain().id()) {
                                return Err(eyre::eyre!("the engine's executed-block observer was already installed"));
                            }
                            let stored = node
                                .provider
                                .sealed_header(0)?
                                .ok_or_else(|| eyre::eyre!("profile-1 genesis refused: no stored genesis header"))?;
                            n42_qmdb_reth::profile1_digest::check_stored_genesis_header(
                                &genesis,
                                stored.hash(),
                                &stored.extra_data,
                                chain_spec.genesis_hash(),
                            )
                            .map_err(|err| eyre::eyre!("profile-1 genesis refused: {err}"))?;
                            info!(target: "reth::cli", hash = %stored.hash(), "AM39: genesis header 0 checked, its extraData is the configDigest");
                        }
                    }
                    // The rules the head executes under, from the EVM
                    // configuration the node runs; on every start. A fork
                    // crossed while the node runs is not said again.
                    {
                        use reth_provider::HeaderProvider;
                        let number = node.provider.chain_info()?.best_number;
                        if let Some(head) = node.provider.sealed_header(number)? {
                            let rules = node.evm_config().execution_rules(head.timestamp, number);
                            info!(target: "reth::cli", head = number, head_time = head.timestamp, next_change = rules.next_change(), "execution rules: {rules}");
                        } else {
                            warn!(target: "reth::cli", head = number, "execution rules: unknown, the head has no header here");
                        }
                    }
                    if let Some(qmdb) = &qmdb_before_launch {
                        let durable_provider = node.provider.clone();
                        qmdb.set_durable_head_reader(move || {
                            use reth_provider::DatabaseProviderFactory;
                            use reth_db_api::transaction::DbTx;
                            let database = durable_provider.database_provider_ro().ok()?;
                            database.tx_ref().get::<reth_db_api::tables::StageCheckpoints>("Finish".to_owned())
                                .ok()?.map(|checkpoint| checkpoint.block_number)
                        });
                        let info = node.provider.chain_info()?;
                        let head_hash = node
                            .provider
                            .block_hash(info.best_number)?
                            .ok_or_else(|| eyre::eyre!("no hash for head block {}", info.best_number))?;
                        use reth_provider::{HeaderProvider, ReceiptProvider};
                        let head = node.provider.sealed_header(info.best_number)?
                            .ok_or_else(|| eyre::eyre!("no header for head block {}", info.best_number))?;
                        if head.hash() != head_hash {
                            return Err(eyre::eyre!("canonical head changed during QMDB startup"));
                        }
                        let chain_spec = node.provider.chain_spec();
                        let genesis = chain_spec.genesis();
                        if info.best_number > 0 && reth_chainspec::qmdb::deferred_execution_depth_at(genesis, head.timestamp) == 2 {
                            // The first child carries result(head-1), then the next
                            // carries result(head). Restore the frontier before QMDB
                            // initialisation can resume a compaction or migrate files.
                            let parent = node.provider.sealed_header(info.best_number - 1)?
                                .ok_or_else(|| eyre::eyre!("no header for deferred recovery parent {}", info.best_number - 1))?;
                            if parent.hash() != head.parent_hash {
                                return Err(eyre::eyre!("deferred recovery parent is not canonical"));
                            }
                            let state_root = if parent.number == 0 {
                                parent.state_root
                            } else {
                                qmdb.persisted_state_root(parent.number, parent.hash())?
                            };
                            let receipts = match node.provider.receipts_by_block(parent.hash().into())? {
                                Some(receipts) => receipts,
                                None if parent.transactions_root == alloy_consensus::EMPTY_ROOT_HASH => Vec::new(),
                                None => return Err(eyre::eyre!("missing receipts for deferred recovery parent {}", parent.number)),
                            };
                            let (receipts_root, logs_bloom) = n42_engine_types::hotstuff_consensus::gov5_receipt_root_bloom(&receipts);
                            let gas_used = receipts.last().map_or(0, |receipt| receipt.cumulative_gas_used);
                            qmdb.remember_checkpoint_parent((head.number, head.hash()), parent.hash(), state_root)?;
                            // AM25: the parent's requests hash is carried by the head's child,
                            // which does not exist yet: the parent is executed once more for it.
                            // Not known is not "no requests": a failed re-execution stops the start.
                            let deferred = parent.number > 0 && n42_engine_types::hotstuff_consensus::requests_hash_deferred(genesis);
                            let reexecuted = deferred.then(|| head_reexecution(&node.provider, node.evm_config(), parent.hash()));
                            let (requests_hash, _) = n42::recovery_fields::head_requests_and_gas(
                                reexecuted.map(|r| r.map_err(|err| err.to_string())),
                                gas_used,
                            ).map_err(|err| eyre::eyre!("deferred recovery parent {} ({}): {err}", parent.number, parent.hash()))?;
                            {
                                n42_engine_types::executed_fields::remember(parent.hash(),
                                    n42_engine_types::executed_fields::ExecutedFields { state_root, receipts_root, logs_bloom, gas_used, requests_hash });
                                info!(target: "reth::cli", block = parent.number, hash = %parent.hash(), "restored deferred execution parent result");
                            }
                        }
                        // Without deferred execution the head's header carries
                        // its own root: the restart's check when forest.roots
                        // lost the head's record (audit 2026-10 D-3).
                        if !reth_chainspec::qmdb::deferred_execution_active_at(genesis, head.timestamp) {
                            qmdb.expect_head_root((info.best_number, head_hash), head.state_root);
                        }
                        qmdb.initialize((info.best_number, head_hash))?;
                        info!(target: "reth::cli", block = info.best_number, %head_hash, "QMDB state ready");
                        // The blocks from the head down to the database's safe one are
                        // filed, so that a block of the head's height can be executed.
                        // One that cannot be filed is named and the start goes on; a
                        // database that cannot be read ends it.
                        if n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(genesis).is_ok() && qmdb.entries_in_file() {
                            use reth_provider::{BlockHashReader, ChainStateBlockReader, DatabaseProviderFactory};
                            let started = std::time::Instant::now();
                            let database = node.provider.database_provider_ro()?;
                            let safe = database.last_safe_block_number()?;
                            let header = |number: u64| node.provider.sealed_header(number).ok().flatten();
                            let (below, mut missing) = n42::below_head::to_file(
                                info.best_number,
                                safe,
                                |number| database.block_hash(number).ok().flatten(),
                                |number| {
                                    let own = header(number)?;
                                    if number == 0 || !reth_chainspec::qmdb::deferred_execution_active_at(genesis, own.timestamp) {
                                        return Some(own.state_root);
                                    }
                                    let depth = reth_chainspec::qmdb::deferred_execution_depth_at(genesis, own.timestamp);
                                    match header(number + depth).filter(|_| number + depth <= info.best_number) {
                                        Some(carrying) => Some(carrying.state_root),
                                        None => qmdb.persisted_state_root(number, own.hash()).ok(),
                                    }
                                },
                            );
                            let blocks: Vec<_> = below.iter().map(|block| (block.number, block.hash, block.root)).collect();
                            let (filed, left_out) = qmdb.restore_below_head(&blocks);
                            if let Some(((number, hash), why)) = left_out {
                                missing = Some((number, hash, why));
                            }
                            info!(target: "reth::cli", head = info.best_number, safe, filed, took_ms = started.elapsed().as_millis() as u64, "blocks below the head filed");
                            if let Some((block, hash, why)) = missing {
                                tracing::error!(target: "reth::cli", block, %hash, head = info.best_number, %head_hash, %why, "BLOCK BELOW THE HEAD NOT FILED: a block that replaces one at this height or below cannot be executed");
                            }
                        }
                        // A lagging CL may re-submit persisted blocks below this EL's
                        // recovered frontier. Their deferred results are committed in
                        // canonical depth-D descendant headers, not in their own header.
                        // Resolve misses without replaying QMDB or evicting live results.
                        let historical_provider = node.provider.clone();
                        let historical_genesis = genesis.clone();
                        n42_engine_types::executed_fields::set_historical_reader(move |hash| {
                            use reth_provider::DatabaseProviderFactory;
                            let database = historical_provider.database_provider_ro().ok()?;
                            let ancestor = database.header(*hash).ok()??;
                            if ancestor.hash_slow() != *hash { return None; }
                            if database.block_hash(ancestor.number).ok()? != Some(*hash) { return None; }
                            let requests_deferred = n42_engine_types::hotstuff_consensus::requests_hash_deferred(&historical_genesis);
                            if !reth_chainspec::qmdb::deferred_execution_active_at(&historical_genesis, ancestor.timestamp) {
                                return Some(n42_engine_types::executed_fields::fields_from_child_header_deferring_requests(&ancestor, requests_deferred));
                            }
                            let depth = u8::try_from(reth_chainspec::qmdb::deferred_execution_depth_at(&historical_genesis, ancestor.timestamp)).ok()?;
                            if !(1..=2).contains(&depth) { return None; }
                            let mut descendants = Vec::with_capacity(usize::from(depth));
                            for step in 1..=depth {
                                descendants.push(database.header_by_number(ancestor.number.checked_add(u64::from(step))?).ok()??);
                            }
                            let carrying = descendants.last()?;
                            if reth_chainspec::qmdb::deferred_execution_depth_at(&historical_genesis, carrying.timestamp) != u64::from(depth) { return None; }
                            n42_engine_types::executed_fields::fields_from_descendants_deferring_requests(&ancestor, &descendants, depth, requests_deferred)
                        });
                        // With HotStuff-2 finality the canonical head is the committed
                        // block, and a build on an ancestor of it is a stale request
                        // that would revert the state tree below the head.
                        if n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(node.provider.chain_spec().genesis()).is_ok() {
                            qmdb.set_refuse_stale_builds(true);
                            // The canonical head can run ahead of consensus onto a
                            // block that is never certified (a build ahead on the
                            // block this node just voted for makes it canonical); the
                            // next leader then builds on its high-QC block, an
                            // ancestor of that head (F5g5). The guard refuses only
                            // what lies below the committed block, which the
                            // validator's forkchoice gives as `safe` plus the
                            // deferred-execution depth (`safe` is the block whose
                            // execution a committed child carries, under the default
                            // `split` settlement tags; under `legacy` it is the
                            // committed block itself, and the floor is `safe`).
                            let provider = node.provider.clone();
                            let genesis = node.provider.chain_spec().genesis().clone();
                            // The validator's `N42_SETTLEMENT_TAGS` (h2-execution
                            // `settlement.rs`), read here too: under `legacy` the
                            // floor is `safe` itself.
                            let legacy_tags = std::env::var("N42_SETTLEMENT_TAGS").is_ok_and(|value| value.trim() == "legacy");
                            qmdb.set_committed_source(Some(std::sync::Arc::new(move || {
                                let safe = reth_provider::BlockIdReader::safe_block_num_hash(&provider).ok()??;
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map_or(0, |since| since.as_secs());
                                let depth = if reth_chainspec::qmdb::deferred_execution_active_at(&genesis, now) {
                                    reth_chainspec::qmdb::deferred_execution_depth_at(&genesis, now)
                                } else {
                                    0
                                };
                                // `safe` at the genesis floor: the committed block may be
                                // genesis itself (`n42_qmdb_reth::committed_floor`).
                                Some(n42_qmdb_reth::committed_floor_for(safe.number, depth, legacy_tags))
                            })));
                        }
                        // The QMDB state is registered as the state reader on every QMDB
                        // node: its persistence hook makes the delta log durable through a
                        // batch before the database commits it (`N42_QMDB_SETTLE_WAIT_MS`).
                        // `N42_QMDB_READS=verify|on`: the read view also answers or checks the
                        // providers' latest-state reads (docs/QMDB_UPGRADE_PLAN.md, stage 6).
                        if n42_qmdb_reth::register_state_reader(qmdb) {
                            info!(target: "reth::cli", "QMDB read view registered as the state reader");
                        }
                        n42_qmdb_reth::check_hashed_tables_setting().map_err(|err| eyre::eyre!(err))?;
                        if n42_qmdb_reth::n42_state::hashed_tables_off() {
                            info!(target: "reth::cli", "hashed state tables are not written; QMDB answers the latest state");
                        }
                        // The head's execution result, for the first header after a
                        // restart under deferred execution: before the fork the
                        // header carries it; past the fork the forest holds the root
                        // and the database the receipts.
                        {
                            // A head initialised from a state snapshot has no body, receipts
                            // or parent state: its fields are those its child, the anchor
                            // `n42-init-snapshot init --anchor` kept, carries.
                            let snapshot_head = if reth_chainspec::qmdb::deferred_execution_active_at(genesis, head.timestamp) {
                                let qmdb_dir = qmdb.snapshot_path().parent().map(std::path::Path::to_path_buf).unwrap_or_default();
                                n42::snapshot_anchor::head_fields(
                                    &qmdb_dir,
                                    (head.number, head.hash()),
                                    n42_engine_types::hotstuff_consensus::requests_hash_deferred(genesis),
                                )?
                            } else {
                                None
                            };
                            if let Some(fields) = snapshot_head {
                                let root = qmdb.root_of(&head.hash())
                                    .ok_or_else(|| eyre::eyre!("missing QMDB root for snapshot head {}", head.number))?;
                                if root != fields.state_root {
                                    return Err(eyre::eyre!("snapshot head {}: the forest's root {root} is not the anchor's carried root {}", head.number, fields.state_root));
                                }
                                info!(target: "reth::cli", block = head.number, gas_used = fields.gas_used, "snapshot head: executed fields filed from the anchor");
                                n42_engine_types::executed_fields::remember(head.hash(), fields);
                            } else if reth_chainspec::qmdb::deferred_execution_active_at(genesis, head.timestamp) {
                                let receipts = match node.provider.receipts_by_block(head.hash().into())? {
                                    Some(receipts) => receipts,
                                    None if head.transactions_root == alloy_consensus::EMPTY_ROOT_HASH => Vec::new(),
                                    None => return Err(eyre::eyre!("missing receipts for deferred recovery head {}", head.number)),
                                };
                                let (receipts_root, logs_bloom) = n42_engine_types::hotstuff_consensus::gov5_receipt_root_bloom(&receipts);
                                // The receipts' cumulative gas is what the transactions paid; the
                                // block's gas used, the deferred field, can differ from it (on
                                // Amsterdam EIP-8037's state gas makes an account-creating
                                // transfer pay ~205k while the block counts less): the
                                // re-execution below gives the block's own value where it runs.
                                let receipts_gas_used = receipts.last().map_or(0, |r| r.cumulative_gas_used);
                                {
                                    let state_root = qmdb.root_of(&head.hash())
                                        .ok_or_else(|| eyre::eyre!("missing QMDB root for recovery head {}", head.number))?;
                                    // AM25: on a profile-1 chain the head's requests hash is a
                                    // deferred field its child carries. No table keeps requests,
                                    // so the head is executed once more on its parent's state.
                                    let deferred = head.number > 0
                                        && n42_engine_types::hotstuff_consensus::requests_hash_deferred(genesis);
                                    let reexecuted = deferred.then(|| head_reexecution(&node.provider, node.evm_config(), head.hash()));
                                    // AM25: a requests hash not known is not "no requests":
                                    // filing the empty hash would refuse the child carrying the
                                    // head's real one. A failed re-execution stops the start.
                                    let (requests_hash, gas_used) = n42::recovery_fields::head_requests_and_gas(
                                        reexecuted.map(|r| r.map_err(|err| err.to_string())),
                                        receipts_gas_used,
                                    ).map_err(|err| eyre::eyre!("recovery head {} ({}): {err}", head.number, head.hash()))?;
                                    {
                                        if deferred && gas_used != receipts_gas_used {
                                            info!(target: "reth::cli", block = head.number, gas_used, receipts_gas_used, "recovery head: the block's gas used is not its receipts' cumulative gas; filing the block's");
                                        }
                                        n42_engine_types::executed_fields::remember(
                                            head.hash(),
                                            n42_engine_types::executed_fields::ExecutedFields { state_root, receipts_root, logs_bloom, gas_used, requests_hash },
                                        );
                                    }
                                }
                            } else {
                                n42_engine_types::executed_fields::seed_from_header(head.hash(), head.header());
                            }
                        }

                        // Follow the canonical chain so the persisted head keeps up with
                        // the database's. Lagging is tolerable — only the tip matters,
                        // and every tree in between was filed at validation.
                        // `on_canonical` is synchronous QMDB work, so the loop runs on
                        // a thread of its own with a blocking receiver rather than on a
                        // tokio worker; one receiver, so the order is kept.
                        let mut canonical = node.provider.subscribe_to_canonical_state();
                        let follower = qmdb.clone();
                        // Every applied head moves the mark below which
                        // execution results are dropped; this is the first.
                        n42_engine_types::executed_fields::note_applied_head(head.hash());
                        let follow = move || loop {
                            match canonical.blocking_recv() {
                                Ok(notification) => {
                                    let behind = canonical.len();
                                    if behind > 8 {
                                        warn!(target: "reth::cli", behind, "canonical subscriber lag: qmdb head follower");
                                    }
                                    let tip = notification.tip().hash();
                                    n42_engine_types::executed_fields::note_applied_head(tip);
                                    if let Err(error) = follower.on_canonical(tip) {
                                        // A notification the log cannot follow leaves it unable to
                                        // track the chain: stop rather than run on a log that a
                                        // restart would refuse (`N42_QMDB_CANONICAL_FATAL=0` keeps
                                        // the old log-and-continue). I/O on the log is retried by
                                        // the next head and stays a log line.
                                        if n42_qmdb_reth::canonical_fatal() && follower.is_fatal_canonical_error(&error, tip) {
                                            error!(
                                                target: "reth::cli",
                                                %error, block_hash = %tip,
                                                "QMDB head cannot follow the canonical chain; exiting (N42_QMDB_CANONICAL_FATAL=0 continues)"
                                            );
                                            std::process::exit(1);
                                        }
                                        error!(target: "reth::cli", %error, "QMDB head could not follow the canonical chain");
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                    warn!(target: "reth::cli", skipped, "QMDB head follower fell behind canonical notifications");
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        };
                        // A plain thread, not the runtime's blocking pool: a task
                        // there that never ends would hold up the runtime's shutdown.
                        std::thread::Builder::new()
                            .name("n42-qmdb-follow".into())
                            .spawn(follow)
                            .map_err(|err| eyre::eyre!("no thread for the QMDB head follower: {err}"))?;
                    }
                    match start_tables.join() {
                        Ok(Ok(took)) => info!(target: "reth::cli", ?took, "tables of precompile 0x0a are ready"),
                        other => warn!(target: "reth::cli", ?other, "tables of precompile 0x0a not built at the start; the first block that calls it builds them"),
                    }
                    Ok(())
                })
                .extend_rpc_modules(move |ctx| {
                    let consensus = ctx.node().consensus().clone();
                    let provider = ctx.provider().clone();

                    // Store consensus reference for later use
                    *consensus_holder_clone.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(std::sync::Arc::new(consensus.clone()));

                    let beacon_ext = ConsensusBeaconExt {
                        consensus: consensus.clone(),
                        provider: provider.clone(),
                        verification_tx,
                        router_tx: router_tx_clone,
                    };
                    let ext = ConsensusExt {
                        consensus,
                        provider,
                    };

                    // The raw getPayload, beside the Engine API on the auth
                    // transport. See `engine_ext`.
                    let raw_endpoint = std::env::var("N42_PAYLOAD_SERVE")
                        .ok()
                        .and_then(|addr| addr.parse::<std::net::SocketAddr>().ok());
                    // The canonical head minus the last persisted block:
                    // two reads of the in-memory state's trackers, no lock
                    // held across anything. Before the first persistence
                    // the in-memory chain itself is counted.
                    let in_memory = ctx.provider().canonical_in_memory_state();
                    let persisted_state = in_memory.clone();
                    let in_memory_blocks: n42::engine_ext::InMemoryBlocks = std::sync::Arc::new(move || {
                        match in_memory.get_persisted_num_hash() {
                            Some(persisted) => in_memory.get_canonical_block_number().saturating_sub(persisted.number),
                            None => in_memory.canonical_chain().count() as u64,
                        }
                    });
                    // The last persisted block: the tracker's, or before the
                    // first persistence of this run the database tip (the
                    // head less the blocks held in memory).
                    let persisted_block: n42::engine_ext::PersistedBlock = std::sync::Arc::new(move || {
                        match persisted_state.get_persisted_num_hash() {
                            Some(persisted) => persisted.number,
                            None => persisted_state
                                .get_canonical_block_number()
                                .saturating_sub(persisted_state.canonical_chain().count() as u64),
                        }
                    });
                    // Canonical blocks by range, as RLP, for the validator's
                    // range serving (in-memory and persisted alike: the
                    // provider answers both). Stops at the first block not
                    // held and once the byte bound is reached.
                    let range_provider = ctx.provider().clone();
                    let blocks_by_range: n42::engine_ext::BlocksByRange =
                        std::sync::Arc::new(move |start, count, max_bytes| {
                            let mut out = Vec::new();
                            let mut bytes = 0usize;
                            for number in start..start.saturating_add(count) {
                                let Ok(Some(block)) = reth_provider::BlockReader::block_by_number(&range_provider, number) else {
                                    break;
                                };
                                let rlp = alloy_rlp::encode(&block);
                                bytes = bytes.saturating_add(rlp.len());
                                out.push(rlp.into());
                                if bytes >= max_bytes {
                                    break;
                                }
                            }
                            out
                        });
                    // A committed range in one call (`catchup_import`), where
                    // `catchup_import::method` offers it.
                    let import_range = {
                        use reth_provider::ChainSpecProvider;
                        let rules = ctx.node().consensus().without_header_signatures().map(|lean| {
                            let lean = std::sync::Arc::new(lean);
                            let links = lean.clone();
                            n42::catchup_import::RunRules {
                                lean,
                                full: ctx.node().consensus().clone(),
                                prefetch: std::sync::Arc::new(move |parents| links.prefetch_committee_links(parents)),
                            }
                        });
                        let provider = ctx.provider().clone();
                        let evm_config = ctx.node().evm_config().clone();
                        n42::catchup_import::method(provider, evm_config, qmdb_for_rpc.clone(), rules, ctx.provider().chain_spec())
                    };
                    // Profile 1: a block whose includability verdict is not
                    // stored has it computed from the block and its parent's
                    // state, so a missing verdict withholds a vote only while
                    // the block or its parent is not held here.
                    let includability: Option<n42::engine_ext::IncludabilityOnDemand> = {
                        use reth_chainspec::EthChainSpec as _;
                        use reth_provider::ChainSpecProvider;
                        let chain_spec = ctx.provider().chain_spec();
                        reth_chainspec::qmdb::is_profile1(chain_spec.genesis()).then(|| {
                            let provider = ctx.provider().clone();
                            let chain_id = chain_spec.chain().id();
                            let compute: n42::engine_ext::IncludabilityOnDemand = std::sync::Arc::new(move |hash| {
                                use n42_engine_types::p1_includability as p1;
                                let state = std::cell::RefCell::new(None);
                                p1::verdict_or_compute(
                                    hash,
                                    || -> Result<_, String> {
                                        let Some(block) = reth_provider::BlockReader::recovered_block(
                                            &provider,
                                            hash.into(),
                                            reth_provider::TransactionVariant::NoHash,
                                        )
                                        .map_err(|err| err.to_string())?
                                        else {
                                            return Ok(None);
                                        };
                                        let parent = reth_provider::StateProviderFactory::state_by_block_hash(
                                            &provider,
                                            block.header().parent_hash,
                                        )
                                        .map_err(|err| err.to_string())?;
                                        *state.borrow_mut() = Some(parent);
                                        let header = block.header();
                                        let ctx = p1::BlockContext {
                                            chain_id,
                                            base_fee: header.base_fee_per_gas.unwrap_or_default(),
                                            gas_limit: header.gas_limit,
                                        };
                                        let senders = block.senders().to_vec();
                                        Ok(Some((ctx, block.body().transactions.clone(), senders)))
                                    },
                                    |sender| {
                                        let state = state.borrow();
                                        let Some(state) = state.as_ref() else {
                                            return Err("no parent state".to_owned());
                                        };
                                        let account = reth_provider::AccountReader::basic_account(&**state, &sender)
                                            .map_err(|err| err.to_string())?;
                                        Ok(account.map_or_else(p1::ParentAccount::default, |account| p1::ParentAccount {
                                            nonce: account.nonce,
                                            balance: account.balance,
                                            has_code: account
                                                .bytecode_hash
                                                .is_some_and(|code| code != alloy_primitives::KECCAK256_EMPTY),
                                        }))
                                    },
                                )
                            });
                            compute
                        })
                    };
                    // The validator's committed marker (`n42Engine_committed`),
                    // read by the deferred-execution log queries below: kept
                    // only for a block canonical here, and only forward.
                    let committed_marker = std::sync::Arc::new(n42::deferred_logs::CommittedMarker::default());
                    let committed = {
                        let headers = ctx.provider().clone();
                        n42::engine_ext::marker_writer(committed_marker.clone(), move |number| {
                            reth_provider::BlockHashReader::block_hash(&headers, number).ok().flatten()
                        })
                    };
                    // Profile 1: gossiped transactions enter the pool as
                    // external ones, by a method of their own on the
                    // authenticated transport only; `eth_sendRawTransaction`
                    // stays the users' door (`gossip_admission`).
                    let add_gossiped: Option<n42::engine_ext::AddGossiped> = {
                        use reth_provider::ChainSpecProvider;
                        reth_chainspec::qmdb::is_profile1(ctx.provider().chain_spec().genesis()).then(|| {
                            let pool = ctx.pool().clone();
                            let add: n42::engine_ext::AddGossiped = std::sync::Arc::new(move |transactions| {
                                let pool = pool.clone();
                                Box::pin(async move {
                                    n42_engine_types::gossip_admission::add_gossiped(&pool, transactions).await
                                })
                            });
                            add
                        })
                    };
                    // What a build started now would draw on: the queue when
                    // it feeds the builder, the pool's pending ones otherwise.
                    let ready_pool = ctx.pool().clone();
                    // The queue gives a count only, no name for the set.
                    let ready_transactions: n42::engine_ext::ReadyTransactionsRead = std::sync::Arc::new(move || {
                        match n42_tx_queue::global::<n42_engine_types::N42PooledTransaction>() {
                            Some(queue) => n42::engine_ext::ReadyTransactions { count: queue.usable() as u64, state: None },
                            None => n42::engine_ext::ReadyTransactions::of(
                                reth_transaction_pool::TransactionPool::pending_transactions(&ready_pool)
                                    .iter()
                                    .map(|transaction| *transaction.hash()),
                            ),
                        }
                    });
                    let engine_ext = N42EngineExt {
                        payloads: ctx.node().payload_builder_handle().clone(),
                        raw_endpoint,
                        in_memory_blocks: Some(in_memory_blocks),
                        persisted_block: Some(persisted_block),
                        room: port_room,
                        ready_transactions: Some(ready_transactions),
                        committed: Some(committed),
                        blocks_by_range: Some(blocks_by_range),
                        import_range,
                        includability,
                        add_gossiped,
                    };

                    // A QMDB chain proves state from the forest: `n42_getProof`
                    // (QMDB twig proofs at persisted blocks, from the history
                    // `N42_QMDB_HISTORY` keeps), and `eth_getProof` -- whose
                    // Merkle-Patricia proofs would not verify against a QMDB
                    // header -- refused with a pointer to it.
                    let qmdb_dir = qmdb_for_rpc
                        .as_ref()
                        .and_then(|qmdb| qmdb.snapshot_path().parent().map(std::path::Path::to_path_buf));
                    if let Some(qmdb) = qmdb_for_rpc {
                        use reth_provider::ChainSpecProvider;
                        let genesis = ctx.provider().chain_spec().genesis().clone();
                        let root_offset: n42::qmdb_proof_ext::RootOffset = std::sync::Arc::new(move |timestamp| {
                            if reth_chainspec::qmdb::deferred_execution_active_at(&genesis, timestamp) {
                                reth_chainspec::qmdb::deferred_execution_depth_at(&genesis, timestamp)
                            } else {
                                0
                            }
                        });
                        let finish_provider = ctx.provider().clone();
                        let persisted: n42::qmdb_proof_ext::PersistedHead = std::sync::Arc::new(move || {
                            use reth_db_api::transaction::DbTx;
                            use reth_provider::DatabaseProviderFactory;
                            let database = finish_provider.database_provider_ro().ok()?;
                            database
                                .tx_ref()
                                .get::<reth_db_api::tables::StageCheckpoints>("Finish".to_owned())
                                .ok()?
                                .map(|checkpoint| checkpoint.block_number)
                        });
                        let proofs = n42::qmdb_proof_ext::QmdbProofExt {
                            state: qmdb,
                            provider: ctx.provider().clone(),
                            root_offset,
                            persisted,
                        };
                        use n42::qmdb_proof_ext::QmdbProofApiServer;
                        ctx.modules.merge_configured(proofs.into_rpc())?;
                        ctx.modules.replace_configured(n42::qmdb_proof_ext::eth_get_proof_refusal())?;
                        ctx.auth_module.replace_auth_methods(n42::qmdb_proof_ext::eth_get_proof_refusal())?;
                        info!(target: "reth::cli", "QMDB proof namespace enabled (n42_getProof); eth_getProof refused");
                        // The execution witness is the same trie's nodes:
                        // refused too (`docs/RPC_SURFACE_NATIVE.md`).
                        if ctx.modules.module_config().contains_any(&reth_rpc_server_types::RethRpcModule::Debug) {
                            ctx.modules.replace_configured(n42::native_rpc::execution_witness_refusal())?;
                        }
                    }

                    // AM41: on a profile-1 chain a default build refuses head
                    // rewinds (`debug_setHead`) on every transport that serves
                    // the debug namespace; only a `test-hooks` build keeps
                    // reth's handler.
                    #[cfg(not(feature = "test-hooks"))]
                    {
                        use reth_provider::ChainSpecProvider;
                        if reth_chainspec::qmdb::is_profile1(ctx.provider().chain_spec().genesis())
                            && ctx.modules.module_config().contains_any(&reth_rpc_server_types::RethRpcModule::Debug)
                        {
                            ctx.modules.replace_configured(n42::native_rpc::rewind_refusal())?;
                            info!(target: "reth::cli", methods = ?n42::native_rpc::REWIND_METHODS, "profile 1: head rewinds refused");
                        }
                    }

                    // EIP-7910 `eth_config`: reth's handler on an Ethereum
                    // chain (upstream's node merges it, ours did not); gov5's
                    // refusal on a native one, whose fork schedule the EIP
                    // cannot express (`n42::native_rpc`).
                    {
                        use reth_provider::ChainSpecProvider;
                        use reth_rpc_server_types::RethRpcModule;
                        if reth_chainspec::qmdb::is_n42_native(ctx.provider().chain_spec().genesis()) {
                            ctx.modules.merge_if_module_configured(RethRpcModule::Eth, n42::native_rpc::eth_config_refusal())?;
                        } else {
                            use reth_rpc_eth_api::helpers::config::{EthConfigApiServer, EthConfigHandler};
                            let handler = EthConfigHandler::new(ctx.provider().clone(), ctx.node().evm_config().clone());
                            ctx.modules.merge_if_module_configured(RethRpcModule::Eth, handler.into_rpc())?;
                        }
                    }

                    // An explorer traces every transaction of a block with
                    // `debug_traceTransaction`; reth replays the block's prefix for
                    // each one (O(n^2) a block). Answer from one block trace
                    // instead (`n42::trace_cache`, docs/EXPLORER_RPC_PERF.md).
                    if ctx.modules.module_config().contains_any(&reth_rpc_server_types::RethRpcModule::Debug) {
                        use n42::trace_cache::{trace_block_fn, trace_tx_fn, BlockTraceCache, LocateFn, TraceCacheConfig, TxLocation};
                        let config = TraceCacheConfig::from_env();
                        if config.max_txs > 0 {
                            let debug = ctx.registry.debug_api();
                            let locate_provider = ctx.provider().clone();
                            let locate: LocateFn = std::sync::Arc::new(move |hash| {
                                let provider = locate_provider.clone();
                                Box::pin(async move {
                                    tokio::task::spawn_blocking(move || {
                                        use reth_provider::{BlockBodyIndicesProvider, TransactionsProvider};
                                        let (_, meta) = provider.transaction_by_hash_with_meta(hash).ok()??;
                                        let indices = provider.block_body_indices(meta.block_number).ok()??;
                                        Some(TxLocation {
                                            block_hash: meta.block_hash,
                                            index: meta.index as usize,
                                            block_txs: indices.tx_count as usize,
                                        })
                                    })
                                    .await
                                    .ok()
                                    .flatten()
                                })
                            });
                            let trace_block =
                                trace_block_fn(debug.clone(), ctx.config().rpc.rpc_max_tracing_requests);
                            let trace_tx = trace_tx_fn(debug);
                            let cache = std::sync::Arc::new(BlockTraceCache::new(config, locate, trace_block, trace_tx));
                            ctx.modules.replace_configured(cache.into_rpc())?;
                            info!(target: "reth::cli", max_txs = config.max_txs, min_block_txs = config.min_block_txs,
                                "debug_traceTransaction answered from block traces (N42_TRACE_BLOCK_CACHE_TXS=0 turns it off)");
                        }
                    }

                    // Deferred execution: header N+d carries block N's logsBloom,
                    // while reth's log paths gate block N on header N's. Log
                    // queries with an address or topic are answered by
                    // `n42::deferred_logs` (gate on header N+d, none when it is
                    // not canonical yet; filters and subscriptions kept there);
                    // installed before the snapshot gate, which wraps it.
                    {
                        use reth_provider::ChainSpecProvider;
                        let genesis = ctx.provider().chain_spec().genesis().clone();
                        let profile1 = reth_chainspec::qmdb::is_profile1(&genesis);
                        if profile1 || reth_chainspec::qmdb::deferred_execution_time(&genesis).is_some() {
                            let depth = reth_chainspec::qmdb::deferred_execution_depth(&genesis).unwrap_or(1);
                            let limits = n42::deferred_logs::Limits {
                                max_blocks_per_filter: ctx.config().rpc.rpc_max_blocks_per_filter.0,
                                max_logs_per_response: ctx.config().rpc.rpc_max_logs_per_response.0.map(|max| max as usize),
                            };
                            let source: std::sync::Arc<dyn n42::deferred_logs::LogSource> = std::sync::Arc::new(
                                n42::deferred_logs::RethLogSource(ctx.registry.eth_api().clone()),
                            );
                            let logs = std::sync::Arc::new(
                                n42::deferred_logs::DeferredLogs::new(source, depth, !profile1, limits)
                                    .with_marker(committed_marker),
                            );
                            n42::deferred_logs::install(ctx.modules, logs.clone())?;
                            n42::deferred_logs::install_auth(ctx.auth_module, logs)?;
                            info!(target: "reth::cli", depth, "deferred execution: log filters gate block N on header N+depth's bloom; latest and log subscriptions follow the committed marker");
                        }
                    }

                    // Block rewards with an index of their own over the chain, on the
                    // public transports only.
                    if n42::rpc_forwarder::is_hotstuff_chain(ctx.config().chain.genesis()) {
                        n42::reward_rpc::install(ctx.modules)?;
                    }

                    // CP1 section 7: `n42_lowestAvailableBlock` on every node; on
                    // one initialised from a snapshot, no history below it (no
                    // dummy header, body or state served; -32010 instead).
                    // Installed last, so it wraps every handler above.
                    {
                        let lookup: std::sync::Arc<dyn n42::snapshot_gate::ChainLookup> =
                            std::sync::Arc::new(n42::snapshot_gate::ProviderLookup(ctx.provider().clone()));
                        // A real header below H+1 rendered as reth's eth namespace does,
                        // from the header store (reth's handler reads the block).
                        let header_rpc: n42::snapshot_gate::HeaderRpc = {
                            let eth = ctx.registry.eth_api().clone();
                            let headers = ctx.provider().clone();
                            std::sync::Arc::new(move |number| {
                                use reth_rpc_eth_api::{EthApiTypes, RpcConvert};
                                let sealed = reth_provider::HeaderProvider::sealed_header(&headers, number).ok()??;
                                let header = eth.converter().convert_header(sealed, None).ok()?;
                                serde_json::to_value(header).ok()
                            })
                        };
                        let gate = n42::snapshot_gate::install(ctx.modules, lookup, qmdb_dir.as_deref(), header_rpc)?;
                        // The validator asks it over the auth transport, so a peer's
                        // range or by-hash request below the snapshot is answered as
                        // for an unknown block.
                        ctx.auth_module.merge_auth_methods(n42::snapshot_gate::lowest_available_module(gate.clone()))?;
                        if let Some(bounds) = gate.bounds() {
                            info!(target: "reth::cli", head = bounds.head, headers_from = bounds.headers_from,
                                "snapshot-initialised node: no history below the snapshot (-32010)");
                        }
                    }

                    // now we merge our extension namespace into all configured transports
                    ctx.auth_module.merge_auth_methods(ext.into_rpc())?;
                    ctx.auth_module.merge_auth_methods(engine_ext.into_rpc())?;
                    ctx.modules.merge_configured(beacon_ext.into_rpc())?;
                    if n42_args.explorer_node {
                        n42::explorer_node::install(ctx.modules, ctx.auth_module)?;
                        info!(target: "reth::cli", debug = ?n42::explorer_node::DEBUG_METHODS, "explorer node: builds nothing, debug reads only");
                    }
                    let chain_id = format!("0x{:x}", ctx.config().chain.chain().id());
                    let mut pq = jsonrpsee::RpcModule::new(());
                    pq.register_method("n42_getPQCapabilities", move |_, _, _| {
                        serde_json::json!({
                            "protocol": "n42-pq-v1", "transactionType": "0x05", "algorithm": "Falcon-512",
                            "signatureEncoding": "padded-666", "publicKeyMode": 0, "chainId": chain_id,
                            "enabled": n42_tx_types::pq_tx_admitted(),
                        })
                    })?;
                    ctx.modules.merge_configured(pq)?;

                    info!(target: "reth::cli", "consensus rpc extension enabled");

                    Ok(())
                })
                .launch_with_debug_capabilities()
                .await?;

            // The layout (or its fallback), and `N42_BACKGROUND_NICE` on
            // reth's persistence thread (`save_blocks` runs there), which
            // exists from the launch on.
            n42_core_layout::log_once();
            let reniced = n42_core_layout::lower_threads_named(&["persistence"]);
            if let Some(priority) = n42_core_layout::background_priority() {
                info!(target: "n42::core_layout", %priority, reniced, "background priority on reth's persistence thread");
            }

            // `N42_FRAME_BLOCKS=1` (docs/BREAKTHROUGH_DESIGN.md step 1): whole
            // frames in the builder, frame-tree roots, frame descriptions on
            // the road. Refused outright on a chain whose genesis does not set
            // `frameBlocks`: the node would build blocks no other node accepts.
            if n42_engine_types::frame_blocks::init(reth_chainspec::qmdb::frame_blocks_enabled(node.chain_spec().genesis()))
                .map_err(|err| eyre::eyre!(err))?
            {
                info!(target: "reth::cli", "frame blocks on: the builder pulls whole frames and roots are frame trees");
            }

            // Get the stored consensus instance
            let consensus = consensus_holder
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .ok_or_else(|| eyre::eyre!("the consensus instance was not set by the RPC hook"))?;

            let node_config_dev = node.config.clone().dev();
            // The forest can only be restored once the database is open and the
            // head is known, which is now; and it has to be ready before anything
            // produces or validates a block, which is what follows.
            // `N42_HASHED_TABLES=off` needs a registered QMDB reader; a chain without QMDB has
            // none, so the setting is refused before anything is persisted without its state.
            if qmdb_for_startup.is_none() {
                n42_qmdb_reth::check_hashed_tables_setting().map_err(|err| eyre::eyre!(err))?;
            }
            // A state masking suffix leaves the hashed-state version behind the database tip,
            // and a view built at restart holds no journals to answer behind its head.
            // The node builder forces the suffix to 0 on a QMDB chain, so the configured value only
            // matters on a chain without QMDB.
            let qmdb_chain = reth_chainspec::qmdb::state_scheme(node.chain_spec().genesis())
                == reth_chainspec::qmdb::StateScheme::Qmdb;
            if n42_qmdb_reth::n42_state::hashed_tables_off()
                && !qmdb_chain
                && node.config.engine.num_state_masking_blocks > 0
            {
                return Err(eyre::eyre!(
                    "N42_HASHED_TABLES=off needs --engine.num-state-masking-blocks 0 (got {}): the QMDB read view answers at the database tip",
                    node.config.engine.num_state_masking_blocks
                ));
            }

            // The canonical notification channel's backlog: the notifications
            // tokio still holds because some receiver has not read them (each
            // keeps a whole block alive). Sampled every 5 s; logged when non-zero,
            // otherwise once a minute.
            {
                let in_memory = node.provider.canonical_in_memory_state();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                    let mut last_log: Option<std::time::Instant> = None;
                    loop {
                        tick.tick().await;
                        let slots = in_memory.canon_notification_backlog();
                        metrics::gauge!("n42_canon_notification_backlog").set(slots as f64);
                        let quiet_for = last_log.map(|at| at.elapsed());
                        if slots > 0 || quiet_for.is_none_or(|d| d >= std::time::Duration::from_secs(60)) {
                            last_log = Some(std::time::Instant::now());
                            info!(target: "n42.canon", slots, "canonical notification backlog");
                        }
                    }
                });
            }

            // QMDB health: `n42_qmdb_forest_poisoned` is 1 once the forest has
            // refused further applies (the node stalls rather than diverge), and
            // `n42_qmdb_unchecked_restart` is 1 when this run started on a tree
            // that was not checked against the root recorded for its head. Both
            // are sticky for the run; each is logged once, at error level, when
            // it first turns 1. A chain without QMDB exports neither.
            //
            // The entry store's growth (`docs/QMDB_COMPACTION_DESIGN.md` 3.7):
            // the entry file's bytes, its slots in all and still live, the
            // offsets' and the key index's heap, the file's sealed chunks, the
            // compacted twigs' bytes in `entries.relocated`, the bytes punched
            // (stage 3), and
            // `n42_qmdb_entry_bytes_per_live_slot` ((file + relocated - punched) / live),
            // logged once at warn level
            // when it passes `N42_QMDB_ENTRY_BYTES_PER_LIVE_ALARM` (default
            // 2000, 0 disables). A tick that finds the forest lock held skips
            // these gauges rather than wait.
            if let Some(qmdb) = qmdb_for_startup.clone() {
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
                    let mut poisoned_seen = false;
                    let mut unchecked_seen = false;
                    let bytes_per_live_alarm: u64 = n42_env::parse("N42_QMDB_ENTRY_BYTES_PER_LIVE_ALARM", 2000);
                    let mut bytes_per_live_warned = false;
                    let mut ticks = 0u64;
                    loop {
                        tick.tick().await;
                        ticks += 1;
                        // `poisoned()` answers None while the forest lock is held,
                        // so a reason once seen is latched rather than re-read.
                        if !poisoned_seen
                            && let Some(reason) = qmdb.poisoned() {
                                poisoned_seen = true;
                                error!(target: "reth::cli", %reason, "QMDB forest is poisoned; state applies are refused");
                            }
                        if !unchecked_seen
                            && let Some(reason) = qmdb.unchecked_restart() {
                                unchecked_seen = true;
                                error!(target: "reth::cli", %reason, "QMDB restarted on a tree not checked against its recorded head root");
                            }
                        metrics::gauge!("n42_qmdb_forest_poisoned").set(if poisoned_seen { 1.0 } else { 0.0 });
                        metrics::gauge!("n42_qmdb_unchecked_restart").set(if unchecked_seen { 1.0 } else { 0.0 });
                        if let Some(stats) = qmdb.entry_stats() {
                            let per_live = stats.bytes_per_live_slot();
                            metrics::gauge!("n42_qmdb_entry_file_bytes").set(stats.file_bytes as f64);
                            metrics::gauge!("n42_qmdb_entry_total_slots").set(stats.total_slots as f64);
                            metrics::gauge!("n42_qmdb_entry_live_slots").set(stats.live_slots as f64);
                            metrics::gauge!("n42_qmdb_offsets_bytes").set(stats.offsets_bytes as f64);
                            metrics::gauge!("n42_qmdb_index_bytes").set(stats.index_bytes as f64);
                            metrics::gauge!("n42_qmdb_entry_chunks").set(stats.chunks as f64);
                            metrics::gauge!("n42_qmdb_entry_relocated_bytes").set(stats.relocated_bytes as f64);
                            metrics::gauge!("n42_qmdb_entry_punched_bytes").set(stats.punched_bytes as f64);
                            metrics::gauge!("n42_qmdb_entry_bytes_per_live_slot").set(per_live as f64);
                            // With the entry compaction running (`N42_QMDB_COMPACT=1`), the
                            // same numbers once a minute in the log, for a fleet leg to read.
                            let (rounds, twigs, written, punched) = qmdb.entry_compaction_totals();
                            if rounds > 0 && ticks.is_multiple_of(6) {
                                info!(
                                    target: "n42.qmdb",
                                    per_live,
                                    file_bytes = stats.file_bytes,
                                    relocated_bytes = stats.relocated_bytes,
                                    punched_bytes = stats.punched_bytes,
                                    live_slots = stats.live_slots,
                                    total_slots = stats.total_slots,
                                    offsets_bytes = stats.offsets_bytes,
                                    rounds, twigs, written, punched,
                                    "QMDB entry store",
                                );
                            }
                            if bytes_per_live_alarm > 0 && per_live > bytes_per_live_alarm && !bytes_per_live_warned {
                                bytes_per_live_warned = true;
                                warn!(
                                    target: "n42.qmdb",
                                    per_live,
                                    alarm = bytes_per_live_alarm,
                                    file_bytes = stats.file_bytes,
                                    relocated_bytes = stats.relocated_bytes,
                                    live_slots = stats.live_slots,
                                    total_slots = stats.total_slots,
                                    "the QMDB entry store holds more bytes per live slot than N42_QMDB_ENTRY_BYTES_PER_LIVE_ALARM; it grows with the append history (docs/QMDB_COMPACTION_DESIGN.md)",
                                );
                            }
                        }
                    }
                });
            }

            // The frame road's bounds (`docs/MATURITY_HARDENING_2026_10.md` 6.4):
            // `n42_road_taken_frames` is how many taken frames the road still
            // remembers (bounded by `N42_ROAD_TAKEN_BOUND=1`, else by
            // `N42_ROAD_TAKEN_MAX`), `n42_road_oversize_frames_total` the frames
            // refused for a gas above the block gas limit. Both read 0 while
            // the road is off.
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
                loop {
                    tick.tick().await;
                    let road = n42_tx_queue::road_stats().unwrap_or_default();
                    metrics::gauge!("n42_road_taken_frames").set(road.taken_frames as f64);
                    metrics::counter!("n42_road_oversize_frames_total").absolute(road.refused_oversize);
                }
            });

            // A chained build that waits for an ancestor to reach the engine is
            // woken by the canonical chain's changes instead of polling, and the
            // own-block layers the engine's tip has passed are released
            // (`direct_build::engine_landed`, `leader_layers::on_canonical`).
            {
                let mut canonical = node.provider.subscribe_to_canonical_state();
                n42_engine_types::direct_build::engine_landed::wire();
                tokio::spawn(async move {
                    let depth = n42_engine_types::direct_build::leader_layers::depth();
                    loop {
                        match canonical.recv().await {
                            Ok(notification) => {
                                let behind = canonical.len();
                                if behind > 8 {
                                    warn!(target: "n42.canon", behind, "canonical subscriber lag: leader layers");
                                }
                                n42_engine_types::direct_build::engine_landed::notify();
                                n42_engine_types::direct_build::leader_layers::on_canonical(notification.tip().number, depth);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                n42_engine_types::direct_build::engine_landed::notify();
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
            }

            // The head move `n42Engine_importRange` ends a run with
            // (`catchup_import`): head only, the safe and finalized tags
            // unchanged (zero); the validator's own forkchoice after the run
            // sets them as it does for any pulled block.
            {
                let engine = node.add_ons_handle.beacon_engine_handle.clone();
                n42::catchup_import::set_forkchoice(std::sync::Arc::new(move |head| {
                    let engine = engine.clone();
                    Box::pin(async move {
                        let state = alloy_rpc_types_engine::ForkchoiceState {
                            head_block_hash: head,
                            safe_block_hash: alloy_primitives::B256::ZERO,
                            finalized_block_hash: alloy_primitives::B256::ZERO,
                        };
                        match engine.fork_choice_updated(state, None).await {
                            Ok(updated) if updated.payload_status.status.is_valid() => Ok(()),
                            Ok(updated) => Err(format!("{:?}", updated.payload_status.status)),
                            Err(err) => Err(err.to_string()),
                        }
                    })
                }));
            }

            let consensus_signer_private_key = node_config_dev.dev.consensus_signer_private_key;
            let signer_address = if let Some(signer_private_key) = &consensus_signer_private_key {
                let eth_signer: PrivateKeySigner = signer_private_key.clone()
                    .parse()
                    .map_err(|err| eyre::eyre!("invalid --dev.consensus-signer-private-key: {err}"))?;
                Some(eth_signer.address())
            } else {
                None
            };

            // The raw payload channel for the validator, loopback only (a
            // non-loopback address is refused unless
            // `N42_PAYLOAD_SERVE_ALLOW_REMOTE=1`). See `payload_serve`.
            // An explorer node has none: it builds nothing.
            if let Some(addr) = std::env::var("N42_PAYLOAD_SERVE").ok().filter(|_| !n42_args.explorer_node) {
                // Several keys on this execution layer share each import
                // (`N42_IMPORT_ONCE`); a held execution cannot be shared.
                n42::import_once::check_startup().map_err(|err| eyre::eyre!(err))?;
                match addr.parse::<std::net::SocketAddr>() {
                    Ok(addr) => {
                        let payloads = node.payload_builder_handle.clone();
                        let engine = node.add_ons_handle.beacon_engine_handle.clone();
                        // Our own sealed blocks go in with the build's execution
                        // rather than being executed again; see payload_serve.
                        let reuse = (!n42_env::flag("N42_NO_OWN_BLOCK_REUSE", false)).then(|| {
                            let chain_spec = node.chain_spec();
                            let profile = n42_engine_types::engine_validator::header_profile_for(&chain_spec);
                            n42::payload_serve::OwnBlockReuse {
                                validator: std::sync::Arc::new(
                                    n42_engine_types::engine_validator::N42EngineValidator::new(chain_spec, profile),
                                ),
                                qmdb: qmdb_for_startup.clone(),
                                inserts: reth_node_builder::executed_inserts::sender(),
                                canonical_head: Some(std::sync::Arc::new({
                                    let provider = node.provider.clone();
                                    move || reth_provider::BlockNumReader::chain_info(&provider).ok().map(|info| (info.best_hash, info.best_number))
                                })),
                                // Opt-in (N42_PRUNE_POOL_ON_IMPORT=1), measured and not
                                // adopted: removing a block's 163,000 transactions from
                                // reth's pool costs 260-293 ms under its write lock -- the
                                // same per-transaction removal the pool's own maintenance
                                // pays later -- so doing it on the import path moves the
                                // cost onto the critical path rather than removing it.
                                import_foreign: n42_env::flag("N42_FOLLOWER_DIRECT_IMPORT", false).then(|| {
                                    let provider = node.provider.clone();
                                    let evm_config = node.evm_config.clone();
                                    let senders_cache = node.evm_config.sender_recovery_cache.clone();
                                    let carry: std::sync::Arc<n42::follower_import::CarriedReads> = Default::default();
                                    let qmdb = qmdb_for_startup.clone();
                                    let consensus = consensus.clone();
                                    let chain_spec = node.chain_spec();
                                    std::sync::Arc::new(move |sealed: n42::follower_import::ForeignBlock, senders, checked, road| {
                                        n42::follower_import::import_foreign_block(
                                            sealed, &provider, &evm_config, senders_cache.as_ref(), senders, &carry, qmdb.as_ref(), consensus.as_ref(), &chain_spec, checked, road,
                                        )
                                        .inspect(|(executed, _)| n42_engine_types::executed_here::record(executed.recovered_block.hash()))
                                    }) as std::sync::Arc<n42::payload_serve::ForeignImport>
                                }),
                                exec_probe: n42_env::flag("N42_FOLLOWER_EXEC_PROBE", false).then(|| {
                                    let provider = node.provider.clone();
                                    let evm_config = node.evm_config.clone();
                                    std::sync::Arc::new(move |block: reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>| {
                                        use reth_evm::execute::Executor as _;
                                        use reth_evm::ConfigureEvm as _;
                                        use reth_provider::StateProviderFactory as _;
                                        let state = provider.state_by_block_hash(block.parent_hash).map_err(|e| e.to_string())?;
                                        let db = reth_evm::database::StateProviderDatabase::new(reth_provider::StateProvider::into_evm_state_provider(&state));
                                        let started = std::time::Instant::now();
                                        let mut executor = evm_config.executor(db);
                                        let out = executor.execute_one(&block).map_err(|e| e.to_string())?;
                                        Ok((started.elapsed().as_millis() as u64, out.gas_used, out.receipts.len()))
                                    }) as std::sync::Arc<dyn Fn(reth_primitives_traits::RecoveredBlock<n42_tx_types::Block>) -> Result<(u64, u64, usize), String> + Send + Sync>
                                }),
                                prune_pool: n42_env::flag("N42_PRUNE_POOL_ON_IMPORT", false).then(|| {
                                    let pool = node.pool.clone();
                                    std::sync::Arc::new(move |hashes: Vec<alloy_primitives::B256>| {
                                        let _ = reth_transaction_pool::TransactionPool::remove_transactions(&pool, hashes);
                                    }) as std::sync::Arc<dyn Fn(Vec<alloy_primitives::B256>) + Send + Sync>
                                }),
                            }
                        });
                        tokio::spawn(async move {
                            if let Err(err) = n42::payload_serve::serve(addr, payloads, engine, reuse).await {
                                error!(target: "reth::cli", %err, "raw payload channel stopped");
                            }
                        });
                    }
                    Err(err) => error!(target: "reth::cli", %err, %addr, "N42_PAYLOAD_SERVE is not an address"),
                }
            }

            // A watchdog for the direct import and the build: a block that
            // has been importing, or a payload that has been building, for six
            // seconds is a stuck node, and the stages of both are the first
            // thing to know. With `N42_WATCHDOG_STACKS=1` every thread's stack
            // follows (see `stacks`; symbols need `--profile profiling`).
            let dump_stacks = std::env::var("N42_WATCHDOG_STACKS").is_ok_and(|v| v == "1");
            if dump_stacks {
                n42::stacks::install();
            }
            std::thread::Builder::new().name("n42-watchdog".into()).spawn(move || {
                let mut last = ((0u64, 0u64, 0u64), std::time::Instant::now());
                let mut dumped_at = (0u64, 0u64, 0u64);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let import = n42::follower_import::IMPORT_STAGE.load(std::sync::atomic::Ordering::Relaxed);
                    let build = n42_engine_types::BUILD_STAGE.load(std::sync::atomic::Ordering::Relaxed);
                    let handoff = n42::follower_import::HANDOFF_STAGE.load(std::sync::atomic::Ordering::Relaxed);
                    if (import, build, handoff) != last.0 {
                        last = ((import, build, handoff), std::time::Instant::now());
                        continue;
                    }
                    if (import == 0 && build == 0 && handoff == 0) || last.1.elapsed() < std::time::Duration::from_secs(6) {
                        continue;
                    }
                    tracing::warn!(
                        target: "n42.watchdog",
                        stuck_secs = last.1.elapsed().as_secs(),
                        import_block = import >> 8,
                        import_stage = n42::follower_import::IMPORT_STAGES[(import & 0xff) as usize % 8],
                        build_parent = build >> 8,
                        build_stage = n42_engine_types::BUILD_STAGES[(build & 0xff) as usize % 8],
                        handoff_block = handoff >> 8,
                        handoff_stage = n42::follower_import::HANDOFF_STAGES[(handoff & 0xff) as usize % 8],
                        "the import, the build or the own-block hand-off has not progressed",
                    );
                    // One dump per stall: the same stages stuck again six
                    // seconds later are the same stall.
                    if dump_stacks && dumped_at != (import, build, handoff) {
                        dumped_at = (import, build, handoff);
                        let answered = n42::stacks::dump_all(std::time::Duration::from_millis(300));
                        tracing::warn!(target: "n42.watchdog", answered, "thread stacks written to stderr");
                    }
                    last.1 = std::time::Instant::now();
                }
            }).ok();
            // The builder-side transaction queue, beside the pool. See
            // n42_tx_queue. Fed by the ingest, drained by the builder, pruned
            // here by every canonical block on every node.
            if n42_env::flag("N42_TX_QUEUE", false) {
                let queue: n42_tx_queue::TxQueue<n42_engine_types::N42PooledTransaction> = n42_tx_queue::TxQueue::new();
                if n42_env::flag("N42_TX_QUEUE_DRAINER", false) && queue.wants_drainer_thread() {
                    // N42_QUEUE_OFFLOCK: a thread of its own, woken early by a
                    // deep inbox; while it runs the block path's holds drain
                    // only a bounded slice. See TxQueue::run_drainer.
                    let drained = queue.clone();
                    if let Err(err) = std::thread::Builder::new()
                        .name("tx-queue-drainer".into())
                        .spawn(move || drained.run_drainer(std::time::Duration::from_millis(5)))
                    {
                        tracing::warn!(target: "reth::cli", %err, "could not start the queue's drainer thread");
                    }
                } else if n42_env::flag("N42_TX_QUEUE_DRAINER", false) {
                    // The inbox drained off the builder's thread; see TxQueue::drain_now.
                    let drained = queue.clone();
                    tokio::spawn(async move {
                        let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
                        loop {
                            tick.tick().await;
                            let drained = drained.clone();
                            let _ = tokio::task::spawn_blocking(move || drained.drain_now()).await;
                        }
                    });
                }
                if n42_tx_queue::install(queue.clone()) {
                    info!(target: "reth::cli", "builder-side transaction queue installed");
                }
                // Fed by the pool's own arrivals, whichever door they came in
                // by, so what the builder sees is what the pool validated.
                let mut arrivals = reth_transaction_pool::TransactionPool::new_transactions_listener_for(
                    &node.pool,
                    reth_transaction_pool::TransactionListenerKind::All,
                );
                let feed = queue.clone();
                let pool_for_gaps = node.pool.clone();
                tokio::spawn(async move {
                    let mut batch = Vec::with_capacity(256);
                    let mut last_gap_warn: Option<std::time::Instant> = None;
                    loop {
                        // Holes the builder ran into: the pool's listener drops
                        // events on a full channel, so a nonce can be in the
                        // pool and not here. Look those up; one still on its
                        // way in is simply not found yet.
                        let mut unfilled: Vec<(alloy_primitives::Address, u64, u64)> = Vec::new();
                        let mut holes = 0usize;
                        for (sender, from, to) in feed.take_gaps() {
                            holes += 1;
                            let to = to.min(from.saturating_add(256));
                            let found: Vec<_> = (from..to)
                                .filter_map(|nonce| {
                                    reth_transaction_pool::TransactionPool::get_transaction_by_sender_and_nonce(
                                        &pool_for_gaps,
                                        sender,
                                        nonce,
                                    )
                                })
                                .collect();
                            if found.is_empty() {
                                if unfilled.len() < 4 {
                                    unfilled.push((sender, from, to));
                                }
                            } else {
                                feed.push_valid(found);
                            }
                        }
                        // A hole this feed cannot fill is a nonce that is in
                        // neither the queue nor the pool, and with the ingest
                        // going straight to the queue
                        // (`N42_TX_INGEST_DIRECT`) the pool never has it, so
                        // every one of them lands here. Said out loud, at
                        // most once a second, with the first few named: a
                        // build reports these by the hundred thousand on a
                        // node that has stalled (loop213 Pe: 269,522 in a
                        // leg) and nothing has ever named one.
                        if !unfilled.is_empty() {
                            let now = std::time::Instant::now();
                            if last_gap_warn.is_none_or(|last: std::time::Instant| now.duration_since(last).as_secs() >= 1) {
                                last_gap_warn = Some(now);
                                warn!(
                                    target: "n42.tx_queue",
                                    holes,
                                    first = ?unfilled,
                                    "holes a build ran into that the pool cannot fill: (sender, account nonce, lowest queued above it)"
                                );
                            }
                        }
                        let event = match tokio::time::timeout(std::time::Duration::from_millis(50), arrivals.recv()).await {
                            Ok(Some(event)) => event,
                            Ok(None) => break,
                            Err(_) => continue,
                        };
                        batch.push(event.transaction);
                        while let Ok(event) = arrivals.try_recv() {
                            batch.push(event.transaction);
                            if batch.len() >= 4096 {
                                break;
                            }
                        }
                        feed.push_valid(batch.drain(..));
                    }
                });
                let mut canonical = node.provider.subscribe_to_canonical_state();
                // `N42_QUEUE_PRUNE_THREAD=1`: the prune runs on a thread of its
                // own and this task only forwards (see `n42::queue_prune`).
                let mut pruner = n42::queue_prune::on_own_thread()
                    .then(|| n42::queue_prune::spawn_thread(queue.clone()))
                    .flatten();
                let prune_feed_lean = pruner.is_some() && n42::queue_prune::feed_lean();
                let backfill_provider = node.provider.clone();
                tokio::spawn(async move {
                    // Heights a lagged receiver skipped are read back and
                    // pruned ahead of the notification that shows them
                    // (R3-P4).
                    let mut watch = n42::queue_prune::GapWatch::default();
                    loop {
                        match canonical.recv().await {
                            Ok(notification) => {
                                let behind = canonical.len();
                                if behind > 8 {
                                    warn!(target: "reth::cli", behind, "canonical subscriber lag: queue pruner");
                                }
                                if let Some(gap) = watch.before(&notification) {
                                    let provider = backfill_provider.clone();
                                    let read = tokio::task::spawn_blocking(move || {
                                        n42::queue_prune::backfill(gap, |range| {
                                            reth_provider::BlockReader::recovered_block_range(&provider, range)
                                        })
                                    })
                                    .await
                                    .unwrap_or_default();
                                    if !read.is_empty() {
                                        n42::queue_prune::forward(&mut pruner, n42::queue_prune::PruneFeed::Lean(read), |feed| {
                                            n42::queue_prune::prune_feed_inline(&queue, &feed)
                                        });
                                    }
                                }
                                match pruner {
                                    Some(_) => {
                                        // Read by the builder: said here as
                                        // well, so the thread's queue does
                                        // not delay it.
                                        for block in notification.committed().blocks_iter() {
                                            n42_engine_types::canonical_head::saw(block.number());
                                        }
                                        // `N42_PRUNE_FEED_LEAN=1` (default off): an
                                        // ordinary commit goes as lean block
                                        // summaries and the notification -- the
                                        // last holder of the blocks' bodies once
                                        // the engine lets go -- is dropped here,
                                        // not when the pruner gets to it. Round
                                        // 10.226: it loses 2-3.6% (LA1/LA1b
                                        // 4.915 against 5.100/5.019 M tx/s), the
                                        // pair collection being on this thread.
                                        let feed = n42::queue_prune::PruneFeed::of(notification, prune_feed_lean);
                                        // A pruning thread that died (logged
                                        // once) leaves `pruner` empty: this item
                                        // and every later one are pruned here.
                                        n42::queue_prune::forward(&mut pruner, feed, |feed| {
                                            n42::queue_prune::prune_feed_inline(&queue, &feed)
                                        });
                                    }
                                    None if n42_tx_queue::prune_lean() => {
                                        // `N42_PRUNE_LEAN`: every notification
                                        // already waiting is folded into this
                                        // wake's one removal.
                                        let mut batch = vec![notification];
                                        loop {
                                            match canonical.try_recv() {
                                                Ok(next) => batch.push(next),
                                                // Ends the fold: the stretch is read
                                                // back at the next notification.
                                                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(skipped)) => {
                                                    warn!(target: "n42.tx_queue", skipped, "queue pruning fell behind canonical notifications");
                                                    break;
                                                }
                                                Err(_) => break,
                                            }
                                        }
                                        // `N42_PRUNE_MIN_FOLD`: hold the wake
                                        // until at least `min_fold` blocks are
                                        // in, or `max_wait` has passed since
                                        // the first (see `n42::queue_prune`).
                                        let (min_fold, max_wait) = n42::queue_prune::min_fold();
                                        let first_at = std::time::Instant::now();
                                        if min_fold > 1 {
                                            let deadline = first_at + max_wait;
                                            while batch.len() < min_fold {
                                                let now = std::time::Instant::now();
                                                if now >= deadline {
                                                    break;
                                                }
                                                match tokio::time::timeout(deadline - now, canonical.recv()).await {
                                                    Ok(Ok(next)) => batch.push(next),
                                                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                                                        warn!(target: "n42.tx_queue", skipped, "queue pruning fell behind canonical notifications");
                                                        break;
                                                    }
                                                    Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) | Err(_) => break,
                                                }
                                            }
                                        }
                                        for later in &batch[1..] {
                                            let _ = watch.before(later);
                                        }
                                        let notifications: Vec<_> = batch.iter().collect();
                                        n42::queue_prune::prune_notifications_lean(&queue, &notifications, first_at.elapsed());
                                    }
                                    None => n42::queue_prune::prune_notification(&queue, &notification, 1, std::time::Duration::ZERO),
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(target: "n42.tx_queue", skipped, "queue pruning fell behind canonical notifications");
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
            }

            // A binary path into the pool, for load generators. Off unless
            // asked for, and unauthenticated: it binds loopback only unless
            // `N42_TX_INGEST_ALLOW_REMOTE=1`, and never off loopback under
            // the modes that trust a frame (direct, claimed senders, gateway
            // attestations), which admit what `eth_sendRawTransaction` would
            // not (`n42_tx_ingest::ingest_bind_refusal`). An empty value is
            // unset (`scripts/fleet7.sh` passes `N42_TX_INGEST=` to a node
            // that serves none).
            if let Some(addr) = n42_env::var("N42_TX_INGEST").filter(|addr| !addr.trim().is_empty()) {
                match addr.parse::<std::net::SocketAddr>() {
                    Ok(addr) => {
                        let pool = node.pool.clone();
                        // The sender-recovery cache, so a transaction admitted
                        // here is not recovered again when its block arrives.
                        let cache = node.evm_config().sender_recovery_cache.clone();
                        // The canonical head's number, for the ingest's gate to
                        // know how far the pool lags the chain.
                        let head = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                        {
                            use futures::StreamExt as _;
                            use reth_provider::CanonStateSubscriptions as _;
                            let head = head.clone();
                            let mut canonical = n42_engine_types::canon_lag::watched(
                                "head_tracker",
                                node.provider.subscribe_to_canonical_state(),
                            );
                            tokio::spawn(async move {
                                while let Some(notification) = canonical.next().await {
                                    head.store(notification.tip().number, std::sync::atomic::Ordering::Relaxed);
                                }
                            });
                        }
                        // The chain id a frame attestation is signed over
                        // (`N42_FRAME_GATEWAYS`, step 2).
                        let chain_id = reth_chainspec::EthChainSpec::chain_id(&*node.chain_spec());
                        n42_tx_ingest::set_frame_hook(n42_engine_types::frame_scan::note_admitted_any);
                        // On its own runtime under `N42_INGEST_RUNTIME=1`
                        // (`n42_tx_ingest::runtime`), on this one otherwise.
                        n42_tx_ingest::spawn_serve(addr, pool, cache, head, chain_id, |err| {
                            error!(target: "reth::cli", %err, "transaction ingest stopped");
                        });
                    }
                    Err(err) => {
                        error!(target: "reth::cli", %err, %addr, "N42_TX_INGEST is not an address");
                    }
                }
            }

            // A chain whose genesis names a HotStuff-2 validator set is driven
            // over the Engine API by those validators (`h2_validator`); the
            // signer key still seals the blocks they ask for, but APoS block
            // production would race their forkchoice and lose.
            let hotstuff_chain =
                n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(node.chain_spec().genesis())
                    .is_ok();
            let mining_mode = if hotstuff_chain {
                info!(target: "reth::cli", "chain declares a HotStuff-2 validator set; APoS mining is off");
                consensus_client::miner::MiningMode::NoMining
            } else if consensus_signer_private_key.is_some() {
                let block_time = node_config_dev
                    .dev
                    .block_time
                    .unwrap_or_else(|| Duration::from_secs(DEFAULT_BLOCK_TIME_SECS));
                consensus_client::miner::MiningMode::interval(block_time)
            } else {
                consensus_client::miner::MiningMode::NoMining
            };
            info!(target: "reth::cli", ?mining_mode);

            if node_config_dev.dev.migrate_old_chain_data_from_db.is_some()
                || node_config_dev
                    .dev
                    .migrate_old_chain_data_from_rpc
                    .is_some()
            {
                let migrate_from_db_path =
                    node_config_dev.dev.migrate_old_chain_data_from_db.clone();
                let migrate_from_db_rpc =
                    node_config_dev.dev.migrate_old_chain_data_from_rpc.clone();
                N42Migrate::spawn_new(
                    node.provider.clone(),
                    N42PayloadAttributesBuilder::new_add_signer(node.chain_spec(), signer_address),
                    node.add_ons_handle.beacon_engine_handle.clone(),
                    node.payload_builder_handle.clone(),
                    node.pool.clone(),
                    migrate_from_db_path,
                    migrate_from_db_rpc,
                );
            } else if hotstuff_chain {
                // No miner at all, not merely a miner with mining off: the
                // miner also re-proposes when the chain looks stalled, which
                // on a HotStuff-2 chain is just the fleet pacing itself.
            } else {
                N42Miner::spawn_new(
                    node.provider.clone(),
                    N42PayloadAttributesBuilder::new_add_signer(node.chain_spec(), signer_address),
                    node.add_ons_handle.beacon_engine_handle.clone(),
                    mining_mode,
                    node.payload_builder_handle.clone(),
                    node.network.clone(),
                    consensus,
                    broadcast_tx_clone_for_miner,
                    verification_rx,
                );
            }

            // Install ress subprotocol.
            // Disabled: ress protocol deps not yet available in v1.11.0
            // if ress_args.enabled {
            //     install_ress_subprotocol(
            //         ress_args,
            //         node.provider,
            //         node.evm_config,
            //         node.network,
            //         node.task_executor,
            //         node.add_ons_handle.engine_events.new_listener(),
            //     )?;
            // }

            tokio::select! {
                ended = node_exit_future => ended,
                () = node_room.ends() => Ok(()),
            }
        })
    {
        error!(target: "reth::cli", "Error: {err:?}");
        if layer_room.ended().is_none() {
            std::process::exit(1);
        }
    }
    if let Some(line) = layer_room.ended() {
        n42_disk_room::end(&line);
    }
}

#[cfg(test)]
mod tests {
    use super::N42Args;
    use clap::Parser;
    use n42_qmdb_reth::history::HistoryMode;

    #[derive(Debug, Parser)]
    struct Line {
        #[command(flatten)]
        n42: N42Args,
    }

    /// A default build has no injector flag: clap refuses it.
    #[cfg(not(feature = "test-hooks"))]
    #[test]
    fn a_default_build_does_not_know_the_injector_flag() {
        assert!(Line::try_parse_from(["n42", "--test-qmdb-mislabel"]).is_err());
    }

    /// A `test-hooks` build takes it.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_test_hooks_build_knows_the_injector_flag() {
        assert!(Line::try_parse_from(["n42", "--test-qmdb-mislabel"]).expect("parses").n42.test_qmdb_mislabel);
    }

    #[test]
    fn the_room_flag_is_on_by_default_and_zero_turns_it_off() {
        let parse = |args: &[&str]| Line::try_parse_from(std::iter::once("n42").chain(args.iter().copied())).map(|l| l.n42.room);
        assert_eq!(parse(&[]).unwrap(), 1024);
        assert_eq!(parse(&["--room", "0"]).unwrap(), 0);
        assert!(parse(&["--room", "1GiB"]).is_err());
    }

    #[test]
    fn the_qmdb_history_flag_parses_a_count_all_or_off_and_refuses_anything_else() {
        let parse = |args: &[&str]| Line::try_parse_from(std::iter::once("n42").chain(args.iter().copied())).map(|l| l.n42.qmdb_history);
        assert_eq!(parse(&[]).unwrap(), None, "absent: N42_QMDB_HISTORY decides");
        assert_eq!(parse(&["--qmdb.history", "all"]).unwrap(), Some(HistoryMode::All));
        assert_eq!(parse(&["--qmdb.history", "50000"]).unwrap(), Some(HistoryMode::Keep(50_000)));
        assert_eq!(parse(&["--qmdb.history=off"]).unwrap(), Some(HistoryMode::Off));
        assert!(parse(&["--qmdb.history", "lots"]).is_err());
    }
}

/// The EIP-7685 requests hash of block `hash`'s execution, by executing it
/// once more on its parent's state: a profile-1 restart's head (AM25), whose
/// requests hash its child carries and no table keeps.
/// Re-executes a recovery head on its parent's state: its requests hash and
/// the block's gas used (the deferred field, not the receipts' cumulative gas).
fn head_reexecution<Provider, Evm>(provider: &Provider, evm_config: &Evm, hash: alloy_primitives::B256) -> eyre::Result<(alloy_primitives::B256, u64)>
where
    Provider: reth_provider::BlockReader<Block = n42_tx_types::Block> + reth_provider::StateProviderFactory,
    Evm: reth_evm::ConfigureEvm<Primitives = n42_tx_types::N42Primitives>,
{
    let block = provider
        .recovered_block(hash.into(), reth_provider::TransactionVariant::WithHash)?
        .ok_or_else(|| eyre::eyre!("no block {hash}"))?;
    let state = provider.state_by_block_hash(block.parent_hash)?;
    let db = reth_evm::database::StateProviderDatabase::new(reth_provider::StateProvider::into_evm_state_provider(&state));
    Ok(n42_engine_types::head_reexecution::reexecute_block(evm_config, db, &block)?)
}
