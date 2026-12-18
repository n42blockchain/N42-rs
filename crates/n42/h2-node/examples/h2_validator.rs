// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Run a participating HotStuff-2 v4 node against a real execution layer.
//!
//! This is the whole stack assembled: gossip transport, consensus engine, and an
//! Engine API client driving an execution client. Unlike `h2_observer`, it votes.
//!
//! ```text
//! cargo run -p n42-h2-node --example h2_validator -- \
//!     --chain crates/chainspec/res/genesis/n42_devnet.json \
//!     --index 0 \
//!     --bls-key-file /path/to/bls.key \
//!     --el http://127.0.0.1:8551 \
//!     --jwt /path/to/jwt.hex \
//!     --peer /ip4/127.0.0.1/tcp/32100/p2p/<peer id> \
//!     --listen /ip4/0.0.0.0/tcp/32200 \
//!     --propose
//! ```
//!
//! `--chain <genesis.json>` is the same file the execution layer and any gov5
//! node on the chain were initialised from. Chain id, genesis hash, validator
//! set (in QC bitmap order), view timeouts and block period all come from its
//! `hotstuff` block, so the three clients cannot disagree about the fleet.
//! `--chain` is required: a start without a genesis file cannot tell a
//! profile-1 chain from another, so it is refused on every chain
//! (`n42_h2_node::p1_args::require_chain`). `--chain-id`/`--genesis`/
//! `--validators` only override the file's values, off profile 1.
//!
//! `--el` is the *auth* port (reth's `--authrpc.port`, default 8551), not the
//! public JSON-RPC port. Pointing it at the public port makes every Engine API
//! call fail with "method not found", which reads like a version mismatch.
//!
//! `--propose` makes this node build blocks when it is leader. Without it the
//! node votes on other members' proposals but never makes one, which is the
//! right way to join a fleet that is already producing.
//!
//! `--datadir <path>` makes consensus state survive a restart: the vote log
//! (a safety requirement — a node that restarts without it re-votes in views it
//! already signed, which is equivocation) and a checkpoint so the node rejoins
//! near the head instead of proposing from genesis, which a live execution layer
//! answers with `-38006 Too deep reorg`. Without it the node runs stateless and
//! must not be restarted into a fleet it was already voting in. The datadir
//! also keeps `safety-halt.json`, written when the node halts on proof of a
//! conflicting commit: while it is there the node does not vote, propose or
//! import (move it away and restart to resume, after deciding which chain
//! is right).
//!
//! AM43: a `--datadir` with no consensus journal (or a key reused on a fresh
//! one) does not know which views the key signed. Such a node votes and
//! proposes only above `--consensus.vote-floor <view>` ("this key signed
//! nothing above this view"; 0 for a key that never signed, e.g. a fresh
//! fleet). Without the flag it abstains: Timeouts only, no vote, no proposal
//! (W0 collection from the fleet waits for the status extension). The floor
//! is persisted before anything is signed and never lowers one a journal
//! already holds. A journal that is only partly there is refused, not
//! treated as missing.
//!
//! `--mobileverify.http <addr>` serves gov5's `/mobileverify` phone surface
//! (`docs/MOBILEVERIFY_V3_PARITY.md`): registration, packets relayed from the
//! fleet's `mobileverify_packet` topic, receipts, certificates. It joins the
//! two mobile-verification gossip topics, commits the registry every
//! `--mobileverify.collect-window-sec` and keeps it in
//! `<datadir>/mobileverify/registry.bin`. Plain HTTP, as gov5's is.
//!
//! The BLS key must be the one at `--index` in `validators.json`; the node
//! checks this at startup, because a mismatch turns it into a silent observer:
//! the engine finds no local key in the set, so it never votes, never proposes,
//! and never broadcasts a timeout, while looking connected and healthy.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::{JwtSecret, PayloadAttributes};
use n42_h2_consensus::{ConsensusEngine, EngineOutput, ValidatorInfo, ValidatorSet};
use n42_h2_el_rpc::{EngineApiClient, HttpTransport};
use n42_h2_net::{H2V4Transport, TransportConfig};
use n42_h2_node::{ConsensusStore, H2Service, ServiceEvent};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::H2V4ChainIdentity;

/// Exit code of a validator stopped by a fatal local fault
/// (`ServiceError::Fatal`), distinct from the 1 of any other error.
const FATAL_EXIT_CODE: i32 = 3;

/// Exit code of a validator whose checkpoint holds a last committed QC that
/// does not verify (corrupt local consensus state): it refuses to start and
/// writes nothing; rebuild under R5. Never restart on it
/// (`RestartPreventExitStatus`, `docs/OPERATOR_FAULTS.md`).
const CORRUPT_STATE_EXIT_CODE: i32 = 4;

/// Exit code of a validator that cannot persist a safety halt in its
/// datadir at start: it refuses to start. Never restart on it.
const HALT_UNWRITABLE_EXIT_CODE: i32 = 5;

/// Withdraws the profile's knobs that need a genesis feature the chain does
/// not enable (`n42_env::profile::reconcile`); called once, as soon as the
/// chain is known, before any of them is read.
fn reconcile_profile(frame_blocks: bool) {
    let features = n42_env::profile::ChainFeatures { frame_blocks };
    // SAFETY: called from `main` before the validator starts its runtime or
    // any thread of its own (the tracing subscriber spawns none), so nothing
    // reads or writes the environment concurrently.
    unsafe { n42_env::profile::reconcile_and_report("h2_validator", features) };
}

// The validator's whole service future is built on the main thread once; its
// ~570 KB frame lives for the process and the main thread's stack holds it.
#[allow(clippy::large_stack_frames)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Profile 1 checks the environment this process was exec'd with, before
    // this binary writes anything into it (the profile's knobs, the memory
    // defaults) or restarts itself for the allocator: captured first. The
    // restarted image sees the MALLOC_CONF it set itself, which is the one
    // form the check accepts.
    let exec_env = n42_qmdb_reth::profile1::ExecEnv::capture()
        .with_own_malloc_conf(Some(n42_qmdb_reth::profile1_memory::profile1_malloc_conf()));
    let process_args: Vec<String> = std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect();
    // Every start names its genesis (a start without one cannot tell a
    // profile-1 chain from another), and on a profile-1 genesis the
    // environment allowlist and the flag rules hold before anything is
    // applied: `N42_PROFILE` is refused here, never applied.
    let p1_args = n42_qmdb_reth::profile1_memory::peek_args(&process_args);
    if let Err(err) = n42_h2_node::p1_args::require_chain(&process_args)
        .and_then(|()| n42_qmdb_reth::profile1::refuse_start(&exec_env, &process_args).map_err(|err| err.to_string()))
        .and_then(|()| n42_h2_node::p1_args::refuse_validator_args(p1_args, &process_args))
    {
        eprintln!("h2_validator: error: {err}");
        std::process::exit(2);
    }
    // Profile 1's allocator options (docs/P1_MEMORY.md): jemalloc reads them
    // before `main`, so a validator started without them restarts itself once
    // with them in MALLOC_CONF (same pid and arguments). First, before any
    // thread exists.
    let p1_memory = n42_qmdb_reth::profile1_memory::MemoryDefaults::for_args(&process_args);
    if let Some(defaults) = &p1_memory
        && let Some(err) = n42_qmdb_reth::profile1_memory::reexec_with_malloc_conf(defaults)
    {
        eprintln!("h2_validator: profile 1: could not restart with the allocator's options ({err}); keeping its defaults");
    }
    // `N42_PROFILE=x22`: the adopted knob set, for every knob the operator
    // left unset, before any knob is read or any thread exists.
    // SAFETY: no thread this program starts exists yet (the profile-1 check
    // above reads a file and the environment only; the allocator's background
    // threads, on profile 1, only return pages), so nothing reads or writes
    // the environment concurrently.
    unsafe { n42_env::profile::apply_or_exit("h2_validator") };
    // The vote knobs that give up a safety property start only when the
    // operator says this is a benchmark (audit 2026-10 round 2, R2-C3).
    if let Some(refusal) = n42_h2_node::persistence::unsafe_vote_knob_refusal(|name| std::env::var(name).ok()) {
        eprintln!("h2_validator: {refusal}");
        std::process::exit(2);
    }
    // `N42_THP_DISABLE=1`: no transparent huge pages for this process. With
    // the box's THP at `always`, a fleet allocating ~45 GB of anonymous
    // memory drove 5.8M direct-compaction stalls that tore the page cache
    // out from under the importers' reads (round 39: the "first leg"
    // collapses, 0.7-0.8 s cycles, millions of major faults at 70 GB free).
    // `N42_V_THP_DISABLE=1` does it for the validator alone, leaving the
    // execution layer's builder its huge pages (measured +15-20% on its
    // execution phase without them).
    #[cfg(target_os = "linux")]
    if std::env::var("N42_THP_DISABLE").is_ok_and(|v| v == "1")
        || std::env::var("N42_V_THP_DISABLE").is_ok_and(|v| v == "1")
    {
        // SAFETY: prctl with PR_SET_THP_DISABLE takes no pointers.
        let rc = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1u64, 0u64, 0u64, 0u64) };
        if rc != 0 {
            eprintln!("could not disable transparent huge pages: {}", std::io::Error::last_os_error());
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut chain_path: Option<String> = None;
    let mut chain_id: Option<u64> = None;
    let mut genesis: Option<B256> = None;
    let mut validators_path: Option<String> = None;
    let mut index: Option<u32> = None;
    let mut bls_key: Option<String> = None;
    let mut bls_key_file: Option<String> = None;
    let mut el_url: Option<String> = None;
    let mut el_rpc: Option<String> = None;
    let mut el_ingest: Option<String> = None;
    let mut jwt_path: Option<String> = None;
    let mut peers: Vec<String> = Vec::new();
    let mut allow_peers: Vec<String> = Vec::new();
    let mut p2p_allowlist = false;
    let mut gossip_backpressure: Option<String> = None;
    let mut gossip_msg_budget: Option<String> = None;
    let mut gossip_own_budget: Option<String> = None;
    let mut gossip_vbf = false;
    let mut gossip_vbf_workers: Option<String> = None;
    let mut gossip_score_invalid: Option<String> = None;
    let mut gossip_score_behaviour: Option<String> = None;
    let mut gossip_score_slow_peer: Option<String> = None;
    let mut gossip_score_ip_colocation: Option<String> = None;
    let mut listen: Vec<String> = Vec::new();
    let mut fault_tolerance: Option<u32> = None;
    let mut propose = false;
    let mut observer = false;
    let mut mobile_http: Option<std::net::SocketAddr> = None;
    let mut metrics_addr: Option<std::net::SocketAddr> = None;
    let mut rpc_http: Option<std::net::SocketAddr> = None;
    let mut mobile_pow_bits: u32 = 0;
    let mut mobile_packet_window: u64 = 256;
    let mut mobile_collect_window_sec: u64 = 45;
    let mut mobile_cert_blocks: usize = 512;
    let mut datadir: Option<String> = None;
    let mut operator_vote_floor: Option<u64> = None;
    let mut node_key: Option<String> = None;
    let mut worker_threads: Option<usize> = None;
    let mut block_interval_ms: Option<u64> = None;
    let mut straggler_grace_ms: u64 = 0;
    let mut direct_push = false;
    let mut body_port_offset: u16 = 1000;
    let mut base_timeout_ms: Option<u64> = None;
    let mut max_timeout_ms: Option<u64> = None;
    let mut period_secs: u64 = 1;
    let mut test_equivocate_flag = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--chain" => chain_path = Some(args.next().ok_or("--chain needs a genesis path")?),
            "--chain-id" => chain_id = Some(args.next().ok_or("--chain-id needs a value")?.parse()?),
            "--genesis" => {
                let raw = args.next().ok_or("--genesis needs a value")?;
                genesis = Some(raw.trim_start_matches("0x").parse()?);
            }
            "--validators" => {
                validators_path = Some(args.next().ok_or("--validators needs a path")?)
            }
            "--index" => index = Some(args.next().ok_or("--index needs a value")?.parse()?),
            "--bls-key" => bls_key = Some(args.next().ok_or("--bls-key needs a value")?),
            "--bls-key-file" => bls_key_file = Some(args.next().ok_or("--bls-key-file needs a path")?),
            "--el" => el_url = Some(args.next().ok_or("--el needs a URL")?),
            "--el-rpc" => el_rpc = Some(args.next().ok_or("--el-rpc needs a URL")?),
            "--el-ingest" => el_ingest = Some(args.next().ok_or("--el-ingest needs an address")?),
            "--jwt" => jwt_path = Some(args.next().ok_or("--jwt needs a path")?),
            "--peer" => peers.push(args.next().ok_or("--peer needs a multiaddr")?),
            "--allow-peer" => allow_peers.push(args.next().ok_or("--allow-peer needs a peer id")?),
            "--p2p.allowlist" => p2p_allowlist = true,
            "--p2p.gossip-backpressure" => {
                gossip_backpressure = Some(args.next().ok_or("--p2p.gossip-backpressure needs <bytes/s>:<burst>")?)
            }
            "--p2p.gossip-msg-budget" => {
                gossip_msg_budget = Some(args.next().ok_or("--p2p.gossip-msg-budget needs <msgs/s>:<burst>")?)
            }
            "--p2p.gossip-vbf" => gossip_vbf = true,
            "--p2p.gossip-vbf-workers" => {
                gossip_vbf_workers = Some(args.next().ok_or("--p2p.gossip-vbf-workers needs <n>")?)
            }
            "--p2p.gossip-score-consensus-invalid-weight" => {
                gossip_score_invalid =
                    Some(args.next().ok_or("--p2p.gossip-score-consensus-invalid-weight needs <weight <= 0>")?)
            }
            "--p2p.gossip-score-behaviour-penalty-weight" => {
                gossip_score_behaviour =
                    Some(args.next().ok_or("--p2p.gossip-score-behaviour-penalty-weight needs <weight <= 0>")?)
            }
            "--p2p.gossip-score-slow-peer-weight" => {
                gossip_score_slow_peer =
                    Some(args.next().ok_or("--p2p.gossip-score-slow-peer-weight needs <weight <= 0>")?)
            }
            "--p2p.gossip-score-ip-colocation-weight" => {
                gossip_score_ip_colocation =
                    Some(args.next().ok_or("--p2p.gossip-score-ip-colocation-weight needs <weight <= 0>")?)
            }
            "--p2p.gossip-own-budget" => {
                gossip_own_budget = Some(args.next().ok_or("--p2p.gossip-own-budget needs <msgs/s>:<burst>")?)
            }
            "--body-port-offset" => body_port_offset = args.next().ok_or("--body-port-offset needs a number")?.parse()?,
            "--listen" => listen.push(args.next().ok_or("--listen needs a multiaddr")?),
            "--fault-tolerance" => {
                fault_tolerance =
                    Some(args.next().ok_or("--fault-tolerance needs a value")?.parse()?)
            }
            "--timeout-ms" => {
                base_timeout_ms = Some(args.next().ok_or("--timeout-ms needs a value")?.parse()?)
            }
            "--datadir" => datadir = Some(args.next().ok_or("--datadir needs a path")?),
            "--consensus.vote-floor" => {
                operator_vote_floor = Some(args.next().ok_or("--consensus.vote-floor needs a view")?.parse()?)
            }
            "--node-key" => node_key = Some(args.next().ok_or("--node-key needs a hex secret")?),
            "--direct-block-push" => direct_push = true,
            "--block-interval-ms" => {
                block_interval_ms =
                    Some(args.next().ok_or("--block-interval-ms needs a value")?.parse()?)
            }
            "--straggler-grace-ms" => {
                straggler_grace_ms = args.next().ok_or("--straggler-grace-ms needs a value")?.parse()?
            }
            "--worker-threads" => {
                worker_threads =
                    Some(args.next().ok_or("--worker-threads needs a value")?.parse()?)
            }
            "--metrics" => metrics_addr = Some(args.next().ok_or("--metrics needs an address")?.parse()?),
            "--rpc.http" => rpc_http = Some(args.next().ok_or("--rpc.http needs an address")?.parse()?),
            "--mobileverify.http" => {
                mobile_http = Some(args.next().ok_or("--mobileverify.http needs an address")?.parse()?)
            }
            "--mobileverify.pow-bits" => {
                mobile_pow_bits = args.next().ok_or("--mobileverify.pow-bits needs a number")?.parse()?
            }
            "--mobileverify.packet-window" => {
                mobile_packet_window = args.next().ok_or("--mobileverify.packet-window needs a number")?.parse()?
            }
            "--mobileverify.collect-window-sec" => {
                mobile_collect_window_sec =
                    args.next().ok_or("--mobileverify.collect-window-sec needs a number")?.parse()?
            }
            "--mobileverify.cert-blocks" => {
                mobile_cert_blocks = args.next().ok_or("--mobileverify.cert-blocks needs a number")?.parse()?
            }
            "--propose" => propose = true,
            "--test-equivocate" => test_equivocate_flag = true,
            "--observer" => observer = true,
            "--help" | "-h" => {
                eprintln!("{USAGE}\n{}", n42_h2_node::p1_args::ALLOWLIST_REFUSES);
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}\n\n{USAGE}").into()),
        }
    }
    // Profile 1 sizes rayon's pools and the QMDB prefault pools for
    // 8-second blocks instead of the host's cores and the fleet's blocks
    // (docs/P1_MEMORY.md), before anything uses them; an operator's
    // RAYON_NUM_THREADS / N42_* value wins and N42_P1_MEMORY=0 turns it off.
    if let Some(defaults) = &p1_memory {
        // SAFETY: no thread of this program exists yet (the tracing
        // subscriber spawns none) and no QMDB knob has been read.
        let mut done = unsafe { n42_qmdb_reth::profile1_memory::set_env_defaults(defaults) };
        done.extend(std::env::var("MALLOC_CONF").ok().map(|conf| format!("MALLOC_CONF={conf}")));
        // blst's verification pool (quorum certificates, committee evidence)
        // is one thread per CPU and has no setting: make it first, at this size.
        if let Some(cores) = defaults.cores {
            match n42_h2_primitives::bls::pool::size_verification_pool(cores) {
                Ok(threads) => done.push(format!("blst pool {threads}")),
                Err(err) => eprintln!("h2_validator: profile 1: blst's pool keeps its size ({err})"),
            }
        }
        if !done.is_empty() {
            eprintln!("h2_validator: profile 1 memory defaults: {} (N42_P1_MEMORY=0 turns them off)", done.join(", "));
        }
    }

    // Everything about the fleet from one file, when there is one.
    let mut hotstuff_config: Option<n42_qmdb_reth::HotStuffGenesisConfig> = None;
    // The chain's `deferredExecutionTime`, when it has one.
    let mut deferred_execution_time: Option<u64> = None;
    // The chain's `deferredExecutionDepth` (1 when absent).
    let mut deferred_execution_depth: u64 = 1;
    // The chain's header validity rules (standard section 2): profile 1's on
    // a profile-1 genesis, the default (nothing more) on every other.
    let mut header_rules = n42_h2_consensus::HeaderRules::default();
    if chain_path.is_none() {
        // No genesis to read a feature from: the chain-gated knobs a profile
        // set are withdrawn.
        reconcile_profile(false);
    }
    let (identity, validators): (H2V4ChainIdentity, Vec<ValidatorInfo>) = match &chain_path {
        Some(path) => {
            use reth_cli::chainspec::ChainSpecParser as _;
            let spec = n42_qmdb_reth::N42ChainSpecParser::parse(path)?;
            // The profile's knobs that need a genesis feature this chain
            // lacks (`frameBlocks`) are withdrawn before any is read.
            // `reth_chainspec::qmdb::FRAME_BLOCKS_KEY`, read as
            // `frame_blocks_enabled` reads it: anything but `true` is off.
            reconcile_profile(
                spec.genesis
                    .config
                    .extra_fields
                    .get_deserialized::<bool>("frameBlocks")
                    .and_then(Result::ok)
                    .unwrap_or(false),
            );
            // Profile 1 of the mixed production standard: the genesis is
            // the only source of consensus-visible values; a variable or
            // flag that could change one refuses the start, and the block
            // size bound is the genesis's `maxBlockBytes`.
            n42_qmdb_reth::profile1::refuse_process_overrides(&spec.genesis, &exec_env)?;
            n42_h2_node::p1_args::refuse_validator_args(
                n42_qmdb_reth::profile1::is_profile1(&spec.genesis),
                &process_args,
            )?;
            if let Some(bytes) = n42_qmdb_reth::profile1::max_block_bytes(&spec.genesis) {
                n42_h2_net::set_max_block_bytes(bytes as u64).map_err(|cap| {
                    format!("the block size bound was fixed at {cap} bytes before the genesis's maxBlockBytes {bytes}")
                })?;
            }
            if n42_qmdb_reth::profile1::is_profile1(&spec.genesis) {
                // Stage H's body shape (no verifier entry, no fifth item)
                // for every body this process decodes.
                n42_h2_consensus::set_profile1_body_rules(true);
                n42_h2_node::block_journal::require_datadir(true, observer, datadir.as_deref())?;
                // `--block-interval-ms` is refused above; the pacing is the
                // genesis's `blockIntervalMs` in milliseconds, not the
                // whole-second period derived from it.
                block_interval_ms = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(&spec.genesis)?.block_interval_ms;
            }
            header_rules = n42_qmdb_reth::profile1::header_rules(&spec.genesis);
            deferred_execution_time = n42_qmdb_reth::deferred_execution_time(&spec.genesis);
            // `deferredExecutionDepth` (docs/DEFERRED_DEPTH_2_DESIGN.md):
            // refused when malformed or not run by this build, never read as 1.
            deferred_execution_depth = n42_qmdb_reth::check_deferred_execution_depth(&spec.genesis)
                .map_err(|err| format!("{path}: {err}"))?;
            let hotstuff = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(&spec.genesis)?;
            base_timeout_ms.get_or_insert(hotstuff.base_timeout);
            max_timeout_ms.get_or_insert(hotstuff.max_timeout);
            period_secs = hotstuff.period.max(1);
            // AM45 / AM46: the timers above are already the effective ones; this
            // names them and the genesis values, once, on profile 1.
            hotstuff.log_profile1_timers();
            hotstuff_config = Some(hotstuff.clone());
            (
                H2V4ChainIdentity {
                    chain_id: chain_id.unwrap_or_else(|| spec.chain().id()),
                    genesis_hash: genesis.unwrap_or_else(|| spec.genesis_hash()),
                },
                hotstuff.validator_set()?,
            )
        }
        None => (
            H2V4ChainIdentity {
                chain_id: chain_id.ok_or("--chain-id is required without --chain")?,
                genesis_hash: genesis.ok_or("--genesis is required without --chain")?,
            },
            serde_json::from_str(&std::fs::read_to_string(
                validators_path.ok_or("--validators is required without --chain")?,
            )?)?,
        ),
    };
    let base_timeout_ms = base_timeout_ms.unwrap_or(4_000);
    let max_timeout_ms = max_timeout_ms.unwrap_or(base_timeout_ms * 4);
    // TEST ONLY (docs/P1_EQUIVOCATION_INJECTOR.md): both switches, a test
    // chain, or the validator does not start.
    #[cfg(feature = "test-hooks")]
    let test_equivocation = n42_h2_node::test_equivocate::TestEquivocation::configure(
        std::env::var(n42_h2_node::test_equivocate::ENV).ok().as_deref(),
        test_equivocate_flag,
        identity.chain_id,
    )?;
    // A default build has no injector: the switches refuse the start
    // rather than run an honest member a round counted on to equivocate.
    #[cfg(not(feature = "test-hooks"))]
    if test_equivocate_flag || std::env::var_os("N42_TEST_EQUIVOCATE").is_some() {
        return Err("--test-equivocate / N42_TEST_EQUIVOCATE given, but this validator was built without the test-hooks feature".into());
    }
    #[cfg(feature = "test-hooks")]
    if let Some(config) = &test_equivocation {
        let line = format!(
            "TEST EQUIVOCATION INJECTOR ON: {} on chain {}; this validator WILL sign conflicting messages",
            config.describe(),
            identity.chain_id
        );
        let rule = "!".repeat(line.len());
        eprintln!("{rule}\n{line}\n{rule}");
    }
    // A chain rule, read from the genesis with the rest of them; 1 without a
    // genesis, which is gov5's round-robin.
    let leader_tenure = hotstuff_config
        .as_ref()
        .map_or(1, |config| config.leader_tenure.max(1));
    // Also a chain rule, and only ever from the genesis (no environment
    // override): the first TC view rotate-on-timeout applies to, or none.
    let rotate_on_timeout_view = hotstuff_config
        .as_ref()
        .and_then(|config| config.rotate_on_timeout_view);
    if validators.is_empty() {
        return Err("validator list is empty".into());
    }
    let index = index.ok_or("--index is required")?;
    let entry = validators
        .get(index as usize)
        .ok_or_else(|| format!("--index {index} is past the end of a {}-validator set", validators.len()))?;

    // The secret comes from a private file (`--bls-key-file`); a literal on the
    // command line is readable by every user on the host through
    // /proc/<pid>/cmdline and is kept for tests and the matrix runners only.
    let secret_key: BlsSecretKey = match (bls_key, bls_key_file) {
        (Some(_), Some(_)) => return Err("give --bls-key-file or --bls-key, not both".into()),
        // Display, not Debug: the message names the fix (chmod 600 / chown).
        (None, Some(path)) => n42_h2_node::secret_file::read_bls_key_file(Path::new(&path)).map_err(|e| e.to_string())?,
        (Some(mut key_hex), None) => {
            eprintln!(
                "h2_validator: WARN: --bls-key puts the secret on the command line, where other users on this host can read it; use --bls-key-file"
            );
            let key = n42_h2_node::secret_file::parse_bls_secret_hex(&key_hex).map_err(|reason| format!("--bls-key: {reason}"));
            zeroize::Zeroize::zeroize(&mut key_hex);
            key?
        }
        (None, None) => return Err("--bls-key-file is required".into()),
    };

    // Checked here rather than left to fail silently: an engine that cannot find
    // its own key in the set runs as an observer, and nothing about a node in
    // that state looks wrong from the outside.
    // A genesis that names a hotstuff validator set is a gov5-profile chain:
    // blocks carry the view and a BLS seal in their extra data. The same key
    // that votes signs the seal.
    let gov5_profile = chain_path.is_some();
    let seal_key = secret_key.clone();
    // `--observer`: follow, import and verify every block without a key in the
    // set, so the engine never votes, proposes or broadcasts a timeout.
    if observer {
        if secret_key.public_key() == entry.bls_public_key {
            return Err("--observer needs a BLS key (--bls-key-file) that is NOT in the validator set".into());
        }
        propose = false;
        println!("observer     : yes (key not in the set: no votes, no proposals, no timeouts)");
    } else if secret_key.public_key() != entry.bls_public_key {
        return Err(format!(
            "the BLS key does not match validator {index} in the set; this node would run as a \
             silent observer: connected, counted against quorum, never voting"
        )
        .into());
    }

    let f = fault_tolerance.unwrap_or_else(|| (validators.len() as u32).saturating_sub(1) / 3);
    let validator_set = ValidatorSet::try_new(&validators, f)?;
    let validator_count = validators.len();

    let mut config = TransportConfig::new(identity).with_mobileverify(mobile_http.is_some());
    // Profile 1 (AM36): every gossip message is validated before it is
    // forwarded; the mobile packet check is installed once the surface runs.
    let mobile_packet_gate = n42_h2_net::MobilePacketGate::new();
    if header_rules.is_profile1() {
        let header_profile =
            if gov5_profile { n42_h2_net::HeaderProfile::Gov5H2 } else { n42_h2_net::HeaderProfile::Ethereum };
        let mut gossip = n42_h2_net::Profile1Gossip::new(validator_count, header_profile);
        gossip.mobile_packets = mobile_packet_gate.clone();
        config = config.with_profile1(gossip);
        println!("gossip       : validated before forwarding (profile 1, AM36)");
    }
    // Flood fix phase 1: the connection allowlist is an explicit operator
    // opt-in (--p2p.allowlist); without it nothing changes, on profile 1 too.
    if let Some(allowlist) = n42_h2_node::p1_args::connection_allowlist(observer, p2p_allowlist, &allow_peers, validator_count)? {
        println!(
            "allowlist    : --peer ids + {} --allow-peer id(s), enforced at the connection",
            allowlist.extra.len()
        );
        config = config.with_connection_allowlist(allowlist);
    }
    // PROTOTYPE gossip flood guard (G1 Option A): every layer off unless set.
    let gossip_budget = n42_h2_node::p1_args::gossip_budget(
        gossip_backpressure.as_deref(),
        gossip_msg_budget.as_deref(),
        gossip_own_budget.as_deref(),
    )?;
    if !gossip_budget.is_off() {
        println!(
            "gossip guard : PROTOTYPE backpressure {:?}, message budget {:?}, own lane {:?}",
            gossip_budget.backpressure, gossip_budget.messages, gossip_budget.own
        );
        config = config.with_gossip_budget(gossip_budget);
    }
    // `--peer <index>=<multiaddr>`: the member map, which steers the gossip
    // budget's own-signed lane only; the plain form maps nothing.
    let member_index = n42_h2_node::p1_args::member_index(&peers, validator_count, Some(index))?;
    if !member_index.is_empty() {
        println!("member map   : {} --peer entries name a validator index (gossip own-signed lane)", member_index.len());
    }
    for (peer, member) in member_index {
        config = config.with_member_index(peer, member);
    }
    // Flood fix phase 2, release 1: verify before forward. Off unless set;
    // a scoring weight that could penalise a peer refuses the start
    // (amendments 2 C and 3), checked again by the transport.
    let gossip_scoring = n42_h2_node::p1_args::gossip_scoring(
        gossip_score_invalid.as_deref(),
        gossip_score_behaviour.as_deref(),
        gossip_score_slow_peer.as_deref(),
        gossip_score_ip_colocation.as_deref(),
    )?;
    n42_h2_net::vbf::check_guard_scoring(gossip_vbf, gossip_scoring.as_ref())?;
    n42_h2_net::vbf::check_guard_layers(
        gossip_vbf,
        gossip_budget.backpressure.is_some(),
        gossip_budget.messages.is_some(),
    )?;
    if let Some(scoring) = gossip_scoring {
        println!(
            "gossip score : on, consensus invalid-delivery weight {}, behaviour penalty weight {}, slow-peer weight {}, \
             IP-colocation weight {}",
            scoring.consensus_invalid_delivery_weight,
            scoring.behaviour_penalty_weight,
            scoring.slow_peer_weight,
            scoring.ip_colocation_weight
        );
        config = config.with_gossip_scoring(scoring);
    }
    if gossip_vbf {
        if !header_rules.is_profile1() {
            return Err("--p2p.gossip-vbf needs a profile-1 chain".into());
        }
        let profile = if hotstuff_config.as_ref().is_some_and(|config| !config.interop_v4) {
            n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::Gov5Legacy
        } else {
            n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::H2V4(identity)
        };
        let mut vbf = n42_h2_net::vbf::VbfConfig::new(Arc::new(validator_set.clone()), profile);
        vbf.workers = n42_h2_node::p1_args::gossip_vbf_workers(gossip_vbf_workers.as_deref())?;
        println!("gossip vbf   : on (release 1, Ignore only), {} workers, profile {profile:?}", vbf.workers);
        config = config.with_gossip_vbf(vbf);
    }
    let peers: Vec<String> = peers
        .iter()
        .map(|arg| n42_h2_node::p1_args::split_peer_arg(arg).map(|(_, addr)| addr.to_owned()))
        .collect::<Result<_, _>>()?;
    config.idle_connection_timeout = Duration::from_secs(600);
    for addr in &peers {
        config = config.with_peer(addr.parse()?);
    }
    for addr in &listen {
        config = config.with_listen_addr(addr.parse()?);
    }
    if peers.is_empty() && listen.is_empty() {
        return Err("give at least one --peer to dial or one --listen address".into());
    }

    // The chain's period is the pacing unless a benchmark overrides it, which
    // gov5 spells the same way. Warn rather than merely document: a fleet whose
    // timestamps have left the wall clock is not one to leave running.
    let period_ms = block_interval_ms.unwrap_or_else(|| period_secs.saturating_mul(1000)).max(1);
    if period_ms < period_secs.saturating_mul(1000) {
        eprintln!(
            "note: --block-interval-ms {period_ms} paces faster than the chain's {period_secs}s \
             period. Timestamps advance by the period per block regardless, as gov5's do, so this \
             chain's clock runs ahead of real time in proportion."
        );
    }

    let el_url: url::Url = el_url.ok_or("--el is required")?.parse()?;
    let jwt = JwtSecret::from_file(Path::new(&jwt_path.ok_or("--jwt is required")?))?;

    // The libp2p identity has to outlive the process. A fleet is wired with
    // static multiaddrs that name a peer id, so a node that draws a fresh key
    // at every start comes back after a restart as a stranger: its peers' dial
    // entries point at an identity that no longer exists, and it has to be
    // rediscovered by whatever is left. gov5 keeps this key in
    // `<datadir>/network-keys`; this keeps it in `<datadir>/network-key`, in
    // the same form (a hex secp256k1 secret), so `h2_keygen --libp2p-peer-id`
    // reads either.
    let keypair = load_or_create_identity(node_key.as_deref(), datadir.as_deref())?;

    // A consensus node is latency-bound, not throughput-bound: it signs, gossips
    // and waits. tokio's default is one worker per core, which on a many-core
    // host means hundreds of threads per validator and, in a fleet of seven,
    // thousands of stacks for work that never fills four.
    let workers = worker_threads.unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(4, |n| n.get().min(4))
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        // `N42_GOSSIP_OFF_LOOP=1`: the swarm runs on its own task of this
        // runtime and hands the loop decoded events (see `n42_h2_net`'s
        // `pump`). Same wire, same GossipSub parameters.
        let transport = if std::env::var("N42_GOSSIP_OFF_LOOP").is_ok_and(|v| v == "1") {
            println!("gossip       : swarm polled off the consensus loop");
            H2V4Transport::with_keypair_off_loop(config, keypair)?
        } else {
            H2V4Transport::with_keypair(config, keypair)?
        };
        println!("node peer id : {}", transport.local_peer_id());
        println!("chain        : id {} genesis {}", identity.chain_id, identity.genesis_hash);
        println!("validator    : index {index} of {validator_count} (f = {f})");
        println!("execution    : {el_url}");
        println!("proposing    : {}", if propose { "yes" } else { "no (votes only)" });
        println!("pacing       : {period_ms} ms");
        if leader_tenure > 1 {
            println!("leader tenure: {leader_tenure} views, so a leader builds its next block while the fleet imports this one");
        }
        if let Some(from) = rotate_on_timeout_view {
            println!("rotate on TO : from TC view {from} (a timeout hands the rest of the tenure to the next leader)");
        }

        // gov5's phone surface, its epoch committer and its gossip relay.
        let (mobile, mobile_gossip) = if let Some(http) = mobile_http {
            let (surface, channels) = n42_h2_node::mobile::MobileVerify::start(n42_h2_node::mobile::MobileVerifyConfig {
                http,
                pow_bits: mobile_pow_bits,
                packet_window: mobile_packet_window,
                collect_window: Duration::from_secs(mobile_collect_window_sec.max(1)),
                cert_blocks: mobile_cert_blocks,
                datadir: datadir.as_ref().map(std::path::PathBuf::from),
                self_reporter: entry.address.0.0,
            })
            .await?;
            mobile_packet_gate.install(surface.packet_gossip_check());
            println!("mobileverify : http://{http}/mobileverify (epoch {mobile_collect_window_sec} s, packet window {mobile_packet_window})");
            (Some(Arc::new(surface)), Some(channels))
        } else {
            (None, None)
        };

        let (output_tx, output_rx) = tokio::sync::mpsc::channel::<EngineOutput>(256);
        let store = datadir
            .as_ref()
            .map(ConsensusStore::open)
            .transpose()?;
        // The execution layer's head has to be recovered alongside the view. A
        // node that resumes consensus at view N but points its driver at genesis
        // sends a forkchoiceUpdated for a block thousands behind, and a live
        // execution layer answers "-38006 Too deep reorg" for every proposal it
        // then tries to build. The last committed QC names the block that was
        // head when the checkpoint was written.
        let mut recovered_head = None;
        // AM43: decided (and the floor, or its absence, persisted) before the
        // engine exists, so before it can sign anything.
        let mut floor_start = n42_h2_node::FloorStart::None;
        // CP1: whether a consensus journal decides this start (then the
        // snapshot anchor is not read).
        let mut journal_present = false;
        let mut engine = match &store {
            None => {
                println!("state        : in memory only (do not restart into a live fleet)");
                ConsensusEngine::new(
                    index,
                    secret_key,
                    validator_set,
                    base_timeout_ms,
                    max_timeout_ms,
                    output_tx,
                )
            }
            Some(store) => {
                // The vote log goes in whether or not there is anything to
                // recover: it has to be durable before the first signature, not
                // after the first restart.
                let vote_log: Arc<dyn n42_h2_consensus::VoteLogWriter> =
                    Arc::new(store.vote_log()?);
                let epochs = n42_h2_consensus::EpochManager::new(validator_set.clone());
                let loaded = store.load()?;
                // The checkpoint's last committed QC is checked before anything
                // is written (the vote floor, the journal, the checkpoint): one
                // that does not verify is corrupt local consensus state, and
                // the validator refuses to start.
                if let Some(recovered) = &loaded {
                    let profile = if hotstuff_config.as_ref().is_some_and(|config| !config.interop_v4) {
                        n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::Gov5Legacy
                    } else {
                        n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::H2V4(identity)
                    };
                    if let Err(err) = n42_h2_node::persistence::check_restored_commit(recovered, &validator_set, profile) {
                        let file = store.checkpoint_path();
                        let qc = &recovered.last_committed_qc;
                        tracing::error!(target: "n42.h2.node", file = %file.display(), view = qc.view, block = %qc.block_hash, %err,
                            "the checkpoint's last committed QC does not verify: corrupt local consensus state; refusing to start, nothing written. Operator: rebuild this member's consensus state under R5");
                        eprintln!("FATAL checkpoint: last committed QC in {} does not verify ({err}); refusing to start; rebuild under R5", file.display());
                        std::process::exit(CORRUPT_STATE_EXIT_CODE);
                    }
                }
                journal_present = loaded.is_some();
                floor_start = store.floor_start(loaded.as_ref(), operator_vote_floor)?;
                match loaded {
                    None => {
                        println!("state        : {}, fresh", datadir.as_deref().unwrap_or("."));
                        ConsensusEngine::with_epoch_manager_and_vote_log(
                            index,
                            secret_key,
                            epochs,
                            base_timeout_ms,
                            max_timeout_ms,
                            output_tx,
                            vote_log,
                        )
                    }
                    Some(recovered) => {
                        println!(
                            "state        : resuming at view {} (last voted {})",
                            recovered.view, recovered.last_voted_view,
                        );
                        if recovered.last_committed_qc.view > 0 {
                            recovered_head = Some(recovered.last_committed_qc.block_hash);
                            println!(
                                "head         : {}",
                                recovered.last_committed_qc.block_hash,
                            );
                        }
                        ConsensusEngine::with_recovered_state_and_vote_log(
                            index,
                            secret_key,
                            epochs,
                            base_timeout_ms,
                            max_timeout_ms,
                            output_tx,
                            recovered.view,
                            recovered.locked_qc,
                            recovered.last_committed_qc,
                            recovered.consecutive_timeouts,
                            recovered.last_voted_view,
                            recovered.last_commit_voted_view,
                            vote_log,
                        )
                    }
                }
            }
        };
        match (floor_start, operator_vote_floor) {
            (n42_h2_node::FloorStart::Floor(floor), _) | (n42_h2_node::FloorStart::None, Some(floor)) => {
                engine.set_vote_floor(floor)?;
                println!("vote floor   : {floor} (no vote at or below it)");
            }
            (n42_h2_node::FloorStart::Abstain, _) => {
                engine.abstain_without_floor();
                if hotstuff_config.as_ref().is_some_and(|config| config.profile1().is_some()) {
                    println!("vote floor   : journal missing, no floor source, abstaining until 2f+1 signed view reports give N0 (V14-1; or pass --consensus.vote-floor)");
                } else {
                    println!("vote floor   : journal missing, no floor source, abstaining (Timeouts only; pass --consensus.vote-floor)");
                }
            }
            (n42_h2_node::FloorStart::None, None) => {}
        }
        // Without this the node signs under the native profile and every fleet
        // member rejects its votes.
        if hotstuff_config.as_ref().is_some_and(|config| !config.interop_v4) {
            engine.enable_gov5_legacy_signing();
            println!("signing      : Gov5 legacy (interopV4=false)");
        } else {
            engine.enable_h2_v4_signing(identity);
            println!("signing      : H2-v4");
        }
        engine.set_leader_tenure(leader_tenure);
        // Profile 1 (AM5): the validator set is the genesis set; every
        // reconfiguration entry point of the engine refuses.
        if hotstuff_config.as_ref().is_some_and(|config| config.profile1().is_some()) {
            engine.epoch_manager_mut().set_fixed_validator_set(true);
            println!("validators   : fixed to the genesis set (profile 1)");
        }
        engine.set_rotate_on_timeout(
            rotate_on_timeout_view,
            hotstuff_config.as_ref().map_or(0, |config| config.epoch_length),
        );
        // v1.4 V14-1: seed the entry certificate from the journal (after the
        // rotation rules, which enter() reads). With E < S the node keeps
        // signing by its vote record and answers no view request until an
        // entry reaches S; a fresh store restores nothing.
        if let Some(store) = &store {
            engine.restore_entry_certificates_with_domains(store.entry_certificates_with_domains()?);
            println!(
                "entry cert   : journal enters {}, highest signed {}{}",
                engine.journalled_enter(),
                engine.highest_signed_view(),
                if engine.view_report_silenced() { " (E < S: no view-report replies until an entry reaches S)" } else { "" },
            );
            // AM48 1.5b: a lock or last committed QC above the restored view
            // (an older binary's checkpoint, or a Decide whose entry write
            // failed) is re-verified and the node enters the view after it,
            // journalled; one that does not verify stops the start here.
            if let Some(repair) = engine.repair_restart_view()? {
                println!(
                    "restart      : view {} -> {} (lock {}, committed {} above it, re-verified; AM48 1.5b)",
                    repair.from, repair.to, repair.lock_view, repair.committed_view
                );
            }
        }
        // CP1: decided here, with the journal as restored; the anchor is
        // read and bound once the execution layer's head is known (below).
        let journal_present =
            journal_present || engine.journalled_entry().is_some() || engine.highest_signed_view() > 0;
        if hotstuff_config.as_ref().is_some_and(|config| config.two_phase_vote_gate) {
            engine.set_two_phase_vote_gate(true);
            println!("vote gate    : two-phase (commit vote waits for the import)");
        }
        // Bench only: a vote before the import bounds what deferred execution
        // (docs/PHASE_D_DEFERRED_EXECUTION.md) would give the cycle.
        if std::env::var("N42_VOTE_BEFORE_IMPORT").is_ok_and(|v| v == "1") {
            engine.set_vote_before_import(true);
            println!("UNSAFE        : voting before import (N42_VOTE_BEFORE_IMPORT=1) -- a measurement, not a node");
        }

        let el = EngineApiClient::new(HttpTransport::new(el_url.clone(), jwt, Duration::from_secs(8))?);
        // The start head, the CP1 anchor seed and the settlement floor
        // (n42_h2_node::settlement_start): the driver starts where the
        // execution layer actually is (the journal's committed block when
        // the execution layer holds it, else its head; a first start from a
        // bundle at the pivot), at genesis only when the execution layer is
        // at block 0; a head that cannot be read aborts the start. A validator whose datadir was initialised from a
        // snapshot bundle (`n42-init-snapshot init --bundle ...
        // --consensus-datadir`) and that has no journal takes the bundle's
        // anchor CommitQC as its lock and enters its view + 1, journalled
        // before anything is signed -- once the anchor is re-verified and
        // bound to this node's snapshot (its QC or headers reach the
        // execution layer's head). A journal present wins; any failure
        // (unreadable or oversized file, another snapshot's anchor, a QC
        // that does not verify) is logged and the node starts as without
        // it. The vote floor rules above are unchanged by any of this.
        let start = n42_h2_node::settlement_start::decide_start(
            &el,
            &mut engine,
            recovered_head,
            journal_present,
            datadir.as_deref().map(std::path::Path::new),
            n42_h2_node::settlement_start::StartRetry::default(),
        )
        .await?;
        if let Some(hash) = start.checkpoint_not_held {
            let (latest, head) = start.el_head;
            println!("execution    : at {latest} ({head:#x}), not at the checkpoint's {hash:#x}; starting from the execution layer (not reported committed)");
        }
        if let Some(err) = &start.anchor_read_error {
            eprintln!("cp1 anchor   : NOT READ ({err}); starting without it");
        }
        {
            use n42_h2_node::cp1_anchor::AnchorSeed;
            match &start.seed {
                Some(AnchorSeed::JournalPresent) if start.anchor_present => {
                    println!("cp1 anchor   : present, not used (the consensus journal decides the start)");
                }
                None | Some(AnchorSeed::NoAnchor | AnchorSeed::JournalPresent) => {}
                Some(AnchorSeed::Seeded { qc_view, view }) => {
                    println!("cp1 anchor   : locked on the anchor CommitQC of view {qc_view}; entered view {view} (journalled)");
                }
                Some(AnchorSeed::Refused(reason)) => {
                    eprintln!("cp1 anchor   : REFUSED ({reason}); starting without it");
                    tracing::warn!(target: "n42.h2.node", %reason, "the CP1 anchor QC was refused; starting without it");
                }
                Some(AnchorSeed::LockedNotEntered { qc_view, reason }) => {
                    eprintln!(
                        "cp1 anchor   : NOT SEEDED: the lock was raised to the anchor CommitQC of view {qc_view} in memory, \
                         but the view was not entered ({reason}); starting at view {} with that lock",
                        engine.current_view()
                    );
                    tracing::warn!(target: "n42.h2.node", qc_view, %reason, view = engine.current_view(),
                        "CP1 anchor: lock raised in memory, view entry not journalled; not seeded");
                }
            }
        }
        let mut driver = n42_h2_node::settlement_start::start_driver(el, start.start);
        // The execution layer's persistence readings, polled beside the loop
        // on a connection of their own: the unpersisted-block count for the
        // leader's build throttle and the persisted block for the finalized
        // tag. One poller serves both, and nothing is polled when neither is
        // wanted.
        let throttle_config =
            if propose { n42_h2_node::build_throttle::ThrottleConfig::from_env() } else { None };
        let split_tags = driver.settlement_tags() == n42_h2_execution::SettlementTags::Split;
        let persistence_gauge = if split_tags || throttle_config.is_some() {
            let poll = HttpTransport::new(el_url.clone(), jwt, Duration::from_secs(1))?;
            Some(n42_h2_el_rpc::in_memory::spawn_poller(poll, Duration::from_millis(50)))
        } else {
            None
        };
        // The committed marker (`n42Engine_committed`): each commit whose
        // forkchoice landed is told to the execution layer, whose log queries
        // answer committed blocks only. Best effort, on a connection and a
        // task of its own; the commit path never waits for it.
        {
            let push = HttpTransport::new(el_url.clone(), jwt, n42_h2_el_rpc::committed_marker::PUSH_TIMEOUT)?;
            let pusher = n42_h2_el_rpc::committed_marker::CommittedPusher::spawn(
                push,
                n42_h2_el_rpc::committed_marker::PUSH_TIMEOUT,
            );
            driver.set_commit_observer(std::sync::Arc::new(move |number, hash| pusher.push(number, hash)));
        }
        // Settlement tags (docs/PHASE_D_DEFERRED_EXECUTION.md section 17):
        // safe = certified, finalized = certified and persisted here. A node
        // starting on a fresh chain floors both at genesis, a first start
        // from a bundle at its pivot; a restarted one leaves the tags its
        // execution layer restored until a commit moves them.
        if split_tags {
            if let Some(gauge) = persistence_gauge.clone() {
                driver.set_persisted_height(std::sync::Arc::new(move || gauge.persisted()));
            }
            // The floor: genesis on a chain at block 0, the pivot on a first
            // start from a bundle, none otherwise; and never a tag below the
            // safe and finalized blocks the execution layer already holds.
            let held = n42_h2_node::settlement_start::apply_settlement_start(&mut driver, start.start.floor).await;
            match start.start.floor {
                n42_h2_node::settlement_start::SettlementFloor::Pivot { number, hash } => {
                    println!("settlement   : bundle start, safe = finalized = the pivot {number} ({hash:#x}) until a commit passes it");
                }
                n42_h2_node::settlement_start::SettlementFloor::Genesis => {
                    println!("settlement   : fresh chain, safe = finalized = genesis until a commit passes it");
                }
                n42_h2_node::settlement_start::SettlementFloor::None => {
                    println!("settlement   : no floor; zero tags (unchanged) until a commit proves one");
                }
            }
            let number = |tag: Option<n42_h2_execution::Tag>| tag.map_or_else(|| "none".to_string(), |tag| tag.number.to_string());
            println!(
                "settlement   : the execution layer holds safe {} finalized {}; no tag goes out below them",
                number(held.safe),
                number(held.finalized),
            );
            println!("settlement   : split (latest = committed, safe = certified, finalized = certified and persisted)");
        } else {
            println!("settlement   : legacy (latest = safe = finalized = committed)");
        }
        // Bench only (see the engine flag below): with the vote sent before
        // the import, the import must not hold the loop either.
        if std::env::var("N42_VOTE_BEFORE_IMPORT").is_ok_and(|v| v == "1") {
            driver.set_spawn_imports(true);
        }
        // Deferred execution (docs/PHASE_D_DEFERRED_EXECUTION.md): from the
        // fork on, a block is checked against the parent's result, voted
        // for, and imported beside the loop.
        if let Some(at) = deferred_execution_time {
            driver.set_deferred_execution_time(Some(at));
            // At depth 2 a commit certifies the grandparent (safe = committed - 2).
            driver.set_deferred_depth(deferred_execution_depth)?;
            println!("deferred     : execution deferred from timestamp {at}; a block is checked, voted for, then imported beside the loop");
            println!("deferred     : depth {deferred_execution_depth} (a header carries the result of its ancestor {deferred_execution_depth} blocks back)");
        }

        let mut service = H2Service::new(transport, engine, driver, output_rx, validator_count);
        if let Some((qc, headers)) = start.anchor_commit.clone() {
            service = service.with_start_anchor(qc, headers);
        }
        // The chain's vote rules (profile 1: `VoteRules::PROFILE1`, from the
        // genesis's `n42Profile`; today's otherwise).
        let vote_rules = hotstuff_config
            .as_ref()
            .map_or(n42_h2_consensus::VoteRules::TODAY, n42_qmdb_reth::HotStuffGenesisConfig::vote_rules);
        // v1.4 V14-1 (Profile 1 only): every member serves signed view
        // reports to the fleet's members; one that starts with no journal and
        // no operator floor collects them and takes the floor VAT(N0). An
        // operator floor (`--consensus.vote-floor`) or a persisted one means
        // no collection.
        let profile1 = hotstuff_config.as_ref().is_some_and(|config| config.profile1().is_some());
        let collect_w0 = profile1 && floor_start == n42_h2_node::FloorStart::Abstain;
        service = service.with_view_reports(profile1, collect_w0);
        if profile1 {
            println!("view reports : served to any peer once a second (V14-1){}", if collect_w0 { "; collecting N0 for the vote floor" } else { "" });
        }
        // The TC-gap rule (docs/spec/VIEW_CERT_V1.md): Profile 1, like V14-1.
        service = service.with_view_certs(profile1);
        if profile1 {
            println!("view certs   : /rpc/view_cert/1 served to any peer, asked after an own Timeout");
        }
        if vote_rules.profile1 {
            service = service.with_vote_rules(vote_rules);
            println!("vote rules   : profile 1 (Round 1 after the check, commit vote after the own import)");
        }
        if let Some(store) = store {
            // Inside the service, not on the event it emits: the checkpoint has
            // to be durable before the commit reaches the execution layer, and
            // by the time an event is handed back here the forkchoice has
            // already gone out.
            service = service.with_checkpoint(move |engine| {
                store
                    .save(&n42_h2_node::persistence::checkpoint_from(engine))
                    .map_err(|error| error.to_string())
            });
        }
        if let Some(dir) = &datadir {
            // The safety halt's evidence (n42_h2_node::safety_halt): a node
            // that halted on a conflicting commit finds it here at start and
            // stays halted until the operator moves the file away.
            let path = n42_h2_node::safety_halt::evidence_path(std::path::Path::new(dir));
            // A halt this node could not persist would be forgotten by a
            // restart: with no evidence file yet, the datadir must be able
            // to keep one, or the validator refuses to start.
            if n42_h2_node::safety_halt::load(&path).is_none()
                && let Err(err) = n42_h2_node::safety_halt::check_writable(&path)
            {
                tracing::error!(target: "n42.h2.node", path = %path.display(), %err,
                    "a safety halt cannot be persisted in this datadir; refusing to start");
                eprintln!("FATAL safety halt: cannot persist a safety halt at {} ({err}); refusing to start", path.display());
                std::process::exit(HALT_UNWRITABLE_EXIT_CODE);
            }
            service = service.with_safety_halt_file(path.clone());
            // The committed-head marker (Profile 1's committed-head vote
            // rule): read at start, written at every commit.
            service = service.with_committed_head_file(n42_h2_consensus::committed_head_marker::marker_path(std::path::Path::new(dir)));
            if service.safety_halt().is_some() {
                println!("SAFETY HALT  : {} present; this node will not vote, propose or import (move it away to resume)", path.display());
            }
        }
        // Observed equivocations (E15): the signed pairs, kept in the datadir.
        if let Some(dir) = &datadir {
            let log = n42_h2_node::equivocations::EquivocationLog::open(std::path::Path::new(dir))?;
            if !log.is_empty() {
                println!("equivocations: {} recorded in {}", log.len(), n42_h2_node::equivocations::evidence_path(std::path::Path::new(dir)).display());
            }
            service = service.with_equivocation_log(log);
        }
        #[cfg(feature = "test-hooks")]
        if let Some(config) = test_equivocation {
            service = service.with_test_equivocation(config)?;
            println!("TEST INJECTOR: equivocating ({})", config.describe());
        }
        // The operations surface (J1/J2): Prometheus metrics and the
        // validator's JSON-RPC, one server per address given.
        {
            let prometheus = metrics_addr.and_then(|_| n42_h2_node::ops::install_prometheus());
            let state = n42_h2_node::ops::OpsState { equivocations: service.equivocation_log(), metrics: prometheus };
            let mut addrs = Vec::new();
            for addr in [metrics_addr, rpc_http].into_iter().flatten() {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            for addr in addrs {
                let listener = tokio::net::TcpListener::bind(addr).await?;
                println!("ops          : http://{addr}/metrics and JSON-RPC n42_equivocations at http://{addr}/");
                tokio::spawn(n42_h2_node::ops::serve_on(listener, state.clone()));
            }
        }
        if gov5_profile {
            service = service.with_gov5_h2_profile(seal_key);
        }
        let profile1 = header_rules.is_profile1();
        if profile1 {
            // The H2-v4 identity the embedded QC is signed under (B1, E13).
            header_rules.chain = Some(identity);
        }
        // The process-wide body rules (read by the gossip validation, the
        // fill server and the own-body encoder, which have no header rules
        // of their own) are profile 1's exactly when the rules are.
        if profile1 != n42_h2_consensus::profile1_body_rules() {
            return Err(format!(
                "profile 1's body rules are {} where the header rules say profile 1 is {profile1}",
                n42_h2_consensus::profile1_body_rules()
            )
            .into());
        }
        service = service.with_header_rules(header_rules.clone());
        if let Some(channels) = mobile_gossip {
            service = service.with_mobile_gossip(channels.inbound, channels.outbound);
        }
        if let Some(rpc) = &el_rpc {
            service = service.with_transaction_source(rpc.parse()?);
            println!("transaction source: {rpc}");
        }
        if let Some(addr) = &el_ingest {
            let lanes = n42_env::parse("N42_INGEST_FORWARD_LANES", 4usize);
            service = service.with_transaction_ingest(addr.clone(), lanes);
            println!("gossip -> pool : binary ingest at {addr}, {lanes} connections");
        }
        if propose {
            let fee_recipient = entry.address;
            // The chain's committee pool, if it has one: every header links
            // to the parent's committee evidence through its parent beacon
            // root, and gov5 refuses a block that does not.
            let committee = hotstuff_config
                .as_ref()
                .map(|config| config.committee_pool())
                .transpose()?
                .flatten()
                .map(std::sync::Arc::new);
            if let Some(pool) = &committee {
                println!(
                    "committee pool: {} keys, {} per block",
                    pool.config().pool_size,
                    pool.config().committee_size
                );
            }
            // The chain's per-block rewards, as the withdrawals the execution
            // layer credits; gov5 credits the same amounts in `Finalize`.
            let rewards = hotstuff_config
                .as_ref()
                .map(|config| config.block_rewards(fee_recipient))
                .unwrap_or_default();
            let withdrawals = n42_h2_consensus::rewards_to_withdrawals(&rewards)?;
            if !withdrawals.is_empty() {
                println!("block rewards: {} withdrawal(s) per block", withdrawals.len());
            }
            // The service polls the builder while a proposal is deferred, and
            // that poll quantises the block interval, so it has to be sized
            // from the pacing rather than left at its production default.
            service = service.with_block_pacing(Duration::from_millis(period_ms));
            service = service.with_straggler_grace(Duration::from_millis(straggler_grace_ms));
            // The leader's build throttle (`N42_BUILD_THROTTLE_SOFT` /
            // `_HARD` / `_MAX_HOLD_MS`; off unless HARD is above 0): the
            // execution layer's unpersisted-block count is polled on a
            // connection of its own, and proposals are held back while it is
            // deep. Nothing is polled when it is off.
            if let (Some(config), Some(gauge)) = (throttle_config, persistence_gauge.clone()) {
                let count: n42_h2_node::build_throttle::InMemoryCount = std::sync::Arc::new(move || gauge.get());
                service = service.with_build_throttle(n42_h2_node::build_throttle::BuildThrottle::new(config, count));
                println!(
                    "build throttle: soft {} hard {} max hold {} ms (unpersisted blocks, polled every 50 ms)",
                    config.soft,
                    config.hard,
                    config.max_hold.as_millis()
                );
            }
            service = service.with_direct_block_push(direct_push);
            // The plain TCP body channel, on every member's libp2p port plus
            // the offset; 0 leaves bodies to libp2p alone.
            if direct_push && body_port_offset > 0 {
                let mine = listen.iter().find_map(|addr| n42_h2_node::body_channel::address_for(addr, body_port_offset));
                let theirs: Vec<std::net::SocketAddr> =
                    peers.iter().filter_map(|addr| n42_h2_node::body_channel::address_for(addr, body_port_offset)).collect();
                if let Some(mine) = mine {
                    let (tx, rx) = tokio::sync::mpsc::channel(8);
                    match n42_h2_node::body_channel::listen(mine, tx).await {
                        Ok(()) => {
                            let pushers = n42_h2_node::body_channel::BodyPushers::connect(theirs);
                            service = service.with_body_channel(rx, pushers);
                        }
                        Err(err) => eprintln!("body channel: cannot listen on {mine}: {err}; bodies go over libp2p"),
                    }
                }
            }
            // Building ahead is what a tenure is for: the leader of the next
            // view is this node again, and it learns the parent the moment it
            // imports its own block. With round-robin it stays behind the
            // switch, because measured there it was a loss (see the service).
            service = service
                .with_build_ahead(n42_env::flag("N42_BUILD_AHEAD", false) || leader_tenure > 1);
            // The leader names its committed registry root; the builder stamps
            // it where the chain's schedule carries `mobileRegistryRoot`.
            let registry_root = mobile.clone();
            // Without a service, profile 1 repeats the parent's root (AM21).
            let vote_rules = service.vote_rules();
            service = service.with_payload_attributes(move |context| {
                let parent_beacon_block_root = match (&committee, &context.head_header) {
                    (Some(pool), Some(parent)) => {
                        match pool.parent_beacon_root(parent.number, &parent.hash_slow(), &parent.receipts_root) {
                            Ok(root) => root,
                            Err(err) => {
                                eprintln!("committee evidence for the head failed: {err}");
                                return None;
                            }
                        }
                    }
                    // Without the parent's header there is no evidence to
                    // link to; wait until it is known.
                    (Some(_), None) => return None,
                    (None, _) => B256::ZERO,
                };
                block_attributes(
                    fee_recipient,
                    withdrawals.clone(),
                    parent_beacon_block_root,
                    period_secs,
                    // Pacing decides when to propose, not when to start
                    // building. A prepared build asks for the attributes it
                    // would use and leaves the timing to the proposal.
                    if context.preparing { 0 } else { period_ms },
                    context.head_timestamp,
                    context.head_seen,
                    // The block this build will produce, so `slot_number` on
                    // the attributes and on the payload that comes back are the
                    // same number. Absent a parent header there is nothing to
                    // count from, and a chain before Amsterdam must not carry
                    // one at all.
                    context.head_header.as_ref().map(|header| header.number + 1),
                    profile1,
                    context.slot_start_ms,
                )
                .map(|mut attributes| {
                    attributes.mobile_registry_root = n42_h2_node::mobile::registry_root_for_build(
                        registry_root.as_ref().map(|mobile| mobile.registry_root()),
                        context.head_header.as_ref(),
                        vote_rules,
                    );
                    attributes
                })
            });
        }

        // AM35: on profile 1 a commit vote waits for its block's synced copy
        // in the journal, and a restart re-imports every journalled block the
        // execution layer lost before this node serves, votes or builds.
        if vote_rules.profile1 {
            match &datadir {
                Some(dir) => {
                    let path = std::path::Path::new(dir).join(n42_h2_node::block_journal::JOURNAL_DIR);
                    let journal = n42_h2_node::block_journal::BlockJournal::open(&path)?;
                    println!(
                        "block journal: {} ({} block(s) held); a commit vote waits for its block's synced copy (AM35)",
                        path.display(),
                        journal.len()
                    );
                    service = service.with_block_journal(journal);
                    let restored = service.restore_block_journal().await?;
                    if restored > 0 {
                        println!("block journal: {restored} block(s) the execution layer lost were imported again");
                    }
                }
                None => println!("block journal: none (no --datadir); commit votes are not held for a durable write"),
            }
        }

        println!("running…\n");
        loop {
            let events = match service.step().await {
                Ok(events) => events,
                // A validator that cannot record its votes must not keep
                // voting. Exit non-zero so the supervisor (systemd,
                // `fleet7.sh roll`) restarts it; the vote log replays then.
                Err(n42_h2_node::ServiceError::Fatal { reason, detail }) => {
                    eprintln!("FATAL {reason}: {detail}; stopping (see docs/OPERATOR_FAULTS.md)");
                    std::process::exit(match reason {
                        n42_h2_node::service::RESTORED_COMMIT_CORRUPT => CORRUPT_STATE_EXIT_CODE,
                        n42_h2_node::service::SAFETY_HALT_UNWRITABLE => HALT_UNWRITABLE_EXIT_CODE,
                        _ => FATAL_EXIT_CODE,
                    });
                }
                Err(err) => return Err(err.into()),
            };
            for event in events {
                match event {
                    ServiceEvent::Committed {
                        view,
                        block_hash,
                        commit_qc,
                    } => {
                        println!("COMMIT view={view} block={block_hash}");
                        let _ = commit_qc;
                        if let Some(mobile) = &mobile {
                            // The number comes from the header this node holds;
                            // a block it holds none for is not offered to phones.
                            match service.mobile_commit_facts(&block_hash) {
                                Some((number, _)) => mobile.on_commit(number, block_hash),
                                None => tracing::debug!(target: "n42::mobileverify", %block_hash, "committed block without a header here; not offered"),
                            }
                        }
                    }
                    ServiceEvent::ViewChanged { new_view } => {
                        println!("view   {new_view}");
                    }
                    ServiceEvent::SyncRequired { local_view, target_view } => {
                        eprintln!("BEHIND local={local_view} fleet={target_view}");
                    }
                    ServiceEvent::BodyReceived { block_hash } => {
                        println!("body         : {block_hash}");
                    }
                    ServiceEvent::PayloadMissing { block_hash } => {
                        eprintln!("NO BODY for {block_hash}; cannot vote on it");
                    }
                    ServiceEvent::Syncing { from, to } => {
                        println!("syncing      : {from} -> {to}");
                    }
                    ServiceEvent::Synced { height, complete } => {
                        println!("synced       : height {height}{}", if complete { "" } else { " (stopped short)" });
                    }
                    ServiceEvent::Published { .. } => {}
                    ServiceEvent::EquivocationInjected { view, kind, first, second } => {
                        eprintln!("TEST EQUIVOCATION kind={} view={view} first={first} second={second}", kind.label());
                    }
                }
            }
        }
    })
}

/// Attributes for a block this node proposes.
///
/// `prev_randao` is zero and the beacon root is zero because HotStuff-2 has no
/// beacon chain supplying them; what matters is that every member computes the
/// same values for the same block, and a constant satisfies that.
///
/// Returns `None` when it is too soon to propose again. An Engine API timestamp
/// is a whole second and each block's must exceed its parent's, while HotStuff-2
/// commits in tens of milliseconds — so a leader that proposes every view either
/// repeats a second (the execution layer never finishes the build and
/// `getPayload` blocks until the view times out) or runs the chain's clock into
/// the future (the execution layer rejects the block outright). Both were
/// observed on a live node. Declining in between paces the chain at roughly one
/// block per second, which is what the timestamp resolution allows.
///
/// # Pacing and the timestamp are different things
///
/// `period_ms` decides how often this node offers to propose. The timestamp
/// comes from the parent plus the chain's declared period and never from the
/// clock, so pacing a 3-second chain at 250 ms does not produce an invalid
/// block — it produces a chain whose own clock advances twelve times faster
/// than the wall clock. gov5 does exactly this when they benchmark, and their
/// verification never compares a timestamp to the local clock.
#[allow(clippy::too_many_arguments)] // example helper; the argument list is kept
fn block_attributes(
    fee_recipient: Address,
    withdrawals: Vec<alloy_eips::eip4895::Withdrawal>,
    parent_beacon_block_root: B256,
    period_secs: u64,
    period_ms: u64,
    head_timestamp: Option<u64>,
    head_seen: Option<std::time::Instant>,
    slot_number: Option<u64>,
    profile1: bool,
    slot_start_ms: Option<u64>,
) -> Option<PayloadAttributes> {
    static LAST_MS: AtomicU64 = AtomicU64::new(0);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default();

    // Pacing decides *when* to propose; it does not decide the timestamp.
    //
    // Measured from the parent as this node saw it, not from the parent's own
    // stamp. Those are different clocks: a Go leader stamps `parent + period`
    // however early it proposed, so waiting for the wall clock to reach that
    // stamp after a Go block lost every such view to the timeout.
    //
    // Profile 1 on a slot grid (A17 / AM27 / AM27a): the proposal waits for
    // its slot's boundary, in milliseconds, and a prepared build (`period_ms`
    // 0) does not.
    match (slot_start_ms, head_timestamp, head_seen) {
        (Some(slot_ms), _, _) if profile1 => {
            if period_ms > 0 && now_ms < slot_ms {
                return None;
            }
        }
        (_, Some(_), Some(seen)) if (seen.elapsed().as_millis() as u64) < period_ms => return None,
        (_, Some(_), _) => {}
        // No parent — a restart, or a head this node never saw the body of —
        // so pace against this node's own last proposal. In milliseconds,
        // because `period_ms` is: keeping this in seconds and adding a
        // millisecond period to it disables the guard by a factor of a
        // thousand rather than loosening it.
        (_, None, _) => {
            if now_ms < LAST_MS.load(Ordering::Relaxed).saturating_add(period_ms) {
                return None;
            }
        }
    }
    LAST_MS.fetch_max(now_ms, Ordering::Relaxed);

    // The timestamp is the parent's plus the chain's period. Never the wall
    // clock, at any pacing.
    //
    // This is gov5's rule (`hotstuff/adapter.go` `Prepare`: "Deterministic
    // block time: parent time + period, with NO now-floor") and their reason is
    // a correctness one rather than a matter of taste. A wall-clock stamp
    // changes between two build attempts for the same parent, so the block hash
    // changes with it, and a leader triggered twice for one view produces two
    // different blocks that followers cannot choose between. Deriving it from
    // the parent makes a leader produce exactly one block per height however
    // many times it is asked.
    //
    // It also removes the reason sub-second blocks looked impossible. A header
    // timestamp is a whole second and must exceed its parent's, so blocks
    // faster than a second cannot be stamped from the clock at all — but they
    // never were. The chain's timestamps are a grid of `genesis + N * period`
    // that advances at the chain's declared rate whatever rate blocks actually
    // arrive at, which is exactly what gov5's own chain does when they benchmark
    // a 3-second chainspec at 500 ms pacing.
    //
    // The verification side agrees: gov5's HotStuff `VerifyHeader` compares the
    // timestamp only against the parent's and never against its own clock. The
    // `ErrFutureBlock` rule that made this look like an interop hazard lives in
    // their APoA engine, which is a different chain.
    let timestamp = match head_timestamp {
        // Profile 1 (B4, O7): `max(parent.time, floor(now))`, which every
        // member's vote bounds by its own clock plus two seconds; equal
        // timestamps are valid there.
        // Profile 1 on a slot grid (A17 / AM27 / AM27a): the slot's start in
        // whole seconds, `floor(start / 1000)`, chosen before the wait for
        // its boundary.
        Some(_) if profile1 && slot_start_ms.is_some() => slot_start_ms.unwrap_or_default() / 1000,
        Some(parent) if profile1 => n42_h2_consensus::profile1_timestamp(parent, now_ms / 1000),
        Some(parent) => parent.saturating_add(period_secs.max(1)),
        // Genesis is the only block with no parent to derive from.
        None => now_ms / 1000,
    };
    Some(PayloadAttributes {
        timestamp,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: fee_recipient,
        withdrawals: Some(withdrawals),
        parent_beacon_block_root: Some(parent_beacon_block_root),
        target_gas_limit: None,
        // EIP-7843's slot number, which Amsterdam requires of a
        // `forkchoiceUpdatedV4` that starts a build and forbids before it.
        //
        // This chain has no slots — HotStuff commits a block per view — so the
        // number of the block about to be built stands in for one. It is
        // monotonic, every member derives it from the parent without being
        // told, and it is what the adapter puts on the payload that comes back,
        // so the two agree by construction.
        slot_number,
        // Named by the caller from the mobile-verification registry.
        mobile_registry_root: None,
    })
}

/// The node's libp2p identity: `--node-key` if given, else `<datadir>/network-key`
/// (created on first use), else a fresh key that lives only as long as the process.
fn load_or_create_identity(
    node_key: Option<&str>,
    datadir: Option<&str>,
) -> Result<libp2p::identity::Keypair, Box<dyn std::error::Error>> {
    let hex_secret = match (node_key, datadir) {
        // A path is accepted as well as a literal, so a key never has to appear
        // in a process listing.
        (Some(value), _) => {
            let path = Path::new(value);
            if path.is_file() { std::fs::read_to_string(path)? } else { value.to_owned() }
        }
        (None, Some(dir)) => {
            let path = Path::new(dir).join("network-key");
            if path.is_file() {
                std::fs::read_to_string(&path)?
            } else {
                use std::io::Write as _;
                let secret = libp2p::identity::secp256k1::SecretKey::generate();
                let hex_secret = hex::encode(secret.to_bytes());
                std::fs::create_dir_all(dir)?;
                // Created private, not made private afterwards: writing the
                // secret first and fixing the mode second leaves a window in
                // which anyone on the host can read it.
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                options.open(&path)?.write_all(hex_secret.as_bytes())?;
                hex_secret
            }
        }
        // Stateless: the node cannot be restarted into the fleet anyway.
        (None, None) => return Ok(libp2p::identity::Keypair::generate_ed25519()),
    };
    let mut bytes = hex::decode(hex_secret.trim().trim_start_matches("0x"))?;
    let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(&mut bytes)?;
    Ok(libp2p::identity::secp256k1::Keypair::from(secret).into())
}

const USAGE: &str = "\
h2_validator — run a participating HotStuff-2 v4 node against an execution layer

  --chain <genesis.json>    the chain's genesis (required); supplies id, hash, validators, timeouts, period
  --el-rpc <url>            the execution layer's public JSON-RPC; its pool's transactions are gossiped to the fleet
  --el-ingest <addr>        the execution layer's binary ingest (N42_TX_INGEST); gossiped transactions go to the pool through it
                            (refused on profile 1)
  --chain-id <u64>          override the genesis's chain id (refused on profile 1)
  --genesis <0x…>           override the genesis hash (refused on profile 1)
  --validators <path>       JSON array of {address, bls_public_key} (refused on profile 1)
  --index <u32>             this node's position in that array
  --bls-key-file <path>     this node's BLS secret key (32 bytes, hex), in a file of mode 0600
                            (no group/other bits) owned by the user the validator runs as
  --bls-key <0x…>           the same secret as a literal: tests only (other users can read
                            the command line); not together with --bls-key-file; refused on profile 1
  --el <url>                Engine API auth endpoint (reth --authrpc.port, 8551)
  --jwt <path>              the execution layer's JWT secret file
  --peer <multiaddr>        fleet member to dial (repeatable); consensus members only:
                            with --p2p.allowlist, followers, relays and observers go
                            under --allow-peer, never --peer. The form <index>=<multiaddr>
                            (with /p2p/<id>) also records that member's validator index,
                            which steers the gossip own-signed lane only, never validity
  --body-port-offset <n>    plain TCP body channel on each member's libp2p port + n (default 1000; 0 = off;
                            refused on profile 1)
  --listen <multiaddr>      address to listen on (repeatable)
  --propose                 build blocks when leader (default: vote only)
  --observer                follow and verify only; --bls-key must not be in the set
  --p2p.allowlist           connection allowlist (flood fix phase 1), off by default: hold
                            connections only with the --peer members' ids and --allow-peer
                            ids. An opt-in that works on any chain when set, not only on
                            profile 1. Not on an observer; what it refuses is listed below
  --allow-peer <peer id>    with --p2p.allowlist: also accept this peer id; the place for
                            every non-member (own relay, follower, observer); repeatable
  --p2p.gossip-backpressure <bytes/s>:<burst>
                            PROTOTYPE, off by default: read each peer's inbound gossipsub
                            stream through a byte bucket (other streams untouched)
  --p2p.gossip-msg-budget <msgs/s>:<burst>
                            PROTOTYPE, off by default: per-peer budget on the consensus
                            topics before the seen mark; over it a message is delivered
                            locally and not forwarded
  --p2p.gossip-own-budget <msgs/s>:<burst>
                            PROTOTYPE, needs --p2p.gossip-msg-budget: a member's own
                            messages (signer = its --peer <index>=) past the relay budget
  --p2p.gossip-vbf          flood fix phase 2, off by default (profile 1): forward a consensus
                            message only once its signature and every carried certificate
                            verify; at most two roots per (type, view, signer), two
                            re-forwards on a strictly higher certificate (release 1: Ignore)
                            needs --p2p.gossip-backpressure and --p2p.gossip-msg-budget;
                            an over-budget copy is delivered at once, unverified, not forwarded
  --p2p.gossip-vbf-workers <n>
                            verification jobs in flight off the service task (default 4)
  --p2p.gossip-score-consensus-invalid-weight <w <= 0>
  --p2p.gossip-score-behaviour-penalty-weight <w <= 0>
  --p2p.gossip-score-slow-peer-weight <w <= 0>
  --p2p.gossip-score-ip-colocation-weight <w <= 0>
                            gossipsub peer scoring, off unless one is given (an omitted one
                            keeps the router default); with --p2p.gossip-vbf all four must
                            be set to 0
  --metrics <addr>          serve Prometheus metrics at http://<addr>/metrics (n42_head_number, ...)
  --rpc.http <addr>         serve the validator's JSON-RPC (n42_equivocations) at http://<addr>/
  --mobileverify.http <addr>
                            serve gov5's /mobileverify phone surface here (e.g. 127.0.0.1:21010)
                            and relay the mobile-verification gossip topics
  --mobileverify.pow-bits <n>            registration proof of work (default 0 = off)
  --mobileverify.packet-window <n>       blocks of packets served (default 256)
  --mobileverify.collect-window-sec <n>  registry epoch-commit interval (default 45)
  --mobileverify.cert-blocks <n>         blocks of certificates kept (default 512)
  --datadir <path>          persist consensus state here (required to restart safely)
  --consensus.vote-floor <view>
                            AM43: this key signed nothing above <view> (0: never
                            signed); vote and propose only above it. Required for
                            a validator without its consensus journal, which
                            otherwise abstains (Timeouts only). Never lowers a
                            floor the journal already holds
  --node-key <0x…|path>     libp2p secp256k1 identity; without it, <datadir>/network-key; on profile 1
                            only the path of a file of mode 0600 owned by the validator's user
  --direct-block-push       hand each block body straight to every member as
                            well as publishing it; the topic stays the fallback (refused on profile 1)
  --block-interval-ms <n>   pace in milliseconds, overriding the chain's period.
  --straggler-grace-ms <n>  as leader, wait up to n ms after a view is decided for the
                            votes of the validators outside the quorum before proposing
                            the next block (0: do not wait).
                            Below 1000 the chain's clock leaves real time; see
                            block_attributes. Benchmarks only.
  --worker-threads <n>      tokio worker threads (default: min(cores, 4))
  --fault-tolerance <u32>   override f; defaults to (n-1)/3
  --timeout-ms <u64>        base view timeout (default: genesis hotstuff.baseTimeout, else 4000)
  --test-equivocate         TEST ONLY: with N42_TEST_EQUIVOCATE=<vote|commit_vote|proposal>:<view|every-n>,
                            sign a conflicting twin of that message (chains 1143, 1337, 4242, 31337 only;
                            a --features test-hooks build only; docs/P1_EQUIVOCATION_INJECTOR.md)
";
