#![allow(missing_docs)]

#[global_allocator]
static ALLOC: reth_cli_util::allocator::Allocator = reth_cli_util::allocator::new_allocator();

// Required for "override_allocator_on_supported_platforms".
#[cfg(all(feature = "jemalloc", unix))]
use reth_cli_util::allocator::tikv_jemalloc_sys as _;

#[cfg(all(feature = "jemalloc-prof", unix))]
#[unsafe(export_name = "malloc_conf")]
static MALLOC_CONF: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:19\0";

use clap::{builder::TypedValueParser, Parser};
use reth::cli::Cli;
use reth_chainspec::ChainSpec;
use reth_cli::chainspec::ChainSpecParser;
use reth_ethereum_cli::chainspec::EthereumChainSpecParser;
use reth_node_core::args::DefaultEngineValues;
use reth_node_ethereum::{snap::EthereumBackfill, EthereumNode};
use std::sync::Arc;
use tracing::info;

/// N42: this is the Ethereum program. Its `--chain` refuses N42's chains, so that no command of it
/// opens or creates a directory for one; the `n42` program runs those.
#[derive(Debug, Clone, Default)]
struct EthereumOnlyChainSpecParser;

impl ChainSpecParser for EthereumOnlyChainSpecParser {
    type ChainSpec = ChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = EthereumChainSpecParser::SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<ChainSpec>> {
        ethereum_only(EthereumChainSpecParser::parse(s)?)
    }

    fn genesis_parser() -> impl TypedValueParser<Value = Arc<Self::ChainSpec>> {
        EthereumChainSpecParser::genesis_parser().try_map(ethereum_only)
    }
}

/// Refuses an N42 chain.
fn ethereum_only(spec: Arc<ChainSpec>) -> eyre::Result<Arc<ChainSpec>> {
    eyre::ensure!(
        !reth_chainspec::qmdb::is_n42_chain(&spec),
        "chain {} is an N42 chain; run it with the `n42` program",
        spec.chain
    );
    Ok(spec)
}

fn main() {
    // Ethereum does not use account extensions, so refuse to run a binary that was built with
    // them, for example through feature unification.
    if let Err(err) = reth_primitives_traits::ensure_no_account_extensions() {
        eprintln!("Error: {err}: this binary was built with the `account-ext` feature");
        std::process::exit(1);
    }

    #[cfg(feature = "jit")]
    {
        match reth_node_ethereum::node::maybe_run_jit_helper() {
            Ok(std::ops::ControlFlow::Break(())) => return,
            Ok(std::ops::ControlFlow::Continue(())) => {}
            Err(err) => {
                eprintln!("Error: {err:?}");
                std::process::exit(1);
            }
        }
    }

    evm2::block::ethereum::execution::enforce_request_contracts();

    reth_cli_util::sigsegv_handler::install();

    reth_node_core::version::try_init_version_metadata(reth_node_core::reth_version_metadata!())
        .expect("version metadata is set once, before anything reads it");

    // Enable backtraces unless a RUST_BACKTRACE value has already been explicitly provided.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        unsafe { std::env::set_var("RUST_BACKTRACE", "1") };
    }
    // N42: 8 MiB of stack for every thread, unless RUST_MIN_STACK is set.
    if std::env::var_os("RUST_MIN_STACK").is_none() {
        unsafe { std::env::set_var("RUST_MIN_STACK", "8388608") };
    }

    // N42: a forkchoice update to an older block of the canonical chain moves the head back to it,
    // as the execution APIs ask; upstream answers VALID and leaves the head where it is.
    DefaultEngineValues::default()
        .with_allow_unwind_canonical_header(true)
        .try_init()
        .expect("engine defaults are set once, before the arguments are read");

    if let Err(err) = Cli::<EthereumOnlyChainSpecParser>::parse().run(async move |builder, _| {
        info!(target: "reth::cli", "Launching node");
        let backfill = EthereumBackfill::new(builder.config());
        let handle = builder
            .node(EthereumNode::default())
            .launch_with_debug_capabilities_and_backfill(backfill)
            .await?;

        handle.wait_for_node_exit().await
    }) {
        eprintln!("Error: {err:?}");
        std::process::exit(1);
    }
}
