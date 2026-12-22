// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Times what a depth-1 reorg of a persisted head costs the execution layer, on a COPY of a
//! datadir (it opens the database read-write; the unwind is never committed, but healing on
//! open may write):
//!
//! 1. the engine's `canonical_block_by_hash` of the old head: the block read back from the
//!    database with its trie updates (`OverlayManager::compute_block_trie_updates`), on the
//!    engine's thread, inside the forkchoice;
//! 2. the persistence's unwind of the head (`remove_block_and_execution_above(head - 1)`),
//!    rolled back afterwards.
//!
//! `--qmdb-reader` registers a declining QMDB reader first, as an initialised QMDB node does:
//! the trie work is then skipped (`n42_state::qmdb_owns_state`). Without it the run is the code
//! before that skip. `--step engine|unwind|both` picks the measured steps (each in its own
//! process when the changeset cache must start cold).
//!
//! `cargo run --release -p n42 --example reorg_unwind_timing -- --datadir <copy> --chain <genesis>
//! [--qmdb-reader] [--step both]`

use clap::Parser;
use n42_engine_types::N42Node;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_provider::{BlockExecutionWriter, BlockNumReader, DatabaseProviderFactory};
use n42_qmdb_reth::n42_state::{self, N42StateReader};
use std::{sync::Arc, time::Instant};

#[derive(Debug, Clone)]
struct ChainParser;

impl reth_cli::chainspec::ChainSpecParser for ChainParser {
    type ChainSpec = n42_header::N42ChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] =
        <n42_qmdb_reth::N42ChainSpecParser as reth_cli::chainspec::ChainSpecParser>::SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<Self::ChainSpec>> {
        let spec = <n42_qmdb_reth::N42ChainSpecParser as reth_cli::chainspec::ChainSpecParser>::parse(s)?;
        Ok(Arc::new(n42_header::N42ChainSpec::from(spec)))
    }
}

#[derive(Debug, Parser)]
struct Args {
    #[command(flatten)]
    env: EnvironmentArgs<ChainParser>,
    /// Register a QMDB reader first, as an initialised QMDB node does.
    #[arg(long)]
    qmdb_reader: bool,
    /// `engine`, `unwind` or `both`.
    #[arg(long, default_value = "both")]
    step: String,
}

/// Declines every read and ignores every notification: only its registration matters here.
#[derive(Debug)]
struct Declining;

impl N42StateReader for Declining {
    fn account(&self, _: &alloy_primitives::Address, _: u64) -> Option<Option<reth_primitives_traits::Account>> {
        None
    }
    fn storage(&self, _: &alloy_primitives::Address, _: &alloy_primitives::B256, _: u64) -> Option<Option<alloy_primitives::U256>> {
        None
    }
    fn on_state_persisted(&self, _: &[alloy_eips::BlockNumHash]) {}
    fn on_state_unwound(&self, _: u64) {}
}

fn main() -> eyre::Result<()> {
    let args = Args::parse();
    let runner = reth_cli_runner::CliRunner::try_default_runtime()?;
    let Environment { provider_factory, .. } = args.env.init::<N42Node>(AccessRights::RW, runner.runtime())?;
    if args.qmdb_reader {
        eyre::ensure!(n42_state::register(Arc::new(Declining)), "a reader was already registered");
    }
    let head = provider_factory.database_provider_ro()?.last_block_number()?;
    println!("head {head}, qmdb reader {}, step {}", args.qmdb_reader, args.step);
    if args.step == "engine" || args.step == "both" {
        let computes = n42_state::trie_revert_computes();
        let provider = provider_factory.database_provider_ro()?;
        let started = Instant::now();
        let updates = provider_factory.overlay_manager().compute_block_trie_updates(&provider, head)?;
        println!(
            "engine: the old head's trie updates in {:.3} s ({} account nodes, {} storage tries, {} database trie-revert computations)",
            started.elapsed().as_secs_f64(),
            updates.account_nodes_ref().len(),
            updates.storage_tries_ref().len(),
            n42_state::trie_revert_computes() - computes,
        );
    }
    if args.step == "unwind" || args.step == "both" {
        let computes = n42_state::trie_revert_computes();
        let provider = provider_factory.database_provider_rw()?;
        let started = Instant::now();
        provider.remove_block_and_execution_above(head - 1)?;
        println!(
            "unwind: block {head} removed in {:.3} s ({} database trie-revert computations); rolled back",
            started.elapsed().as_secs_f64(),
            n42_state::trie_revert_computes() - computes,
        );
        drop(provider);
    }
    Ok(())
}
