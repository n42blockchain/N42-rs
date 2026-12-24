// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust Ethereum (reth) binary executable.
//!
//! ## Feature Flags
//!
//! - `jemalloc`: Uses [jemallocator](https://github.com/tikv/jemallocator) as the global allocator.
//!   This is **not recommended on Windows**. See [here](https://rust-lang.github.io/rfcs/1974-global-allocators.html#jemalloc)
//!   for more info.
//! - `jemalloc-prof`: Enables [jemallocator's](https://github.com/tikv/jemallocator) heap profiling
//!   and leak detection functionality. See [jemalloc's opt.prof](https://jemalloc.net/jemalloc.3.html#opt.prof)
//!   documentation for usage details. This is **not recommended on Windows**. See [here](https://rust-lang.github.io/rfcs/1974-global-allocators.html#jemalloc)
//!   for more info.
//! - `asm-keccak`: replaces the default, pure-Rust implementation of Keccak256 with one implemented
//!   in assembly; see [the `keccak-asm` crate](https://github.com/DaniPopes/keccak-asm) for more
//!   details and supported targets
//! - `min-error-logs`: Disables all logs below `error` level.
//! - `min-warn-logs`: Disables all logs below `warn` level.
//! - `min-info-logs`: Disables all logs below `info` level. This can speed up the node, since fewer
//!   calls to the logging component are made.
//! - `min-debug-logs`: Disables all logs below `debug` level.
//! - `min-trace-logs`: Disables all logs below `trace` level.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/paradigmxyz/reth/issues/"
)]
// Dependencies are shared with this package's tests, bins and examples, so the lib alone does not use all.
#![cfg_attr(not(test), allow(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]

// The library's tests run on the node's allocator: the benches below time
// passes over memory a dozen threads allocated, and the system allocator
// lays that memory out differently from the jemalloc the node runs on.
#[cfg(test)]
#[global_allocator]
static ALLOC: reth_cli_util::allocator::Allocator = reth_cli_util::allocator::new_allocator();

pub mod cli;

pub mod answer_at_insert;
#[cfg(test)]
mod block_hash_tests;
/// The blocks below the head a started node files again.
pub mod below_head;
pub mod catchup_import;
/// The RPC namespaces served on the public and authenticated transports.
pub mod consensus_ext;
/// Log queries on a deferred-execution chain: header `N + d` carries block `N`'s bloom.
pub mod deferred_logs;
pub mod engine_ext;
/// The RPC of an explorer node (`--n42.explorer-node`).
pub mod explorer_node;
pub mod follower_import;
pub mod import_once;
pub mod inner_rpc;
#[cfg(test)]
mod missing_code_tests;
pub mod native_rpc;
pub mod own_new_payload;
/// Profile-1 memory defaults (thread pools, cross-block cache).
pub mod profile1_memory;
/// Profile 1's transaction pool limits.
pub mod pool_defaults;
pub mod payload_serve;
pub mod qmdb_proof_ext;
pub mod queue_prune;
pub mod queue_reorg;
pub mod recovery_fields;
/// The index block rewards have in the public RPC.
pub mod reward_rpc;
pub mod road_runtime;
pub mod room;
pub mod rpc_defaults;
/// The start-up refusal of `--rpc.forwarder` on an N42 HotStuff chain.
pub mod rpc_forwarder;
pub mod snapshot_anchor;
pub mod snapshot_bundle;
/// CP1 section 7: no history below the snapshot (`n42_lowestAvailableBlock`, the -32010 gate).
pub mod snapshot_gate;
pub mod stacks;
pub mod trace_cache;

/// The value of `--cpu-cores N` (or `--cpu-cores=N`) in a raw command line,
/// before clap parses it; `None` when absent or not a positive count.
pub fn cpu_cores_arg(args: impl IntoIterator<Item = String>) -> Option<std::num::NonZeroUsize> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = match arg.strip_prefix("--cpu-cores") {
            Some("") => args.next(),
            Some(rest) => rest.strip_prefix('=').map(str::to_owned),
            None => continue,
        };
        return value.and_then(|v| v.parse().ok());
    }
    None
}

#[cfg(test)]
mod cpu_cores_arg_tests {
    use super::cpu_cores_arg;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn the_cpu_cores_flag_is_read_in_both_forms() {
        assert_eq!(cpu_cores_arg(args("n42 node --cpu-cores 32 --http")).map(|n| n.get()), Some(32));
        assert_eq!(cpu_cores_arg(args("n42 node --cpu-cores=8")).map(|n| n.get()), Some(8));
        assert_eq!(cpu_cores_arg(args("n42 node --http")), None);
        assert_eq!(cpu_cores_arg(args("n42 node --cpu-cores 0")), None, "zero is not a count");
        assert_eq!(cpu_cores_arg(args("n42 node --cpu-cores")), None);
        assert_eq!(cpu_cores_arg(args("n42 node --cpu-coresx 4")), None);
    }
}

/// Re-exported utils.
pub mod utils {
    pub use reth_db::open_db_read_only;

    /// Re-exported from `reth_node_core`, also to prevent a breaking change. See the comment
    /// on the `reth_node_core::args` re-export for more details.
    pub use reth_node_core::utils::*;
}

/// Re-exported payload related types
pub mod payload {
    pub use reth_ethereum_payload_builder::EthereumExecutionPayloadValidator;
    pub use reth_payload_builder::*;
    pub use reth_payload_primitives::*;
}

/// Re-exported from `reth_node_api`.
pub mod api {
    pub use reth_node_api::*;
}

/// Re-exported from `reth_node_core`.
pub mod core {
    pub use reth_node_core::*;
}

/// Re-exported from `reth_node_metrics`.
pub mod prometheus_exporter {
    pub use reth_node_metrics::recorder::*;
}

/// Re-export of the `reth_node_core` types specifically in the `args` module.
///
/// This is re-exported because the types in `reth_node_core::args` originally existed in
/// `reth::args` but were moved to the `reth_node_core` crate. This re-export avoids a breaking
/// change.
pub mod args {
    pub use reth_node_core::args::*;
}

/// Re-exported from `reth_node_core`, also to prevent a breaking change. See the comment on
/// the `reth_node_core::args` re-export for more details.
pub mod version {
    pub use reth_node_core::version::*;
}

/// Re-exported from `reth_node_builder`
pub mod builder {
    pub use reth_node_builder::*;
}

/// Re-exported from `reth_node_core`, also to prevent a breaking change. See the comment on
/// the `reth_node_core::args` re-export for more details.
pub mod dirs {
    pub use reth_node_core::dirs::*;
}

/// Re-exported from `reth_chainspec`
pub mod chainspec {
    pub use reth_chainspec::*;
    pub use reth_ethereum_cli::chainspec::*;
}

/// Re-exported from `reth_provider`.
pub mod providers {
    pub use reth_provider::*;
}

/// Re-exported from `reth_ethereum_primitives` and `reth_primitives_traits`.
///
/// Was `reth_primitives::*`, which reth 2.4.1 deletes; these are the two crates
/// its contents actually came from.
#[allow(ambiguous_glob_reexports)] // both upstream crates export the same names; the first glob wins as before
pub mod primitives {
    pub use reth_ethereum_primitives::*;
    pub use reth_primitives_traits::*;
}

/// Re-exported from `reth_ethereum_consensus`.
pub mod beacon_consensus {
    pub use reth_node_ethereum::consensus::*;
}

/// Re-exported from `reth_consensus`.
pub mod consensus {
    pub use reth_consensus::*;
}

/// Re-exported from `reth_consensus_common`.
pub mod consensus_common {
    pub use reth_consensus_common::*;
}

/// Re-exported from `reth_evm`.
pub mod revm {
    pub use reth_evm::*;
}

/// Re-exported from `reth_tasks`.
pub mod tasks {
    pub use reth_tasks::*;
}

/// Re-exported from `reth_network`.
pub mod network {
    pub use reth_network::*;
    pub use reth_network_api::{
        noop, test_utils::PeersHandleProvider, NetworkInfo, Peers, PeersInfo,
    };
}

/// Re-exported from `reth_transaction_pool`.
pub mod transaction_pool {
    pub use reth_transaction_pool::*;
}

/// Re-export of `reth_rpc_*` crates.
pub mod rpc {
    /// Re-exported from `reth_rpc_builder`.
    pub mod builder {
        pub use reth_rpc_builder::*;
    }

    /// Re-exported from `alloy_rpc_types`.
    pub mod types {
        pub use alloy_rpc_types::*;
    }

    /// Re-exported from `reth_rpc_server_types`.
    pub mod server_types {
        pub use reth_rpc_server_types::*;
        /// Re-exported from `reth_rpc_eth_types`.
        pub mod eth {
            pub use reth_rpc_eth_types::*;
        }
    }

    /// Re-exported from `reth_rpc_api`.
    pub mod api {
        pub use reth_rpc_api::*;
    }
    /// Re-exported from `reth_rpc::eth`.
    pub mod eth {
        pub use reth_rpc::eth::*;
    }

    /// Re-exported from `reth_rpc::rpc`.
    pub mod result {
        pub use reth_rpc_server_types::result::*;
    }

    /// Re-exported from `reth_rpc_convert`.
    pub mod compat {
        pub use reth_rpc_convert::*;
    }
}

// /// Ress subprotocol installation.
// pub mod ress; // Disabled: ress protocol deps not yet available
// re-export for convenience
#[doc(inline)]
pub use reth_cli_runner::{CliContext, CliRunner};

// for rendering diagrams
use aquamarine as _;

// used in main
use clap as _;
use reth_cli_util as _;
