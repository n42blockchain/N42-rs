// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// The builder's phases line has more fields than `tracing`'s macros expand
// under the default limit.
#![recursion_limit = "512"]

//mod addons;
//pub use addons::N42NodeAddOns;

//mod engine_type;
//pub use engine_type::N42EngineTypes;

// mod attributes;
// pub use attributes::N42PayloadAttributes;
// pub use attributes::N42PayloadBuilderAttributes;

//mod engine_validator;
//pub use engine_validator::N42EngineValidator;

mod node;
pub use node::N42Node;

mod payload;
pub mod assembler;
pub mod engine_types;
pub mod n42_evm;
pub mod pool;
pub mod rpc;
pub mod rpc_batch;
/// Tables that precompiles build at their first use, built at the start.
pub mod start_tables;
pub mod unknown_code;
pub mod unknown_hash;
pub mod built_executions;
pub mod canon_lag;
pub mod canonical_head;
pub mod chain_alias;
pub mod fields_at_seal;
pub mod post_seal;
/// What a block's execution produced, by hash (deferred execution).
pub use n42_qmdb_reth::executed_fields;
pub mod direct_build;
pub mod memory_overlay;
//mod job_generator;
//mod job;
//mod metrics;
mod consensus;
pub mod engine_validator;
pub mod claimed_build;
pub mod fast_handler;
pub mod native_tx_rules;
pub mod byte_budget;
pub mod direct_transfer;
pub mod frame_blocks;
pub mod frame_scan;
pub mod includability;
pub mod executed_here;
pub mod p1_includability;
mod deposit_log;
pub mod p1_admission;
#[cfg(test)]
mod parent_reads_tests;
pub mod gossip_admission;
pub mod gossip_backup;
pub mod batch_state;
pub mod graft_fold;
pub mod parallel_build;
pub mod parallel_common;
/// [`parallel_common`] under the module's older path, which callers still use.
pub mod parallel_transfer {
    pub use crate::parallel_common::*;
}
pub mod output_shards;
pub mod hotstuff_consensus;
mod network;

pub use consensus::{is_hotstuff_chain, N42Consensus, N42ConsensusBuilder, N42FullConsensus};
pub use engine_validator::{header_profile_for, N42EngineValidator, N42EngineValidatorBuilder};
pub use hotstuff_consensus::{gov5_receipt_root_bloom, HotStuffConsensus};
pub use payload::{N42PayloadServiceBuilder, BUILD_STAGE, BUILD_STAGES};
pub use engine_types::{N42BuiltPayload, N42EngineTypes};
pub use n42_evm::{N42EvmConfig, N42ReceiptBuilder};
pub use pool::{N42PooledTransaction, N42TransactionPool};
pub use rpc::{N42EthApiBuilder, N42RpcTypes};

#[cfg(test)]
mod tests;

//
// #[tokio::main]
// async fn main() -> eyre::Result<()> {
//     let _guard = RethTracer::new().init()?;
//
//     let tasks = TaskManager::current();
//
//     // create optimism genesis with canyon at block 2
//     let spec = ChainSpec::builder()
//         .chain(Chain::mainnet())
//         .genesis(Genesis::default())
//         .london_activated()
//         .paris_activated()
//         .shanghai_activated()
//         .build();
//
//     // create node config
//     let node_config =
//         NodeConfig::test().with_rpc(RpcServerArgs::default().with_http()).with_chain(spec);
//
//     let handle = NodeBuilder::new(node_config)
//         .testing_node(tasks.executor())
//         .launch_node(MyCustomNode::default())
//         .await
//         .unwrap();
//
//     println!("Node started");
//
//     handle.node_exit_future.await
// }

pub mod head_reexecution;

#[cfg(test)]
mod profile1_vectors;
#[cfg(test)]
mod upfront_overflow;
#[cfg(test)]
mod profile1_requests;
#[cfg(test)]
mod p1_vectors_import;
#[cfg(test)]
mod profile1_v5;
#[cfg(test)]
mod p1_json_road;
#[cfg(test)]
mod profile1_v10;
#[cfg(test)]
mod profile1_v11;
#[cfg(test)]
mod profile1_fork_times;
#[cfg(test)]
mod profile1_status0;
#[cfg(test)]
mod profile1_node_paths;
#[cfg(test)]
mod profile1_eip8282;
#[cfg(test)]
mod profile1_eips;
#[cfg(test)]
mod profile1_deploy_size;
#[cfg(test)]
mod p1_saturation_vectors;
#[cfg(test)]
mod p1_precompile_suites;
#[cfg(test)]
mod p1_shared_vectors;
#[cfg(test)]
mod profile1_no_0302;
#[cfg(test)]
mod profile1_fused_ops;
