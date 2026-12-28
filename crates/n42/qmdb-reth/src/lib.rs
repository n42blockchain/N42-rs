// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! QMDB as this node's state commitment, wired into reth.
//!
//! [`n42_qmdb_state`] knows how to turn a block's changes into a root and how
//! to prove leaves against it, and holds no reth types. This crate is the other
//! half: where that root goes, and where the changes come from.
//!
//! - [`chainspec`] reads the scheme a genesis declares (`"stateScheme": "qmdb"`,
//!   the same field gov5 reads) and rebuilds the genesis header with a QMDB root,
//!   which is where the genesis hash gets decided.
//! - [`changes`] turns revm's bundle — what execution left behind — into the
//!   leaves a block writes, following gov5's dirty-set rule rather than a diff.
//! - [`node_state`] is the one forest a node keeps, shared by the payload
//!   builder, the engine validator, and the mobile endpoint, and persisted so a
//!   restart can continue the append history.
//! - [`strategy`] installs the root computation into reth's block validation
//!   through `StateRootStrategy`, a public seam that needs no fork.
//!
//! The payload builder side lives with the builder itself, in
//! `n42-engine-types`, since that builder is this repo's code.

pub mod exec_cache;
pub mod engine_steps;
pub mod entry_compaction;
pub mod executed_fields;
pub mod chainspec;
pub mod changes;
pub mod history;
pub mod hotstuff;
pub mod import_sign;
pub mod node_state;
mod recovery_frontier;
pub mod occupancy;
pub mod explorer_node;
pub mod profile1;
pub mod profile1_digest;
pub mod profile1_memory;
pub mod read_view;
pub mod state_reader;
pub mod strategy;

pub use chainspec::{
    check_genesis, qmdb_genesis_root, state_scheme, with_declared_state_scheme, N42ChainSpecParser, StateScheme,
    STATE_SCHEME_KEY, STATE_SCHEME_QMDB,
};
pub use changes::{
    changes_from_alloc, changes_from_bundle, changes_from_execution, system_caller_leaf_at, with_prague_system_caller, sorted_operations_from_accounts, sorted_operations_from_accounts_timed, sorted_operations_from_execution, operations_ahead, OpsAhead, OpsSplit,
};
pub use hotstuff::{
    refuse_unimplemented_rules, GenesisValidator, HotStuffConfigError, HotStuffGenesisConfig, Profile1Timers, UNIMPLEMENTED_ACTIVATING_FIELDS,
};
pub use reth_chainspec::qmdb::{
    check_deferred_execution_depth, deferred_execution_active_at, deferred_execution_depth, deferred_execution_depth_at,
    deferred_execution_time, pq_tx_block, DeferredDepthError, DEFERRED_EXECUTION_DEPTH_KEY, SUPPORTED_DEFERRED_EXECUTION_DEPTH,
};
/// The tree a producer computed for a block it has not yet sealed.
pub use n42_qmdb_state::forest::PreparedBlock;
pub use n42_qmdb_state::storage_without_code;
pub use n42_qmdb_state::test_mislabel;
pub use node_state::{
    canonical_fatal, committed_floor, committed_floor_for, settle_wait, sort_and_hash_leaves, FilingRun, NodeStateError, OfflockCounters, PersistSplit, QmdbNodeState, RenameOutcome, RootSplit,
};
pub use profile1::{Profile1Config, Profile1Error};
pub use read_view::{QmdbReadView, ViewLockWaits};
pub use state_reader::{check_hashed_tables_setting, register_state_reader, QmdbStateReader};
/// The latest-state reader registry the providers consult (`N42_QMDB_READS`).
pub use reth_storage_api::n42_state;
pub use exec_cache::{exec_cache_insert_counts, ExecCacheOnInsert, N42TreeValidator, EXEC_CACHE_ENV};
pub use strategy::{QmdbEngineValidatorBuilder, QmdbStateRootStrategy};
