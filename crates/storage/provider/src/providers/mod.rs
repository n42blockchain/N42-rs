//! Contains the main provider types and traits for interacting with the blockchain's storage.

use reth_chainspec::EthereumHardforks;
use reth_db_api::table::Value;
use reth_node_types::{NodePrimitives, NodeTypes, NodeTypesWithDB};

mod database;
pub use database::*;

mod static_file;

// N42: the `N42_STORAGE_OP_METRICS` switch.
pub(crate) mod op_metrics;
// N42: persistence-cycle timers and switches (`docs/PERSISTENCE_COST_STUDY.md`).
pub(crate) mod n42_persist;
pub use static_file::{
    StaticFileAccess, StaticFileJarProvider, StaticFileProvider, StaticFileProviderBuilder,
    StaticFileProviderRW, StaticFileProviderRWRefMut, StaticFileWriteCtx, StaticFileWriter,
};
// N42: the account-changeset write paths, for the equivalence tests and the replay tool.
pub use static_file::{
    n42_append_account_changeset_block, n42_write_transactions_batch, N42ChangesetPath, N42TxBatchTimes,
};
/// N42: the direct transactions write's step counters (`persist_equiv --tx-segment`).
pub use reth_nippy_jar::direct_times as n42_direct_times;

mod state;
pub use state::{
    historical::{compute_history_rank, history_info, needs_prev_shard_check, HistoryInfo},
    latest::{LatestStateProvider, LatestStateProviderRef},
    memory_overlay::{MemoryOverlayStateProvider, MemoryOverlayStateProviderRef},
    overlay_filter,
};

mod blockchain_provider;
pub use blockchain_provider::{BlockchainProvider, SNAPSHOT_STATE_RETENTION};

mod consistent;
pub use consistent::ConsistentProvider;

pub(crate) mod rocksdb;

pub use rocksdb::{
    OwnedRocksReadSnapshot, PruneShardOutcome, PrunedIndices, RocksDBBatch, RocksDBBuilder,
    RocksDBIter, RocksDBProvider, RocksDBRawIter, RocksDBStats, RocksDBTableStats,
    RocksReadSnapshot, RocksTx,
};

/// Helper trait to bound [`NodeTypes`] so that combined with database they satisfy
/// [`ProviderNodeTypes`].
pub trait NodeTypesForProvider
where
    Self: NodeTypes<
        ChainSpec: EthereumHardforks,
        Storage: ChainStorage<Self::Primitives>,
        Primitives: NodePrimitives<SignedTx: Value, Receipt: Value, BlockHeader: Value>,
    >,
{
}

impl<T> NodeTypesForProvider for T where
    T: NodeTypes<
        ChainSpec: EthereumHardforks,
        Storage: ChainStorage<T::Primitives>,
        Primitives: NodePrimitives<SignedTx: Value, Receipt: Value, BlockHeader: Value>,
    >
{
}

/// Helper trait keeping common requirements of providers for [`NodeTypesWithDB`].
pub trait ProviderNodeTypes
where
    Self: NodeTypesForProvider + NodeTypesWithDB,
{
}
impl<T> ProviderNodeTypes for T where T: NodeTypesForProvider + NodeTypesWithDB {}
