// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42Engine`: the Engine API's `getPayload`, without the JSON.
//!
//! `engine_getPayload` answers with every transaction hex-encoded inside a
//! JSON object. At the 163,000-transaction tier that is a 24 MB document with
//! 163,000 strings in it, built as a `serde_json::Value` tree on the way out
//! and parsed into one on the way in, and the validator then decodes the
//! whole payload again to find the header it has to seal. Measured on the
//! seven-node fleet: the validator sees a build take 862-917 ms where the
//! builder itself took 650-780, and pays another 130 ms sealing.
//!
//! This answers the same question with the block's RLP. The header is the
//! first item and the transactions are already the bytes the wire wants, so a
//! validator seals the header directly and gossips the transactions untouched.
//!
//! On the authenticated transport, like the Engine API it stands beside.

use alloy_primitives::Bytes;
use alloy_rpc_types_engine::{PayloadAttributes, PayloadId};
use jsonrpsee::{
    core::RpcResult,
    proc_macros::rpc,
    types::{error::INTERNAL_ERROR_CODE, ErrorObject},
};
use n42_engine_types::{gossip_admission::MAX_GOSSIP_BATCH, N42BuiltPayload};
use reth_payload_builder::{BuildNewPayload, PayloadBuilderHandle};
use reth_payload_primitives::{BuiltPayload, PayloadKind, PayloadTypes};
use serde::{Deserialize, Serialize};

/// A built block, as bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawBuiltPayload {
    /// The block: RLP `[header, transactions, ommers, withdrawals]`, exactly
    /// what `eth_getBlockByHash` would describe.
    pub block: Bytes,
    /// EIP-7685 execution requests, one encoded request per element. Empty
    /// on a chain that has none; `None` before Prague.
    pub requests: Option<Vec<Bytes>>,
    /// The EIP-7928 block access list, RLP-encoded, when the builder made one.
    pub block_access_list: Option<Bytes>,
    /// The gas the block's own transactions used, when the build is still
    /// kept: under deferred execution the header names its parent's.
    #[serde(default)]
    pub gas_used: Option<u64>,
}

/// `n42Engine_includability`'s answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncludabilityVerdict {
    /// Whether the block passed.
    pub passed: bool,
    /// The refusal's check id (`docs/P1_INCLUDABILITY_DRAFT.md` 3.2).
    pub check: Option<String>,
    /// The refusal, as text.
    pub reason: Option<String>,
}

/// `n42Engine_readyTransactions`'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyTransactions {
    /// How many transactions are ready.
    pub count: u64,
    /// The same as long as the same transactions are ready; `null` when the
    /// node does not tell one set from another.
    pub state: Option<alloy_primitives::B256>,
}

impl ReadyTransactions {
    /// The answer for the transactions named by `hashes`, in any order.
    pub fn of(hashes: impl IntoIterator<Item = alloy_primitives::B256>) -> Self {
        let mut ready = Self { count: 0, state: None };
        for hash in hashes {
            ready.count += 1;
            ready.state = Some(ready.state.unwrap_or_default() ^ hash);
        }
        ready
    }
}

/// The `n42Engine` namespace.
#[cfg_attr(not(test), rpc(server, namespace = "n42Engine"))]
#[cfg_attr(test, rpc(server, client, namespace = "n42Engine"))]
pub trait N42EngineApi {
    /// The block a `forkchoiceUpdated` with attributes started building, once
    /// the build has finished; `null` for a build this node does not know.
    #[method(name = "getPayloadRaw")]
    async fn get_payload_raw(&self, id: PayloadId) -> RpcResult<Option<RawBuiltPayload>>;

    /// The loopback address of the raw payload channel (`payload_serve`),
    /// when this node runs one; `null` otherwise.
    #[method(name = "payloadEndpoint")]
    async fn payload_endpoint(&self) -> RpcResult<Option<String>>;

    /// How many canonical blocks this node holds in memory and has not yet
    /// persisted (the canonical head minus the last persisted block); `null`
    /// when the node does not say. Read by the validator's build throttle
    /// (`n42_h2_node::build_throttle`), polled beside its loop.
    #[method(name = "inMemoryBlocks")]
    async fn in_memory_blocks(&self) -> RpcResult<Option<u64>>;

    /// The number of this node's last persisted canonical block (the DB tip
    /// before the first persistence of this run); `null` when the node does
    /// not say. Read by the validator's driver, which caps the forkchoice's
    /// finalized hash at it (`N42_SETTLEMENT_TAGS=split`,
    /// `n42_h2_execution::settlement`), polled with `inMemoryBlocks`.
    #[method(name = "persistedBlock")]
    async fn persisted_block(&self) -> RpcResult<Option<u64>>;

    /// The room on the disk of this node that has the least, at its last look,
    /// and its limit (`--room`, [`crate::room`]); `null` when it doesn't look.
    /// Asked by the validator every 10 s, which signs nothing more and ends
    /// before this node does when there is too little.
    #[method(name = "diskRoom")]
    async fn disk_room(&self) -> RpcResult<Option<n42_disk_room::Room>>;

    /// The validator's committed marker: block `number`/`hash` was committed
    /// by consensus and its forkchoice landed. Kept monotonic (a number at or
    /// below the marker is ignored) and only for a block that is canonical
    /// here (otherwise ignored until the next one); read by the deferred-
    /// execution log queries (`crate::deferred_logs`), which answer committed
    /// blocks only. Answers the marker's number after the call; `null` when
    /// the node keeps none.
    #[method(name = "committed")]
    async fn committed(&self, hash: alloy_primitives::B256, number: u64) -> RpcResult<Option<u64>>;

    /// Profile 1's includability verdict on a block this node executed
    /// (`n42_engine_types::p1_includability`), read by the validator's
    /// Round-1 gate; `null` for a block this node has not executed or
    /// checked (the gate takes that as a refusal).
    #[method(name = "includability")]
    async fn includability(&self, block_hash: alloy_primitives::B256) -> RpcResult<Option<IncludabilityVerdict>>;

    /// How many transactions a build started now could take: the pool's
    /// executable ones, or the builder's queue's where that queue feeds the
    /// builder (`N42_TX_QUEUE`); `null` when the node does not say. Read by a
    /// leader whose block built ahead is empty, to decide on a second build.
    #[method(name = "readyTransactions")]
    async fn ready_transactions(&self) -> RpcResult<Option<ReadyTransactions>>;

    /// Starts a build on `parent` and answers its payload id, as a forkchoice
    /// with `attributes` does, without a forkchoice: the head stays where it
    /// is. For a leader that builds its block a second time on the same
    /// parent, with the same attributes; the payload is resolved as any other
    /// is.
    #[method(name = "startBuild")]
    async fn start_build(&self, parent: alloy_primitives::B256, attributes: PayloadAttributes) -> RpcResult<PayloadId>;

    /// Milliseconds since this process last executed the block in full and
    /// accepted it (rounded up), `null` when it has no such execution on
    /// record: a block it only holds, or one inserted with its build's
    /// result (`n42_engine_types::executed_here`).
    #[method(name = "executedAgo")]
    async fn executed_ago(&self, block_hash: alloy_primitives::B256) -> RpcResult<Option<u64>>;

    /// Canonical blocks `start..start+count` as their RLP
    /// (`[header, transactions, ommers, withdrawals]`, what
    /// [`RawBuiltPayload::block`] carries), in order, stopping at the first
    /// block not held and once `max_bytes` is reached (the block that reaches
    /// it is included, so an answer always carries a block when one exists).
    /// `null` when the node does not offer the read. What the validator
    /// serves range requests from: one call for a range instead of one
    /// `eth_getBlockByNumber` with every transaction as a JSON object per
    /// block (`docs/P1_CATCHUP_PERF.md`).
    #[method(name = "blocksByRange")]
    async fn blocks_by_range(&self, start: u64, count: u64, max_bytes: u64) -> RpcResult<Option<Vec<Bytes>>>;

    /// Executes a run of consecutive committed blocks in one call, the first
    /// on the canonical head, and makes the last one imported the head
    /// (`crate::catchup_import`). `null` when the node does not offer it.
    /// For a validator catching up on a committed range only: the caller
    /// vouches that every block is authenticated by a verified commit QC.
    #[method(name = "importRange")]
    async fn import_range(
        &self,
        payloads: Vec<alloy_rpc_types_engine::ExecutionData>,
    ) -> RpcResult<Option<crate::catchup_import::RangeImport>>;

    /// Adds transactions the validator heard on the fleet's gossip to the
    /// pool as external ones (`n42_engine_types::gossip_admission`): EIP-2718
    /// bytes in, one element per transaction out, in order, `null` for one
    /// the pool took and otherwise the text `eth_sendRawTransaction` would
    /// have answered. Offered on Profile 1; elsewhere it is answered "method
    /// not found" and the validator hands them to `eth_sendRawTransaction`.
    #[method(name = "addGossipedTransactions")]
    async fn add_gossiped_transactions(&self, transactions: Vec<Bytes>) -> RpcResult<Vec<Option<String>>>;
}

/// Runs one [`N42EngineApi::add_gossiped_transactions`] call.
pub type AddGossiped = std::sync::Arc<
    dyn Fn(Vec<Bytes>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Option<String>>> + Send>>
        + Send
        + Sync,
>;

/// The most blocks one [`N42EngineApi::import_range`] call takes.
pub const MAX_IMPORT_RANGE: usize = 1024;

/// Runs one [`N42EngineApi::import_range`] call.
pub type ImportRange = std::sync::Arc<
    dyn Fn(
            Vec<alloy_rpc_types_engine::ExecutionData>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::catchup_import::RangeImport> + Send>>
        + Send
        + Sync,
>;

/// The most blocks one [`N42EngineApi::blocks_by_range`] call answers with.
pub const MAX_BLOCKS_BY_RANGE: u64 = 1024;

/// Reads canonical blocks by range; see [`N42EngineApi::blocks_by_range`].
/// Arguments: start, count, byte bound. Runs on a blocking thread.
pub type BlocksByRange = std::sync::Arc<dyn Fn(u64, u64, usize) -> Vec<Bytes> + Send + Sync>;

/// Reads the unpersisted-block count; see [`N42EngineApi::in_memory_blocks`].
pub type InMemoryBlocks = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;

/// Reads the last persisted block number; see [`N42EngineApi::persisted_block`].
pub type PersistedBlock = std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;

/// Reads the transactions a build could take; see
/// [`N42EngineApi::ready_transactions`].
pub type ReadyTransactionsRead = std::sync::Arc<dyn Fn() -> ReadyTransactions + Send + Sync>;

/// Advances the committed marker; see [`N42EngineApi::committed`]. Answers
/// the marker's number after the call.
pub type CommittedAdvance = std::sync::Arc<dyn Fn(u64, alloy_primitives::B256) -> Option<u64> + Send + Sync>;

/// The [`CommittedAdvance`] over `marker`: a block whose number the
/// canonical chain (`canonical_hash`) holds under another hash, or not at
/// all yet, is ignored -- the marker waits for the next commit rather than
/// name a block reth does not have canonical; otherwise the marker moves
/// forward only ([`crate::deferred_logs::CommittedMarker::advance`]).
pub fn marker_writer(
    marker: std::sync::Arc<crate::deferred_logs::CommittedMarker>,
    canonical_hash: impl Fn(u64) -> Option<alloy_primitives::B256> + Send + Sync + 'static,
) -> CommittedAdvance {
    std::sync::Arc::new(move |number, hash| {
        match canonical_hash(number) {
            Some(canonical) if canonical == hash => {
                marker.advance(number, hash);
            }
            canonical => {
                tracing::debug!(target: "rpc::n42::logs", number, %hash, ?canonical,
                    "committed marker for a block not canonical here (yet); waiting for the next");
            }
        }
        marker.get().map(|(number, _)| number)
    })
}

/// Serves [`N42EngineApi`] from the node's payload service.
pub struct N42EngineExt<T: PayloadTypes> {
    /// The same handle the Engine API resolves builds through.
    pub payloads: PayloadBuilderHandle<T>,
    /// Where `payload_serve` listens, if it does.
    pub raw_endpoint: Option<std::net::SocketAddr>,
    /// The unpersisted-block count, when the node can read it.
    pub in_memory_blocks: Option<InMemoryBlocks>,
    /// The last persisted block number, when the node can read it.
    pub persisted_block: Option<PersistedBlock>,
    /// The free-space guard, when it is on; the validator's polls keep the
    /// node up while it waits for them to end.
    pub room: Option<std::sync::Arc<crate::room::LayerRoom>>,
    /// The ready transactions, when the node can read it.
    pub ready_transactions: Option<ReadyTransactionsRead>,
    /// The committed marker's writer, when the node keeps one.
    pub committed: Option<CommittedAdvance>,
    /// The canonical block reader by range, when the node offers it.
    pub blocks_by_range: Option<BlocksByRange>,
    /// The committed-range import, when the node offers it.
    pub import_range: Option<ImportRange>,
    /// Profile 1: the includability verdict computed for a block with none
    /// stored (`p1_includability::verdict_or_compute`).
    pub includability: Option<IncludabilityOnDemand>,
    /// The pool's door for gossiped transactions, on Profile 1.
    pub add_gossiped: Option<AddGossiped>,
}

/// Computes a block's includability verdict on request; see
/// [`N42EngineApi::includability`].
pub type IncludabilityOnDemand =
    std::sync::Arc<dyn Fn(alloy_primitives::B256) -> Option<Result<(), n42_engine_types::p1_includability::Refusal>> + Send + Sync>;

impl<T: PayloadTypes> N42EngineExt<T> {
    /// A validator called: the free-space guard waits for it.
    fn called(&self) {
        if let Some(room) = &self.room {
            room.called();
        }
    }
}

impl<T: PayloadTypes> std::fmt::Debug for N42EngineExt<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("N42EngineExt")
            .field("raw_endpoint", &self.raw_endpoint)
            .finish_non_exhaustive()
    }
}

#[jsonrpsee::core::async_trait]
impl<T> N42EngineApiServer for N42EngineExt<T>
where
    T: PayloadTypes<BuiltPayload = N42BuiltPayload, PayloadAttributes = PayloadAttributes> + 'static,
{
    async fn get_payload_raw(&self, id: PayloadId) -> RpcResult<Option<RawBuiltPayload>> {
        // WaitForPending, as `engine_getPayload` does: a build in progress is
        // finished and answered, not answered with whatever came before it.
        match self.payloads.resolve_kind(id, PayloadKind::WaitForPending).await {
            None => Ok(None),
            Some(Err(err)) => {
                Err(ErrorObject::owned(INTERNAL_ERROR_CODE, err.to_string(), Option::<()>::None))
            }
            Some(Ok(payload)) => Ok(Some(RawBuiltPayload {
                block: alloy_rlp::encode(payload.block()).into(),
                requests: payload.requests().map(|requests| requests.take()),
                block_access_list: payload.block_access_list().cloned(),
                gas_used: n42_engine_types::built_executions::gas_used(payload.block().hash()),
            })),
        }
    }

    async fn payload_endpoint(&self) -> RpcResult<Option<String>> {
        Ok(self.raw_endpoint.map(|addr| addr.to_string()))
    }

    async fn in_memory_blocks(&self) -> RpcResult<Option<u64>> {
        self.called();
        Ok(self.in_memory_blocks.as_ref().map(|count| count()))
    }

    async fn persisted_block(&self) -> RpcResult<Option<u64>> {
        self.called();
        Ok(self.persisted_block.as_ref().map(|number| number()))
    }

    async fn disk_room(&self) -> RpcResult<Option<n42_disk_room::Room>> {
        self.called();
        Ok(self.room.as_ref().and_then(|room| room.last()))
    }

    async fn ready_transactions(&self) -> RpcResult<Option<ReadyTransactions>> {
        let Some(read) = self.ready_transactions.clone() else { return Ok(None) };
        // A walk of the ready transactions: off the RPC's async workers.
        tokio::task::spawn_blocking(move || read())
            .await
            .map(Some)
            .map_err(|err| ErrorObject::owned(INTERNAL_ERROR_CODE, err.to_string(), Option::<()>::None))
    }

    async fn start_build(&self, parent: alloy_primitives::B256, attributes: PayloadAttributes) -> RpcResult<PayloadId> {
        let refused = |why: String| ErrorObject::owned(INTERNAL_ERROR_CODE, why, Option::<()>::None);
        // No resources of the engine's tree are lent to this job, so the tree
        // never waits for its end.
        let input = BuildNewPayload { attributes, parent_hash: parent, resources: Default::default() };
        match self.payloads.send_new_payload(input).await {
            Ok(Ok(id)) => Ok(id),
            Ok(Err(err)) => Err(refused(err.to_string())),
            Err(_) => Err(refused("the payload service has ended".to_owned())),
        }
    }

    async fn committed(&self, hash: alloy_primitives::B256, number: u64) -> RpcResult<Option<u64>> {
        let Some(advance) = self.committed.clone() else { return Ok(None) };
        // A canonical-hash read: off the RPC's async workers.
        tokio::task::spawn_blocking(move || advance(number, hash))
            .await
            .map_err(|err| ErrorObject::owned(INTERNAL_ERROR_CODE, err.to_string(), Option::<()>::None))
    }

    async fn includability(&self, block_hash: alloy_primitives::B256) -> RpcResult<Option<IncludabilityVerdict>> {
        let verdict = match n42_engine_types::p1_includability::verdicts::get(&block_hash) {
            Some(verdict) => Some(verdict),
            // Not stored: computed from the block and its parent's state
            // when this node holds them (off the async workers).
            None => match self.includability.clone() {
                Some(compute) => tokio::task::spawn_blocking(move || compute(block_hash))
                    .await
                    .map_err(|err| ErrorObject::owned(INTERNAL_ERROR_CODE, err.to_string(), Option::<()>::None))?,
                None => None,
            },
        };
        Ok(verdict.map(|verdict| match verdict {
            Ok(()) => IncludabilityVerdict { passed: true, check: None, reason: None },
            Err(refusal) => IncludabilityVerdict {
                passed: false,
                check: Some(refusal.check.to_owned()),
                reason: Some(refusal.to_string()),
            },
        }))
    }

    async fn executed_ago(&self, block_hash: alloy_primitives::B256) -> RpcResult<Option<u64>> {
        // Up, so that the caller never dates an execution later than it was.
        Ok(n42_engine_types::executed_here::ago(&block_hash)
            .map(|ago| u64::try_from(ago.as_micros().div_ceil(1000)).unwrap_or(u64::MAX)))
    }

    async fn blocks_by_range(&self, start: u64, count: u64, max_bytes: u64) -> RpcResult<Option<Vec<Bytes>>> {
        let Some(read) = self.blocks_by_range.clone() else {
            return Ok(None);
        };
        let count = count.min(MAX_BLOCKS_BY_RANGE);
        let max_bytes = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        // Database reads: off the RPC's async workers.
        tokio::task::spawn_blocking(move || read(start, count, max_bytes))
            .await
            .map(Some)
            .map_err(|err| ErrorObject::owned(INTERNAL_ERROR_CODE, err.to_string(), Option::<()>::None))
    }

    async fn import_range(
        &self,
        payloads: Vec<alloy_rpc_types_engine::ExecutionData>,
    ) -> RpcResult<Option<crate::catchup_import::RangeImport>> {
        let Some(import) = self.import_range.clone() else {
            return Ok(None);
        };
        if payloads.len() > MAX_IMPORT_RANGE {
            return Err(ErrorObject::owned(
                jsonrpsee::types::error::INVALID_PARAMS_CODE,
                format!("{} blocks; at most {MAX_IMPORT_RANGE} a call", payloads.len()),
                Option::<()>::None,
            ));
        }
        Ok(Some(import(payloads).await))
    }

    async fn add_gossiped_transactions(&self, transactions: Vec<Bytes>) -> RpcResult<Vec<Option<String>>> {
        let Some(add) = self.add_gossiped.clone() else {
            return Err(ErrorObject::owned(
                jsonrpsee::types::error::METHOD_NOT_FOUND_CODE,
                jsonrpsee::types::error::METHOD_NOT_FOUND_MSG,
                Option::<()>::None,
            ));
        };
        if transactions.len() > MAX_GOSSIP_BATCH {
            return Err(ErrorObject::owned(
                jsonrpsee::types::error::INVALID_PARAMS_CODE,
                format!("{} transactions; at most {MAX_GOSSIP_BATCH} a call", transactions.len()),
                Option::<()>::None,
            ));
        }
        Ok(add(transactions).await)
    }
}

#[cfg(test)]
#[path = "engine_ext_tests.rs"]
mod tests;
