// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The execution-layer seam.
//!
//! A trait boundary over the Engine API that consensus drives, so the HotStuff-2
//! state machine never holds reth handles directly. Everything here is alloy or
//! std — no reth types cross this line — which is what lets the consensus side
//! stay independent of the reth version underneath.
//!
//! Ported from N42-26's `n42-consensus-service/src/el.rs`. The concrete adapter
//! that implements this against reth lives node-side; this crate holds the trait,
//! the node-neutral types, and the driver that connects them to consensus.

use alloy_primitives::B256;
use alloy_rpc_types_engine::{
    ExecutionData, ForkchoiceState, ForkchoiceUpdated, PayloadAttributes, PayloadId, PayloadStatus,
    PayloadStatusEnum,
};

use crate::ExecutionPath;

fn payload_outcome(status: &PayloadStatusEnum) -> &'static str {
    match status {
        PayloadStatusEnum::Valid => "valid",
        PayloadStatusEnum::Invalid { .. } => "invalid",
        PayloadStatusEnum::Syncing => "syncing",
        PayloadStatusEnum::Accepted => "accepted",
    }
}

fn record_call(
    path: ExecutionPath,
    phase: &'static str,
    started: std::time::Instant,
    outcome: &'static str,
) {
    metrics::histogram!(
        "n42_evm_path_duration_ms",
        "path" => path.label(),
        "phase" => phase,
    )
    .record(started.elapsed().as_secs_f64() * 1_000.0);
    metrics::counter!(
        "n42_evm_path_calls_total",
        "path" => path.label(),
        "phase" => phase,
        "outcome" => outcome,
    )
    .increment(1);
}

/// Error at the EL boundary.
///
/// Erases reth's concrete engine error enums — every call site here only logs
/// the message and branches on `Ok`/`Err`, so carrying the reth types across the
/// seam would buy nothing and would pin this crate to a reth version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ElError(pub String);

impl ElError {
    /// Builds an error from anything printable.
    pub fn new(message: impl std::fmt::Display) -> Self {
        Self(message.to_string())
    }
}

/// Node-neutral result of a completed payload build.
#[derive(Debug, Clone)]
pub struct BuiltBlock {
    /// Block hash of the built block.
    pub hash: B256,
    /// Block number.
    pub number: u64,
    /// Block timestamp (seconds).
    pub timestamp: u64,
    /// Number of transactions in the block.
    pub tx_count: usize,
    /// The gas its transactions used, when the layer tells it. The payload's
    /// `gas_used` is the header's: under deferred execution its parent's.
    pub own_gas_used: Option<u64>,
    /// Engine-API execution payload, for re-import via `new_payload` and for
    /// serialisation to followers.
    pub execution_data: ExecutionData,
    /// Transaction hashes of the EIP-4844 transactions in this block, used to
    /// gather and broadcast their sidecars.
    pub blob_tx_hashes: Vec<B256>,
    /// The header, when the normalizer built one.
    ///
    /// Carried rather than recovered: sealing constructs the header to hash it,
    /// and the caller needs the same header a moment later. Decoding the
    /// payload again to get it back is a clone and a full RLP walk of the whole
    /// block -- 648 ms at the 163,000-transaction tier, on a path where sealing
    /// itself is 150 ms.
    pub header: Option<n42_h2_consensus::N42Header>,
    /// Every transaction's hash, in block order, when the execution layer
    /// sent them (`N42_COMPACT_BODY`). Empty otherwise.
    ///
    /// Carried for the same reason the header is: the builder already has
    /// them -- they are cached on the transactions it built the block from
    /// -- and the compact body is exactly this list. Re-deriving them here
    /// would be a keccak over the block's 26 MB on the proposal path, which
    /// is most of what the compact body saves.
    pub tx_hashes: Vec<B256>,
    /// The block's frame layout when the execution layer built it from whole
    /// frames (`N42_FRAME_BLOCKS=1`): (frame id, how many of the frame's
    /// transactions the block holds) in block order. What the frame
    /// description names. Empty otherwise.
    pub frame_layout: Vec<(B256, u32)>,
    /// When the build of this block started and what started it, when the
    /// layer that started it knows (a chained build: the parent's seal, or
    /// the previous proposal's send with `N42_BUILD_AHEAD_AT_SEAL`). `None`
    /// leaves it to the driver, which knows when it asked.
    pub started: Option<BuildStart>,
    /// Whether the execution layer left the transactions out of its answer
    /// (`N42_TAKE_COMPACT=1`, [`crate::raw_engine::reply::COMPACT_BUILT`]):
    /// `execution_data` then lists none, `tx_count`, `tx_hashes` and
    /// `frame_layout` describe the block, and anything that needs the bytes
    /// fetches them from the execution layer by the sealed header
    /// ([`ExecutionLayer::own_block_body`]). Such a payload must never be
    /// imported or cached as the block.
    pub elided: bool,
    /// When the answer that carried this block was read and decoded, for
    /// the "proposal sent" line. `None` for a block that did not come over
    /// the raw channel.
    pub answer: Option<AnswerStamps>,
}

/// The proposer's side of a built block's answer: its size and when it was
/// read off the socket and decoded, in microseconds since the Unix epoch
/// (the wall clock the log lines are stamped with, so they line up with the
/// execution layer's encode and write stamps).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnswerStamps {
    /// The answer's size in bytes, every frame of it.
    pub bytes: u64,
    /// The last byte read.
    pub read_end_us: u64,
    /// The block decoded out of it.
    pub decode_end_us: u64,
    /// Whether it was a compact answer without the transaction hash list
    /// (`N42_ANSWER_LAYOUT_ONLY`).
    pub layout_only: bool,
}

/// `execution` with the transactions of `block` put back: the payload of a
/// block whose answer was elided ([`BuiltBlock::elided`]), made whole from
/// the body fetched on demand. Refused unless the body has exactly
/// `tx_count` transactions -- the count the elided answer carried.
pub fn fill_elided(
    execution: &ExecutionData,
    block: &ChainBlock,
    tx_count: usize,
) -> Result<ExecutionData, ElError> {
    if block.transactions.len() != tx_count {
        return Err(ElError::new(format!(
            "the body fetched for an elided block has {} transactions, the block {tx_count}",
            block.transactions.len()
        )));
    }
    let mut data = execution.clone();
    data.payload.as_v1_mut().transactions = block.transactions.clone();
    Ok(data)
}

/// What started a leader's build, for the "proposal sent" line
/// (`build_start_trigger`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildTrigger {
    /// The parent's seal: the chain started it on the header the execution
    /// layer handed back the moment the parent sealed.
    Seal,
    /// A proposal's send: the request the leader makes right after
    /// publishing the previous block, or (`N42_BUILD_AHEAD_AT_SEAL`) the
    /// chain's start deferred to the send of the block before the parent.
    Send,
    /// The proposal itself: nothing was prepared, so the build ran on the
    /// proposal's path, which follows the quorum on the parent.
    Commit,
    /// Anything else: a build ahead asked for at an import's completion.
    Other,
}

impl BuildTrigger {
    /// The log spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seal => "seal",
            Self::Send => "send",
            Self::Commit => "commit",
            Self::Other => "other",
        }
    }
}

/// When a build started and what started it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildStart {
    /// The instant the build was asked for.
    pub at: std::time::Instant,
    /// What asked for it.
    pub trigger: BuildTrigger,
}

/// What a caller passes with a build request when it will want the block
/// after this one too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainAhead {
    /// The view the block being built now will be proposed under. The
    /// execution layer hands it straight back with the sealed-early header,
    /// because it is the consensus side that needs it: the header's extra
    /// data is stamped with it, and the chained build's parent hash is that
    /// stamped header's hash.
    pub view: u64,
}

/// Turns a block's built header, the attributes it was built with and the
/// view it will be proposed under into the header this node will propose and
/// the attributes of the block after it.
///
/// The attributes are passed because sealing needs the block's withdrawals --
/// its rewards on this chain -- and they are not recoverable from the header,
/// which carries only their root.
///
/// Both halves must be the very functions the proposal uses, or a chained
/// build is a block the leader cannot propose: the parent hash would differ
/// from the one it seals, and every chained build would be discarded. The
/// node wires its own sealing and its own attributes builder in here for
/// exactly that reason. `None` declines -- no chain this time.
pub type ChainSealer = std::sync::Arc<
    dyn Fn(
            &n42_h2_consensus::N42Header,
            &PayloadAttributes,
            u64,
        ) -> Option<(n42_h2_consensus::N42Header, PayloadAttributes)>
        + Send
        + Sync,
>;

/// What one [`ExecutionLayer::import_range`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeImport {
    /// How many of the given blocks, from the first, are executed and the
    /// execution layer's chain now (the head is the last of them).
    pub imported: u64,
    /// The block after the imported ones was refused, and why: invalid, as a
    /// `newPayload` answered INVALID.
    pub refused: Option<String>,
    /// The run was not taken at all, and why: the caller imports it block by
    /// block. Blocks past `imported` that were neither refused nor taken are
    /// the caller's to import block by block too.
    pub unavailable: Option<String>,
}

/// A block as the execution layer holds it: header, transactions and, on a
/// post-Shanghai chain, its withdrawals — which on a gov5 chain are its
/// rewards.
#[derive(Debug, Clone)]
pub struct ChainBlock {
    /// The header.
    pub header: n42_h2_consensus::N42Header,
    /// The transactions' EIP-2718 bytes, in order. Bytes rather than a typed
    /// envelope: a block may carry transaction types this crate does not
    /// model (N42's 0x50), and every consumer wants the bytes anyway.
    pub transactions: Vec<alloy_primitives::Bytes>,
    /// The withdrawals; `None` before Shanghai.
    pub withdrawals: Option<Vec<alloy_eips::eip4895::Withdrawal>>,
}

/// Another node's block as the bytes the gossip delivered it in.
///
/// The body is gov5's wire form, `[header, transactions, verifiers,
/// rewards]` (plus the EIP-7928 access list when the producer sent one) --
/// the same bytes a peer asking `block_by_hash` is served. Everything an
/// Engine API payload carries is derived from it, so nothing travels beside
/// it but the identity the consensus layer voted on: the block hash the
/// proposal named, and the header profile this chain reads headers under.
/// `number` and `timestamp` are the header's, kept here so the driver can
/// key and classify the block without decoding the body again.
#[derive(Debug, Clone)]
pub struct ForeignBody {
    /// The hash the proposal named; the decoded header must hash to it.
    pub block_hash: B256,
    /// The block number.
    pub number: u64,
    /// The block timestamp, which decides the deferred-execution path.
    pub timestamp: u64,
    /// The header profile the body was read under.
    pub profile: n42_h2_consensus::header_profile::N42HeaderProfile,
    /// The body, exactly as received.
    pub rlp: alloy_primitives::Bytes,
    /// Whether `rlp` is a *compact* body -- the block with its transactions
    /// named by hash instead of carried
    /// (`n42_h2_consensus::compact_body`). It goes to the execution layer
    /// on a request of its own and cannot be turned into a payload here, so
    /// a refusal means asking peers for the whole body rather than falling
    /// back to `NEW_PAYLOAD`.
    pub compact: bool,
    /// Who sent a compact body ([`crate::raw_engine::claim_source_of`] of
    /// the peer), when known: the execution layer files the frame layout a
    /// description claims under it (audit 2026-10 round 2, R2-X4). `None`
    /// for a full body or a sender not known.
    pub source: Option<crate::raw_engine::ClaimSource>,
}

/// Whether a check-only answer ([`ExecutionLayer::check_only`]) vouches for
/// `block_hash`: VALID, naming exactly that block. A CHECKED status for any
/// other block -- another build at the same height, a stale answer -- is no
/// vote.
pub fn vouches_for(block_hash: B256, status: &PayloadStatus) -> bool {
    matches!(status.status, alloy_rpc_types_engine::PayloadStatusEnum::Valid)
        && status.latest_valid_hash == Some(block_hash)
}

/// What the execution layer did with a body handed to it.
///
/// A compact body has a third answer the full one does not: it named
/// transactions this node does not hold, and it will take the same body
/// again once they are supplied. That is BIP-152's `getblocktxn` and it is
/// what a miss costs instead of the whole 26 MB body -- on this fleet a
/// median of 448 transactions of 163,000 (loop195).
#[derive(Debug)]
pub enum BodyOutcome {
    /// The execution layer took the body; this is the import's answer.
    Answered(Result<PayloadStatus, ElError>),
    /// "Not this way", before anything was checked: no channel, an
    /// execution layer that does not serve the request, or one that refused
    /// this body. The caller sends the block by another road.
    NotThisWay,
    /// A compact body it could not assemble: these positions of the block,
    /// in block order, are transactions it does not hold.
    NeedTxns(Vec<u32>),
}

/// How to resolve a started build — the node-neutral stand-in for reth's
/// `PayloadKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveKind {
    /// Block until the pending build finishes packing.
    WaitForPending,
}

/// [`ExecutionLayer::ready_transactions`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyTransactions {
    /// How many transactions are ready.
    pub count: u64,
    /// A value that stays the same while the same transactions are ready.
    /// `None` when the layer does not tell one set from another.
    pub state: Option<B256>,
}

/// The execution layer, as consensus sees it.
#[async_trait::async_trait]
pub trait ExecutionLayer: Send + Sync + 'static {
    /// The execution layer's canonical head number, for telling how far
    /// behind a peer this node is. `None` when not offered.
    async fn latest_block_number(&self) -> Result<Option<u64>, ElError> {
        Ok(None)
    }

    /// A block by hash, canonical or not, as its header and transactions —
    /// for serving a peer's fetch-on-miss when the body is no longer in the
    /// consensus layer's own store. `None` when not held or not offered.
    async fn block_by_hash(&self, hash: B256) -> Result<Option<ChainBlock>, ElError> {
        let _ = hash;
        Ok(None)
    }

    /// The whole body of a block this node built, by its *sealed* header:
    /// what a proposer that took the block without its transactions
    /// ([`BuiltBlock::elided`]) asks for when something needs them after
    /// all -- a peer's fetch-on-miss, a fill, the own import's fallback.
    /// The returned header is `header`. The default looks the block up by
    /// hash, which finds it once the own import has landed.
    async fn own_block_body(
        &self,
        header: &n42_h2_consensus::N42Header,
    ) -> Result<Option<ChainBlock>, ElError> {
        self.block_by_hash(header.hash_slow()).await
    }

    /// The own-block import by sealed header alone, without a payload to
    /// fall back on: `None` when the execution layer cannot take it that
    /// way, and the caller fetches the body and sends the payload. The
    /// default cannot.
    async fn import_own_block_by_header(
        &self,
        header: &n42_h2_consensus::N42Header,
    ) -> Option<PayloadStatus> {
        let _ = header;
        None
    }

    /// A canonical block by number, as its header and transactions, for
    /// serving peers that sync by range. `None` when the execution layer
    /// does not have it — or, in the default, does not offer the lookup.
    async fn block_by_number(&self, number: u64) -> Result<Option<ChainBlock>, ElError> {
        let _ = number;
        Ok(None)
    }

    /// The header of [`Self::block_by_hash`], for a caller that needs no
    /// transactions. The default reads the block.
    async fn header_by_hash(&self, hash: B256) -> Result<Option<n42_h2_consensus::N42Header>, ElError> {
        Ok(self.block_by_hash(hash).await?.map(|block| block.header))
    }

    /// The header of [`Self::block_by_number`], as [`Self::header_by_hash`].
    async fn header_by_number(&self, number: u64) -> Result<Option<n42_h2_consensus::N42Header>, ElError> {
        Ok(self.block_by_number(number).await?.map(|block| block.header))
    }

    /// The safe and finalized blocks the execution layer holds now, read once
    /// at start-up: the driver never sends a tag below them
    /// ([`crate::ExecutionDriver::set_settlement_held`]). The default holds
    /// none.
    async fn held_settlement_tags(&self) -> Result<crate::settlement::HeldTags, ElError> {
        Ok(crate::settlement::HeldTags::default())
    }

    /// The first block with a body and receipts (CP1 section 7,
    /// `n42_lowestAvailableBlock`): H+1 on an execution layer initialised from
    /// a state snapshot at H, 0 on one synced from genesis. A peer asking for
    /// a block below it, other than the genesis, is answered as for an unknown
    /// block: what the layer holds there are placeholders. The default is 0.
    async fn lowest_available_block(&self) -> Result<u64, ElError> {
        Ok(0)
    }

    /// Canonical blocks `start..start+count` in one read, in order, ending at
    /// the first block not held or once `max_bytes` of block RLP is reached
    /// (the block that reaches it included). `Ok(None)` when the execution
    /// layer does not offer the read: the caller asks block by block with
    /// [`Self::block_by_number`]. The default does not offer it.
    async fn blocks_by_range(&self, start: u64, count: u64, max_bytes: usize) -> Result<Option<Vec<ChainBlock>>, ElError> {
        let _ = (start, count, max_bytes);
        Ok(None)
    }

    /// Executes a run of consecutive committed blocks in one call, the first
    /// on the execution layer's head, and makes the last one imported the
    /// head (`n42Engine_importRange`). For a catch-up over blocks a verified
    /// commit QC authenticates only. `Ok(None)` when the execution layer does
    /// not offer it: the caller imports block by block. The default does not.
    async fn import_range(&self, payloads: Vec<ExecutionData>) -> Result<Option<RangeImport>, ElError> {
        let _ = payloads;
        Ok(None)
    }

    /// Profile 1's includability verdict on a block this execution layer
    /// executed (`n42Engine_includability`, docs/P1_INCLUDABILITY_DRAFT.md
    /// 3.2): `Ok(Some(Ok(())))` passed, `Ok(Some(Err(reason)))` refused,
    /// `Ok(None)` no verdict (not executed there, or not offered). The
    /// default offers none; profile 1's Round-1 gate treats that as a
    /// refusal.
    async fn includability(&self, block_hash: B256) -> Result<Option<Result<(), String>>, ElError> {
        let _ = block_hash;
        Ok(None)
    }

    /// How long ago this execution layer last executed `block_hash` in full
    /// and accepted it (`n42Engine_executedAgo`). `Ok(None)`: no such
    /// execution on record, whatever `newPayload` answers -- a held block is
    /// VALID without one -- or the question is not offered (the default).
    async fn executed_ago(&self, block_hash: B256) -> Result<Option<std::time::Duration>, ElError> {
        let _ = block_hash;
        Ok(None)
    }

    /// How many transactions a build started now could take
    /// (`n42Engine_readyTransactions`): executable ones, not those behind a
    /// nonce gap or under the base fee. `Ok(None)` when the question is not
    /// offered (the default). A hint, not a promise: the build decides.
    async fn ready_transactions(&self) -> Result<Option<ReadyTransactions>, ElError> {
        Ok(None)
    }

    /// Starts a build on `parent` without a forkchoice (`n42Engine_startBuild`):
    /// the head stays where it is, whenever the request arrives. `Ok(None)`
    /// when the layer does not offer it (the default). The build is resolved
    /// as one a forkchoice started, and has to be.
    async fn start_build(&self, parent: B256, attrs: PayloadAttributes) -> Result<Option<PayloadId>, ElError> {
        let _ = (parent, attrs);
        Ok(None)
    }

    /// Hands a transaction to the execution layer's pool
    /// (`eth_sendRawTransaction`), returning its hash. The default declines:
    /// an execution layer that does not offer the method.
    async fn send_raw_transaction(&self, raw: alloy_primitives::Bytes) -> Result<B256, ElError> {
        let _ = raw;
        Err(ElError::new("the execution layer does not accept transactions here"))
    }

    /// Hands a batch of transactions to the pool, returning how many it took.
    ///
    /// One call for many transactions, because the caller is a consensus loop.
    /// Forwarding a gossiped batch one round trip at a time blocks that loop for
    /// as long as the batch takes — measured on the seven-node fleet as a
    /// median block cycle of 0.5 s with a p90 of 6 s and a p99 body arrival of
    /// 14 s, because the libp2p swarm is not polled while the loop is inside
    /// those awaits. The default implementation is the sequential one, so an
    /// execution layer that has nothing better keeps working; the JSON-RPC
    /// client overrides it with a single batched request.
    async fn send_raw_transactions(&self, raws: Vec<alloy_primitives::Bytes>) -> usize {
        let mut accepted = 0;
        for raw in raws {
            if self.send_raw_transaction(raw).await.is_ok() {
                accepted += 1;
            }
        }
        accepted
    }
    /// Engine-API `newPayload` — insert and validate a block.
    async fn new_payload(&self, payload: ExecutionData) -> Result<PayloadStatus, ElError>;

    /// Imports a block this node built. An execution layer that keeps its
    /// builds can take the sealed header alone (`header`) and skip the
    /// payload's round trip -- encode 17 ms, 19 MB of wire, decode 10 ms on
    /// the leader's cycle at the 163,000-transaction tier -- falling back to
    /// the payload when it no longer has the build. The default sends the
    /// payload.
    async fn import_own_block(
        &self,
        header: Option<&n42_h2_consensus::N42Header>,
        payload: ExecutionData,
    ) -> Result<PayloadStatus, ElError> {
        let _ = header;
        self.new_payload_for(ExecutionPath::LIVE_SEQUENTIAL, payload).await
    }
    /// Builds the next block on a block this node built and sealed a moment
    /// ago, from that build's own post-state, without waiting for the engine
    /// to import it: `header` is the sealed header, `attrs` the next block's
    /// attributes. `None` means the execution layer does not offer it, or no
    /// longer has the build, and the caller starts the build the ordinary
    /// way (forkchoice with attributes, then resolve); the default offers
    /// nothing.
    async fn build_on_own_block(
        &self,
        header: &n42_h2_consensus::N42Header,
        attrs: PayloadAttributes,
    ) -> Option<Result<BuiltBlock, ElError>> {
        let _ = (header, attrs);
        None
    }

    /// [`Self::build_on_own_block`] told that the height *after* the one
    /// being built is this node's as well, so the execution layer may be
    /// asked to hand back the block's header the moment it seals it and the
    /// next build may be started on it without waiting for the proposal --
    /// the build chain (`N42_BUILD_CHAIN`).
    ///
    /// `chain` is `None` whenever consensus has not said the next height is
    /// ours: the chain is never started on a guess. The default ignores it
    /// entirely, which is what an execution layer without the chain does.
    async fn build_on_own_block_chaining(
        &self,
        header: &n42_h2_consensus::N42Header,
        attrs: PayloadAttributes,
        chain: Option<ChainAhead>,
    ) -> Option<Result<BuiltBlock, ElError>> {
        let _ = chain;
        self.build_on_own_block(header, attrs).await
    }

    /// Installs what turns a block's *built* header into the header this node
    /// will propose, and into the next block's attributes. Only the consensus
    /// side can do that -- the view and the seal key live there -- so the
    /// build chain asks for it rather than guessing at a hash. Without a
    /// sealer nothing chains.
    fn set_chain_sealer(&self, sealer: ChainSealer) {
        let _ = sealer;
    }

    /// Classified Engine-API `newPayload` call.
    ///
    /// Raw methods remain the adapter/test-double seam. Production callers use
    /// the classified wrappers so historical catch-up is never aggregated with
    /// live execution and unsupported PEVM cannot silently fall back.
    async fn new_payload_for(
        &self,
        path: ExecutionPath,
        payload: ExecutionData,
    ) -> Result<PayloadStatus, ElError> {
        let started = std::time::Instant::now();
        if !path.uses_current_engine_api() {
            record_call(path, "new_payload", started, "unsupported");
            return Err(ElError::new(format!(
                "execution path {} is not implemented by the canonical Engine API adapter",
                path.label()
            )));
        }

        let result = self.new_payload(payload).await;
        let outcome = result
            .as_ref()
            .map_or("error", |status| payload_outcome(&status.status));
        record_call(path, "new_payload", started, outcome);
        result
    }

    /// [`Self::new_payload_for`] with the block's *check* reported ahead of
    /// its execution, under deferred execution
    /// (docs/PHASE_D_DEFERRED_EXECUTION.md): `checked` receives VALID once
    /// the execution layer has found the header's execution fields equal to
    /// its own result for the depth-D ancestor (the parent at
    /// `deferredExecutionDepth` 1, the parent's parent at 2:
    /// docs/DEFERRED_DEPTH_2_DESIGN.md) and the transactions includable on the
    /// parent's post-state at every depth -- what a follower's vote attests -- and the
    /// returned status is the import, as before. An execution layer without
    /// the early answer drops `checked` unused, and the caller votes on the
    /// import instead; this default is that.
    async fn new_payload_checked(
        &self,
        path: ExecutionPath,
        payload: ExecutionData,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
    ) -> Result<PayloadStatus, ElError> {
        drop(checked);
        self.new_payload_for(path, payload).await
    }

    /// Hands the execution layer a foreign block as the bytes it arrived in
    /// ([`ForeignBody`]), to be decoded once there instead of decoded here,
    /// re-encoded as a payload and parsed again on the other side.
    ///
    /// Otherwise [`Self::new_payload_checked`]: `checked` releases the vote
    /// when the execution layer has checked the block, and the returned
    /// status is the import. See [`BodyOutcome`] for the three answers. The
    /// default offers nothing.
    async fn new_payload_body_checked(
        &self,
        path: ExecutionPath,
        body: &ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
    ) -> BodyOutcome {
        let _ = (path, body, checked);
        BodyOutcome::NotThisWay
    }

    /// Whether this execution layer can take a body with its execution held
    /// ([`Self::new_payload_body_held`]) -- assemble and check it now,
    /// execute it only when released. The driver votes ahead of an import
    /// slot (`N42_VOTE_BEFORE_SLOT`) only where it can. The default cannot.
    fn holds_execution(&self) -> bool {
        false
    }

    /// [`Self::new_payload_body_checked`] with the block's *execution* held:
    /// the execution layer assembles the body and checks it as always, and
    /// `checked` releases the vote, but nothing is executed until `release`
    /// says `true`. `false` (or a dropped sender) drops the block: nothing
    /// is executed, the execution layer frees what it assembled, and the
    /// answer is an error. A block whose check fails is answered as always,
    /// and `release` is then never read.
    ///
    /// The default executes nothing before the release either: it waits for
    /// it and only then makes the ordinary call -- which also means the vote
    /// waits for it. [`Self::holds_execution`] is `false` there, so the driver
    /// never takes this road with it.
    async fn new_payload_body_held(
        &self,
        path: ExecutionPath,
        body: &ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
        release: tokio::sync::oneshot::Receiver<bool>,
    ) -> BodyOutcome {
        if !release.await.unwrap_or(false) {
            return BodyOutcome::Answered(Err(ElError::new(crate::driver::HELD_IMPORT_DROPPED)));
        }
        self.new_payload_body_checked(path, body, checked).await
    }

    /// Whether this execution layer answers a check-only request
    /// ([`Self::check_only`]). The driver checks ahead of an import slot
    /// (`N42_CHECK_BEFORE_SLOT`) only where it does. The default does not.
    fn checks_only(&self) -> bool {
        false
    }

    /// A check and nothing else (`N42_CHECK_BEFORE_SLOT`,
    /// [`crate::raw_engine::request::CHECK_ONLY`]): `header_rlp` is the
    /// block's sealed header as its body carries it, `block_hash` the hash
    /// consensus named and the header hashes to. `true` only when the
    /// execution layer vouches for exactly that block now, without importing
    /// it (a VALID CHECKED answer naming `block_hash`); `false` for anything
    /// else -- a refusal, an error, a status naming another block -- and the
    /// caller's vote then waits for the import's own check, as without the
    /// switch. Nothing is imported, held or registered either way. The
    /// default vouches for nothing.
    async fn check_only(&self, block_hash: B256, header_rlp: alloy_primitives::Bytes) -> bool {
        let _ = (block_hash, header_rlp);
        false
    }

    /// A claim and nothing else ([`crate::raw_engine::request::CLAIM_LAYOUT`]):
    /// `body` is another peer's compact frame description of a block whose
    /// first compact body this layer already has, with its sender in
    /// [`ForeignBody::source`]. The layer files the frame layout it claims
    /// under that source for the whole-body fallback to try (audit 2026-10
    /// round 2, R2-X4); nothing is imported. `true` when it was filed. The
    /// default files nothing.
    async fn claim_layout(&self, body: ForeignBody) -> bool {
        let _ = body;
        false
    }

    /// Engine-API `forkchoiceUpdated` without attributes — the finalise and
    /// import path.
    async fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
    ) -> Result<ForkchoiceUpdated, ElError>;

    /// Classified canonical-head update paired with [`Self::new_payload_for`].
    async fn fork_choice_updated_for(
        &self,
        path: ExecutionPath,
        state: ForkchoiceState,
    ) -> Result<ForkchoiceUpdated, ElError> {
        let started = std::time::Instant::now();
        if !path.uses_current_engine_api() || !path.may_write_canonical_state() {
            record_call(path, "forkchoice_updated", started, "unsupported");
            return Err(ElError::new(format!(
                "execution path {} may not update canonical fork choice",
                path.label()
            )));
        }

        let result = self.fork_choice_updated(state).await;
        let outcome = result.as_ref().map_or("error", |updated| {
            payload_outcome(&updated.payload_status.status)
        });
        record_call(path, "forkchoice_updated", started, outcome);
        result
    }

    /// `forkchoiceUpdated` with attributes — starts a payload build. Kept
    /// separate from the attribute-less call so the finalise path can later move
    /// off the consensus hot path.
    async fn fork_choice_updated_with_attrs(
        &self,
        state: ForkchoiceState,
        attrs: PayloadAttributes,
    ) -> Result<ForkchoiceUpdated, ElError>;

    /// Classified FCU with payload attributes, used only to start a live build.
    async fn fork_choice_updated_with_attrs_for(
        &self,
        path: ExecutionPath,
        state: ForkchoiceState,
        attrs: PayloadAttributes,
    ) -> Result<ForkchoiceUpdated, ElError> {
        let started = std::time::Instant::now();
        if !path.may_start_payload_build() {
            record_call(
                path,
                "forkchoice_updated_with_attrs",
                started,
                "unsupported",
            );
            return Err(ElError::new(format!(
                "execution path {} may not start a canonical payload build",
                path.label()
            )));
        }

        let result = self.fork_choice_updated_with_attrs(state, attrs).await;
        let outcome = result.as_ref().map_or("error", |updated| {
            payload_outcome(&updated.payload_status.status)
        });
        record_call(path, "forkchoice_updated_with_attrs", started, outcome);
        result
    }

    /// Resolves a started build. `None` means no such job.
    async fn resolve_payload(
        &self,
        id: PayloadId,
        kind: ResolveKind,
    ) -> Option<Result<BuiltBlock, ElError>>;

    /// Classified resolution of a live payload build.
    async fn resolve_payload_for(
        &self,
        path: ExecutionPath,
        id: PayloadId,
        kind: ResolveKind,
    ) -> Option<Result<BuiltBlock, ElError>> {
        let started = std::time::Instant::now();
        if !path.may_start_payload_build() {
            record_call(path, "resolve_payload", started, "unsupported");
            return Some(Err(ElError::new(format!(
                "execution path {} may not resolve a canonical payload build",
                path.label()
            ))));
        }

        let result = self.resolve_payload(id, kind).await;
        let outcome = match &result {
            Some(Ok(_)) => "ok",
            Some(Err(_)) => "error",
            None => "missing",
        };
        record_call(path, "resolve_payload", started, outcome);
        result
    }
}
