// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An in-memory [`ExecutionLayer`] for testing the consensus/execution loop.
//!
//! Not a simulation of the EVM — it executes nothing. It records the Engine API
//! calls consensus makes and returns the statuses a test asks it to, which is
//! exactly what is needed to prove the driver drives the right calls in the
//! right order.

use std::sync::{Arc, Mutex};

use alloy_primitives::{B256, U256};
use alloy_rpc_types_engine::{
    ExecutionData, ExecutionPayload, ExecutionPayloadV1, ForkchoiceState, ForkchoiceUpdated,
    PayloadAttributes, PayloadId, PayloadStatus, PayloadStatusEnum,
};

use crate::el::{ChainBlock, BuiltBlock, ElError, ExecutionLayer, ResolveKind};

/// One Engine API call the driver made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElCall {
    /// `newPayload` for a block.
    NewPayload(B256),
    /// `forkchoiceUpdated` without attributes.
    ForkchoiceUpdated(ForkchoiceState),
    /// `forkchoiceUpdated` with attributes (a build request).
    ForkchoiceUpdatedWithAttrs(ForkchoiceState),
    /// `n42Engine_startBuild` on this parent.
    StartBuild(B256),
    /// A build being resolved.
    ResolvePayload(PayloadId),
    /// A foreign block handed over as its gossip body
    /// (`request::FOREIGN_BODY`).
    NewPayloadBody(B256),
    /// A held body's execution released into a slot
    /// ([`ExecutionLayer::new_payload_body_held`]).
    BodyReleased(B256),
    /// A held body dropped unexecuted.
    BodyDropped(B256),
    /// A check-only request ([`ExecutionLayer::check_only`]).
    CheckOnly(B256),
    /// A layout claim ([`ExecutionLayer::claim_layout`]): the block and its
    /// sender's source.
    ClaimLayout(B256, Option<crate::raw_engine::ClaimSource>),
}

/// Behaviour a test wants from the execution layer.
#[derive(Debug, Clone)]
pub struct MockBehaviour {
    /// The includability verdict every executed block gets
    /// (`ExecutionLayer::includability`); passed by default.
    pub includability: Option<Result<(), String>>,
    /// A VALID `newPayload` is answered for a block the layer holds, without
    /// an execution (`ExecutionLayer::executed_ago` has none to tell).
    pub valid_without_execution: bool,
    /// Under deferred execution a header carries its parent's result: with
    /// this, a `newPayload` above height 1 whose parent this mock did not
    /// execute has no verdict, as on an execution layer that lost the result.
    pub needs_parent_result: bool,
    /// When set, `ExecutionLayer::executed_ago` fails with this error.
    pub executed_ago_error: Option<String>,
    /// Status returned by `new_payload`.
    pub new_payload_status: PayloadStatusEnum,
    /// Whether a build request yields a payload id.
    pub start_builds: bool,
    /// The genesis block. When set, a build on any other block this mock does
    /// not hold is answered SYNCING, as an execution layer does; otherwise the
    /// mock builds and numbers the block by its own count.
    pub syncing_above: Option<B256>,
    /// Whether `new_payload` errors outright.
    pub new_payload_error: Option<String>,
    /// Status returned by `forkchoiceUpdated` without attributes (a commit):
    /// `Syncing` is what an engine answers for a block it does not have.
    pub forkchoice_status: PayloadStatusEnum,
    /// When set, an attribute-less forkchoice (a commit) fails outright with
    /// this error after it is recorded: the call failed, no verdict given.
    pub forkchoice_error: Option<String>,
    /// When set, a resolve waits for a permit before it reaches the mock (and
    /// is recorded): a test holds a build between its forkchoice and its
    /// resolve, where a task that is aborted never resolves its job.
    pub resolve_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// Whether this execution layer takes a block as its gossip body. `false`
    /// is an execution layer that does not serve the request -- an older
    /// binary, or one without the direct import -- and the driver must send
    /// the payload instead.
    pub take_bodies: bool,
    /// When set, a body handed to this layer is answered with
    /// [`crate::BodyOutcome::NeedTxns`] for these positions instead of being
    /// imported: the compact body's third answer.
    pub body_needs_txns: Option<Vec<u32>>,
    /// When set, an attribute-less forkchoice waits for a permit before it
    /// reaches the mock (and is recorded): a test holds a commit's forkchoice
    /// open, which is the whole point of running it off the consensus loop.
    pub forkchoice_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// When set, a body's import waits for a permit after its check and
    /// before its verdict: a test keeps imports in flight, as an engine
    /// that has not landed them yet does.
    pub body_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// Whether a resolved build comes back elided, as the compact take
    /// answer (`N42_TAKE_COMPACT=1`) does: the driver never caches its
    /// payload.
    pub elide_builds: bool,
    /// A built block carries the timestamp of its attributes, as a real
    /// layer's does; off, the mock's own.
    pub stamp_attributes: bool,
    /// The check-only answer (`N42_CHECK_BEFORE_SLOT`): `None` is an
    /// execution layer that does not serve the request; `Some(None)` vouches
    /// for the block asked about; `Some(Some(other))` answers CHECKED naming
    /// `other` -- another build -- which must release no vote.
    pub check_only: Option<Option<B256>>,
    /// How long a `newPayload` takes: a test's stand-in for execution.
    pub new_payload_delay: Option<std::time::Duration>,
    /// When set, a `newPayload` waits for a permit before it is recorded:
    /// a test stops the execution layer mid-catch-up.
    pub new_payload_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// How long an attribute-less forkchoice takes.
    pub forkchoice_delay: Option<std::time::Duration>,
    /// The execution layer's check refuses a body (its header's execution
    /// fields are not this node's result for the parent, or a transaction is
    /// not includable on the parent's post-state): no check is answered, as
    /// the real channel sends no `CHECKED` frame, and the import's verdict is
    /// [`Self::new_payload_status`].
    pub check_refused: bool,
    /// Whether this execution layer reads a range in one call
    /// (`blocks_by_range`); `false` answers `None`, as a stock one does.
    pub bulk_ranges: bool,
    /// The bytes after which that read ends, when fewer than asked for.
    pub bulk_range_bytes: Option<usize>,
    /// Whether this execution layer imports a committed run in one call
    /// (`import_range`, each block as `new_payload` would take it); `false`
    /// answers `None`, as a stock one does.
    pub range_imports: bool,
    /// What `lowest_available_block` answers (H+1 of a snapshot-initialised
    /// layer; 0 by default).
    pub lowest_available: u64,
    /// What `ready_transactions` answers; `None` is a layer without it, and
    /// without `start_build`.
    pub ready: Option<crate::ReadyTransactions>,
    /// When set, `ready_transactions` waits for a permit before it answers.
    pub ready_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// When set, `start_build` is recorded and then waits for a permit.
    pub start_gate: Option<Arc<tokio::sync::Semaphore>>,
}

impl Default for MockBehaviour {
    fn default() -> Self {
        Self {
            includability: Some(Ok(())),
            valid_without_execution: false,
            needs_parent_result: false,
            executed_ago_error: None,
            new_payload_status: PayloadStatusEnum::Valid,
            start_builds: true,
            syncing_above: None,
            new_payload_error: None,
            forkchoice_status: PayloadStatusEnum::Valid,
            forkchoice_error: None,
            resolve_gate: None,
            take_bodies: false,
            body_needs_txns: None,
            forkchoice_gate: None,
            body_gate: None,
            elide_builds: false,
            stamp_attributes: false,
            check_only: None,
            new_payload_delay: None,
            new_payload_gate: None,
            forkchoice_delay: None,
            check_refused: false,
            bulk_ranges: false,
            bulk_range_bytes: None,
            range_imports: false,
            lowest_available: 0,
            ready: None,
            ready_gate: None,
            start_gate: None,
        }
    }
}

#[derive(Debug, Default)]
struct MockState {
    calls: Vec<ElCall>,
    next_block: u64,
    /// Blocks this mock built or accepted, by number, for range requests
    /// and for the height it reports.
    blocks: std::collections::HashMap<u64, ChainBlock>,
    /// Every block ever kept, by hash: a sibling that replaced it at its
    /// height in `blocks` does not make it unknown (a real execution layer
    /// keeps side blocks by hash).
    by_hash: std::collections::HashMap<B256, ChainBlock>,
    /// How long a read of a block takes, and how many were asked for.
    read_delay: std::time::Duration,
    block_reads: usize,
    /// How many of those were asked for the header alone.
    header_reads: usize,
    /// The byte bounds `blocks_by_range` was asked with.
    bulk_asked: Vec<usize>,
    /// The head the last build was asked to extend, so the block built for it
    /// says so: the driver refuses a build on another parent.
    next_parent: B256,
    /// The timestamp the last build was asked for.
    next_timestamp: u64,
    /// The runs `import_range` took, by length.
    range_imports: Vec<usize>,
    /// When each block was last answered VALID by an execution.
    executed: std::collections::HashMap<B256, std::time::Instant>,
    /// The safe and finalized blocks this mock holds: set by a test
    /// ([`MockExecutionLayer::hold_tags`]) and, as an engine does, by every
    /// forkchoice that names a block it has (zero leaves a tag as it is).
    held: crate::settlement::HeldTags,
    /// How many of the next head reads (`latest_block_number`) fail.
    failing_head_reads: usize,
    /// How many of the next reads by hash find no block.
    missing_block_reads: usize,
    /// The transaction counts of the next builds, in order
    /// ([`MockExecutionLayer::script_builds`]).
    build_txs: std::collections::VecDeque<usize>,
    /// How often `ready_transactions` was asked.
    ready_asked: usize,
    /// How many of the next resolves find no build.
    lost_builds: usize,
}

impl MockState {
    /// Keeps `block` at `number` (served by number and counted in the
    /// height) and by its hash.
    fn keep(&mut self, number: u64, block: ChainBlock) {
        self.by_hash.insert(block.header.hash_slow(), block.clone());
        self.blocks.insert(number, block);
    }
}

/// An [`ExecutionLayer`] that records calls instead of executing.
#[derive(Debug, Clone)]
pub struct MockExecutionLayer {
    state: Arc<Mutex<MockState>>,
    behaviour: Arc<Mutex<MockBehaviour>>,
}

impl Default for MockExecutionLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl MockExecutionLayer {
    /// Records that `block` was executed and accepted just now
    /// ([`ExecutionLayer::executed_ago`]).
    pub fn note_executed(&self, block: B256) {
        self.state.lock().expect("mock state lock").executed.insert(block, std::time::Instant::now());
    }

    /// A mock that accepts everything.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState::default())),
            behaviour: Arc::new(Mutex::new(MockBehaviour::default())),
        }
    }

    /// A mock that accepts everything and builds only on `genesis` or on a
    /// block it holds ([`MockBehaviour::syncing_above`]): for a fleet, where a member
    /// may be asked to build on a block it has only heard of.
    pub fn on_genesis(genesis: B256) -> Self {
        Self::with_behaviour(MockBehaviour { syncing_above: Some(genesis), ..Default::default() })
    }

    /// A mock with specific behaviour.
    pub fn with_behaviour(behaviour: MockBehaviour) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState::default())),
            behaviour: Arc::new(Mutex::new(behaviour)),
        }
    }

    /// Replaces the behaviour mid-test.
    pub fn set_behaviour(&self, behaviour: MockBehaviour) {
        *self.behaviour.lock().expect("mock behaviour lock") = behaviour;
    }

    /// The runs `import_range` took so far, by length, in order.
    pub fn range_imports(&self) -> Vec<usize> {
        self.state.lock().expect("mock state lock").range_imports.clone()
    }

    /// Sets how many transactions each of the next builds reports, in the
    /// order they are resolved. The bodies list none; the count is also in the
    /// header's extra data, so two builds on one parent differ in hash.
    pub fn script_builds(&self, txs: impl IntoIterator<Item = usize>) {
        self.state.lock().expect("mock state lock").build_txs = txs.into_iter().collect();
    }

    /// Lets the next `n` resolves find no build.
    pub fn lose_builds(&self, n: usize) {
        self.state.lock().expect("mock state lock").lost_builds = n;
    }

    /// How often this mock was asked for its ready transactions.
    pub fn ready_asked(&self) -> usize {
        self.state.lock().expect("mock state lock").ready_asked
    }

    /// Every Engine API call made so far, in order.
    pub fn calls(&self) -> Vec<ElCall> {
        self.state.lock().expect("mock state lock").calls.clone()
    }

    fn record(&self, call: ElCall) {
        let mut state = self.state.lock().expect("mock state lock");
        if let ElCall::ForkchoiceUpdated(fc) | ElCall::ForkchoiceUpdatedWithAttrs(fc) = &call {
            let find = |blocks: &std::collections::HashMap<u64, ChainBlock>, hash: B256| {
                blocks
                    .iter()
                    .find(|(_, block)| block.header.hash_slow() == hash)
                    .map(|(number, _)| crate::settlement::Tag { number: *number, hash })
            };
            // An engine checks only that a tag is canonical, not that it
            // moves forward: what it is sent, it holds.
            if let Some(tag) = find(&state.blocks, fc.safe_block_hash) {
                state.held.safe = Some(tag);
            }
            if let Some(tag) = find(&state.blocks, fc.finalized_block_hash) {
                state.held.finalized = Some(tag);
            }
        }
        state.calls.push(call);
    }

    /// Sets the safe and finalized blocks this mock holds, as an execution
    /// layer restored from disk (or initialised from a snapshot) does.
    pub fn hold_tags(&self, held: crate::settlement::HeldTags) {
        self.state.lock().expect("mock state lock").held = held;
    }

    /// Fails the next `reads` head reads (`latest_block_number`), as an
    /// execution layer that is not answering yet does.
    pub fn fail_head_reads(&self, reads: usize) {
        self.state.lock().expect("mock state lock").failing_head_reads = reads;
    }

    /// Answers the next `reads` reads by hash with no block, as an execution
    /// layer that has not imported it yet does.
    pub fn miss_block_reads(&self, reads: usize) {
        self.state.lock().expect("mock state lock").missing_block_reads = reads;
    }

    /// How many of those are left.
    pub fn missing_block_reads(&self) -> usize {
        self.state.lock().expect("mock state lock").missing_block_reads
    }

    /// The safe and finalized blocks this mock holds now.
    pub fn held_tags(&self) -> crate::settlement::HeldTags {
        self.state.lock().expect("mock state lock").held
    }

    /// Holds `block` as a canonical block, as an execution layer initialised
    /// from a snapshot holds its pivot: served by number and hash, and
    /// counted in the height it reports.
    pub fn hold_block(&self, block: ChainBlock) {
        let number = block.header.number;
        self.state.lock().expect("mock state lock").keep(number, block);
    }

    /// Holds `block` beside the canonical chain: served by hash only. A layer
    /// of this node serves none of the blocks it only executed.
    pub fn hold_block_aside(&self, block: ChainBlock) {
        self.state.lock().expect("mock state lock").by_hash.insert(block.header.hash_slow(), block);
    }

    /// Lets each read of a block take `delay`; [`std::time::Duration::MAX`]:
    /// it is never answered.
    pub fn delay_reads(&self, delay: std::time::Duration) {
        self.state.lock().expect("mock state lock").read_delay = delay;
    }

    /// The blocks asked for by hash or number, answered or not.
    pub fn block_reads(&self) -> usize {
        self.state.lock().expect("mock state lock").block_reads
    }

    /// How many of [`Self::block_reads`] were asked for the header alone.
    pub fn header_reads(&self) -> usize {
        self.state.lock().expect("mock state lock").header_reads
    }

    /// The byte bounds `blocks_by_range` was asked with.
    pub fn bulk_asked(&self) -> Vec<usize> {
        self.state.lock().expect("mock state lock").bulk_asked.clone()
    }

    async fn read(&self) {
        let delay = {
            let mut state = self.state.lock().expect("mock state lock");
            state.block_reads += 1;
            state.read_delay
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }

    /// Builds an [`ExecutionData`] whose block hash is `hash`.
    /// A block whose hash really is the hash of its header, as a built block
    /// from a live execution layer would be. Anything that re-derives the hash
    /// from the payload — gossiping the body to followers does — needs this;
    /// a made-up hash would be refused as a lie about the block.
    pub fn built_block(number: u64) -> BuiltBlock {
        Self::built_block_on(number, B256::ZERO)
    }

    /// [`Self::built_block`] extending `parent`.
    pub fn built_block_on(number: u64, parent: B256) -> BuiltBlock {
        Self::built_block_at(number, parent, 1_700_000_000 + number)
    }

    /// [`Self::built_block_on`] with this timestamp.
    pub fn built_block_at(number: u64, parent: B256, timestamp: u64) -> BuiltBlock {
        Self::built_block_with(number, parent, timestamp, 0)
    }

    /// [`Self::built_block_at`] reporting `txs` transactions.
    fn built_block_with(number: u64, parent: B256, timestamp: u64, txs: usize) -> BuiltBlock {
        let header = alloy_consensus::Header {
            number,
            parent_hash: parent,
            timestamp,
            gas_limit: 30_000_000,
            // As under deferred execution: not this block's own.
            gas_used: 0,
            extra_data: if txs == 0 { Default::default() } else { txs.to_be_bytes().to_vec().into() },
            base_fee_per_gas: Some(7),
            transactions_root: alloy_consensus::EMPTY_ROOT_HASH,
            receipts_root: alloy_consensus::EMPTY_ROOT_HASH,
            ..Default::default()
        };
        let block = alloy_consensus::Block {
            header,
            body: alloy_consensus::BlockBody {
                transactions: Vec::<alloy_consensus::TxEnvelope>::new(),
                ommers: Vec::new(),
                withdrawals: None,
            },
        };
        let hash = block.header.hash_slow();
        BuiltBlock {
            tx_hashes: Vec::new(),
            frame_layout: Vec::new(),
            hash,
            number,
            timestamp: block.header.timestamp,
            tx_count: txs,
            own_gas_used: Some(21_000 * txs as u64),
            execution_data: ExecutionData::from_block_unchecked(hash, &block),
            blob_tx_hashes: Vec::new(),
            header: None,
            started: None,
            elided: false,
            answer: None,
        }
    }

    /// A body's verdict, after the check: behind [`MockBehaviour::body_gate`]
    /// when one is set.
    async fn answer_body(&self, body: &crate::el::ForeignBody, behaviour: MockBehaviour) -> crate::BodyOutcome {
        if let Some(gate) = behaviour.body_gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        // The real channel answers the check while the block is still
        // executing; without a gap here the two would race in the caller's
        // select and a test could not say which it saw.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        crate::BodyOutcome::Answered(Ok(PayloadStatus {
            status: behaviour.new_payload_status,
            latest_valid_hash: Some(body.block_hash),
        }))
    }

    pub fn payload_for(hash: B256, number: u64) -> ExecutionData {
        ExecutionData {
            payload: ExecutionPayload::V1(ExecutionPayloadV1 {
                parent_hash: B256::ZERO,
                fee_recipient: Default::default(),
                state_root: B256::ZERO,
                receipts_root: B256::ZERO,
                logs_bloom: Default::default(),
                prev_randao: B256::ZERO,
                block_number: number,
                gas_limit: 30_000_000,
                gas_used: 0,
                timestamp: 1_700_000_000 + number,
                extra_data: Default::default(),
                base_fee_per_gas: U256::from(7u64),
                block_hash: hash,
                transactions: Vec::new(),
                // N42-specific: this repo's vendored alloy-rpc-types-engine adds
                // difficulty and nonce to the V1 payload (APoS carries the
                // Clique-style seal there). Upstream alloy has neither.
                difficulty: U256::ZERO,
                nonce: Default::default(),
            }),
            sidecar: Default::default(),
        }
    }
}

#[async_trait::async_trait]
impl ExecutionLayer for MockExecutionLayer {
    async fn new_payload_body_checked(
        &self,
        _path: crate::ExecutionPath,
        body: &crate::el::ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
    ) -> crate::BodyOutcome {
        if !self.behaviour.lock().expect("mock behaviour lock").take_bodies {
            // Refused before anything was answered: the caller sends the
            // payload, and nothing has been checked.
            return crate::BodyOutcome::NotThisWay;
        }
        self.record(ElCall::NewPayloadBody(body.block_hash));
        let behaviour = self.behaviour.lock().expect("mock behaviour lock").clone();
        if let Some(indices) = behaviour.body_needs_txns.clone() {
            return crate::BodyOutcome::NeedTxns(indices);
        }
        if let Some(error) = behaviour.new_payload_error.clone() {
            return crate::BodyOutcome::Answered(Err(ElError(error)));
        }
        // The check first, as the real channel does: it is the vote, and it
        // arrives before the import's verdict. A refused check answers none.
        if behaviour.check_refused {
            drop(checked);
        } else {
            let _ = checked.send(PayloadStatus::from_status(PayloadStatusEnum::Valid));
        }
        self.answer_body(body, behaviour).await
    }

    fn holds_execution(&self) -> bool {
        self.behaviour.lock().expect("mock behaviour lock").take_bodies
    }

    async fn new_payload_body_held(
        &self,
        _path: crate::ExecutionPath,
        body: &crate::el::ForeignBody,
        checked: tokio::sync::oneshot::Sender<PayloadStatus>,
        release: tokio::sync::oneshot::Receiver<bool>,
    ) -> crate::BodyOutcome {
        if !self.behaviour.lock().expect("mock behaviour lock").take_bodies {
            return crate::BodyOutcome::NotThisWay;
        }
        self.record(ElCall::NewPayloadBody(body.block_hash));
        let behaviour = self.behaviour.lock().expect("mock behaviour lock").clone();
        if let Some(indices) = behaviour.body_needs_txns.clone() {
            return crate::BodyOutcome::NeedTxns(indices);
        }
        if let Some(error) = behaviour.new_payload_error.clone() {
            return crate::BodyOutcome::Answered(Err(ElError(error)));
        }
        if behaviour.check_refused {
            drop(checked);
            return self.answer_body(body, behaviour).await;
        }
        let _ = checked.send(PayloadStatus::from_status(PayloadStatusEnum::Valid));
        // The execution waits for its slot.
        if !release.await.unwrap_or(false) {
            self.record(ElCall::BodyDropped(body.block_hash));
            return crate::BodyOutcome::Answered(Err(ElError::new(crate::driver::HELD_IMPORT_DROPPED)));
        }
        self.record(ElCall::BodyReleased(body.block_hash));
        self.answer_body(body, behaviour).await
    }

    fn checks_only(&self) -> bool {
        self.behaviour.lock().expect("mock behaviour lock").check_only.is_some()
    }

    async fn claim_layout(&self, body: crate::ForeignBody) -> bool {
        self.record(ElCall::ClaimLayout(body.block_hash, body.source));
        true
    }

    async fn check_only(&self, block_hash: B256, _header_rlp: alloy_primitives::Bytes) -> bool {
        self.record(ElCall::CheckOnly(block_hash));
        let answer = self.behaviour.lock().expect("mock behaviour lock").check_only;
        let Some(named) = answer else { return false };
        let status = PayloadStatus::from_status(PayloadStatusEnum::Valid).with_latest_valid_hash(named.unwrap_or(block_hash));
        crate::el::vouches_for(block_hash, &status)
    }

    async fn includability(&self, _block_hash: B256) -> Result<Option<Result<(), String>>, ElError> {
        Ok(self.behaviour.lock().expect("mock behaviour").includability.clone())
    }

    async fn executed_ago(&self, block_hash: B256) -> Result<Option<std::time::Duration>, ElError> {
        if let Some(error) = self.behaviour.lock().expect("mock behaviour").executed_ago_error.clone() {
            return Err(ElError::new(std::io::Error::other(error)));
        }
        Ok(self.state.lock().expect("mock state lock").executed.get(&block_hash).map(std::time::Instant::elapsed))
    }

    async fn new_payload(&self, payload: ExecutionData) -> Result<PayloadStatus, ElError> {
        let hash = payload.payload.block_hash();
        let (gate, delay) = {
            let behaviour = self.behaviour.lock().expect("mock behaviour lock");
            (behaviour.new_payload_gate.clone(), behaviour.new_payload_delay)
        };
        if let Some(gate) = gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.record(ElCall::NewPayload(hash));
        let behaviour = self.behaviour.lock().expect("mock behaviour lock").clone();
        if let Some(error) = behaviour.new_payload_error {
            return Err(ElError(error));
        }
        if behaviour.needs_parent_result && payload.payload.block_number() > 1 {
            let parent = payload.payload.parent_hash();
            if !self.state.lock().expect("mock state lock").executed.contains_key(&parent) {
                let validation_error = format!("{} parent {parent}'s result", n42_h2_consensus::NO_VERDICT_PARENT_UNKNOWN);
                return Ok(PayloadStatus::from_status(PayloadStatusEnum::Invalid { validation_error }));
            }
        }
        if matches!(behaviour.new_payload_status, PayloadStatusEnum::Valid) && !behaviour.valid_without_execution {
            self.note_executed(hash);
        }
        // An accepted block is one this mock can serve and count, as a real
        // execution layer would.
        if matches!(behaviour.new_payload_status, PayloadStatusEnum::Valid)
            && let Ok(block) = payload.clone().into_block_raw()
        {
            let mut block = n42_h2_consensus::header_engine::block_with_payload_root(block, &payload.payload);
            // A gov5-profile header carries fields a payload does not (its
            // difficulty, ommers hash, rewards root, ...): restored as the
            // real execution layer does, by the variant that hashes to the
            // payload's block hash, so the block is served back by range
            // under its own hash.
            if block.header.hash_slow() != hash
                && let Ok(restored) = n42_h2_consensus::reconstruct_gov5_h2_block_from(block.clone(), &payload)
            {
                block = restored;
            }
            let number = block.header.number;
            self.state.lock().expect("mock state lock").keep(
                number,
                ChainBlock {
                    header: block.header,
                    transactions: block.body.transactions,
                    withdrawals: block.body.withdrawals.map(|w| w.0),
                },
            );
        }
        Ok(PayloadStatus {
            status: behaviour.new_payload_status,
            latest_valid_hash: Some(hash),
        })
    }

    async fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
    ) -> Result<ForkchoiceUpdated, ElError> {
        let (gate, delay) = {
            let behaviour = self.behaviour.lock().unwrap_or_else(|p| p.into_inner());
            (behaviour.forkchoice_gate.clone(), behaviour.forkchoice_delay)
        };
        if let Some(gate) = gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.record(ElCall::ForkchoiceUpdated(state));
        let failure = self.behaviour.lock().unwrap_or_else(|p| p.into_inner()).forkchoice_error.clone();
        if let Some(message) = failure {
            return Err(ElError::new(message));
        }
        let status = self.behaviour.lock().unwrap_or_else(|p| p.into_inner()).forkchoice_status.clone();
        // The new head is the block served at its number.
        if matches!(status, PayloadStatusEnum::Valid) {
            let mut held = self.state.lock().expect("mock state lock");
            if let Some(block) = held.by_hash.get(&state.head_block_hash).cloned() {
                held.blocks.insert(block.header.number, block);
            }
        }
        Ok(ForkchoiceUpdated {
            payload_status: PayloadStatus {
                status,
                latest_valid_hash: Some(state.head_block_hash),
            },
            payload_id: None,
        })
    }

    async fn fork_choice_updated_with_attrs(
        &self,
        state: ForkchoiceState,
        attrs: PayloadAttributes,
    ) -> Result<ForkchoiceUpdated, ElError> {
        self.record(ElCall::ForkchoiceUpdatedWithAttrs(state));
        let genesis = self.behaviour.lock().expect("mock behaviour lock").syncing_above;
        if genesis.is_some_and(|genesis| state.head_block_hash != genesis)
            && !self.state.lock().expect("mock state lock").by_hash.contains_key(&state.head_block_hash)
        {
            return Ok(ForkchoiceUpdated::from_status(PayloadStatusEnum::Syncing));
        }
        {
            let mut held = self.state.lock().expect("mock state lock");
            held.next_parent = state.head_block_hash;
            held.next_timestamp = attrs.timestamp;
        }
        let start = self.behaviour.lock().expect("mock behaviour lock").start_builds;
        Ok(ForkchoiceUpdated {
            payload_status: PayloadStatus {
                status: PayloadStatusEnum::Valid,
                latest_valid_hash: Some(state.head_block_hash),
            },
            payload_id: start.then(|| PayloadId::new([1, 2, 3, 4, 5, 6, 7, 8])),
        })
    }

    async fn ready_transactions(&self) -> Result<Option<crate::ReadyTransactions>, ElError> {
        self.state.lock().expect("mock state lock").ready_asked += 1;
        let (ready, gate) = {
            let behaviour = self.behaviour.lock().expect("mock behaviour lock");
            (behaviour.ready, behaviour.ready_gate.clone())
        };
        if let Some(gate) = gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        Ok(ready)
    }

    async fn start_build(&self, parent: B256, attrs: PayloadAttributes) -> Result<Option<PayloadId>, ElError> {
        self.record(ElCall::StartBuild(parent));
        let (offered, gate) = {
            let behaviour = self.behaviour.lock().expect("mock behaviour lock");
            (behaviour.ready.is_some(), behaviour.start_gate.clone())
        };
        if let Some(gate) = gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        let mut held = self.state.lock().expect("mock state lock");
        held.next_parent = parent;
        held.next_timestamp = attrs.timestamp;
        Ok(offered.then(|| PayloadId::new([1, 2, 3, 4, 5, 6, 7, 8])))
    }

    async fn latest_block_number(&self) -> Result<Option<u64>, ElError> {
        let mut state = self.state.lock().expect("mock state lock");
        if state.failing_head_reads > 0 {
            state.failing_head_reads -= 1;
            return Err(ElError::new("mock: the head read failed"));
        }
        Ok(Some(state.blocks.keys().copied().max().unwrap_or(0)))
    }

    async fn block_by_hash(&self, hash: B256) -> Result<Option<ChainBlock>, ElError> {
        self.read().await;
        let mut state = self.state.lock().expect("mock state lock");
        if state.missing_block_reads > 0 {
            state.missing_block_reads -= 1;
            return Ok(None);
        }
        Ok(state.by_hash.get(&hash).cloned())
    }

    async fn block_by_number(&self, number: u64) -> Result<Option<ChainBlock>, ElError> {
        self.read().await;
        Ok(self.state.lock().expect("mock state lock").blocks.get(&number).cloned())
    }

    async fn header_by_hash(&self, hash: B256) -> Result<Option<n42_h2_consensus::N42Header>, ElError> {
        self.state.lock().expect("mock state lock").header_reads += 1;
        Ok(self.block_by_hash(hash).await?.map(|block| block.header))
    }

    async fn header_by_number(&self, number: u64) -> Result<Option<n42_h2_consensus::N42Header>, ElError> {
        self.state.lock().expect("mock state lock").header_reads += 1;
        Ok(self.block_by_number(number).await?.map(|block| block.header))
    }

    async fn import_range(&self, payloads: Vec<ExecutionData>) -> Result<Option<crate::RangeImport>, ElError> {
        if !self.behaviour.lock().expect("mock behaviour lock").range_imports {
            return Ok(None);
        }
        self.state.lock().expect("mock state lock").range_imports.push(payloads.len());
        // Each block as `new_payload` takes it (the same recorded call, gate,
        // delay and verdict), stopping at the first that is not VALID.
        let mut out = crate::RangeImport::default();
        for payload in payloads {
            let number = payload.payload.block_number();
            match self.new_payload(payload).await {
                Ok(status) if status.is_valid() => out.imported += 1,
                Ok(status) => {
                    out.refused = Some(format!("block {number}: {status:?}"));
                    break;
                }
                Err(err) if out.imported == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(Some(out))
    }

    async fn held_settlement_tags(&self) -> Result<crate::settlement::HeldTags, ElError> {
        Ok(self.held_tags())
    }

    async fn lowest_available_block(&self) -> Result<u64, ElError> {
        Ok(self.behaviour.lock().expect("mock behaviour lock").lowest_available)
    }

    async fn blocks_by_range(&self, start: u64, count: u64, max_bytes: usize) -> Result<Option<Vec<ChainBlock>>, ElError> {
        let behaviour = self.behaviour.lock().expect("mock behaviour lock").clone();
        if !behaviour.bulk_ranges {
            return Ok(None);
        }
        let mut state = self.state.lock().expect("mock state lock");
        state.bulk_asked.push(max_bytes);
        let max_bytes = behaviour.bulk_range_bytes.map_or(max_bytes, |most| most.min(max_bytes));
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for number in start..start.saturating_add(count) {
            let Some(block) = state.blocks.get(&number) else {
                break;
            };
            bytes += block.transactions.iter().map(|tx| tx.len()).sum::<usize>() + 512;
            out.push(block.clone());
            if bytes >= max_bytes {
                break;
            }
        }
        Ok(Some(out))
    }

    async fn resolve_payload(
        &self,
        id: PayloadId,
        _kind: ResolveKind,
    ) -> Option<Result<BuiltBlock, ElError>> {
        let gate = self.behaviour.lock().expect("mock behaviour lock").resolve_gate.clone();
        if let Some(gate) = gate
            && let Ok(permit) = gate.acquire().await
        {
            permit.forget();
        }
        self.record(ElCall::ResolvePayload(id));
        let (number, parent, timestamp, txs) = {
            // One past the highest block this mock has built or accepted, so
            // a fleet of mocks numbers one chain rather than one per builder.
            let mut state = self.state.lock().expect("mock state lock");
            if state.lost_builds > 0 {
                state.lost_builds -= 1;
                return None;
            }
            let known = state.blocks.keys().copied().max().unwrap_or(0);
            state.next_block = state.next_block.max(known) + 1;
            // A parent this mock holds fixes the number (parent + 1), as a
            // real execution layer's does; otherwise the running count.
            let parent = state.next_parent;
            let number = state.by_hash.get(&parent).map_or(state.next_block, |block| block.header.number + 1);
            let txs = state.build_txs.pop_front().unwrap_or(0);
            (number, parent, state.next_timestamp, txs)
        };
        let stamped = self.behaviour.lock().expect("mock behaviour lock").stamp_attributes;
        let timestamp = if stamped { timestamp } else { 1_700_000_000 + number };
        let mut built = Self::built_block_with(number, parent, timestamp, txs);
        built.elided = self.behaviour.lock().expect("mock behaviour lock").elide_builds;
        if let Ok(block) = built.execution_data.clone().into_block_raw() {
            let block = n42_h2_consensus::header_engine::block_with_payload_root(block, &built.execution_data.payload);
            self.state.lock().expect("mock state lock").keep(
                number,
                ChainBlock {
                    header: block.header,
                    transactions: block.body.transactions,
                    withdrawals: block.body.withdrawals.map(|w| w.0),
                },
            );
        }
        Some(Ok(built))
    }
}
