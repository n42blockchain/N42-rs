// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `latest` is the committed head (coordinator ruling F1): no forkchoice the
//! driver sends names a block consensus has not committed as the head, the
//! build ahead's included.
//!
//! The execution layer serves the head of the last forkchoice it took as
//! `latest` (`eth_blockNumber`, `eth_getBlockByNumber("latest")`), so the
//! in-memory Engine API's record of forkchoices is the record of every block
//! it ever served as `latest`. Round mxb2: rs1 imported its own block for
//! view 200, its build ahead's forkchoice made that block the head, the block
//! was never certified, and rs1 served it as `latest` for 38 s.
//!
//! Every wait is bounded. No test pauses the clock.

use std::time::Duration;

use alloy_primitives::B256;
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::EngineOutput;
use n42_h2_execution::{ElCall, ExecutionDriver, MockExecutionLayer};

const GENESIS: B256 = B256::ZERO;
/// This node's own block at height 1 (view 200 in mxb2).
const OWN: B256 = B256::repeat_byte(0xa1);
/// Another leader's block at the same height, after a TC.
const OTHER: B256 = B256::repeat_byte(0xb1);

fn attrs(slot: u64) -> PayloadAttributes {
    PayloadAttributes {
        slot_number: Some(slot),
        target_gas_limit: None,
        timestamp: 1_700_000_000 + slot,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Default::default(),
        withdrawals: None,
        parent_beacon_block_root: None,
        mobile_registry_root: None,
    }
}

fn execute(hash: B256) -> EngineOutput {
    EngineOutput::ExecuteBlock(hash)
}

fn committed(view: u64, hash: B256) -> EngineOutput {
    EngineOutput::BlockCommitted {
        view,
        block_hash: hash,
        commit_qc: n42_h2_primitives::QuorumCertificate::genesis(),
        validator_changes: None,
    }
}

/// The head of every forkchoice the execution layer took, in order: every
/// block it ever served as `latest`.
fn heads(el: &MockExecutionLayer) -> Vec<B256> {
    el.calls()
        .into_iter()
        .filter_map(|call| match call {
            ElCall::ForkchoiceUpdated(state) | ElCall::ForkchoiceUpdatedWithAttrs(state) => {
                Some(state.head_block_hash)
            }
            _ => None,
        })
        .collect()
}

fn builds_on(el: &MockExecutionLayer, parent: B256) -> usize {
    el.calls()
        .iter()
        .filter(|call| matches!(call, ElCall::ForkchoiceUpdatedWithAttrs(state) if state.head_block_hash == parent))
        .count()
}

fn resolves(el: &MockExecutionLayer) -> usize {
    el.calls().iter().filter(|call| matches!(call, ElCall::ResolvePayload(_))).count()
}

async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        while !ok() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(result.is_ok(), "timed out waiting for {what}");
}

/// A driver on `GENESIS` with this node's block imported (not committed).
async fn with_own_block_imported(commit_async: bool) -> (MockExecutionLayer, ExecutionDriver<MockExecutionLayer>) {
    let el = MockExecutionLayer::new();
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.set_commit_fcu_async(commit_async);
    driver.cache_payload(OWN, MockExecutionLayer::payload_for(OWN, 1));
    assert_eq!(driver.handle_output(&execute(OWN)).await.imported_block(), Some(OWN));
    (el, driver)
}

/// The normal own-tenure case: the build ahead is asked for when the own
/// block's import lands, before its CommitQC. Nothing names it the head
/// until the commit; the commit starts the build on it, and the proposal of
/// the next view takes that build.
async fn own_tenure_case(commit_async: bool) {
    let (el, mut driver) = with_own_block_imported(commit_async).await;

    // Import landed, commit not heard: the build ahead is asked for.
    driver.prepare_build_on(OWN, attrs(2)).await.expect("asked");
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!heads(&el).contains(&OWN), "between import and commit `latest` stays on the committed head: {:?}", heads(&el));
    assert_eq!(builds_on(&el, OWN), 0, "no build forkchoice on an uncommitted block");

    // The CommitQC: the commit's forkchoice, then the held build's, both on
    // the block just committed. Off the loop, the build starts when the
    // commit's report lands.
    let mut reports = commit_async.then(|| driver.take_commit_reports().expect("the commit report channel"));
    driver.handle_output(&committed(200, OWN)).await;
    if let Some(reports) = reports.as_mut() {
        let report = tokio::time::timeout(Duration::from_secs(10), reports.recv()).await.expect("in time").expect("open");
        driver.finish_commit(report).await;
    }
    eventually("the held build's forkchoice", || builds_on(&el, OWN) == 1).await;
    eventually("the held build resolved", || resolves(&el) == 1).await;
    assert!(heads(&el).iter().all(|head| *head == OWN), "every head named is the committed block: {:?}", heads(&el));
    // In this order at the execution layer, and started by the commit itself
    // -- before the proposal below, which would otherwise build now.
    let forkchoices: Vec<_> = el
        .calls()
        .into_iter()
        .filter(|c| matches!(c, ElCall::ForkchoiceUpdated(_) | ElCall::ForkchoiceUpdatedWithAttrs(_)))
        .collect();
    assert!(
        matches!(forkchoices.as_slice(), [ElCall::ForkchoiceUpdated(commit), ElCall::ForkchoiceUpdatedWithAttrs(build)]
            if commit.head_block_hash == OWN && build.head_block_hash == OWN),
        "the commit's forkchoice, then the held build's: {forkchoices:?}"
    );

    // The next view's proposal takes the build ahead: no second build.
    let built = driver.build_block_on(OWN, attrs(2), 201).await.expect("built");
    assert_eq!(driver.last_build_path(), (true, None), "the build ahead was taken");
    assert_eq!(builds_on(&el, OWN), 1);
    assert_eq!(built.execution_data.payload.parent_hash(), OWN);
}

#[tokio::test]
async fn own_block_is_not_latest_between_its_import_and_its_commit() {
    own_tenure_case(false).await;
}

#[tokio::test]
async fn own_block_is_not_latest_between_its_import_and_its_commit_with_commits_off_the_loop() {
    own_tenure_case(true).await;
}

/// The never-certified case (mxb2 view 200): the own block gets no QC, the
/// view ends in a TC, another leader's block at that height is committed.
/// The own block is never the head, and the held build never starts.
#[tokio::test]
async fn an_own_block_that_is_never_certified_is_never_latest() {
    let (el, mut driver) = with_own_block_imported(false).await;
    driver.prepare_build_on(OWN, attrs(2)).await.expect("asked");

    // TC; the next leader's block at height 1, imported and committed.
    driver.cache_payload(OTHER, MockExecutionLayer::payload_for(OTHER, 1));
    assert_eq!(driver.handle_output(&execute(OTHER)).await.imported_block(), Some(OTHER));
    driver.handle_output(&committed(201, OTHER)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!heads(&el).contains(&OWN), "the uncertified block was never `latest`: {:?}", heads(&el));
    assert_eq!(heads(&el), vec![OTHER], "only the committed block became the head");

    // This node leads a later view, on the committed block: the held build
    // is done with and the block is built now.
    let built = driver.build_block_on(OTHER, attrs(3), 202).await.expect("built");
    assert_eq!(built.execution_data.payload.parent_hash(), OTHER);
    assert_eq!(driver.last_build_path(), (false, Some("a build ahead held for another parent's commit")));
    assert!(!heads(&el).contains(&OWN));
    assert_eq!(builds_on(&el, OWN), 0);
}

/// A Decide heard before the import lands (the common order for a leader:
/// its CommitQC ~11 ms after the proposal, its own import 20-70 ms): the
/// build ahead asked for at the import starts at once, on the committed
/// block, with no wait for anything.
#[tokio::test]
async fn a_build_ahead_on_a_block_already_committed_starts_at_once() {
    let el = MockExecutionLayer::new();
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.set_commit_fcu_async(false);
    driver.commit_when_imported(OWN);
    driver.cache_payload(OWN, MockExecutionLayer::payload_for(OWN, 1));
    assert_eq!(driver.handle_output(&execute(OWN)).await.imported_block(), Some(OWN));
    assert_eq!(heads(&el), vec![OWN], "the held commit ran with the import");

    driver.prepare_build_on(OWN, attrs(2)).await.expect("asked");
    eventually("the build forkchoice", || builds_on(&el, OWN) == 1).await;
    eventually("the build resolved", || resolves(&el) == 1).await;
    driver.build_block_on(OWN, attrs(2), 201).await.expect("built");
    assert_eq!(driver.last_build_path(), (true, None));
}

/// A held build is replaced by a newer request and never started by an
/// older parent's commit; a stale request does not replace it.
#[tokio::test]
async fn a_held_build_ahead_follows_the_newest_request() {
    let (el, mut driver) = with_own_block_imported(false).await;
    const NEXT: B256 = B256::repeat_byte(0xa2);
    driver.prepare_build_on(OWN, attrs(2)).await.expect("asked");
    driver.cache_payload(NEXT, MockExecutionLayer::payload_for(NEXT, 2));
    assert_eq!(driver.handle_output(&execute(NEXT)).await.imported_block(), Some(NEXT));
    driver.prepare_build_on(NEXT, attrs(3)).await.expect("asked");
    // Stale: an older slot does not replace the held one.
    driver.prepare_build_on(OWN, attrs(2)).await.expect("stale");

    driver.handle_output(&committed(200, OWN)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(builds_on(&el, OWN), 0, "the older parent's commit starts nothing");
    assert!(!heads(&el).contains(&NEXT));

    driver.handle_output(&committed(201, NEXT)).await;
    eventually("the held build on the newest parent", || builds_on(&el, NEXT) == 1).await;
    let built = driver.build_block_on(NEXT, attrs(3), 202).await.expect("built");
    assert_eq!(driver.last_build_path(), (true, None));
    assert_eq!(built.execution_data.payload.parent_hash(), NEXT);
}

/// A pulled head is made the head by the pull's own forkchoice, but that does
/// not make it committed: a pull can run above the height a certificate
/// proves (review R2). A build ahead on it is held until a commit, or until
/// the caller vouches for it with a proof.
#[tokio::test]
async fn a_pulled_head_counts_as_committed_only_once_vouched_for() {
    let el = MockExecutionLayer::new();
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.set_commit_fcu_async(false);
    let payload = MockExecutionLayer::payload_for(OWN, 1);
    driver.note_pulled(&payload);
    driver.head_to_pulled(OWN).await.expect("headed");
    assert!(!driver.is_committed(&OWN), "a pulled head in the unproven tail is not committed");

    driver.prepare_build_on(OWN, attrs(2)).await.expect("asked");
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(builds_on(&el, OWN), 0, "held: the pulled head is not proven");

    // The service vouches for a head a commit QC proves.
    driver.note_committed(OWN);
    assert!(driver.is_committed(&OWN));
    driver.prepare_build_on(OWN, attrs(2)).await.expect("asked");
    eventually("the build on the proven head", || builds_on(&el, OWN) == 1).await;
}

/// This node's own block, built on `GENESIS`, its import on the way into an
/// execution layer whose `newPayload` waits at `gate`.
async fn own_block_importing(
    el: &MockExecutionLayer,
    driver: &mut ExecutionDriver<MockExecutionLayer>,
) -> (B256, std::sync::Arc<tokio::sync::Semaphore>) {
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    el.set_behaviour(n42_h2_execution::MockBehaviour {
        new_payload_gate: Some(std::sync::Arc::clone(&gate)),
        ..Default::default()
    });
    // Both channels taken: a loop that hears every own import's end, so a
    // commit to a block still importing is held for it.
    let _imports = driver.take_own_imports();
    let _ends = driver.take_own_import_ends();
    let built = driver.build_block_on(GENESIS, attrs(1), 200).await.expect("built");
    driver.spawn_import_own_block(&built);
    assert!(driver.is_importing_own_block(&built.hash));
    (built.hash, gate)
}

/// A commit held for this node's own import (the Decide before the import's
/// answer) sends no forkchoice, and so starts no held build (review R5).
#[tokio::test]
async fn a_commit_held_for_an_own_import_starts_no_held_build() {
    let el = MockExecutionLayer::new();
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.set_commit_fcu_async(false);
    let (own, gate) = own_block_importing(&el, &mut driver).await;
    driver.prepare_build_on(own, attrs(2)).await.expect("asked, held");
    driver.handle_output(&committed(200, own)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(builds_on(&el, own), 0, "the commit is held for the import: no build starts");
    assert!(!heads(&el).contains(&own), "nor any forkchoice to it: {:?}", heads(&el));
    gate.add_permits(64);
}

/// A commit replayed after its own import ended without a verdict sends the
/// commit's forkchoice, but the block was never seen imported here: the held
/// build stays held (review R5).
#[tokio::test]
async fn a_commit_replayed_after_a_failed_own_import_starts_no_held_build() {
    let el = MockExecutionLayer::new();
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.set_commit_fcu_async(false);
    driver.set_own_import_backoff(Vec::new());
    let (own, gate) = own_block_importing(&el, &mut driver).await;
    // Asked for before the Decide (held: not committed), then the Decide,
    // held for the import.
    driver.prepare_build_on(own, attrs(2)).await.expect("asked");
    driver.handle_output(&committed(200, own)).await;
    assert!(!heads(&el).contains(&own), "the commit is held for the import");
    // The import ends without a verdict (the layer errs, no retries left);
    // the held commit is sent now.
    el.set_behaviour(n42_h2_execution::MockBehaviour { new_payload_error: Some("down".into()), ..Default::default() });
    gate.add_permits(64);
    eventually("the own import's end", || !driver.is_importing_own_block(&own)).await;
    driver.own_import_ended(own).await;
    assert!(heads(&el).contains(&own), "the replayed commit's forkchoice went out: {:?}", heads(&el));
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(builds_on(&el, own), 0, "the block is not imported here: the held build stays held");
    gate.add_permits(64);
}

/// A proposal extends its justify QC, so a block may be built on a parent
/// that is certified and whose commit was not heard here. The parent is the
/// head of that forkchoice, as the Engine API asks; it is neither safe nor
/// finalized.
#[tokio::test]
async fn a_certified_parent_is_the_head_of_a_build_and_neither_safe_nor_finalized() {
    use n42_h2_execution::SettlementTags;
    for tags in [SettlementTags::Split, SettlementTags::Legacy] {
        let (el, mut driver) = with_own_block_imported(false).await;
        driver.set_settlement_tags(tags);
        assert!(!driver.is_committed(&OWN));
        driver.build_block_on(OWN, attrs(2), 201).await.expect("built");
        let state = el.calls().into_iter().find_map(|call| match call {
            ElCall::ForkchoiceUpdatedWithAttrs(state) => Some(state),
            _ => None,
        });
        let state = state.expect("a build forkchoice");
        assert_eq!(state.head_block_hash, OWN);
        assert!(state.safe_block_hash != OWN && state.finalized_block_hash != OWN, "{tags:?}: {state:?}");
    }
}
