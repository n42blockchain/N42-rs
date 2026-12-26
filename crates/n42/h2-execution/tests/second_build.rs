// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The second build of the block prepared ahead
//! (`ExecutionDriver::start_second_build`): when there is one, which of the
//! two blocks is taken, and that nothing waits for it.
//!
//! Every wait is bounded. No test pauses the clock.

use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::EngineOutput;
use n42_h2_execution::{ElCall, ExecutionDriver, MockBehaviour, MockExecutionLayer, ReadyTransactions};
use tokio::sync::Semaphore;

const GENESIS: B256 = B256::ZERO;
/// Far more than any mock call takes.
const AMPLE: Duration = Duration::from_secs(20);

type Driver = ExecutionDriver<MockExecutionLayer>;

fn attrs_at(timestamp: u64) -> PayloadAttributes {
    PayloadAttributes {
        slot_number: None,
        target_gas_limit: None,
        timestamp,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Default::default(),
        withdrawals: None,
        parent_beacon_block_root: None,
        mobile_registry_root: None,
    }
}

fn attrs() -> PayloadAttributes {
    attrs_at(1_700_000_001)
}

fn count(el: &MockExecutionLayer, wanted: impl Fn(&ElCall) -> bool) -> usize {
    el.calls().iter().filter(|call| wanted(call)).count()
}

fn starts(el: &MockExecutionLayer) -> usize {
    count(el, |call| matches!(call, ElCall::StartBuild(_)))
}

fn resolves(el: &MockExecutionLayer) -> usize {
    count(el, |call| matches!(call, ElCall::ResolvePayload(_)))
}

fn forkchoices(el: &MockExecutionLayer) -> usize {
    count(el, |call| matches!(call, ElCall::ForkchoiceUpdated(_) | ElCall::ForkchoiceUpdatedWithAttrs(_)))
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let waited = tokio::time::timeout(AMPLE, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "{what}");
}

/// A pool with `count` transactions, the set named by `state`.
fn pool(count: u64, state: u8) -> MockBehaviour {
    MockBehaviour { ready: Some(ReadyTransactions { count, state: Some(B256::repeat_byte(state)) }), ..Default::default() }
}

/// A driver whose build ahead on the genesis block is done; the builds hold
/// `builds` transactions, in the order they are resolved.
async fn prepared(builds: impl IntoIterator<Item = usize>, behaviour: MockBehaviour) -> (Driver, MockExecutionLayer) {
    let el = MockExecutionLayer::new();
    el.set_behaviour(behaviour);
    el.script_builds(builds);
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.prepare_build_on(GENESIS, attrs()).await.expect("started");
    until("the build ahead resolves", || resolves(&el) == 1).await;
    settle().await;
    (driver, el)
}

/// Long enough for a task whose last answer is there to end.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(40)).await;
}

async fn taken(driver: &mut Driver, view: u64) -> usize {
    let built = tokio::time::timeout(AMPLE, driver.build_block_on(GENESIS, attrs(), view)).await;
    built.expect("nothing waits").expect("a block").tx_count
}

#[tokio::test]
async fn the_second_build_is_taken_with_what_came_since_and_sends_no_forkchoice() {
    let (mut driver, el) = prepared([2, 5], pool(5, 1)).await;
    let before = forkchoices(&el);
    assert_eq!(driver.start_second_build(GENESIS, 1), Ok(()));
    assert_eq!(driver.start_second_build(GENESIS, 1), Err("already started"));
    until("the second build resolves", || resolves(&el) == 2).await;
    settle().await;
    assert_eq!(taken(&mut driver, 1).await, 5);
    assert_eq!((starts(&el), forkchoices(&el)), (1, before));
}

#[tokio::test]
async fn there_is_no_second_build_without_something_new_and_room_for_it() {
    // The first block's transactions, the pool, the ready question asked, builds started.
    for (first, ready, asked, started) in [
        (0, pool(0, 1), 1, 0),
        (3, pool(3, 1), 1, 0),
        // 21,000 gas each: over the limit of 30M, and 12,000 below it.
        (1_429, pool(9_000, 1), 0, 0),
        (1_428, pool(9_000, 1), 1, 1),
        (0, MockBehaviour::default(), 1, 0),
        // The builder's own queue: a count without a name.
        (0, MockBehaviour { ready: Some(ReadyTransactions { count: 4, state: None }), ..Default::default() }, 1, 0),
    ] {
        let (mut driver, el) = prepared([first, first], ready.clone()).await;
        let _ = driver.start_second_build(GENESIS, 1);
        settle().await;
        assert_eq!((el.ready_asked(), starts(&el)), (asked, started), "{first} {ready:?}");
        assert_eq!(taken(&mut driver, 1).await, first);
    }
}

#[tokio::test]
async fn a_second_build_with_no_more_in_it_is_not_taken_and_not_repeated_over_the_same_pool() {
    let (mut driver, el) = prepared([2, 1, 2, 2, 4], pool(3, 1)).await;
    driver.start_second_build(GENESIS, 1).expect("started");
    until("the second build resolves", || resolves(&el) == 2).await;
    settle().await;
    assert_eq!(taken(&mut driver, 1).await, 2);
    driver.prepare_build_on(GENESIS, attrs()).await.expect("started");
    until("the next build ahead resolves", || resolves(&el) == 3).await;
    settle().await;
    driver.start_second_build(GENESIS, 2).expect("asked");
    settle().await;
    assert_eq!(starts(&el), 1, "the same transactions");
    el.set_behaviour(pool(4, 2));
    driver.start_second_build(GENESIS, 3).expect("asked");
    until("another set is built over", || starts(&el) == 2).await;
}

/// The execution layer never answers: the start, the resolve, or the question
/// for the pool. The first block goes out at once, and the commit after it.
#[tokio::test]
async fn a_layer_that_never_answers_the_second_build_holds_nothing_back() {
    let never = || Some(Arc::new(Semaphore::new(0)));
    for behaviour in [
        MockBehaviour { start_gate: never(), ..pool(5, 1) },
        MockBehaviour { resolve_gate: never(), ..pool(5, 1) },
        MockBehaviour { ready_gate: never(), ..pool(5, 1) },
    ] {
        let (mut driver, el) = prepared([2, 5], pool(5, 1)).await;
        let asks = behaviour.ready_gate.is_some();
        el.set_behaviour(behaviour);
        driver.start_second_build(GENESIS, 1).expect("asked");
        until("it hangs", || el.ready_asked() == 1 && (asks || starts(&el) == 1)).await;
        let at = Instant::now();
        let built = driver.build_block_on(GENESIS, attrs(), 1).await.expect("a block");
        assert_eq!(built.tx_count, 2);
        driver.handle_output(&EngineOutput::ExecuteBlock(built.hash)).await;
        let sent = forkchoices(&el);
        let qc = n42_h2_primitives::consensus::QuorumCertificate::genesis();
        driver
            .handle_output(&EngineOutput::BlockCommitted { view: 1, block_hash: built.hash, commit_qc: qc, validator_changes: None })
            .await;
        assert_eq!(forkchoices(&el), sent + 1, "the commit went out");
        assert!(at.elapsed() < Duration::from_secs(1), "nothing waited: {:?}", at.elapsed());
        settle().await;
        assert_eq!(asks as usize + starts(&el), 1, "a question over its limit starts no build");
    }
}

/// The block that comes between the choice and the seal, and any later one,
/// changes nothing: the choice was made.
#[tokio::test]
async fn a_late_second_build_ends_in_its_own_answer() {
    let gate = Arc::new(Semaphore::new(0));
    let (mut driver, el) = prepared([2, 5], pool(5, 1)).await;
    let sealed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (seen, open, layer) = (Arc::clone(&sealed), Arc::clone(&gate), el.clone());
    driver.set_payload_normalizer(move |payload, _header, _view| {
        // The late answer is on its way while the taken block is sealed.
        open.add_permits(1);
        let _ = layer.calls();
        seen.lock().expect("sealed").push(payload.block_hash());
        Ok((payload.clone(), None))
    });
    el.set_behaviour(MockBehaviour { resolve_gate: Some(gate), ..pool(5, 1) });
    driver.start_second_build(GENESIS, 1).expect("started");
    until("it is under way", || starts(&el) == 1).await;
    let built = driver.build_block_on(GENESIS, attrs(), 1).await.expect("a block");
    until("its payload job is resolved", || resolves(&el) == 2).await;
    settle().await;
    assert_eq!(built.tx_count, 2);
    assert_eq!(*sealed.lock().expect("sealed"), [built.hash], "one seal");
}

/// Neither build is used in a later view, with the same parent and the same
/// attributes too.
#[tokio::test]
async fn both_builds_end_with_their_view() {
    let (mut driver, el) = prepared([2, 5, 7], pool(5, 1)).await;
    driver.start_second_build(GENESIS, 1).expect("started");
    until("the second build resolves", || resolves(&el) == 2).await;
    settle().await;
    driver.drop_builds_ahead();
    assert_eq!(taken(&mut driver, 9).await, 7, "built anew");
    // Also where nobody said that the view is over.
    let (mut driver, el) = prepared([2, 5], pool(5, 1)).await;
    driver.start_second_build(GENESIS, 1).expect("started");
    until("the second build resolves", || resolves(&el) == 2).await;
    settle().await;
    assert_eq!(taken(&mut driver, 9).await, 2, "the second build is of view 1");
}

/// A given-up second build's payload job has the id of the build the proposal
/// asks for: that one is asked for once more. Without a second build the
/// error stands.
#[tokio::test]
async fn a_build_whose_job_ended_with_the_second_build_is_asked_for_again() {
    for second in [true, false] {
        let (mut driver, el) = prepared([2, 5, 7], pool(5, 1)).await;
        if second {
            driver.start_second_build(GENESIS, 1).expect("started");
            until("the second build resolves", || resolves(&el) == 2).await;
        }
        driver.drop_builds_ahead();
        el.lose_builds(1);
        let built = driver.build_block_on(GENESIS, attrs(), 2).await;
        assert_eq!(built.is_ok(), second, "{built:?}");
        assert!(driver.build_block_on(GENESIS, attrs(), 3).await.is_ok());
    }
}
