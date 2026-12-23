// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The committed marker on the commit path: the driver tells the pusher each
//! landed commit and never waits for the execution layer's marker endpoint,
//! whether it is slow or refuses.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_consensus::EngineOutput;
use n42_h2_el_rpc::committed_marker::{CommittedPusher, RetryPolicy, COMMITTED_METHOD};
use n42_h2_el_rpc::{JsonRpcTransport, RpcError, TransportError};
use n42_h2_execution::{DriverAction, ElCall, ExecutionDriver, MockExecutionLayer, SettlementTags};
use serde_json::Value;

const GENESIS: B256 = B256::repeat_byte(0x01);

/// A marker endpoint that answers after `delay`, refusing when `fail`.
struct Endpoint {
    calls: Arc<Mutex<Vec<u64>>>,
    delay: Duration,
    fail: bool,
}

#[async_trait::async_trait]
impl JsonRpcTransport for Endpoint {
    async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
        assert_eq!(method, COMMITTED_METHOD);
        self.calls.lock().unwrap().push(params[1].as_u64().unwrap());
        tokio::time::sleep(self.delay).await;
        if self.fail {
            return Err(TransportError::Rpc(RpcError { code: -32603, message: "marker store down".into() }));
        }
        Ok(params[1].clone())
    }
}

fn committed(hash: B256) -> EngineOutput {
    EngineOutput::BlockCommitted {
        view: 1,
        block_hash: hash,
        commit_qc: n42_h2_primitives::QuorumCertificate::genesis(),
        validator_changes: None,
    }
}

/// Commits blocks 1..=3 on a driver whose observer pushes through `endpoint`;
/// returns the pusher, the forkchoices sent and the longest commit.
async fn commit_three(endpoint: Endpoint, timeout: Duration, async_fcu: bool) -> (CommittedPusher, usize, Duration) {
    let el = MockExecutionLayer::new();
    let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
    driver.set_commit_fcu_async(async_fcu);
    driver.set_settlement_tags(SettlementTags::Split);
    let retry = RetryPolicy {
        backoff_start: Duration::from_millis(50),
        backoff_max: Duration::from_millis(50),
        probe_every: Duration::from_millis(50),
        repeat_every: Duration::from_secs(5),
    };
    let pusher = CommittedPusher::spawn_with(endpoint, timeout, retry);
    let observer = pusher.clone();
    driver.set_commit_observer(Arc::new(move |number, hash| observer.push(number, hash)));
    let mut reports = driver.take_commit_reports();
    let mut parent = GENESIS;
    let mut longest = Duration::ZERO;
    for number in 1..=3 {
        let block = MockExecutionLayer::built_block_on(number, parent);
        parent = block.hash;
        driver.cache_payload(block.hash, block.execution_data);
        let started = Instant::now();
        let sent = driver.handle_output(&committed(block.hash)).await;
        let actions = if async_fcu {
            let report = tokio::time::timeout(Duration::from_secs(1), reports.as_mut().unwrap().recv())
                .await
                .expect("the spawned forkchoice reports")
                .expect("a report");
            driver.finish_commit(report).await
        } else {
            vec![sent]
        };
        longest = longest.max(started.elapsed());
        assert!(
            actions.iter().any(|action| matches!(action, DriverAction::Finalized { block_hash } if *block_hash == block.hash)),
            "block {number}: the commit completes ({actions:?})"
        );
    }
    let forkchoices = el.calls().iter().filter(|call| matches!(call, ElCall::ForkchoiceUpdated(_))).count();
    (pusher, forkchoices, longest)
}

#[tokio::test]
async fn a_slow_marker_endpoint_never_holds_a_commit() {
    for async_fcu in [false, true] {
        // Each run its own record: a pusher's task outlives its handle.
        let calls: Arc<Mutex<Vec<u64>>> = Arc::default();
        let endpoint = Endpoint { calls: Arc::clone(&calls), delay: Duration::from_secs(30), fail: false };
        let (pusher, forkchoices, longest) = commit_three(endpoint, Duration::from_millis(150), async_fcu).await;
        assert_eq!(forkchoices, 3, "every commit sent its forkchoice");
        assert!(longest < Duration::from_millis(100), "a commit took {longest:?}: it waited on the marker");
        tokio::time::sleep(Duration::from_millis(400)).await;
        // Every push timed out and is counted (one may still be in flight)
        // and kept for a retry; the commits outran the pusher, so the
        // values coalesced, never going back, and the newest is retried.
        let failed = pusher.counters().failed.load(Ordering::Relaxed) as usize;
        let sent = calls.lock().unwrap().clone();
        assert!(failed >= 1 && sent.len() - failed <= 1, "async {async_fcu}: {failed} failed, {sent:?}");
        assert_eq!(pusher.counters().offered.load(Ordering::Relaxed), 3);
        assert!(sent.windows(2).all(|w| w[0] <= w[1]) && sent.last() == Some(&3), "{sent:?}");
    }
}

#[tokio::test]
async fn a_failing_marker_endpoint_is_counted_and_the_commits_complete() {
    let calls = Arc::default();
    let endpoint = Endpoint { calls: Arc::clone(&calls), delay: Duration::ZERO, fail: true };
    let (pusher, forkchoices, _) = commit_three(endpoint, Duration::from_secs(1), false).await;
    assert_eq!(forkchoices, 3);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let failed = pusher.counters().failed.load(Ordering::Relaxed);
    assert!(failed >= 1, "every refusal is counted");
    assert_eq!(failed as usize, calls.lock().unwrap().len());
    assert_eq!(pusher.counters().sent.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn only_a_commit_the_execution_layer_made_canonical_is_pushed() {
    use alloy_rpc_types_engine::PayloadStatusEnum;
    for (status, error) in [
        (PayloadStatusEnum::Syncing, None),
        (PayloadStatusEnum::Accepted, None),
        (PayloadStatusEnum::Invalid { validation_error: "bad".into() }, None),
        (PayloadStatusEnum::Valid, Some("connection refused".to_owned())),
    ] {
        let el = MockExecutionLayer::with_behaviour(n42_h2_execution::MockBehaviour {
            forkchoice_status: status.clone(),
            forkchoice_error: error,
            ..Default::default()
        });
        let mut driver = ExecutionDriver::new(el.clone(), GENESIS);
        driver.set_commit_fcu_async(false);
        let pushed = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&pushed);
        driver.set_commit_observer(Arc::new(move |number, _| seen.lock().unwrap().push(number)));
        let block = MockExecutionLayer::built_block_on(1, GENESIS);
        driver.cache_payload(block.hash, block.execution_data);
        driver.handle_output(&committed(block.hash)).await;
        assert!(pushed.lock().unwrap().is_empty(), "{status:?}: the marker is told only after a Valid answer");
    }
}
