// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The committed marker, pushed to this repo's execution layer.
//!
//! The execution layer's canonical head can run ahead of consensus commit (a
//! leader building on a certified, uncommitted block; a pulled range; an own
//! block sealed ahead), and such a block can still be abandoned. Its log
//! queries (`bin/n42/src/deferred_logs.rs`) answer only blocks consensus has
//! committed, so the validator tells it each commit:
//! `n42Engine_committed(hash, number)`, after the commit's forkchoice landed.
//!
//! The push is best effort and never on the commit path:
//! [`CommittedPusher::push`] only records the newest value and wakes one task
//! of its own, which sends it on its own connection with a bounded timeout.
//! At most one call is in flight; values that arrive meanwhile coalesce, the
//! newest winning. Failures are logged and counted, and the next commit
//! pushes again. An execution layer without the method (a stock one) is asked
//! once.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::B256;
use serde_json::json;
use tracing::{debug, warn};

use crate::transport::{JsonRpcTransport, TransportError, METHOD_NOT_FOUND};

/// The method on this repo's execution layer (`bin/n42/src/engine_ext.rs`).
pub const COMMITTED_METHOD: &str = "n42Engine_committed";

/// How long one push may take before it is given up (and counted).
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// What the pusher has done so far.
#[derive(Debug, Default)]
pub struct PushCounters {
    /// Values handed to [`CommittedPusher::push`].
    pub offered: AtomicU64,
    /// Calls the execution layer answered.
    pub sent: AtomicU64,
    /// Calls that failed or timed out.
    pub failed: AtomicU64,
}

#[derive(Debug, Default)]
struct Slot {
    /// The newest value not yet sent.
    next: Option<(u64, B256)>,
    /// The highest number handed over so far (sent or pending).
    highest: Option<u64>,
}

/// Hands committed blocks to a task that pushes them; cheap to clone.
#[derive(Debug, Clone)]
pub struct CommittedPusher {
    slot: Arc<Mutex<Slot>>,
    wake: Arc<tokio::sync::Notify>,
    counters: Arc<PushCounters>,
}

impl CommittedPusher {
    /// Starts the push task over `transport` (its own connection), each call
    /// bounded by `timeout`.
    pub fn spawn<T: JsonRpcTransport>(transport: T, timeout: Duration) -> Self {
        let pusher = Self {
            slot: Arc::default(),
            wake: Arc::new(tokio::sync::Notify::new()),
            counters: Arc::default(),
        };
        let task = pusher.clone();
        tokio::spawn(async move { task.run(transport, timeout).await });
        pusher
    }

    /// Records `number`/`hash` as the newest commit and wakes the task.
    /// Never waits: callable from the consensus loop. A number at or below
    /// one already handed over is dropped (the marker never moves back).
    pub fn push(&self, number: u64, hash: B256) {
        self.counters.offered.fetch_add(1, Ordering::Relaxed);
        let Ok(mut slot) = self.slot.lock() else { return };
        if slot.highest.is_some_and(|highest| number <= highest) {
            return;
        }
        slot.highest = Some(number);
        slot.next = Some((number, hash));
        drop(slot);
        self.wake.notify_one();
    }

    /// The counters.
    pub fn counters(&self) -> &PushCounters {
        &self.counters
    }

    async fn run<T: JsonRpcTransport>(self, transport: T, timeout: Duration) {
        loop {
            self.wake.notified().await;
            let next = self.slot.lock().ok().and_then(|mut slot| slot.next.take());
            let Some((number, hash)) = next else { continue };
            let call = transport.call(COMMITTED_METHOD, vec![json!(hash), json!(number)]);
            match tokio::time::timeout(timeout, call).await {
                Ok(Ok(_)) => {
                    self.counters.sent.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(TransportError::Rpc(err))) if err.code == METHOD_NOT_FOUND => {
                    warn!(target: "n42.h2.el", "the execution layer has no {COMMITTED_METHOD}; its log queries are not told commits");
                    return;
                }
                Ok(Err(err)) => {
                    let failed = self.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
                    warn!(target: "n42.h2.el", number, %err, failed, "committed marker push failed; the next commit pushes again");
                }
                Err(_) => {
                    let failed = self.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
                    warn!(target: "n42.h2.el", number, timeout_ms = timeout.as_millis() as u64, failed, "committed marker push timed out");
                }
            }
            debug!(target: "n42.h2.el", number, "committed marker pushed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::RpcError;
    use serde_json::Value;

    /// Records each call; answers after `delay`, failing when `fail`.
    struct Slow {
        calls: Arc<Mutex<Vec<(u64, B256)>>>,
        delay: Duration,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl JsonRpcTransport for Slow {
        async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
            assert_eq!(method, COMMITTED_METHOD);
            let hash: B256 = serde_json::from_value(params[0].clone()).unwrap();
            let number = params[1].as_u64().unwrap();
            self.calls.lock().unwrap().push((number, hash));
            tokio::time::sleep(self.delay).await;
            if self.fail {
                return Err(TransportError::Rpc(RpcError { code: -32000, message: "refused".into() }));
            }
            Ok(json!(number))
        }
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    #[tokio::test]
    async fn pushes_coalesce_newest_wins_and_never_go_back() {
        let calls = Arc::default();
        let pusher = CommittedPusher::spawn(
            Slow { calls: Arc::clone(&calls), delay: Duration::from_millis(100), fail: false },
            PUSH_TIMEOUT,
        );
        pusher.push(1, B256::repeat_byte(1));
        settle().await;
        // 1 in flight; 2, 3 and 4 arrive meanwhile, then an older 3.
        for n in 2..=4 {
            pusher.push(n, B256::repeat_byte(n as u8));
        }
        pusher.push(3, B256::repeat_byte(3));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let seen = calls.lock().unwrap().clone();
        assert_eq!(seen, vec![(1, B256::repeat_byte(1)), (4, B256::repeat_byte(4))]);
        assert_eq!(pusher.counters().sent.load(Ordering::Relaxed), 2);
        assert_eq!(pusher.counters().offered.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn a_slow_or_failing_endpoint_is_counted_and_never_waited_for() {
        let calls = Arc::default();
        let slow = CommittedPusher::spawn(
            Slow { calls: Arc::clone(&calls), delay: Duration::from_secs(30), fail: false },
            Duration::from_millis(50),
        );
        let started = std::time::Instant::now();
        slow.push(7, B256::repeat_byte(7));
        assert!(started.elapsed() < Duration::from_millis(10), "push does not wait");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(slow.counters().failed.load(Ordering::Relaxed), 1, "the timeout is counted");
        let failing = CommittedPusher::spawn(Slow { calls, delay: Duration::ZERO, fail: true }, PUSH_TIMEOUT);
        failing.push(8, B256::repeat_byte(8));
        settle().await;
        assert_eq!(failing.counters().failed.load(Ordering::Relaxed), 1, "the refusal is counted");
    }
}
