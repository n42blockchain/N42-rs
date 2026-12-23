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
//! newest winning. A failed or timed-out push is logged, counted and kept:
//! it is sent again after a bounded backoff ([`RetryPolicy`]) unless a newer
//! commit replaced it, so a stalled chain still delivers its last commit. The
//! last commit that landed is sent again every [`RetryPolicy::repeat_every`],
//! so an execution layer that was restarted learns it before the next one. An
//! execution layer without the method (a stock one, or one not yet upgraded)
//! is said once and probed again every [`RetryPolicy::probe_every`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::B256;
use serde_json::json;
use tracing::{debug, info, warn};

use crate::transport::{JsonRpcTransport, TransportError, METHOD_NOT_FOUND};

/// The method on this repo's execution layer (`bin/n42/src/engine_ext.rs`).
pub const COMMITTED_METHOD: &str = "n42Engine_committed";

/// How long one push may take before it is given up (and counted).
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// When a push that did not land is sent again.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// The first backoff after a failure; doubled on each one after.
    pub backoff_start: Duration,
    /// The longest backoff.
    pub backoff_max: Duration,
    /// How long after a "method not found" the method is asked again.
    pub probe_every: Duration,
    /// How long after a call that landed its value is sent again.
    pub repeat_every: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            backoff_start: Duration::from_secs(1),
            backoff_max: Duration::from_secs(10),
            probe_every: Duration::from_secs(60),
            repeat_every: Duration::from_secs(5),
        }
    }
}

/// What the pusher has done so far.
#[derive(Debug, Default)]
pub struct PushCounters {
    /// Values handed to [`CommittedPusher::push`].
    pub offered: AtomicU64,
    /// Calls the execution layer answered, repeated ones included.
    pub sent: AtomicU64,
    /// Calls that failed or timed out.
    pub failed: AtomicU64,
    /// Calls answered "method not found".
    pub not_found: AtomicU64,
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
        Self::spawn_with(transport, timeout, RetryPolicy::default())
    }

    /// [`Self::spawn`] with its own [`RetryPolicy`].
    pub fn spawn_with<T: JsonRpcTransport>(transport: T, timeout: Duration, retry: RetryPolicy) -> Self {
        let pusher = Self {
            slot: Arc::default(),
            wake: Arc::new(tokio::sync::Notify::new()),
            counters: Arc::default(),
        };
        let task = pusher.clone();
        tokio::spawn(async move { task.run(transport, timeout, retry).await });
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

    /// Puts back a value that did not land, unless a newer one is waiting.
    fn keep(&self, value: (u64, B256)) {
        if let Ok(mut slot) = self.slot.lock()
            && slot.next.is_none()
        {
            slot.next = Some(value);
        }
    }

    async fn run<T: JsonRpcTransport>(self, transport: T, timeout: Duration, retry: RetryPolicy) {
        // When the kept value is due again; `None` waits for a push, or for
        // the time to repeat the value that landed last.
        let mut due: Option<tokio::time::Instant> = None;
        let mut landed: Option<(u64, B256)> = None;
        let mut backoff = retry.backoff_start;
        let mut said_not_found = false;
        loop {
            let repeat = match due.take() {
                // A push arriving meanwhile only replaces the kept value.
                Some(at) => {
                    tokio::time::sleep_until(at).await;
                    None
                }
                // Only the time gone by repeats a value: a wake-up can be left
                // over from a push that a retry has delivered.
                None if landed.is_some() => {
                    match tokio::time::timeout(retry.repeat_every, self.wake.notified()).await {
                        Ok(()) => None,
                        Err(_) => landed,
                    }
                }
                None => {
                    self.wake.notified().await;
                    None
                }
            };
            let next = self.slot.lock().ok().and_then(|mut slot| slot.next.take()).or(repeat);
            let Some((number, hash)) = next else { continue };
            let call = transport.call(COMMITTED_METHOD, vec![json!(hash), json!(number)]);
            match tokio::time::timeout(timeout, call).await {
                Ok(Ok(_)) => {
                    self.counters.sent.fetch_add(1, Ordering::Relaxed);
                    backoff = retry.backoff_start;
                    landed = Some((number, hash));
                    if said_not_found {
                        info!(target: "n42.h2.el", number, "the execution layer now has {COMMITTED_METHOD}");
                        said_not_found = false;
                    }
                    debug!(target: "n42.h2.el", number, "committed marker pushed");
                }
                Ok(Err(TransportError::Rpc(err))) if err.code == METHOD_NOT_FOUND => {
                    self.counters.not_found.fetch_add(1, Ordering::Relaxed);
                    if !said_not_found {
                        warn!(target: "n42.h2.el", probe_secs = retry.probe_every.as_secs(),
                            "the execution layer has no {COMMITTED_METHOD}; its log queries are not told commits until it does");
                        said_not_found = true;
                    }
                    self.keep((number, hash));
                    due = Some(tokio::time::Instant::now() + retry.probe_every);
                }
                failure => {
                    let failed = self.counters.failed.fetch_add(1, Ordering::Relaxed) + 1;
                    let retry_ms = backoff.as_millis() as u64;
                    match failure {
                        Ok(Err(err)) => {
                            warn!(target: "n42.h2.el", number, %err, failed, retry_ms, "committed marker push failed; kept for a retry");
                        }
                        _ => {
                            warn!(target: "n42.h2.el", number, timeout_ms = timeout.as_millis() as u64, failed, retry_ms,
                                "committed marker push timed out; kept for a retry");
                        }
                    }
                    self.keep((number, hash));
                    due = Some(tokio::time::Instant::now() + backoff);
                    backoff = (backoff * 2).min(retry.backoff_max);
                }
            }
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

    /// Fails (or answers "method not found") until `ok` is set.
    struct Recovering {
        calls: Arc<Mutex<Vec<u64>>>,
        ok: Arc<std::sync::atomic::AtomicBool>,
        code: i64,
    }

    #[async_trait::async_trait]
    impl JsonRpcTransport for Recovering {
        async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
            assert_eq!(method, COMMITTED_METHOD);
            let number = params[1].as_u64().unwrap();
            self.calls.lock().unwrap().push(number);
            if self.ok.load(Ordering::SeqCst) {
                Ok(json!(number))
            } else {
                Err(TransportError::Rpc(RpcError { code: self.code, message: "not now".into() }))
            }
        }
    }

    const FAST: RetryPolicy = RetryPolicy {
        backoff_start: Duration::from_millis(20),
        backoff_max: Duration::from_millis(40),
        probe_every: Duration::from_millis(60),
        // Out of the way of the tests that count calls.
        repeat_every: Duration::from_secs(3_600),
    };

    /// Waits until `done`, at most 20 s: a slow host only takes longer.
    async fn until(done: impl Fn() -> bool) {
        for _ in 0..4_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("not within 20 s");
    }

    /// An execution layer that was restarted has no marker: it hears the last
    /// commit again without a new one, and a newer commit at once.
    #[tokio::test]
    async fn the_commit_that_landed_is_repeated() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ok = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let transport = Recovering { calls: Arc::clone(&calls), ok, code: -32603 };
        let retry = RetryPolicy { repeat_every: Duration::from_millis(20), ..FAST };
        let pusher = CommittedPusher::spawn_with(transport, PUSH_TIMEOUT, retry);
        pusher.push(9, B256::repeat_byte(9));
        until(|| calls.lock().unwrap().len() >= 3).await;
        assert!(calls.lock().unwrap().iter().all(|number| *number == 9));
        pusher.push(10, B256::repeat_byte(10));
        until(|| calls.lock().unwrap().iter().filter(|number| **number == 10).count() >= 2).await;
        let seen = calls.lock().unwrap().clone();
        assert!(seen.windows(2).all(|pair| pair[0] <= pair[1]), "never back to the older one: {seen:?}");
        assert_eq!(pusher.counters().failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_failed_push_is_retried_until_it_lands_without_a_new_commit() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = Recovering { calls: Arc::clone(&calls), ok: Arc::clone(&ok), code: -32603 };
        let pusher = CommittedPusher::spawn_with(transport, PUSH_TIMEOUT, FAST);
        pusher.push(9, B256::repeat_byte(9));
        let started = std::time::Instant::now();
        until(|| pusher.counters().failed.load(Ordering::Relaxed) >= 4).await;
        // It backs off: 20, 40 and 40 ms lie between four failures.
        assert!(started.elapsed() >= Duration::from_millis(95), "{:?}", started.elapsed());
        ok.store(true, Ordering::SeqCst);
        // The last commit lands with no new one.
        until(|| pusher.counters().sent.load(Ordering::Relaxed) == 1).await;
        assert!(calls.lock().unwrap().iter().all(|n| *n == 9));
        let after = calls.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.lock().unwrap().len(), after, "nothing more once it landed");
    }

    #[tokio::test]
    async fn a_newer_commit_replaces_a_kept_one() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = Recovering { calls: Arc::clone(&calls), ok: Arc::clone(&ok), code: -32603 };
        let pusher = CommittedPusher::spawn_with(transport, PUSH_TIMEOUT, FAST);
        pusher.push(1, B256::repeat_byte(1));
        until(|| pusher.counters().failed.load(Ordering::Relaxed) >= 1).await;
        pusher.push(2, B256::repeat_byte(2));
        ok.store(true, Ordering::SeqCst);
        until(|| pusher.counters().sent.load(Ordering::Relaxed) >= 1).await;
        // Time for a second call, which must not come.
        settle().await;
        let seen = calls.lock().unwrap().clone();
        assert_eq!(seen.last(), Some(&2), "{seen:?}");
        assert_eq!(pusher.counters().sent.load(Ordering::Relaxed), 1, "1 was never sent again once 2 replaced it");
    }

    #[tokio::test]
    async fn an_execution_layer_that_gains_the_method_gets_markers() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = Recovering { calls: Arc::clone(&calls), ok: Arc::clone(&ok), code: METHOD_NOT_FOUND };
        let retry = RetryPolicy { probe_every: Duration::from_secs(2), ..FAST };
        let pusher = CommittedPusher::spawn_with(transport, PUSH_TIMEOUT, retry);
        pusher.push(3, B256::repeat_byte(3));
        until(|| pusher.counters().not_found.load(Ordering::Relaxed) == 1).await;
        // A commit within the probe interval does not ask again.
        pusher.push(4, B256::repeat_byte(4));
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(calls.lock().unwrap().clone(), vec![3], "probed once per interval");
        assert_eq!(pusher.counters().not_found.load(Ordering::Relaxed), 1);
        // The execution layer is upgraded under the running validator.
        ok.store(true, Ordering::SeqCst);
        until(|| pusher.counters().sent.load(Ordering::Relaxed) >= 1).await;
        settle().await;
        assert_eq!(calls.lock().unwrap().clone(), vec![3, 4], "the next probe delivers the newest");
        assert_eq!(pusher.counters().sent.load(Ordering::Relaxed), 1);
        pusher.push(5, B256::repeat_byte(5));
        until(|| calls.lock().unwrap().last() == Some(&5)).await;
        assert_eq!(pusher.counters().failed.load(Ordering::Relaxed), 0);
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
