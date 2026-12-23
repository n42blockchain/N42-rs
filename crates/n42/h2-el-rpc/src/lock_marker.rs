// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The locked block, told to this repo's execution layer.
//!
//! The lock's block is certified and may still not be committed, and the
//! execution layer cannot know it. While the validator executes other
//! proposals on a lower parent, nothing there reads the locked block's
//! execution result, and with enough of them it would be dropped as old: no
//! child of the lock could be checked any more. `n42Engine_locked(hash, view)`
//! gives that result a place of its own.
//!
//! Best effort: [`LockPusher::push`] only records the newest value, and one
//! task sends it on a connection of its own with a bounded timeout. Nothing in
//! consensus waits for it or reads its outcome. The task sends the value again
//! every [`LockRetry::repeat`], so that an execution layer that was restarted
//! learns it without being noticed. A failure, or an execution layer without
//! the method, is one log line until a call lands again.

use std::time::Duration;

use alloy_primitives::B256;
use serde_json::json;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::transport::{JsonRpcTransport, TransportError, METHOD_NOT_FOUND};

/// The method on this repo's execution layer (`bin/n42/src/engine_ext.rs`).
pub const LOCKED_METHOD: &str = "n42Engine_locked";

/// When a value is sent again.
#[derive(Debug, Clone, Copy)]
pub struct LockRetry {
    /// After a call that landed.
    pub repeat: Duration,
    /// After one that failed or timed out.
    pub after_failure: Duration,
    /// After a "method not found".
    pub probe_every: Duration,
}

impl Default for LockRetry {
    fn default() -> Self {
        Self { repeat: Duration::from_secs(5), after_failure: Duration::from_secs(1), probe_every: Duration::from_secs(60) }
    }
}

/// Hands the locked block to the task that sends it; cheap to clone. The task
/// ends with the last clone.
#[derive(Debug, Clone)]
pub struct LockPusher(watch::Sender<Option<(B256, u64)>>);

impl LockPusher {
    /// Starts the task over `transport`, each call bounded by `timeout`.
    pub fn spawn<T: JsonRpcTransport>(transport: T, timeout: Duration, retry: LockRetry) -> Self {
        let (tx, rx) = watch::channel(None);
        tokio::spawn(run(rx, transport, timeout, retry));
        Self(tx)
    }

    /// Records the lock's block and the view of its certificate. Never waits.
    pub fn push(&self, hash: B256, view: u64) {
        self.0.send_replace(Some((hash, view)));
    }
}

async fn run<T: JsonRpcTransport>(
    mut lock: watch::Receiver<Option<(B256, u64)>>,
    transport: T,
    timeout: Duration,
    retry: LockRetry,
) {
    let mut said_failing = false;
    loop {
        let value = *lock.borrow_and_update();
        let Some((hash, view)) = value else {
            if lock.changed().await.is_err() {
                return;
            }
            continue;
        };
        let call = transport.call(LOCKED_METHOD, vec![json!(hash), json!(view)]);
        let (failure, pause) = match tokio::time::timeout(timeout, call).await {
            Ok(Ok(_)) => (None, retry.repeat),
            Ok(Err(TransportError::Rpc(err))) if err.code == METHOD_NOT_FOUND => {
                (Some("it has no such method".to_owned()), retry.probe_every)
            }
            Ok(Err(err)) => (Some(err.to_string()), retry.after_failure),
            Err(_) => (Some("timed out".to_owned()), retry.after_failure),
        };
        match failure {
            Some(reason) if !said_failing => {
                warn!(target: "n42.h2.el", view, %hash, reason,
                    "the execution layer was not told the locked block ({LOCKED_METHOD}); trying again quietly");
                said_failing = true;
            }
            None if said_failing => {
                info!(target: "n42.h2.el", view, %hash, "the execution layer takes {LOCKED_METHOD} now");
                said_failing = false;
            }
            _ => debug!(target: "n42.h2.el", view, %hash, "locked block told"),
        }
        // A new lock goes out at once, but does not shorten the pause after a
        // failure.
        let changed = if said_failing {
            tokio::time::sleep(pause).await;
            lock.has_changed().map(drop)
        } else {
            tokio::time::timeout(pause, lock.changed()).await.unwrap_or(Ok(()))
        };
        if changed.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::RpcError;
    use serde_json::Value;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, Mutex};

    /// Records the views; answers with the error `code` unless it is 0.
    #[derive(Clone, Default)]
    struct Layer {
        views: Arc<Mutex<Vec<u64>>>,
        code: Arc<AtomicI64>,
    }

    #[async_trait::async_trait]
    impl JsonRpcTransport for Layer {
        async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value, TransportError> {
            assert_eq!(method, LOCKED_METHOD);
            let _: B256 = serde_json::from_value(params[0].clone()).unwrap();
            self.views.lock().unwrap().push(params[1].as_u64().unwrap());
            match self.code.load(Ordering::SeqCst) {
                0 => Ok(json!(true)),
                code => Err(TransportError::Rpc(RpcError { code, message: "no".into() })),
            }
        }
    }

    impl Layer {
        fn seen(&self) -> Vec<u64> {
            self.views.lock().unwrap().clone()
        }
    }

    const FAST: LockRetry = LockRetry {
        repeat: Duration::from_millis(200),
        after_failure: Duration::from_millis(100),
        probe_every: Duration::from_millis(800),
    };

    async fn ms(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    #[tokio::test]
    async fn a_new_lock_goes_out_at_once_and_the_last_one_again_and_again() {
        let layer = Layer::default();
        let pusher = LockPusher::spawn(layer.clone(), Duration::from_secs(1), FAST);
        ms(20).await;
        assert!(layer.seen().is_empty(), "nothing to tell yet");
        pusher.push(B256::repeat_byte(1), 1);
        ms(40).await;
        pusher.push(B256::repeat_byte(2), 2);
        ms(40).await;
        assert_eq!(layer.seen(), [1, 2]);
        // A restarted execution layer hears it within one pause.
        ms(700).await;
        let seen = layer.seen();
        assert!((4..=6).contains(&seen.len()) && seen[1..].iter().all(|view| *view == 2), "{seen:?}");
        drop(pusher);
        ms(20).await;
        let last = layer.seen().len();
        ms(500).await;
        assert_eq!(layer.seen().len(), last, "the task ended with its pusher");
    }

    #[tokio::test]
    async fn an_execution_layer_without_the_method_is_asked_rarely() {
        let layer = Layer::default();
        layer.code.store(METHOD_NOT_FOUND, Ordering::SeqCst);
        let pusher = LockPusher::spawn(layer.clone(), Duration::from_secs(1), FAST);
        for view in 1..=50 {
            pusher.push(B256::repeat_byte(1), view);
            ms(5).await;
        }
        assert_eq!(layer.seen(), [1], "fifty locks, one question");
        layer.code.store(0, Ordering::SeqCst);
        ms(700).await;
        let seen = layer.seen();
        assert!(seen.len() >= 2 && seen[1..].iter().all(|view| *view == 50), "upgraded: the newest lock at the next probe, {seen:?}");
        // An ordinary failure is asked again sooner, one call at a time.
        layer.code.store(-32000, Ordering::SeqCst);
        pusher.push(B256::repeat_byte(3), 51);
        ms(350).await;
        let failed = layer.seen().iter().filter(|view| **view == 51).count();
        assert!((2..=5).contains(&failed), "{failed}");
    }
}
