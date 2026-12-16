// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rate-limited logging for refused peer input.
//!
//! A message a peer sends that is refused, ignored or invalid must never cost
//! one log line per message: a peer that floods would turn the log into the
//! attack (the 2026-12-16 flood runs wrote 54-502 MB a minute per member). A
//! [`LogGate`] lets one line through per [`LOG_GATE_INTERVAL`] and counts the
//! rest; the line that gets through carries the count it stood for.
//! [`refusal_debug!`](crate::refusal_debug) puts one gate on each call site.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// One line per gate per this interval at most.
pub const LOG_GATE_INTERVAL: Duration = Duration::from_secs(10);

/// A per-call-site log gate; see the module docs.
#[derive(Debug)]
pub struct LogGate {
    /// When the last line went through, in ms since the Unix epoch (0: never).
    last_ms: AtomicU64,
    /// Events held back since that line.
    held: AtomicU64,
}

impl LogGate {
    /// A gate that lets the first event through.
    pub const fn new() -> Self {
        Self { last_ms: AtomicU64::new(0), held: AtomicU64::new(0) }
    }

    /// Records one event at now: `Some(n)` when its line may be written, `n`
    /// the events held back since the last line; `None` when it is held back.
    pub fn admit(&self) -> Option<u64> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64).max(1);
        self.admit_at(now)
    }

    /// [`Self::admit`] at `now_ms` (ms since the Unix epoch, nonzero).
    pub fn admit_at(&self, now_ms: u64) -> Option<u64> {
        let last = self.last_ms.load(Ordering::Relaxed);
        let interval = LOG_GATE_INTERVAL.as_millis() as u64;
        if (last == 0 || now_ms.saturating_sub(last) >= interval)
            && self.last_ms.compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            return Some(self.held.swap(0, Ordering::Relaxed));
        }
        self.held.fetch_add(1, Ordering::Relaxed);
        None
    }
}

impl Default for LogGate {
    fn default() -> Self {
        Self::new()
    }
}

/// `tracing::debug!` for refused peer input, behind a [`LogGate`] of its own
/// call site: at most one line per [`LOG_GATE_INTERVAL`], carrying
/// `held_back`, the lines it stood for. Same syntax as `tracing::debug!` with
/// a leading `target:`.
#[macro_export]
macro_rules! refusal_debug {
    (target: $target:expr, $($rest:tt)+) => {{
        static GATE: $crate::log_gate::LogGate = $crate::log_gate::LogGate::new();
        if let Some(held_back) = GATE.admit() {
            ::tracing::debug!(target: $target, held_back, $($rest)+);
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_thousand_refusals_in_one_interval_make_one_line() {
        let gate = LogGate::new();
        let t0 = 1_000_000u64;
        let lines = (0..10_000u64).filter(|i| gate.admit_at(t0 + i / 2).is_some()).count();
        assert_eq!(lines, 1, "one line for the first interval");
        // The next interval's first event carries the count held back.
        let interval = LOG_GATE_INTERVAL.as_millis() as u64;
        assert_eq!(gate.admit_at(t0 + interval), Some(9_999));
        assert_eq!(gate.admit_at(t0 + interval + 1), None);
    }

    #[test]
    fn a_steady_flood_gets_one_line_per_interval() {
        let gate = LogGate::new();
        let interval = LOG_GATE_INTERVAL.as_millis() as u64;
        // 5,000 a second for 60 s.
        let lines = (0..300_000u64).filter(|i| gate.admit_at(1 + i / 5).is_some()).count();
        assert_eq!(lines as u64, 60_000 / interval);
    }
}
