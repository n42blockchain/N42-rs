// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! When this process last executed a block in full and accepted it
//! (`n42Engine_executedAgo`).
//!
//! A VALID `newPayload` answer does not say that: the engine answers VALID
//! for a block its tree already holds without running it, and an own block is
//! inserted with the result its build produced. A validator whose execution
//! layer once called a block INVALID asks here before it takes a later VALID
//! for a new verdict.
//!
//! Only the places where execution has just succeeded record: the engine's
//! payload validator (`validate_payload`'s `Ok`, which the tree calls for no
//! block it holds), the direct follower import and the
//! committed-range import. Each has checked that the transactions give the
//! header's root. An executed insert, a sealed-block hand-off and a repeated
//! `newPayload` reach none of them.

use alloy_primitives::B256;
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Blocks remembered; the question is asked right after the import.
const KEPT: usize = 4096;

static EXECUTED: Mutex<VecDeque<(B256, Instant)>> = Mutex::new(VecDeque::new());

/// Records that `block` was executed and accepted just now.
pub fn record(block: B256) {
    let mut executed = EXECUTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if executed.len() >= KEPT {
        executed.pop_front();
    }
    executed.push_back((block, Instant::now()));
}

/// How long ago the last execution of `block` ended; `None` when this process
/// has none on record.
pub fn ago(block: &B256) -> Option<Duration> {
    let executed = EXECUTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    executed.iter().rev().find(|(hash, _)| hash == block).map(|(_, at)| at.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_execution_counts_and_an_unknown_block_has_none() {
        let block = B256::repeat_byte(0x5e);
        assert_eq!(ago(&block), None);
        record(block);
        std::thread::sleep(Duration::from_millis(20));
        assert!(ago(&block).is_some_and(|ago| ago >= Duration::from_millis(20)));
        record(block);
        assert!(ago(&block).is_some_and(|ago| ago < Duration::from_millis(20)));
    }
}
