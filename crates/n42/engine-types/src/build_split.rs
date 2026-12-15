// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_BUILD_SPLIT=1` (perf only, default off): where a serial build's time
//! goes after its transaction loop.
//!
//! The `payload build phases` line splits a build into `loop_ms`,
//! `finish_ms` and `assemble_ms`; the assembler's own line splits the roots.
//! Left unsplit are `finish_ms` outside the assembler (the executor's finish
//! and the hashed post-state, both inside reth's `BlockBuilder::finish`) and
//! the whole of `assemble_ms` (receipts root and bloom, the carried fields,
//! the seal, the block hash, the QMDB tree insert, the remembered execution).
//! With the knob on the builder takes instants at those points and logs one
//! `payload build split` line per build of 1000+ transactions; with it off no
//! instant is taken and nothing is logged. No value it records is read by
//! anything but that line.
//!
//! The finish's inner points are stamped by the executor and the assembler
//! into thread-locals: reth's `finish` runs both on the builder's thread.

use std::cell::Cell;
use std::time::Instant;

/// Whether `N42_BUILD_SPLIT=1` is set.
pub fn on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BUILD_SPLIT", false))
}

/// The current instant when the knob is on, `None` otherwise.
pub fn now() -> Option<Instant> {
    on().then(Instant::now)
}

/// The points inside `BlockBuilder::finish` that this crate's code sees.
#[derive(Debug, Clone, Copy)]
pub enum Mark {
    /// The executor's `finish_with_*` was entered.
    ExecFinishStart = 0,
    /// The executor's `finish_with_*` returned (post-block changes, the
    /// bundle taken, a pending fold folded).
    ExecFinishEnd = 1,
    /// The assembler was entered (the hashed post-state is behind it).
    AssembleStart = 2,
    /// The assembler returned.
    AssembleEnd = 3,
}

thread_local! {
    static MARKS: Cell<[Option<Instant>; 4]> = const { Cell::new([None; 4]) };
}

/// Stamps `mark` on this thread when the knob is on.
pub fn mark(mark: Mark) {
    if on() {
        MARKS.with(|marks| {
            let mut all = marks.get();
            all[mark as usize] = Some(Instant::now());
            marks.set(all);
        });
    }
}

/// Takes and clears this thread's marks.
pub fn take() -> [Option<Instant>; 4] {
    MARKS.with(|marks| marks.replace([None; 4]))
}

/// `to - from` in microseconds, `-1` when either is missing or out of order.
pub fn us(from: Option<Instant>, to: Option<Instant>) -> i64 {
    match (from, to) {
        (Some(from), Some(to)) if to >= from => to.duration_since(from).as_micros() as i64,
        _ => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us_is_minus_one_when_a_point_is_missing_or_reversed() {
        let a = Instant::now();
        let b = a + std::time::Duration::from_micros(250);
        assert_eq!(us(Some(a), Some(b)), 250);
        assert_eq!(us(None, Some(b)), -1);
        assert_eq!(us(Some(a), None), -1);
        assert_eq!(us(Some(b), Some(a)), -1);
    }

    #[test]
    fn take_clears_the_marks() {
        MARKS.with(|marks| marks.set([Some(Instant::now()); 4]));
        assert!(take().iter().all(Option::is_some));
        assert!(take().iter().all(Option::is_none));
    }
}
