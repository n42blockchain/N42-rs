// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start rule of the settlement tags. The whole start path (fresh
//! store, anchor seed, execution layer reads, range catch-up) is in
//! `cp1_anchor_tests.rs`, beside the anchor fixtures it needs.

use super::*;

const GENESIS: B256 = B256::repeat_byte(0x42);
const P: u64 = 162;
const PIVOT: B256 = B256::repeat_byte(0x62);

/// A fresh store seeded from a bundle, the execution layer at P: the start
/// head, the committed marker and the floor are the pivot. The tags the
/// init stored on the execution layer are not an input (an older init
/// stored none): the start path test runs both inits.
#[test]
fn a_seeded_bundle_start_floors_at_the_pivot() {
    assert_eq!(
        settlement_start(None, false, (P, PIVOT), Some((P, PIVOT))),
        StartPoint { head: PIVOT, last_committed: PIVOT, floor: SettlementFloor::Pivot { number: P, hash: PIVOT } },
    );
}

/// A fresh chain: the execution layer's head is block 0, the genesis.
#[test]
fn a_fresh_chain_floors_at_genesis() {
    let fresh = StartPoint { head: GENESIS, last_committed: GENESIS, floor: SettlementFloor::Genesis };
    assert_eq!(settlement_start(None, false, (0, GENESIS), None), fresh);
    // A restart before the first commit, on a chain still at block 0.
    assert_eq!(settlement_start(None, true, (0, GENESIS), None), fresh);
}

/// A restart with a journal: its committed block, no floor (zero tags until
/// a commit), whatever the execution layer's head.
#[test]
fn a_journal_restart_sets_no_floor() {
    let committed = B256::repeat_byte(0x77);
    let restart = StartPoint { head: committed, last_committed: committed, floor: SettlementFloor::None };
    assert_eq!(settlement_start(Some(committed), true, (P + 40, B256::repeat_byte(0x88)), None), restart);
    // A pivot is never taken over a journal.
    assert_eq!(settlement_start(Some(committed), true, (P, PIVOT), Some((P, PIVOT))), restart);
    // The journal's block not held by the execution layer: its head, which
    // nothing proves committed, and no floor.
    assert_eq!(
        settlement_start(None, true, (P, PIVOT), None),
        StartPoint { head: PIVOT, last_committed: B256::ZERO, floor: SettlementFloor::None },
    );
}

/// A start past block 0 with no journal and no seeded anchor (a snapshot
/// without one, a refused anchor, a wiped consensus store): the execution
/// layer's head, not reported committed, never genesis, and no floor.
#[test]
fn a_start_past_block_zero_without_a_pivot_never_floors_at_genesis() {
    assert_eq!(
        settlement_start(None, false, (P, PIVOT), None),
        StartPoint { head: PIVOT, last_committed: B256::ZERO, floor: SettlementFloor::None },
    );
}
