// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start rule of the settlement tags. The whole start path (fresh
//! store, anchor seed, range catch-up) is in `cp1_anchor_tests.rs`, beside
//! the anchor fixtures it needs.

use super::*;

const GENESIS: B256 = B256::repeat_byte(0x42);
const P: u64 = 162;
const PIVOT: B256 = B256::repeat_byte(0x62);

/// A fresh store seeded from a bundle, the execution layer at P: the start
/// head and the floor are the pivot. The tags the init stored on the
/// execution layer are not an input (an older init stored none): the start
/// path test runs both inits.
#[test]
fn a_seeded_bundle_start_floors_at_the_pivot() {
    assert_eq!(
        settlement_start(None, false, Some((P, PIVOT)), Some((P, PIVOT)), GENESIS),
        (PIVOT, SettlementFloor::Pivot { number: P, hash: PIVOT }),
    );
}

/// A fresh chain: the execution layer's head is block 0, the genesis.
#[test]
fn a_fresh_chain_floors_at_genesis() {
    assert_eq!(settlement_start(None, false, Some((0, GENESIS)), None, GENESIS), (GENESIS, SettlementFloor::Genesis));
    // A restart before the first commit, on a chain still at block 0.
    assert_eq!(settlement_start(None, true, Some((0, GENESIS)), None, GENESIS), (GENESIS, SettlementFloor::Genesis));
}

/// A restart with a journal: its committed block, no floor (zero tags until
/// a commit), whatever the execution layer's head.
#[test]
fn a_journal_restart_sets_no_floor() {
    let committed = B256::repeat_byte(0x77);
    assert_eq!(
        settlement_start(Some(committed), true, Some((P + 40, B256::repeat_byte(0x88))), None, GENESIS),
        (committed, SettlementFloor::None),
    );
    // A pivot is never taken over a journal.
    assert_eq!(
        settlement_start(Some(committed), true, Some((P, PIVOT)), Some((P, PIVOT)), GENESIS),
        (committed, SettlementFloor::None),
    );
    // The journal's block not held by the execution layer: its head, no floor.
    assert_eq!(settlement_start(None, true, Some((P, PIVOT)), None, GENESIS), (PIVOT, SettlementFloor::None));
}

/// A start past block 0 with no journal and no seeded anchor (a snapshot
/// without one, a refused anchor, a wiped consensus store): the execution
/// layer's head, never genesis, and no floor.
#[test]
fn a_start_past_block_zero_without_a_pivot_never_floors_at_genesis() {
    assert_eq!(settlement_start(None, false, Some((P, PIVOT)), None, GENESIS), (PIVOT, SettlementFloor::None));
    // The head not known: genesis as the start head, but no genesis floor.
    assert_eq!(settlement_start(None, false, None, None, GENESIS), (GENESIS, SettlementFloor::None));
}
