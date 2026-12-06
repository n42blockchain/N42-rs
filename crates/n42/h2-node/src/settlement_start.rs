// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Where a validator's execution driver starts, and the floor of its
//! settlement tags (`docs/PHASE_D_DEFERRED_EXECUTION.md` section 17).
//!
//! `h2_validator` calls [`decide_start`] once the consensus journal is
//! restored, builds its driver on [`StartDecision::head`], and calls
//! [`apply_settlement_start`] under the split tags. The rules:
//!
//! - a journal with a commit QC whose block the execution layer holds starts
//!   there; any other start starts at the execution layer's head, and at
//!   genesis only when that head is not known;
//! - the first start from a CP1 bundle (the anchor seeded the engine, or
//!   raised its lock) starts at the bundle's pivot and floors both tags
//!   there, whatever the init stored as the execution layer's tags (an older
//!   init stored none);
//! - genesis is the floor only when the execution layer really is at block
//!   0; any other start (a restart, a snapshot without an anchor, a refused
//!   anchor) sets no floor and sends zero tags ("unchanged") until a commit
//!   proves one;
//! - whatever the floor, the safe and finalized blocks the execution layer
//!   already holds bound every forkchoice: a tag below them goes out as zero.
//!
//! mxv1 (rs member 2, a bundle at pivot 162): the start head came from the
//! journal alone, so a fresh store meant genesis, the genesis floor went out
//! with the first range catch-up forkchoice, and reth persisted safe =
//! finalized = 0.

use std::path::Path;

use alloy_primitives::B256;
use n42_h2_consensus::ConsensusEngine;
use n42_h2_execution::{ElError, ExecutionDriver, ExecutionLayer, HeldTags};
use tracing::warn;

use crate::cp1_anchor::{read_anchor, seed_from_anchor, AnchorSeed};

/// The floor of the settlement tags at the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementFloor {
    /// A fresh chain: the execution layer is at block 0.
    Genesis,
    /// The first start from a CP1 bundle: its pivot.
    Pivot {
        /// The pivot's number.
        number: u64,
        /// The pivot's hash.
        hash: B256,
    },
    /// No floor: zero tags until a commit proves one.
    None,
}

/// The pure start rule (see the module docs).
///
/// `recovered_head` is the journal's last committed block, already checked
/// to be held by the execution layer (`None` when the journal has no commit
/// QC or the execution layer lacks its block); `el_head` is the execution
/// layer's head as `(number, hash)`, `None` when it could not be read;
/// `bundle_pivot` is the pivot of a first start from a bundle (set only when
/// the anchor seeded the engine or raised its lock, which happens only
/// without a journal). Returns the driver's start head and the floor.
pub fn settlement_start(
    recovered_head: Option<B256>,
    journal_present: bool,
    el_head: Option<(u64, B256)>,
    bundle_pivot: Option<(u64, B256)>,
    genesis: B256,
) -> (B256, SettlementFloor) {
    if let Some((number, hash)) = bundle_pivot.filter(|_| !journal_present) {
        return (hash, SettlementFloor::Pivot { number, hash });
    }
    let head = recovered_head.or_else(|| el_head.map(|(_, hash)| hash)).unwrap_or(genesis);
    let floor = match el_head {
        Some((0, hash)) if head == hash => SettlementFloor::Genesis,
        _ => SettlementFloor::None,
    };
    (head, floor)
}

/// What [`decide_start`] found, for the driver and for the start-up log.
#[derive(Debug)]
pub struct StartDecision {
    /// The driver's start head.
    pub head: B256,
    /// The settlement floor.
    pub floor: SettlementFloor,
    /// The execution layer's head, when it could be read.
    pub el_head: Option<(u64, B256)>,
    /// The journal's committed block, when the execution layer does not hold
    /// it (the start falls back to the execution layer's head).
    pub checkpoint_not_held: Option<B256>,
    /// Whether an anchor file was read.
    pub anchor_present: bool,
    /// Why the anchor file could not be read.
    pub anchor_read_error: Option<String>,
    /// The anchor seed's outcome; `None` without a datadir.
    pub seed: Option<AnchorSeed>,
}

/// The execution layer's head as `(number, hash)`; `None` (logged) when it
/// cannot be read.
pub async fn read_el_head<E: ExecutionLayer>(el: &E) -> Option<(u64, B256)> {
    match el.latest_block_number().await {
        Ok(Some(number)) => match el.block_by_number(number).await {
            Ok(Some(block)) => Some((number, block.header.hash_slow())),
            Ok(None) => None,
            Err(err) => {
                warn!(target: "n42.h2.node", %err, "the execution layer's head block could not be read");
                None
            }
        },
        Ok(None) => None,
        Err(err) => {
            warn!(target: "n42.h2.node", %err, "the execution layer's head could not be read");
            None
        }
    }
}

/// The start of a validator whose consensus journal is restored into
/// `engine`: reads the execution layer's head, checks the journal's
/// committed block `checkpoint` against it, seeds the engine from the CP1
/// anchor in `datadir` when there is no journal, and applies
/// [`settlement_start`]. An execution layer error while checking the
/// checkpoint is returned; every other failure is logged and the start goes
/// on without what failed.
pub async fn decide_start<E: ExecutionLayer>(
    el: &E,
    engine: &mut ConsensusEngine,
    checkpoint: Option<B256>,
    journal_present: bool,
    datadir: Option<&Path>,
    genesis: B256,
) -> Result<StartDecision, ElError> {
    let el_head = read_el_head(el).await;
    // The driver starts where the execution layer actually is: the
    // checkpoint's last committed block may be one this node committed on
    // the fleet's certificates while behind, without ever importing it.
    let (recovered_head, checkpoint_not_held) = match checkpoint {
        Some(hash) if el.block_by_hash(hash).await?.is_some() => (Some(hash), None),
        Some(hash) => (None, Some(hash)),
        None => (None, None),
    };
    let mut anchor_present = false;
    let mut anchor_read_error = None;
    let mut seed = None;
    let mut bundle_pivot = None;
    if let Some(dir) = datadir {
        let anchor = match read_anchor(dir) {
            Ok(anchor) => anchor,
            Err(err) => {
                warn!(target: "n42.h2.node", %err, "the CP1 anchor file could not be read; starting without it");
                anchor_read_error = Some(err);
                None
            }
        };
        anchor_present = anchor.is_some();
        // The anchor is bound to this node's snapshot: the execution layer's
        // head, which the bundle's headers check is the pivot.
        let snapshot_head = if anchor_present && !journal_present { el_head } else { None };
        let outcome = seed_from_anchor(engine, anchor.as_deref(), journal_present, snapshot_head);
        if matches!(outcome, AnchorSeed::Seeded { .. } | AnchorSeed::LockedNotEntered { .. }) {
            bundle_pivot = snapshot_head;
        }
        seed = Some(outcome);
    }
    let (head, floor) = settlement_start(recovered_head, journal_present, el_head, bundle_pivot, genesis);
    Ok(StartDecision { head, floor, el_head, checkpoint_not_held, anchor_present, anchor_read_error, seed })
}

/// Sets the driver's settlement floor from `floor` and bounds its tags by
/// what the execution layer holds now. Returns what it held (none, logged,
/// when it could not be read). Split mode only: the caller skips it under
/// legacy tags.
pub async fn apply_settlement_start<E: ExecutionLayer>(
    driver: &mut ExecutionDriver<E>,
    floor: SettlementFloor,
) -> HeldTags {
    let held = match driver.execution_layer().held_settlement_tags().await {
        Ok(held) => held,
        Err(err) => {
            warn!(target: "n42.h2.node", %err, "the execution layer's safe and finalized blocks could not be read; no bound from them");
            HeldTags::default()
        }
    };
    driver.set_settlement_held(held);
    match floor {
        SettlementFloor::Genesis => driver.set_settlement_floor(driver.head()),
        SettlementFloor::Pivot { number, hash } => driver.set_settlement_pivot(number, hash),
        SettlementFloor::None => {}
    }
    held
}

#[cfg(test)]
#[path = "settlement_start_tests.rs"]
mod tests;
