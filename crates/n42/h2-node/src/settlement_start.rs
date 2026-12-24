// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Where a validator's execution driver starts, and the floor of its
//! settlement tags (`docs/PHASE_D_DEFERRED_EXECUTION.md` section 17).
//!
//! `h2_validator` calls [`decide_start`] once the consensus journal is
//! restored, builds its driver with [`start_driver`], and calls
//! [`apply_settlement_start`] under the split tags. The rules:
//!
//! - the execution layer's head must be read; a read that keeps failing
//!   ([`StartRetry`]) aborts the start rather than guessing: genesis is only
//!   ever the start of an execution layer that reports block 0;
//! - a journal with a commit QC whose block the execution layer holds starts
//!   there; any other start starts at the execution layer's head;
//! - the first start from a CP1 bundle (the anchor seeded the engine, or
//!   raised its lock without entering its view) starts at the bundle's pivot and floors both tags
//!   there, whatever the init stored as the execution layer's tags (an older
//!   init stored none);
//! - genesis is the floor only when the execution layer is at block 0; any
//!   other start (a restart, a snapshot without an anchor, a refused anchor)
//!   sets no floor and sends zero tags ("unchanged") until a commit proves
//!   one;
//! - the driver's last committed block is the last *proven* one (the
//!   journal's QC block, the pivot, genesis on a fresh chain); a start head
//!   that is only where the execution layer stands is not reported committed;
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

use crate::start_rules::ElHead;
use crate::cp1_anchor::{lock_from_entry_commit, read_anchor, seed_from_anchor, AnchorSeed};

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

/// Where the driver starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartPoint {
    /// The driver's start head.
    pub head: B256,
    /// The last block proven committed at the start (the driver's committed
    /// marker); `B256::ZERO` when none is (a start at the execution layer's
    /// head with no journal and no pivot).
    pub last_committed: B256,
    /// The settlement floor.
    pub floor: SettlementFloor,
}

/// The pure start rule (see the module docs).
///
/// `recovered_head` is the journal's last committed block, already checked
/// to be held by the execution layer (`None` when the journal has no commit
/// QC or the execution layer lacks its block); `el_head` is the execution
/// layer's head as `(number, hash)`; `bundle_pivot` is the pivot of a first
/// start from a bundle, set when the anchor seeded the engine or locked it
/// without a journal (an anchor that raises the lock beside a journal does
/// not set it); it counts only without a journal.
pub fn settlement_start(
    recovered_head: Option<B256>,
    journal_present: bool,
    el_head: (u64, B256),
    bundle_pivot: Option<(u64, B256)>,
) -> StartPoint {
    if let Some((number, hash)) = bundle_pivot.filter(|_| !journal_present) {
        return StartPoint { head: hash, last_committed: hash, floor: SettlementFloor::Pivot { number, hash } };
    }
    let fresh_chain = el_head.0 == 0;
    match recovered_head {
        Some(head) => StartPoint {
            head,
            last_committed: head,
            floor: if fresh_chain && head == el_head.1 { SettlementFloor::Genesis } else { SettlementFloor::None },
        },
        None if fresh_chain => {
            StartPoint { head: el_head.1, last_committed: el_head.1, floor: SettlementFloor::Genesis }
        }
        None => StartPoint { head: el_head.1, last_committed: B256::ZERO, floor: SettlementFloor::None },
    }
}

/// What [`decide_start`] found, for the driver and for the start-up log.
#[derive(Debug)]
pub struct StartDecision {
    /// Where the driver starts.
    pub start: StartPoint,
    /// The execution layer's head.
    pub el_head: (u64, B256),
    /// The journal's committed block, when the execution layer does not hold
    /// it (the start falls back to the execution layer's head).
    pub checkpoint_not_held: Option<B256>,
    /// Whether an anchor file was read.
    pub anchor_present: bool,
    /// Why the anchor file could not be read.
    pub anchor_read_error: Option<String>,
    /// The anchor seed's outcome; `None` without a datadir.
    pub seed: Option<AnchorSeed>,
    /// The view the lock was raised to from the `CommitQC` in the journalled
    /// entry certificate, on a start with a journal.
    pub entry_commit_lock: Option<u64>,
    /// The anchor's `CommitQC` and headers as a committed-head source
    /// (`H2Service::with_start_anchor`): when it was taken (seeded or
    /// locked), and at every later start whose journal names no commit,
    /// once it is bound to this node's chain again.
    pub anchor_commit: Option<(n42_h2_primitives::consensus::QuorumCertificate, Vec<(B256, n42_h2_consensus::N42Header)>)>,
}

/// How often [`decide_start`] asks the execution layer before giving up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartRetry {
    /// Attempts in all.
    pub attempts: u32,
    /// The wait after a failed attempt.
    pub delay: std::time::Duration,
}

impl Default for StartRetry {
    /// Five attempts two seconds apart.
    fn default() -> Self {
        Self { attempts: 5, delay: std::time::Duration::from_secs(2) }
    }
}

impl StartRetry {
    async fn run<T, F, Fut>(self, what: &str, mut read: F) -> Result<T, ElError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, ElError>>,
    {
        let attempts = self.attempts.max(1);
        let mut attempt = 1;
        loop {
            match read().await {
                Ok(value) => return Ok(value),
                Err(err) if attempt >= attempts => {
                    return Err(ElError::new(format!("{what}: no answer after {attempts} attempts, the last: {err}")));
                }
                Err(err) => {
                    warn!(target: "n42.h2.node", %err, attempt, attempts, "{what}; asking again");
                    attempt += 1;
                    tokio::time::sleep(self.delay).await;
                }
            }
        }
    }
}

/// The execution layer's head as `(number, hash)`, one attempt: an execution
/// layer that reports no head, or does not serve its head block, is an error.
pub async fn read_el_head<E: ExecutionLayer>(el: &E) -> Result<(u64, B256), ElError> {
    let number = el
        .latest_block_number()
        .await?
        .ok_or_else(|| ElError::new("the execution layer reports no head"))?;
    let block = el
        .block_by_number(number)
        .await?
        .ok_or_else(|| ElError::new(format!("the execution layer does not serve its head block {number}")))?;
    Ok((number, block.header.hash_slow()))
}

/// The execution layer's head for the vote-floor checks
/// ([`crate::start_rules`]), asked as `retry` says. No answer is an error:
/// the start ends there, before anything is written.
pub async fn read_start_head<E: ExecutionLayer>(el: &E, retry: StartRetry) -> Result<ElHead, ElError> {
    retry
        .run("the execution layer's head could not be read", || async {
            let number =
                el.latest_block_number().await?.ok_or_else(|| ElError::new("the execution layer reports no head"))?;
            if number == 0 {
                return Ok(ElHead::GENESIS);
            }
            let block = el.block_by_number(number).await?.ok_or_else(|| {
                ElError::new(format!("the execution layer does not serve its head block {number}"))
            })?;
            Ok(ElHead { number, view: n42_h2_consensus::header_view(&block.header).ok().filter(|view| *view > 0) })
        })
        .await
}

/// The start of a validator whose consensus journal is restored into
/// `engine`: reads the execution layer's head, checks the journal's
/// committed block `checkpoint` against it, seeds the engine from the CP1
/// anchor in `datadir` when there is no journal, raises a journal's lock to
/// that anchor's or the entry certificate's `CommitQC` when one is above it
/// ([`crate::cp1_anchor`]), and applies [`settlement_start`]. The execution layer is asked as `retry` says; an
/// answer that does not come aborts the start (an error), since a guess
/// (genesis) on an execution layer far ahead would refuse the anchor and
/// start the driver and its tags from block 0. Anchor failures are logged
/// and the start goes on without the anchor.
pub async fn decide_start<E: ExecutionLayer>(
    el: &E,
    engine: &mut ConsensusEngine,
    checkpoint: Option<B256>,
    journal_present: bool,
    datadir: Option<&Path>,
    retry: StartRetry,
) -> Result<StartDecision, ElError> {
    let el_head = retry.run("the execution layer's head could not be read", || read_el_head(el)).await?;
    let checkpoint = carried_start(el, engine, checkpoint, datadir, retry).await?;
    // The driver starts where the execution layer actually is: the
    // checkpoint's last committed block may be one this node committed on
    // the fleet's certificates while behind, without ever importing it.
    let (recovered_head, checkpoint_not_held) = match checkpoint {
        Some(hash) => {
            let held = retry
                .run("the journal's committed block could not be looked up", || el.block_by_hash(hash))
                .await?
                .is_some();
            if held { (Some(hash), None) } else { (None, Some(hash)) }
        }
        None => (None, None),
    };
    let mut anchor_present = false;
    let no_commit = checkpoint.is_none() && engine.last_committed_qc().view == 0;
    let mut anchor_read_error = None;
    let mut seed = None;
    let mut bundle_pivot = None;
    let mut anchor_commit = None;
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
        let snapshot_head = (anchor_present && !journal_present).then_some(el_head);
        let outcome = seed_from_anchor(engine, anchor.as_deref(), journal_present, snapshot_head);
        if matches!(outcome, AnchorSeed::Seeded { .. } | AnchorSeed::LockedNotEntered { .. }) {
            bundle_pivot = snapshot_head;
            anchor_commit = anchor.as_deref().and_then(|payload| crate::cp1_anchor::anchor_commit(engine, payload));
        } else if journal_present && no_commit && matches!(outcome, AnchorSeed::LockRaised { .. } | AnchorSeed::NotNeeded { .. }) {
            // The journal's own votes say nothing about a commit, and the
            // anchor is one. The execution layer has moved on from the pivot,
            // so its chain has to hold it.
            let commit = anchor.as_deref().and_then(|payload| crate::cp1_anchor::anchor_commit(engine, payload));
            if let Some((qc, headers)) = commit {
                if anchor_on_chain(el, &qc, &headers, retry).await? {
                    anchor_commit = Some((qc, headers));
                } else {
                    warn!(target: "n42.h2.node", qc_view = qc.view, block = %qc.block_hash,
                        "the CP1 anchor is not on the execution layer's chain; not a committed-head source");
                }
            }
        }
        seed = Some(outcome);
    }
    // After the anchor; an anchor that could not be adopted refuses the start
    // and is not papered over.
    let entry_commit_lock = if journal_present && !matches!(seed, Some(AnchorSeed::LockBelowAnchor { .. })) {
        lock_from_entry_commit(engine)
    } else {
        None
    };
    let start = settlement_start(recovered_head, journal_present, el_head, bundle_pivot);
    Ok(StartDecision {
        start,
        el_head,
        checkpoint_not_held,
        anchor_present,
        anchor_read_error,
        seed,
        entry_commit_lock,
        anchor_commit,
    })
}

/// How many headers [`carried_start`] reads below the checkpoint's block.
const CARRIED_WALK: u64 = 1280;

/// The committed block the driver starts at: the checkpoint's when the
/// execution layer's headers show it on the chain of the block the
/// committed-head marker names, else the marker's. A checkpoint may name a
/// commit that was not carried out (its headers were missing, or show
/// another chain): the head after a restart is the one before it.
async fn carried_start<E: ExecutionLayer>(
    el: &E,
    engine: &ConsensusEngine,
    checkpoint: Option<B256>,
    datadir: Option<&Path>,
    retry: StartRetry,
) -> Result<Option<B256>, ElError> {
    use n42_h2_consensus::committed_head_marker::{marker_path, read};
    let (Some(last), Some(dir)) = (checkpoint, datadir) else { return Ok(checkpoint) };
    let Some(marker) = read(&marker_path(dir)).ok().flatten().filter(|marker| marker.hash != last) else {
        return Ok(checkpoint);
    };
    let Some(qc) = engine.decode_commit_qc_strict(&marker.qc).ok().filter(|qc| qc.block_hash == marker.hash) else {
        return Ok(checkpoint);
    };
    let header = |hash: B256| async move {
        Ok::<_, ElError>(retry.run("a committed block could not be looked up", || el.block_by_hash(hash)).await?.map(|block| block.header))
    };
    // Written before the checkpoint: a marker of a later view is one the
    // checkpoint had not followed yet, when its block is held.
    let marked = header(marker.hash).await?;
    let Some(height) = marked.as_ref().map(|header| header.number).or(marker.height) else {
        return Ok(checkpoint);
    };
    if marked.is_none() && qc.view > engine.last_committed_qc().view {
        return Ok(checkpoint);
    }
    let mut cursor = last;
    for _ in 0..CARRIED_WALK {
        if cursor == marker.hash {
            return Ok(checkpoint);
        }
        match header(cursor).await? {
            Some(header) if header.number > height => cursor = header.parent_hash,
            _ => break,
        }
    }
    warn!(target: "n42.h2.node", checkpoint = %last, marker = %marker.hash, height,
        "the checkpoint's commit is not shown to stand on the marker's block; the driver starts at the marker's");
    Ok(Some(marker.hash))
}

/// Whether the execution layer's chain holds the anchor: the highest block
/// of the anchor's headers, or the parent of the lowest, that the layer
/// serves (an anchor may certify a block some way above the pivot, and the
/// layer may not have come further yet); the anchor's block itself for an
/// anchor without headers.
async fn anchor_on_chain<E: ExecutionLayer>(
    el: &E,
    qc: &n42_h2_primitives::consensus::QuorumCertificate,
    headers: &[(B256, n42_h2_consensus::N42Header)],
    retry: StartRetry,
) -> Result<bool, ElError> {
    let mut places: Vec<(u64, B256)> = headers.iter().map(|(hash, header)| (header.number, *hash)).collect();
    match headers.last() {
        Some((_, lowest)) if headers[0].0 == qc.block_hash => places.push((lowest.number.saturating_sub(1), lowest.parent_hash)),
        Some(_) => return Ok(false),
        None => {
            let block = retry.run("the anchor's block could not be looked up", || el.block_by_hash(qc.block_hash)).await?;
            let Some(block) = block else { return Ok(false) };
            places.push((block.header.number, qc.block_hash));
        }
    }
    for (number, hash) in places {
        let served = retry.run("the anchor's place in the chain could not be looked up", || el.block_by_number(number)).await?;
        if let Some(block) = served {
            return Ok(block.header.hash_slow() == hash);
        }
    }
    Ok(false)
}

/// The execution driver at `start`: its head the start head, its committed
/// marker the last proven block ([`StartPoint::last_committed`]).
pub fn start_driver<E: ExecutionLayer>(el: E, start: StartPoint) -> ExecutionDriver<E> {
    let mut driver = ExecutionDriver::new(el, start.head);
    driver.set_last_committed(start.last_committed);
    driver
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
