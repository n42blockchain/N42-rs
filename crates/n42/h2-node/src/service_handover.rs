// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A member that waits for the block of its handed lock
//! ([`crate::handover::start`]).
//!
//! It signs nothing until the block of the lock in force is imported and
//! durable here with every ancestor. The blocks the handover file brought are
//! imported one after the other, the lowest first, once the execution layer has
//! their parent; a block that is missing on the way is asked of the peers by
//! hash. The same pause as for a restored lock's block lies between two tries of
//! one block. If nobody has it the member stays silent, and says so once a
//! minute.
//!
//! Before the end the committed head is looked at, and the commit that the
//! handover file named: the lock's chain has to contain both. Where it provably does not, two certificates contradict each
//! other and the node enters the safety halt with both.

use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_consensus::CommittedHead;
use n42_h2_execution::ExecutionLayer;
use n42_h2_primitives::consensus::QuorumCertificate;
use tracing::{debug, info, warn};

use super::lock_fetch::LockBlockWish;
use super::H2Service;
use crate::handover::start::{HandedBlocks, HandedCommit};
use crate::sync_safety::{Certified, HaltKind, Origin, SyncHalt};

/// How far below the lock's block one look goes.
const WALK: usize = 4096;
/// The pause between two lines that say what is waited for.
const SAY_EVERY: Duration = Duration::from_secs(60);

/// The work on the handed lock's block.
#[derive(Debug, Default)]
pub(super) struct Handed {
    blocks: HandedBlocks,
    /// The block now worked on: imported from here, or asked for.
    next: Option<LockBlockWish>,
    said: Option<Instant>,
    /// When it was last said that the lock's chain cannot be compared.
    pub(super) said_not_compared: Option<Instant>,
}

impl Handed {
    /// Whether the handover file brought `hash`.
    pub(super) fn has(&self, hash: &B256) -> bool {
        self.blocks.parent(hash).is_some()
    }

    /// A peer connected: it may have the block.
    pub(super) const fn peer_up(&mut self) {
        if let Some(next) = self.next.as_mut() {
            next.start_again();
        }
    }
}

impl<E: ExecutionLayer> H2Service<E> {
    /// The blocks that came with a handover file, for a member that waits for
    /// its lock's block.
    #[must_use]
    pub fn with_handed_blocks(mut self, blocks: HandedBlocks) -> Self {
        self.handed.blocks = blocks;
        self
    }

    /// The lock's block is durable here, and whether its chain holds the commit
    /// it is compared with cannot be told: said once a minute, for the member
    /// signs nothing until it can.
    pub(super) fn say_lock_not_compared(&mut self, lock_view: u64, block: B256) {
        if self.is_halted() || self.handed.said_not_compared.is_some_and(|at| at.elapsed() < SAY_EVERY) {
            return;
        }
        self.handed.said_not_compared = Some(Instant::now());
        warn!(target: "n42.h2.node", lock_view, %block,
            "the handed lock's chain is not shown to contain the commit it is compared with: this member goes on abstaining");
    }

    /// Whether the lock's block is still to come. Not while a pull runs: it
    /// brings blocks itself.
    fn wants_handed_lock(&self) -> bool {
        self.engine.waits_for_handed_lock()
            && !self.is_halted()
            && self.catch_up.is_none()
            && !self.imported.contains(&self.engine.locked_qc().block_hash)
    }

    /// Moves the lowest block missing on the way to the lock's one step on.
    pub(super) async fn feed_handed_lock(&mut self) {
        if !self.wants_handed_lock() {
            return;
        }
        let now = Instant::now();
        let lock = self.engine.locked_qc();
        let (lock_view, block) = (lock.view, lock.block_hash);
        if self.handed.said.is_none_or(|at| now >= at + SAY_EVERY) {
            self.handed.said = Some(now);
            warn!(target: "n42.h2.node", lock_view, %block, handed = self.handed.blocks.len(),
                "waiting for the block of the handed lock: nothing is signed until it and its ancestors are durable here");
        }
        // Down to a block that is not here, or whose parent is imported.
        let mut next = block;
        for _ in 0..WALK {
            let Some(parent) = self.parent_known(&next) else { break };
            if self.imported.contains(&parent) || parent == self.identity.genesis_hash {
                break;
            }
            // Below a block nobody has to serve: the layer may hold the parent.
            if self.parent_known(&parent).is_none() {
                if !self.handed.next.is_some_and(|wish| wish.hash == next || wish.hash == parent) || self.handed_due(now) {
                    let el = self.driver.execution_layer_arc();
                    if !matches!(el.block_by_hash(parent).await, Ok(Some(_))) {
                        next = parent;
                    }
                    break;
                }
                return;
            }
            next = parent;
        }
        if self.imported_or_importing(&next) || self.driver.import_retry_pending(&next) {
            return;
        }
        let mut wish = self.handed.next.filter(|wish| wish.hash == next).unwrap_or_else(|| LockBlockWish::new(next));
        if !wish.is_due(now) {
            self.handed.next = Some(wish);
            return;
        }
        // Also when no peer is there to be asked: one that connects starts it again.
        wish.asked(now);
        self.handed.next = Some(wish);
        if !self.body_is_here(&next)
            && let Some(body) = self.handed.blocks.body(&next)
        {
            // Below a certified lock, by checked parent links.
            self.unnamed.name_by_lineage(next);
            if let Err(err) = self.accept_body_once(body, None) {
                warn!(target: "n42.h2.node", block = %next, %err, "a handed block is refused; the peers are asked for it");
                self.handed.blocks.forget(&next);
            }
        }
        if self.body_is_here(&next) {
            info!(target: "n42.h2.node", block = %next, lock = %block, "importing a block on the way to the handed lock's");
            self.release_held(next);
            self.payload_from_store(next);
            self.import_eagerly(next);
        } else if self.ask_all_peers_by_hash(next, now) {
            debug!(target: "n42.h2.node", block = %next, lock = %block, asks = wish.asks, "asking peers for a block on the way to the handed lock's");
        }
    }

    fn handed_due(&self, now: Instant) -> bool {
        self.handed.next.is_none_or(|wish| wish.is_due(now))
    }

    fn parent_known(&self, hash: &B256) -> Option<B256> {
        self.handed.blocks.parent(hash).or_else(|| self.block_headers.get(hash).map(|header| header.parent_hash))
    }

    /// When [`Self::feed_handed_lock`] looks again though nothing arrives.
    pub(super) fn handed_wake(&self) -> Option<Instant> {
        if !self.wants_handed_lock() {
            return None;
        }
        let next = self.handed.next?;
        if self.imported_or_importing(&next.hash) || self.driver.import_retry_pending(&next.hash) {
            return None;
        }
        next.due_at()
    }

    /// Whether the chain of `lock`, the lock's block, contains the committed
    /// head, and the commit that the handover file named. A commit of the lock's
    /// view or an earlier one that is not on it is a safety violation: the node
    /// halts. `false` also when a block on the way cannot be read now.
    pub(super) async fn lock_contains_the_commit(&mut self, lock: B256) -> bool {
        let lock_qc = self.engine.locked_qc().clone();
        let mut own = None;
        if let CommittedHead::Known { hash, height } = self.engine.committed_head() {
            own = Some((lock_qc.view, height));
            if hash != lock {
                let Some(commit) = self.engine.committed_head_qc().cloned() else { return false };
                if lock_qc.block_hash != lock || commit.view > lock_qc.view {
                    return false;
                }
                match self.on_the_chain_of(lock, hash, height).await {
                    None => return false,
                    Some((true, _)) => own = Some((commit.view, height)),
                    Some((false, top)) => {
                        self.halt_beside_the_lock(&commit, Some(height), &lock_qc, top);
                        return false;
                    }
                }
            }
        }
        let handed = match self.handed.blocks.commit() {
            HandedCommit::None => return true,
            HandedCommit::Unreadable => return false,
            HandedCommit::Known(commit) => commit.as_ref().clone(),
        };
        if handed.qc.block_hash == lock {
            return true;
        }
        if handed.qc.view > lock_qc.view {
            return false;
        }
        // A later commit of this member's own is on the lock's chain: where
        // nothing here reaches down to the file's, it stands for it. An earlier
        // one is below the file's, whose height may not be known.
        let covered = own.is_some_and(|(view, _)| view >= handed.qc.view);
        let height = handed.height.or_else(|| own.filter(|_| !covered).map(|(_, height)| height));
        // Without a height the links that are here are followed all the same: the
        // commit may be met, and one that is not says nothing.
        let found = self.on_the_chain_of(lock, handed.qc.block_hash, height.unwrap_or(0)).await;
        let found = found.filter(|(on_chain, _)| *on_chain || height.is_some());
        match found {
            Some((true, _)) => true,
            Some((false, top)) => {
                self.halt_beside_the_lock(&handed.qc, handed.height, &lock_qc, top);
                false
            }
            None => {
                if covered {
                    warn!(target: "n42.h2.node", commit_view = handed.qc.view, commit = %handed.qc.block_hash,
                        "the blocks down to the commit of the handover file are not here: a later commit is on the lock's chain, and that one is not compared");
                }
                covered
            }
        }
    }

    /// Whether `block` is on the chain below `lock`, looked for down to
    /// `height`, and the number of the lock's block. `None` when a block on the
    /// way cannot be read.
    async fn on_the_chain_of(&mut self, lock: B256, block: B256, height: u64) -> Option<(bool, Option<u64>)> {
        let el = self.driver.execution_layer_arc();
        let (mut at, mut top) = (lock, None);
        loop {
            if at == block {
                return Some((true, top));
            }
            let (number, parent) = self.number_and_parent(&el, at).await?;
            let first = *top.get_or_insert(number);
            if number <= height {
                return Some((false, top));
            }
            if first - number > WALK as u64 {
                return None;
            }
            at = parent;
        }
    }

    fn halt_beside_the_lock(&mut self, commit: &QuorumCertificate, height: Option<u64>, lock: &QuorumCertificate, top: Option<u64>) {
        let halt = SyncHalt {
            kind: HaltKind::Conflict,
            first: Certified { hash: commit.block_hash, number: height, qc: commit.clone(), origin: Origin::Committed },
            second: Certified { hash: lock.block_hash, number: top, qc: lock.clone(), origin: Origin::Anchor },
        };
        self.enter_safety_halt(&halt, "handed-lock", height);
    }

    #[expect(clippy::needless_pass_by_ref_mut, reason = "the service is not Sync: a shared reference held over an await is not Send")]
    async fn number_and_parent(&mut self, el: &Arc<E>, hash: B256) -> Option<(u64, B256)> {
        if let Some(header) = self.block_headers.get(&hash) {
            return Some((header.number, header.parent_hash));
        }
        let block = el.block_by_hash(hash).await.ok()??;
        Some((block.header.number, block.header.parent_hash))
    }
}
