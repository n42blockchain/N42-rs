// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The body of the lock's block after a restart.
//!
//! A `CommitQC` raises the lock at a restart although its block is not held
//! here (ruling 49 (b)). Until the block is imported this node cannot build on
//! its lock or check a proposal that extends it, so the block is asked for by
//! hash as soon as a peer is connected, and again after a pause that doubles
//! from `BODY_REQUEST_INTERVAL` to [`MAX_PAUSE`]; a newly connected peer
//! starts the pauses again. It arrives and is imported as any awaited body; a
//! parent missing below it is asked for by `request_missing_held_parent`.
//!
//! The wish ends when the block is imported, when the lock is on another
//! block, when a commit at or above its height is known (its own commit
//! included: the pull brings it then), when its import is refused, and when
//! this node halts. While a pull runs, or while the body is here and held,
//! nothing is asked for.
//!
//! After a refusal the leader does not ask for a block that came by gossip or
//! by hash either: it asks only while the header is unknown, and by then it
//! is known. The header of a block refused in a pull is not remembered, so
//! there the leader may still ask. A held child of the block and the pull
//! still bring it if the refusal was wrong.
//!
//! A pause that ends does not wake the loop: the ask goes out with the loop's
//! next pass, on a quiet node as late as the view timer.

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_execution::ExecutionLayer;
use tracing::{info, warn};

use super::{H2Service, BODY_REQUEST_INTERVAL};

/// The longest pause between two asks.
const MAX_PAUSE: Duration = Duration::from_secs(30);

/// The restored lock's block, wanted here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LockBlockWish {
    pub(super) hash: B256,
    /// How often it was asked for.
    pub(super) asks: u64,
    /// The pause after the next ask.
    pause: Duration,
    /// When it may be asked for again; at once when `None`.
    next: Option<Instant>,
    /// The log said that the pause reached [`MAX_PAUSE`].
    said_bound: bool,
}

impl LockBlockWish {
    pub(super) const fn new(hash: B256) -> Self {
        Self { hash, asks: 0, pause: BODY_REQUEST_INTERVAL, next: None, said_bound: false }
    }

    /// Whether the pause since the last ask is over.
    pub(super) fn is_due(&self, now: Instant) -> bool {
        self.next.is_none_or(|next| now >= next)
    }

    /// When it may be asked for again, once it was.
    pub(super) const fn due_at(&self) -> Option<Instant> {
        self.next
    }

    pub(super) fn asked(&mut self, now: Instant) {
        self.asks += 1;
        self.next = Some(now + self.pause);
        self.pause = (self.pause * 2).min(MAX_PAUSE);
    }

    pub(super) const fn start_again(&mut self) {
        self.pause = BODY_REQUEST_INTERVAL;
        self.next = None;
    }
}

impl<E: ExecutionLayer> H2Service<E> {
    /// Remembers the restored lock's block as wanted when neither this
    /// service nor the execution layer has it.
    pub(super) async fn want_restored_lock_block(&mut self) {
        let hash = self.engine.locked_qc().block_hash;
        if hash == B256::ZERO || hash == self.identity.genesis_hash || self.handed.has(&hash) || self.lock_block_is_here(&hash) {
            return;
        }
        if !matches!(self.driver.execution_layer().block_by_hash(hash).await, Ok(Some(_))) {
            self.restored_lock_block = Some(LockBlockWish::new(hash));
        }
    }

    fn lock_block_is_here(&self, hash: &B256) -> bool {
        self.imported.contains(hash) || self.body_is_here(hash) || self.driver.importing().any(|importing| importing == hash)
    }

    /// Whether this node stopped for good, or votes no more.
    pub(super) const fn is_halted(&self) -> bool {
        self.safety_halt.is_some() || self.sync_safety.halt().is_some() || self.engine.voting_halted().is_some()
    }

    /// Whether a commit at or above the height of `hash` is known, as far as
    /// its header is.
    pub(super) fn committed_reaches(&self, hash: &B256) -> bool {
        self.block_headers
            .get(hash)
            .is_some_and(|header| self.committed_height.is_some_and(|committed| committed >= header.number))
    }

    /// Why the wish for `hash` has no more use, if so.
    fn lock_wish_is_over(&self, hash: &B256) -> Option<&'static str> {
        if self.imported.contains(hash) {
            Some("it is imported")
        } else if self.is_halted() {
            Some("this node is halted")
        } else if self.engine.locked_qc().block_hash != *hash {
            Some("the lock is on another block")
        } else if self.committed_reaches(hash) {
            Some("a commit at or above its height is known: the pull brings it, or it is a dead sibling")
        } else {
            None
        }
    }

    fn end_lock_wish(&mut self, reason: &str) {
        // Said only when the asking was.
        if let Some(wish) = self.restored_lock_block.take()
            && wish.asks > 0
        {
            info!(target: "n42.h2.node", block_hash = ?wish.hash, asks = wish.asks, reason,
                "no longer asking for the restored lock's block");
        }
    }

    /// The import of `block` was refused for `refusal`: the execution layer
    /// called it INVALID, or it was never sent there (its parent lost its
    /// height to a commit). Another copy of it would be refused too, when
    /// these are its header's own transactions (the hash names the header
    /// alone, and a forged body must not end the wish). The same for the
    /// block of a withheld entry certificate.
    pub(super) fn lock_wish_refused(&mut self, block: &n42_h2_net::RawGossipBlock, refusal: &str) {
        let lock = self.restored_lock_block.is_some_and(|wish| wish.hash == block.block_hash);
        let withheld = self.engine.withheld_entry_qc().is_some_and(|qc| qc.block_hash == block.block_hash);
        if !(lock || withheld)
            || alloy_consensus::proofs::ordered_trie_root_encoded(&block.transactions) != block.header.transactions_root
        {
            return;
        }
        if lock {
            self.end_lock_wish(&format!("its import was refused: {refusal}"));
        }
        if withheld {
            self.withheld_entry.given_up = Some(block.block_hash);
        }
    }

    /// A peer connected: it may have the block.
    pub(super) const fn lock_wish_peer_up(&mut self) {
        if let Some(wish) = self.restored_lock_block.as_mut() {
            wish.start_again();
        }
        if let Some(wish) = self.withheld_entry.wish.as_mut() {
            wish.start_again();
        }
        self.handed.peer_up();
    }

    /// Asks every connected peer for the wanted block when it is due.
    pub(super) fn request_restored_lock_block(&mut self, now: Instant) {
        let Some(wish) = self.restored_lock_block else { return };
        if let Some(reason) = self.lock_wish_is_over(&wish.hash) {
            self.end_lock_wish(reason);
            return;
        }
        if !wish.is_due(now) || self.catch_up.is_some() || self.lock_block_is_here(&wish.hash) {
            return;
        }
        let peers = self.transport.connected_peer_ids();
        // Another road may just have asked for it.
        if peers.is_empty() || !self.body_request_due_at(wish.hash, now) {
            return;
        }
        self.await_body(wish.hash);
        for peer in peers {
            self.transport.request_block(peer, wish.hash);
        }
        let lock_view = self.engine.locked_qc().view;
        let Some(wish) = self.restored_lock_block.as_mut() else { return };
        if wish.asks == 0 {
            info!(target: "n42.h2.node", block_hash = ?wish.hash, lock_view,
                "the restored lock's block is not held here; asking the peers for it by hash");
        } else if wish.pause == MAX_PAUSE && !wish.said_bound {
            wish.said_bound = true;
            warn!(target: "n42.h2.node", block_hash = ?wish.hash, lock_view, asks = wish.asks, every_secs = MAX_PAUSE.as_secs(),
                "the restored lock's block has not arrived from any peer; still asking, at the longest pause");
        }
        wish.asked(now);
    }
}
