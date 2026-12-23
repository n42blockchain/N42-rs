// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whether a restart may lock on the journalled entry certificate's QC
//! (ruling 49, AM35 items 2 and 6). A QC that verifies as a `CommitQC` is the
//! lock already (`cp1_anchor::lock_from_entry_commit`); this is about a
//! `PrepareQC`.
//!
//! The QC a view was entered by can be above the lock on disk because its
//! block was never durable here. If it was durable nowhere (a power cut after
//! the `PrepareQC`, before any body reached a disk) and enough members lock
//! on it again, the set waits for ever for a body nobody has. So the lock is
//! raised only to a block this node holds *durably and verified*, with every
//! ancestor, as far as the restarted process can prove it:
//!
//! - a journalled block: durable (its synced file, whose body decodes to its
//!   hash) and, after the replay, executed by the execution layer with the
//!   verdict that would release this node's Round-1 vote
//!   ([`ConsensusEvent::BlockImported`]; on profile 1 a passed includability
//!   check). A block that did not replay, or has no such verdict, is only
//!   possessed;
//! - a block of the execution layer's canonical chain, by hash, at or below
//!   its persisted block: the layer executes a block before it makes it
//!   canonical and reports only what it wrote to disk (with the durable
//!   database sync mode, the only one profile 1 starts with). This ends the
//!   walk. Under `N42_SETTLEMENT_TAGS=legacy` the persisted block is not
//!   reported, so only a journal that reaches down to genesis proves a block.
//!   The certified block itself must also be at or above the layer's lowest
//!   available block: a snapshot's pivot was installed, not executed;
//! - the genesis block.
//!
//! Whatever cannot be established leaves the restored lock as it is, and the
//! engine keeps the whole certificate, a QC or a TC with that `HighQC`, to
//! itself (ruling 52, [`ConsensusEngine::withheld_entry`]) until a peer's
//! message makes that very QC the lock (AM38 item 1), a later view entry
//! replaces the certificate, or this node comes to hold the block after all. For the last the service, while a certificate is held
//! back (`H2Service::recheck_withheld_entry`), asks its peers for the block
//! by hash (ruling 52 (e) 1); once the block is imported it is journalled as
//! for a commit vote, and the same proof as at the start raises the lock,
//! which ends the hold-back. A commit QC is never withheld (ruling 49 (b)).
//!
//! [`ConsensusEngine::withheld_entry`]: n42_h2_consensus::ConsensusEngine::withheld_entry
//! [`ConsensusEvent::BlockImported`]: n42_h2_consensus::ConsensusEvent::BlockImported

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
use n42_h2_consensus::ConsensusEvent;
use n42_h2_execution::{ExecutionLayer, PersistedHeight};
use tracing::{debug, warn};

use super::{H2Service, StandingRedrive};
use crate::cp1_anchor::lock_from_entry;

/// How long, and how often, the execution layer's persisted block is waited
/// for when it is not known yet: its poller starts just before the replay.
const PERSISTED_WAIT: Duration = Duration::from_secs(2);
const PERSISTED_POLL: Duration = Duration::from_millis(20);

/// The least time between two re-checks of a held-back certificate's block:
/// each asks the execution layer, and the drain that calls it runs often.
const RECHECK_INTERVAL: Duration = Duration::from_millis(500);

impl<E: ExecutionLayer> H2Service<E> {
    /// Raises the lock to the journalled entry certificate's QC when its
    /// block and every ancestor are held here durably and verified (see the
    /// module docs); otherwise the restored lock stands and the QC is only
    /// logged, and [`Self::recheck_withheld_entry`] takes over. `verified` maps
    /// each journalled block that replayed with a passed verdict to its
    /// parent. Runs once, before the loop: nothing is signed yet.
    pub(super) async fn lock_from_held_entry(&mut self, verified: &HashMap<B256, B256>) {
        let Some(qc) = self.engine.entry_qc_above_lock().cloned() else { return };
        let persisted = self.wait_for_persisted_height().await;
        match Self::held_durably_and_verified(self.driver.execution_layer_arc(), self.identity.genesis_hash, qc.block_hash, verified, persisted).await {
            Ok(()) => {
                lock_from_entry(&mut self.engine, qc.block_hash);
                self.engine.release_withheld_entry(qc.block_hash);
            }
            Err(reason) => warn!(target: "n42.h2.node", lock_view = self.engine.locked_qc().view, qc_view = qc.view,
                block = %qc.block_hash, reason,
                "the journalled entry certificate's QC is above the restored lock, but its block is not proven durable and verified here; the restored lock stands"),
        }
    }

    /// While the restored entry certificate is held back: once its block is
    /// imported here, journals it with its ancestors, and raises the lock to
    /// its QC when the proof of [`Self::lock_from_held_entry`] now holds. The
    /// certificate may be sent from then on, unchanged. Costs nothing on a
    /// node that holds nothing back.
    pub(super) async fn recheck_withheld_entry(&mut self) {
        self.say_withheld_entry();
        let Some(block) = self.engine.withheld_entry_qc().map(|qc| qc.block_hash) else { return };
        if self.block_journal.is_none() {
            return;
        }
        if !self.imported.contains(&block) {
            // Nobody may have it; asked for again until the hold-back ends.
            // A running catch-up fetches bodies itself.
            if self.catch_up.is_none() {
                self.fetch_withheld_block(block);
            }
            return;
        }
        if self.withheld_entry_checked.is_some_and(|at| at.elapsed() < RECHECK_INTERVAL) {
            return;
        }
        self.withheld_entry_checked = Some(std::time::Instant::now());
        self.make_durable(block).await;
        // The journalled run below the block, each with this node's verdict.
        let mut verified = HashMap::new();
        let mut current = block;
        while let Some((_, parent)) = self.block_journal.as_ref().and_then(|journal| journal.get(&current)) {
            if !self.imported.contains(&current)
                || !matches!(self.driver.imported_event(current).await, ConsensusEvent::BlockImported(_))
            {
                break;
            }
            verified.insert(current, parent);
            current = parent;
        }
        let persisted = match self.driver.persisted_height() {
            PersistedHeight::Known(number) => Some(number),
            _ => None,
        };
        match Self::held_durably_and_verified(self.driver.execution_layer_arc(), self.identity.genesis_hash, block, &verified, persisted).await {
            Ok(()) => {
                lock_from_entry(&mut self.engine, block);
                self.engine.release_withheld_entry(block);
            }
            Err(reason) => debug!(target: "n42.h2.node", %block, reason, "the entry certificate stays held back"),
        }
        self.say_withheld_entry();
    }

    /// Imports the block of a withheld certificate when its body is here,
    /// else asks the peers for it by hash.
    fn fetch_withheld_block(&mut self, block: B256) {
        if self.imported_or_importing(&block) {
            return;
        }
        if self.body_is_here(&block) {
            let parent = self.block_headers.get(&block).map(|header| header.parent_hash);
            if StandingRedrive::due(&mut self.withheld_entry_redrive, block, parent, std::time::Instant::now()) {
                self.ready_bodies.push(block);
            }
        } else if self.ask_all_peers_by_hash(block) {
            debug!(target: "n42.h2.node", %block, "asking peers for the block of the withheld entry certificate");
        }
    }

    /// Tells the operator once that a certificate is held back, with what
    /// follows from it, and once that it no longer is (ruling 52 (f)).
    fn say_withheld_entry(&mut self) {
        let withheld = self.engine.withheld_entry_qc();
        if withheld.is_some() == self.withheld_entry_said {
            return;
        }
        self.withheld_entry_said = withheld.is_some();
        let lock_view = self.engine.locked_qc().view;
        if let Some(qc) = withheld {
            warn!(target: "n42.h2.node", lock_view, qc_view = qc.view, block = %qc.block_hash,
                "withholding the restored entry certificate: its block is not proven durable and verified here; it is not sent on and this member sends no view reports until it is released");
        } else {
            warn!(target: "n42.h2.node", lock_view, "the restored entry certificate is no longer withheld; view reports are sent again");
        }
    }

    /// Takes no `&self`: the re-check runs in `step`, whose future is `Send`,
    /// and the service is not `Sync`.
    async fn held_durably_and_verified(
        el: Arc<E>,
        genesis: B256,
        block: B256,
        verified: &HashMap<B256, B256>,
        persisted: Option<u64>,
    ) -> Result<(), &'static str> {
        let mut current = block;
        // Parent links by hash cannot loop, so this ends at a block that is
        // not in `verified`.
        while let Some(parent) = verified.get(&current) {
            current = *parent;
        }
        if current == genesis {
            return Ok(());
        }
        let Ok(Some(held)) = el.block_by_hash(current).await else {
            return Err("the block or an ancestor is neither journalled and verified nor in the execution layer");
        };
        let number = held.header.number;
        let Some(persisted) = persisted else {
            return Err("the execution layer's persisted block is not known");
        };
        if number > persisted {
            return Err("the block or an ancestor is neither journalled and verified nor persisted by the execution layer");
        }
        if !matches!(el.block_by_number(number).await, Ok(Some(canonical)) if canonical.header.hash_slow() == current) {
            return Err("the block or an ancestor is not on the execution layer's canonical chain");
        }
        if current == block && !matches!(el.lowest_available_block().await, Ok(lowest) if number >= lowest) {
            return Err("the block came with a snapshot and was not executed here");
        }
        Ok(())
    }

    async fn wait_for_persisted_height(&self) -> Option<u64> {
        let deadline = tokio::time::Instant::now() + PERSISTED_WAIT;
        loop {
            match self.driver.persisted_height() {
                PersistedHeight::Known(number) => return Some(number),
                PersistedHeight::NotReported => return None,
                PersistedHeight::Unknown if tokio::time::Instant::now() >= deadline => return None,
                PersistedHeight::Unknown => tokio::time::sleep(PERSISTED_POLL).await,
            }
        }
    }
}
