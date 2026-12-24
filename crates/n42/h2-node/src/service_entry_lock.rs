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
//! replaces the certificate, or this node comes to hold the block after all.
//! For the last the service, while a certificate is held back
//! (`H2Service::recheck_withheld_entry`), looks for the block in its own
//! execution layer and then asks its peers for it by hash (ruling 52 (e) 1),
//! with the pauses of `service_lock_fetch.rs`. Once the block is imported it
//! is journalled as for a commit vote, and the same proof as at the start
//! raises the lock, which ends the hold-back; the QC itself has to verify for
//! that (it did at the restore, where one that does not is dropped; checked
//! again here, and a failure ends the work for it). A
//! halted node does none of this. Nobody is asked for the block once its
//! import was refused (until it is imported after all) or a commit at or above
//! its height is known. A commit QC is never withheld (ruling 49 (b)).
//!
//! [`ConsensusEngine::withheld_entry`]: n42_h2_consensus::ConsensusEngine::withheld_entry
//! [`ConsensusEvent::BlockImported`]: n42_h2_consensus::ConsensusEvent::BlockImported

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_consensus::ConsensusEvent;
use n42_h2_execution::{ExecutionLayer, PersistedHeight};
use tracing::{debug, warn};

use super::lock_fetch::LockBlockWish;
use super::{report_engine_error, H2Service, StandingRedrive};
use crate::cp1_anchor::lock_from_entry;

/// How long, and how often, the execution layer's persisted block is waited
/// for when it is not known yet: its poller starts just before the replay.
const PERSISTED_WAIT: Duration = Duration::from_secs(2);
const PERSISTED_POLL: Duration = Duration::from_millis(20);

/// The least time between two re-checks of a held-back certificate's block:
/// each asks the execution layer, and the drain that calls it runs often.
const RECHECK_INTERVAL: Duration = Duration::from_millis(500);

/// The service's work on the block of a held-back entry certificate.
#[derive(Debug, Default)]
pub(super) struct WithheldEntry {
    /// Whether the operator was told that a certificate is held back.
    pub(super) said: bool,
    /// The block, wanted from the peers.
    pub(super) wish: Option<LockBlockWish>,
    /// A block not wanted from anybody any more: its import was refused.
    /// Taken back when it is imported after all.
    pub(super) given_up: Option<B256>,
    /// A block whose QC does not verify: no work is done for it. A second
    /// line only: a restored certificate that does not verify is dropped at
    /// the restore, so a withheld one has been verified once.
    pub(super) bad_qc: Option<B256>,
    /// When the proof was last tried.
    checked: Option<Instant>,
    /// When the execution layer was last asked for the block.
    layer_asked: Option<Instant>,
    /// The pause between two imports started from the body store.
    redrive: Option<StandingRedrive>,
}

/// Whether [`RECHECK_INTERVAL`] is over since `last`, which is now if so.
fn recheck_due(last: &mut Option<Instant>) -> bool {
    if last.is_some_and(|at| at.elapsed() < RECHECK_INTERVAL) {
        return false;
    }
    *last = Some(Instant::now());
    true
}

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
                self.release_withheld_entry(qc.block_hash);
            }
            Err(reason) => warn!(target: "n42.h2.node", lock_view = self.engine.locked_qc().view, qc_view = qc.view,
                block = %qc.block_hash, reason,
                "the journalled entry certificate's QC is above the restored lock, but its block is not proven durable and verified here; the restored lock stands"),
        }
    }

    /// `block`, the block of the journalled certificate's QC, is durable and
    /// verified here: raises the lock to the QC and ends the hold-back, both
    /// only when the QC verifies. When it does not, that will not change.
    fn release_withheld_entry(&mut self, block: B256) {
        lock_from_entry(&mut self.engine, block);
        self.halt_on_found_conflict();
        if !self.engine.release_withheld_entry(block) {
            self.withheld_entry.bad_qc = Some(block);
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
        if self.block_journal.is_none() || self.is_halted() || self.withheld_entry.bad_qc == Some(block) {
            return;
        }
        if self.imported.contains(&block) {
            self.withheld_entry.given_up = None;
        } else if self.withheld_entry.given_up == Some(block) {
            return;
        }
        if !self.imported.contains(&block)
            && !(recheck_due(&mut self.withheld_entry.layer_asked) && self.take_from_layer(block).await)
        {
            // Nobody may have it; asked for again until the hold-back ends.
            // A running catch-up fetches bodies itself.
            if self.catch_up.is_none() {
                self.fetch_withheld_block(block, Instant::now());
            }
            return;
        }
        if !recheck_due(&mut self.withheld_entry.checked) {
            return;
        }
        self.make_durable(block).await;
        match self.proven_durable(block).await {
            Ok(()) => {
                self.release_withheld_entry(block);
            }
            Err(reason) => debug!(target: "n42.h2.node", %block, reason, "the entry certificate stays held back"),
        }
        self.say_withheld_entry();
    }

    /// When [`Self::recheck_withheld_entry`] looks again though nothing
    /// arrives. Every look sets the time this is taken from, so a time already
    /// past wakes the loop once.
    pub(super) fn withheld_wake(&self) -> Option<Instant> {
        let withheld = &self.withheld_entry;
        let block = self.engine.withheld_entry_qc()?.block_hash;
        if self.block_journal.is_none() || self.is_halted() || withheld.bad_qc == Some(block) {
            return None;
        }
        let last = if self.imported.contains(&block) {
            withheld.checked
        } else if withheld.given_up == Some(block) {
            return None;
        } else {
            withheld.layer_asked
        };
        Some(last.map_or_else(Instant::now, |at| at + RECHECK_INTERVAL))
    }

    /// Whether `block` and every ancestor are durable here with this node's
    /// verdict, looked up now: journalled and verified down to a block that the
    /// execution layer has persisted on its canonical chain, or to genesis.
    pub(super) async fn proven_durable(&mut self, block: B256) -> Result<(), &'static str> {
        // The journalled run below the block, each with this node's verdict.
        // An ancestor may be known to the execution layer alone as well.
        let mut verified = HashMap::new();
        let mut current = block;
        while let Some((_, parent)) = self.block_journal.as_ref().and_then(|journal| journal.get(&current)) {
            if !(self.imported.contains(&current) || self.take_from_layer(current).await)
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
        Self::held_durably_and_verified(self.driver.execution_layer_arc(), self.identity.genesis_hash, block, &verified, persisted).await
    }

    /// A withheld certificate's block, or an ancestor, may be in the execution
    /// layer without this service knowing: a restart that lost the journal's
    /// copy, or a block above the persisted one. It is then imported as far as this service is concerned, as a
    /// restored lock's block is. Not a block that came with a snapshot: it
    /// was not executed here. Returns whether it was taken.
    async fn take_from_layer(&mut self, block: B256) -> bool {
        // An import under way reports itself.
        if self.driver.importing().any(|importing| *importing == block) {
            return false;
        }
        let el = self.driver.execution_layer_arc();
        let Ok(Some(held)) = el.block_by_hash(block).await else { return false };
        if !matches!(el.lowest_available_block().await, Ok(lowest) if held.header.number >= lowest) {
            return false;
        }
        self.remember_imported(block);
        let event = self.driver.imported_event(block).await;
        if let Err(err) = self.tell_engine(event) {
            report_engine_error(&err, "the withheld entry certificate's block", &mut self.fatal);
        }
        true
    }

    /// Imports the block of a withheld certificate when its body is here,
    /// else asks the peers for it by hash when the pause since the last time
    /// is over. Not once a commit at or above its height is known: the pull
    /// brings it, or it is a dead sibling.
    pub(super) fn fetch_withheld_block(&mut self, block: B256, now: Instant) {
        if self.imported_or_importing(&block) {
            return;
        }
        if self.body_is_here(&block) {
            // At the pause every road to an open block shares, when the block
            // or an ancestor whose body is here can run on an imported parent.
            if self.gates_unnamed() && self.importable_ancestor(block).is_some() {
                self.start_at_a_pause(block);
                return;
            }
            // Else the execution layer may know the parent: it is asked.
            let parent = self.block_headers.get(&block).map(|header| header.parent_hash);
            if StandingRedrive::due(&mut self.withheld_entry.redrive, block, parent, now) {
                self.payload_from_store(block);
                self.ready_bodies.push(block);
            }
            return;
        }
        if self.committed_reaches(&block) {
            return;
        }
        let mut wish = self.withheld_entry.wish.filter(|wish| wish.hash == block).unwrap_or_else(|| LockBlockWish::new(block));
        if wish.is_due(now) && self.ask_all_peers_by_hash(block, now) {
            wish.asked(now);
            debug!(target: "n42.h2.node", %block, asks = wish.asks, "asking peers for the block of the withheld entry certificate");
        }
        self.withheld_entry.wish = Some(wish);
    }

    /// Tells the operator once that a certificate is held back, with what
    /// follows from it, and once that it no longer is (ruling 52 (f)).
    fn say_withheld_entry(&mut self) {
        let withheld = self.engine.withheld_entry_qc();
        if withheld.is_some() == self.withheld_entry.said {
            return;
        }
        self.withheld_entry.said = withheld.is_some();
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
