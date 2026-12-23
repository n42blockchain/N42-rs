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
//! Whatever cannot be established leaves the restored lock as it is; the
//! engine adopts the QC again when a peer's message carries it. This is
//! decided once, at the start.
//!
//! [`ConsensusEvent::BlockImported`]: n42_h2_consensus::ConsensusEvent::BlockImported

use std::collections::HashMap;
use std::time::Duration;

use alloy_primitives::B256;
use n42_h2_execution::{ExecutionLayer, PersistedHeight};
use tracing::warn;

use super::H2Service;
use crate::cp1_anchor::lock_from_entry;

/// How long, and how often, the execution layer's persisted block is waited
/// for when it is not known yet: its poller starts just before the replay.
const PERSISTED_WAIT: Duration = Duration::from_secs(2);
const PERSISTED_POLL: Duration = Duration::from_millis(20);

impl<E: ExecutionLayer> H2Service<E> {
    /// Raises the lock to the journalled entry certificate's QC when its
    /// block and every ancestor are held here durably and verified (see the
    /// module docs); otherwise the restored lock stands and the QC is only
    /// logged. `verified` maps each journalled block that replayed with a
    /// passed verdict to its parent. Runs once, before the loop: nothing is signed yet.
    pub(super) async fn lock_from_held_entry(&mut self, verified: &HashMap<B256, B256>) {
        let Some(qc) = self.engine.entry_qc_above_lock().cloned() else { return };
        let persisted = self.wait_for_persisted_height().await;
        match self.held_durably_and_verified(qc.block_hash, verified, persisted).await {
            Ok(()) => {
                lock_from_entry(&mut self.engine, qc.block_hash);
            }
            Err(reason) => warn!(target: "n42.h2.node", lock_view = self.engine.locked_qc().view, qc_view = qc.view,
                block = %qc.block_hash, reason,
                "the journalled entry certificate's QC is above the restored lock, but its block is not proven durable and verified here; the restored lock stands"),
        }
    }

    async fn held_durably_and_verified(
        &self,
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
        if current == self.identity.genesis_hash {
            return Ok(());
        }
        let el = self.driver.execution_layer();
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
