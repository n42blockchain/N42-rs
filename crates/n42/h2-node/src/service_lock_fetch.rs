// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The body of the lock's block after a restart.
//!
//! A `CommitQC` raises the lock at a restart although its block is not held
//! here (ruling 49 (b)). Until the block is imported this node cannot build on
//! its lock or check a proposal that extends it, so the block is asked for by
//! hash from the first connected peers on, and again every
//! `BODY_REQUEST_INTERVAL` until it is here. It arrives and is imported as any
//! awaited body; a parent missing below it is asked for by
//! `request_missing_held_parent`.

use alloy_primitives::B256;
use n42_h2_execution::ExecutionLayer;
use tracing::info;

use super::{H2Service, ServiceEvent};

impl<E: ExecutionLayer> H2Service<E> {
    /// Remembers the restored lock's block as wanted when neither the block
    /// journal nor the execution layer has it.
    pub(super) async fn want_restored_lock_block(&mut self) {
        let hash = self.engine.locked_qc().block_hash;
        if hash == B256::ZERO || hash == self.identity.genesis_hash || self.lock_block_is_here(&hash) {
            return;
        }
        if !matches!(self.driver.execution_layer().block_by_hash(hash).await, Ok(Some(_))) {
            self.restored_lock_block = Some(hash);
        }
    }

    fn lock_block_is_here(&self, hash: &B256) -> bool {
        self.imported.contains(hash) || self.body_is_here(hash) || self.driver.importing().any(|importing| importing == hash)
    }

    /// Asks every connected peer for the wanted block, at most once per
    /// interval; not while a pull runs, which brings it.
    pub(super) fn request_restored_lock_block(&mut self, events: &mut Vec<ServiceEvent>) {
        let Some(hash) = self.restored_lock_block else { return };
        if self.imported.contains(&hash) {
            self.restored_lock_block = None;
            return;
        }
        if self.catch_up.is_some() || self.lock_block_is_here(&hash) {
            return;
        }
        let peers = self.transport.connected_peer_ids();
        if peers.is_empty() || !self.body_request_due(hash) {
            return;
        }
        self.await_body(hash);
        for peer in peers {
            self.transport.request_block(peer, hash);
        }
        info!(target: "n42.h2.node", block_hash = ?hash, lock_view = self.engine.locked_qc().view,
            "the restored lock's block is not held here; asking peers by hash");
        events.push(ServiceEvent::PayloadMissing { block_hash: hash });
    }
}
