// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Blocks nobody has named, in the service (Profile 1; the bookkeeping and
//! the reasons are in [`crate::unnamed_gate`]).
//!
//! Every body that arrives -- by the block topic, pushed, fetched by hash,
//! over the direct channel -- meets [`H2Service::takes_body`] after its header
//! passed the import rules, and every execution that is not a pull's meets
//! [`H2Service::may_execute`] just before the driver. Between them:
//! - a named block is stored and executed as before;
//! - the first block of a near view whose parent is here, and imported or on
//!   its way, takes the view's place and is executed ahead of its proposal,
//!   if that leaves an import slot to the named;
//! - any other waits, not stored, not fetched for, in no queue.
//!
//! [`H2Service::settle_unnamed`] runs with every drain: what was named
//! meanwhile leaves the wait, after its ancestors; what a certificate names
//! and is not here is asked for by hash.

use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_consensus::protocol::named_blocks::BlockName;
use n42_h2_execution::ExecutionLayer;
use tracing::{debug, info, warn};

use super::{H2Service, Header, PeerId, ServiceEvent, BODY_REQUEST_INTERVAL};
use crate::unnamed_gate::{Parked, SealPair, WANTED_PAUSE_MAX};

/// How far above the execution layer's tip a named block is asked for by
/// hash: half as many as this node keeps bodies, so that those of two branches
/// fit. The others follow as the tip rises, or come by the range pull.
fn want_above_tip() -> u64 {
    (super::remembered_bodies() as u64 / 2).max(1)
}
/// Parents one walk down from a certified block looks at.
const LINEAGE_WALK: usize = 1024;

impl<E: ExecutionLayer> H2Service<E> {
    /// Whether the rule is on.
    pub(super) const fn gates_unnamed(&self) -> bool {
        self.header_rules.is_profile1()
    }

    /// Whether a certificate stands behind `hash`: one names it, or names a
    /// descendant of it (or the journal held it).
    pub(super) fn is_certified(&self, hash: &B256) -> bool {
        self.engine.block_name(hash) == Some(BlockName::Certified) || self.unnamed.named_by_lineage(hash)
    }

    fn is_named(&self, hash: &B256) -> bool {
        self.engine.block_name(hash).is_some() || self.unnamed.named_by_lineage(hash)
    }

    /// Whether the body that arrived for `hash`, its header past the import
    /// rules, is to be stored and executed now. If not it waits, or was
    /// dropped, and the caller does nothing more with it.
    ///
    /// A body that is not the header's own is dropped first (the hash covers
    /// the header alone): it takes no place, no room and no wish from the one
    /// that is.
    pub(super) fn takes_body(&mut self, hash: B256, header: &Header, rlp: &[u8], from: Option<PeerId>) -> bool {
        self.takes_judged_body(hash, header, rlp, from, false)
    }

    /// [`Self::takes_body`]; `fits` when the body was found to be the
    /// header's own already, so that its root is not computed again.
    pub(super) fn takes_judged_body(
        &mut self,
        hash: B256,
        header: &Header,
        rlp: &[u8],
        from: Option<PeerId>,
        fits: bool,
    ) -> bool {
        if !self.gates_unnamed() {
            return true;
        }
        // The import rules read the extra data and checked the seal of the view
        // it names; without them there is no view to give a place of.
        let Ok(extra) = n42_h2_consensus::HeaderExtra::decode(&header.extra_data) else { return false };
        let near = self.engine.near_views();
        self.unnamed.advance(&near);
        if let Some(pair) = self.unnamed.note_seal(extra.view, hash, header, *near.start()) {
            warn!(target: "n42.h2.node", view = pair.view, first = ?pair.first.hash, second = ?pair.second.hash,
                "the leader of this view sealed two different blocks for it");
            metrics::counter!(crate::ops::METRIC_VIEWS_SEALED_TWICE_TOTAL).increment(1);
        }
        if self.unnamed.is_waiting(&hash) && !self.is_named(&hash) {
            return false;
        }
        // What needs no hash first: a body nothing can come of is only decoded.
        if !self.body_store.contains_key(&hash) && !self.body_matters(hash, extra.view, header, rlp.len(), &near) {
            if near.contains(&extra.view) && !self.imported.contains(&hash) {
                self.unnamed.note_dropped(hash);
            }
            return false;
        }
        // A stored body was checked, and a block has one body: compared, not
        // hashed.
        let own = match self.body_store.get(&hash) {
            Some(held) => held[..] == *rlp,
            None => fits || self.body_fits(rlp),
        };
        if !own {
            self.note_wrong_copy(hash, from);
            return false;
        }
        if self.body_store.contains_key(&hash)
            || self.imported.contains(&hash)
            || self.driver.is_importing(&hash)
            || self.is_named(&hash)
            || self.unnamed.may_start(&hash)
        {
            return true;
        }
        if self.unnamed_may_run(extra.view, header) {
            self.give_place(extra.view, hash);
            return true;
        }
        let parked = self.unnamed.park(hash, extra.view, header, rlp, *near.start());
        debug!(target: "n42.h2.node", block_hash = ?hash, view = extra.view, number = header.number, ?parked,
            near_from = *near.start(), near_to = *near.end(),
            "a block no message has named; it waits to be named");
        debug_assert!(parked == Parked::Dropped || self.unnamed.is_waiting(&hash));
        false
    }

    /// Whether a true body of `hash`, not stored, would be stored or kept
    /// waiting: not one of an imported block nobody asked for, nor of an
    /// unnamed one that can neither run now nor wait.
    fn body_matters(&self, hash: B256, view: u64, header: &Header, len: usize, near: &RangeInclusive<u64>) -> bool {
        if self.imported.contains(&hash) {
            return self.awaiting_bodies.contains(&hash);
        }
        self.driver.is_importing(&hash)
            || self.is_named(&hash)
            || self.unnamed.may_start(&hash)
            || self.unnamed_may_run(view, header)
            || self.unnamed.may_wait(view, len, near)
    }

    /// Whether `rlp` is the one body of its block.
    fn body_fits(&self, rlp: &[u8]) -> bool {
        #[cfg(test)]
        self.bodies_hashed.set(self.bodies_hashed.get() + 1);
        let limits = self.header_rules.body_limits();
        n42_h2_consensus::decode_bound_block_body(rlp, self.header_profile, self.profile1_body(), limits).is_ok()
    }

    /// The transport had no room for a body of `hash`: asked for as soon as the
    /// block is named, or now if it is.
    pub(super) fn note_body_dropped(&mut self, hash: B256) {
        if self.gates_unnamed() && !self.has_block(&hash) {
            self.unnamed.note_dropped(hash);
        }
    }

    /// `from` sent other transactions under `hash`: a named block that is not
    /// here is asked for further, first of the others.
    pub(super) fn note_wrong_copy(&mut self, hash: B256, from: Option<PeerId>) {
        debug!(target: "n42.h2.node", block_hash = ?hash, peer = ?from, "dropped a body that is not its header's");
        if !self.is_named(&hash) || self.has_block(&hash) {
            return;
        }
        let certified = self.is_certified(&hash);
        self.unnamed.want(hash, Instant::now() + self.body_grace, BODY_REQUEST_INTERVAL, certified);
        if let Some(peer) = from {
            self.unnamed.note_wrong(&hash, peer);
        }
    }

    /// The execution layer found `hash` invalid and its body was forgotten.
    /// Another copy is asked for unless `body` was the block's own: then every
    /// other copy is the same block, refused again, and none is asked for any
    /// more. A commit at its height still brings it by the pull. Without a
    /// `verdict` (the import was dropped before its execution) nothing is held
    /// against the block.
    pub(super) fn named_block_rejected(&mut self, hash: B256, body: Option<&alloy_primitives::Bytes>, verdict: bool) {
        if !self.gates_unnamed() || !self.is_named(&hash) {
            return;
        }
        if !body.is_some_and(|body| self.body_fits(body)) {
            self.note_wrong_copy(hash, None);
        } else if verdict {
            debug!(target: "n42.h2.node", block_hash = ?hash, "a named block is invalid with its own body; not asked for again");
            self.unnamed.refuse(hash);
        }
    }

    /// The body of a named block is missing and asked for on the roads every
    /// chain has: here the asking does not end before it is there.
    pub(super) fn keep_asking(&mut self, hash: B256) {
        if self.gates_unnamed() && !self.has_block(&hash) {
            let certified = self.is_certified(&hash);
            let now = Instant::now();
            // One dropped here is on no other road.
            let dropped = self.unnamed.dropped().any(|gone| *gone == hash);
            self.unnamed.want(hash, now + BODY_REQUEST_INTERVAL, BODY_REQUEST_INTERVAL, certified);
            if dropped {
                self.unnamed.hurry(&hash, now);
            }
        }
    }

    /// Whether an unnamed block of `view` may be executed now: the view is
    /// near and has had none, the parent was there to check the header
    /// against and is executed or on its way, and a slot stays free of the
    /// unnamed (with one slot in all, no other unnamed block is in it).
    fn unnamed_may_run(&self, view: u64, header: &Header) -> bool {
        let parent = &header.parent_hash;
        // Genesis is held by every node and its header by none of them here:
        // block 1 is checked by its own fields alone, as on every road.
        self.unnamed.has_place(view, &self.engine.near_views())
            && (self.block_headers.contains_key(parent) || *parent == self.identity.genesis_hash)
            && (self.imported.contains(parent)
                || self.driver.head() == *parent
                || self.on_its_way(parent))
            && self.unnamed_running() < self.driver.import_slots(header.timestamp).saturating_sub(1).max(1)
    }

    /// Whether `hash` is importing, queued for it, or about to be.
    fn on_its_way(&self, hash: &B256) -> bool {
        self.driver.is_importing(hash)
            || self.driver.importing().any(|importing| importing == hash)
            || self.ready_bodies.contains(hash)
    }

    fn unnamed_running(&self) -> usize {
        self.unnamed
            .spare()
            .iter()
            .filter(|hash| (self.on_its_way(hash) || self.driver.import_retry_pending(hash)) && !self.is_named(hash))
            .count()
    }

    fn give_place(&mut self, view: u64, hash: B256) {
        self.unnamed.take_place(view, hash);
        self.unnamed.mark_spare(hash);
        self.driver.set_spare(hash, true);
    }

    /// Whether `hash` may be handed to the execution layer now; every
    /// execution but a pull's asks. A named block that waits is stored first.
    pub(super) fn may_execute(&mut self, hash: B256) -> bool {
        if !self.gates_unnamed() || self.unnamed.may_start(&hash) {
            return true;
        }
        if self.is_named(&hash) {
            self.want_certified_parent(&hash);
            self.end_spare(hash);
            if self.store_waiting(hash) {
                // It runs now, not once more from the queue.
                self.ready_bodies.retain(|ready| *ready != hash);
            }
            return true;
        }
        debug!(target: "n42.h2.node", block_hash = ?hash, "not executed: no message has named this block");
        false
    }

    /// Whether the fleet may be asked for the body of `hash`.
    pub(super) fn may_fetch(&self, hash: &B256) -> bool {
        !self.gates_unnamed() || self.is_named(hash)
    }

    /// Whether the missing parent `hash` of a block may be asked for: a
    /// proposal does not name its block's parent, only a certificate does.
    pub(super) fn may_fetch_parent(&self, hash: &B256) -> bool {
        !self.gates_unnamed() || self.is_certified(hash)
    }

    /// `hash` was named: its body leaves the room of the unnamed.
    fn end_spare(&mut self, hash: B256) {
        self.unnamed.end_spare(&hash);
        self.driver.set_spare(hash, false);
    }

    /// Stores a block that waited, as its road would have, and queues its
    /// import. `false` when it did not wait or does not pass the rules.
    fn store_waiting(&mut self, hash: B256) -> bool {
        let Some(block) = self.unnamed.unpark(&hash) else { return false };
        // Its parent may have come since: the rules against it are checked now.
        if let Some(reason) = self.profile1_header_refusal(&block.header, Some(block.rlp.len()), false) {
            self.note_block_refused(hash, &reason);
            debug!(target: "n42.h2.node", block_hash = ?hash, %reason, "dropped a waiting block profile 1 refuses");
            return false;
        }
        if n42_h2_execution::body_once() {
            // The seal was checked when the block came.
            self.prescreened_seals.borrow_mut().insert(hash);
            if let Err(err) = self.accept_body_once(block.rlp, None) {
                debug!(target: "n42.h2.node", block_hash = ?hash, %err, "dropped a waiting block that does not read");
                return false;
            }
        } else {
            match self.decode_body_shared(&block.rlp) {
                Ok(decoded) => {
                    self.remember_block(hash, &decoded.header);
                    self.remember_body(hash, block.rlp);
                    self.driver.cache_payload(hash, decoded.execution_data());
                }
                Err(err) => {
                    debug!(target: "n42.h2.node", block_hash = ?hash, %err, "dropped a waiting block that does not read");
                    return false;
                }
            }
        }
        self.received_bodies.push(hash);
        self.import_eagerly(hash);
        true
    }

    /// `from` has a certificate behind it: so has every ancestor of it. Walks
    /// down to what is imported, or to the first header that is not here, and
    /// asks for what is missing; the walk goes on when that header comes.
    pub(super) fn name_ancestors(&mut self, from: B256) {
        if !self.gates_unnamed() {
            return;
        }
        let mut cursor = from;
        for _ in 0..LINEAGE_WALK {
            let header = self
                .block_headers
                .get(&cursor)
                .or_else(|| self.unnamed.waiting().find(|block| block.hash == cursor).map(|block| &block.header));
            let Some((number, parent)) = header.map(|header| (header.number, header.parent_hash)) else {
                return;
            };
            if number <= 1 || parent == self.identity.genesis_hash || self.imported.contains(&parent) {
                return;
            }
            if !self.unnamed.name_by_lineage(parent) {
                return;
            }
            self.want_block(parent, Some(number - 1));
            cursor = parent;
        }
    }

    /// The header of `hash` was remembered.
    pub(super) fn header_came(&mut self, hash: B256) {
        if self.gates_unnamed() && self.is_certified(&hash) {
            if let Some(number) = self.block_numbers.get(&hash).copied() {
                self.unnamed.open(number, hash);
            }
            self.name_ancestors(hash);
        }
    }

    /// `hash`, a named block, is to be executed: its parent, when a
    /// certificate stands behind it, is wanted however high the tip is on
    /// another branch.
    fn want_certified_parent(&mut self, hash: &B256) {
        let Some((number, parent)) = self.block_headers.get(hash).map(|header| (header.number, header.parent_hash))
        else {
            return;
        };
        if number > 1 && self.is_named(hash) && self.is_certified(&parent) {
            self.want_block(parent, Some(number - 1));
        }
    }

    /// Whether `hash` needs no fetch: imported, on its way, or its body here.
    fn has_block(&self, hash: &B256) -> bool {
        *hash == self.identity.genesis_hash
            || self.imported.contains(hash)
            || self.body_is_here(hash)
            || self.unnamed.is_waiting(hash)
            || self.on_its_way(hash)
    }

    /// `hash` is named: asked for by hash if it is not here. One that was
    /// dropped here is asked for at once, any other after the grace a body
    /// on its way gets.
    ///
    /// One of known height is remembered besides, for when the tip comes near
    /// or its body is lost.
    pub(super) fn want_block(&mut self, hash: B256, number: Option<u64>) {
        if self.imported.contains(&hash) || hash == self.identity.genesis_hash {
            return;
        }
        if let Some(number) = number
            && self.is_certified(&hash)
        {
            self.unnamed.open(number, hash);
        }
        let far = match (number, self.settled_tip()) {
            (Some(number), Some(tip)) => number > tip.saturating_add(want_above_tip()),
            _ => false,
        };
        if far || self.has_block(&hash) {
            return;
        }
        let now = Instant::now();
        let dropped = self.unnamed.dropped().any(|gone| *gone == hash);
        let certified = self.is_certified(&hash);
        self.unnamed.want(hash, if dropped { now } else { now + self.body_grace }, BODY_REQUEST_INTERVAL, certified);
        if dropped {
            self.unnamed.hurry(&hash, now);
        }
    }

    /// Settles what was named since the last call, and what may run now.
    /// Returns whether anything moved: an import was queued, or a block left the
    /// wait. Each does so once, so calling again until nothing moves ends.
    pub(super) async fn settle_unnamed(&mut self, events: &mut Vec<ServiceEvent>) -> bool {
        if !self.gates_unnamed() || self.safety_halt.is_some() {
            return false;
        }
        self.unnamed.advance(&self.engine.near_views());
        for hash in self.unnamed.spare().iter().copied().collect::<Vec<_>>() {
            if self.is_named(&hash) || !(self.body_is_here(&hash) || self.on_its_way(&hash)) {
                self.end_spare(hash);
            }
        }
        for hash in self.engine.take_newly_certified() {
            self.want_block(hash, self.block_numbers.get(&hash).copied());
            self.name_ancestors(hash);
        }
        for hash in self.unnamed.dropped().copied().collect::<Vec<_>>() {
            if self.is_named(&hash) {
                self.want_block(hash, None);
            }
        }
        let mut moved = false;
        let (imported, committed) = (&self.imported, self.committed_height.unwrap_or(0));
        self.unnamed.close(|number, hash| number <= committed || imported.contains(hash));
        if let Some(tip) = self.settled_tip() {
            for (number, hash) in self.unnamed.open_up_to(tip.saturating_add(want_above_tip())) {
                if self.body_is_here(&hash) {
                    // It may have come far above the tip and be held no more
                    // (a pull's bodies pushed it out of the store, the driver
                    // still has it): no event would start it.
                    if !self.on_its_way(&hash) {
                        moved |= self.start_at_a_pause(hash);
                    }
                } else {
                    self.want_block(hash, Some(number));
                }
            }
        }
        // The lower block first: an ancestor before its descendant.
        let mut named: Vec<(u64, B256)> = self
            .unnamed
            .waiting()
            .filter(|block| self.is_named(&block.hash))
            .map(|block| (block.header.number, block.hash))
            .collect();
        named.sort_unstable();
        for (number, hash) in named {
            info!(target: "n42.h2.node", block_hash = ?hash, number, "a waiting block was named; importing it");
            self.store_waiting(hash);
            moved = true;
        }
        let turn: Vec<(B256, u64, Header)> = self
            .unnamed
            .waiting()
            .filter(|block| self.unnamed_may_run(block.view, &block.header))
            .map(|block| (block.hash, block.view, block.header.clone()))
            .collect();
        for (hash, view, header) in turn {
            // The one before it may have taken the view or the slot; one the
            // rules against its parent refuse takes no place.
            if !self.unnamed_may_run(view, &header) {
                continue;
            }
            if let Some(reason) = self.profile1_header_refusal(&header, None, false) {
                self.unnamed.unpark(&hash);
                moved = true;
                self.note_block_refused(hash, &reason);
                continue;
            }
            self.give_place(view, hash);
            self.store_waiting(hash);
            moved = true;
        }
        self.ask_for_wanted(events).await;
        moved
    }

    /// [`Self::import_unimported_ancestor`] for the roads that come back after
    /// every import. One may end with the block no nearer (executed and
    /// refused a vote, or its payload gone), so on Profile 1 a pause has to
    /// pass before the next. Returns whether an import was queued.
    pub(super) fn start_at_a_pause(&mut self, hash: B256) -> bool {
        if self.gates_unnamed() {
            let Some(ancestor) = self.importable_ancestor(hash) else { return false };
            if !self.unnamed.start_due(ancestor, Instant::now()) {
                return false;
            }
            self.payload_from_store(ancestor);
        }
        self.import_unimported_ancestor(hash)
    }

    /// Hands the driver the stored body of `hash` when it has none: the store
    /// also keeps bodies that never went there, or that it let go, and a
    /// peer's copy of a stored body is not looked at.
    pub(super) fn payload_from_store(&mut self, hash: B256) {
        if self.driver.has_payload(&hash) || self.driver.has_body(&hash) {
            return;
        }
        let Some(body) = self.body_store.get(&hash).map(|body| body.to_shared()) else { return };
        match self.decode_body_shared(&body) {
            Ok(block) => self.driver.cache_payload(hash, block.execution_data()),
            Err(err) => debug!(target: "n42.h2.node", block_hash = ?hash, %err, "a stored body does not read"),
        }
    }

    /// Whether a block that is not here needs no more asking: nothing names it
    /// any longer, only proposals of views long over do (the height of a block
    /// nobody has is not known, and a leader can name one that never was), or
    /// a commit at or above its height is known (the pull brings it, or it is
    /// a dead sibling).
    fn want_is_over(&self, hash: &B256) -> bool {
        !self.is_named(hash)
            || (!self.is_certified(hash) && self.engine.proposals_are_over(hash))
            || self
                .block_numbers
                .get(hash)
                .is_some_and(|number| self.committed_height.is_some_and(|committed| committed >= *number))
    }

    /// The height of `hash` if it is known and too far above the tip to be
    /// asked for now. Every block of that height is, on any branch.
    pub(super) fn too_far_to_ask(&self, hash: &B256) -> Option<u64> {
        let (number, tip) = (*self.block_numbers.get(hash)?, self.settled_tip()?);
        (number > tip.saturating_add(want_above_tip())).then_some(number)
    }

    /// Asks every connected peer for the named blocks that are due. While a
    /// pull runs, which brings the certified chain itself, only for those long
    /// due.
    async fn ask_for_wanted(&mut self, events: &mut Vec<ServiceEvent>) {
        let now = Instant::now();
        let patience = self.pull_patience();
        for hash in self.unnamed.wanted() {
            if self.has_block(&hash) || self.want_is_over(&hash) {
                self.unnamed.end_want(&hash);
                continue;
            }
            // Wanted again when the tip comes near.
            if let Some(number) = self.too_far_to_ask(&hash) {
                if self.is_certified(&hash) {
                    self.unnamed.open(number, hash);
                }
                self.unnamed.end_want(&hash);
                continue;
            }
            if !self.unnamed.want_due(&hash, now, patience) {
                continue;
            }
            // After a restart the layer may hold what this process never saw.
            if self.unnamed.look_up(&hash)
                && matches!(self.driver.execution_layer().block_by_hash(hash).await, Ok(Some(_)))
            {
                self.unnamed.end_want(&hash);
                self.unnamed.close(|_, open| *open == hash);
                continue;
            }
            let mut peers = self.transport.connected_peer_ids();
            if peers.is_empty() {
                continue;
            }
            // Another road has just asked.
            if !self.body_request_due(hash) {
                self.unnamed.want_later(&hash, now + BODY_REQUEST_INTERVAL);
                continue;
            }
            // Who sent a wrong copy is left out once, if there is another: a
            // peer that only passed it on may have the true one next time.
            let others: Vec<PeerId> =
                peers.iter().filter(|peer| !self.unnamed.sent_wrong(&hash, peer)).copied().collect();
            if !others.is_empty() {
                peers = others;
            }
            self.unnamed.note_asked(&hash, now);
            self.await_body(hash);
            for peer in peers {
                self.request_body(peer, hash);
            }
            info!(target: "n42.h2.node", block_hash = ?hash, "a named block is not here; asking peers by hash");
            events.push(ServiceEvent::PayloadMissing { block_hash: hash });
        }
    }

    /// How long past its time a wish waits for the pull that runs, if one does.
    const fn pull_patience(&self) -> Duration {
        if self.catch_up.is_some() { WANTED_PAUSE_MAX } else { Duration::ZERO }
    }

    /// When the loop has to wake for [`Self::ask_for_wanted`]: not while there
    /// is nobody to ask, nor on a halted node, which asks no more.
    pub(super) fn next_unnamed_wake(&self) -> Option<Instant> {
        if self.safety_halt.is_some() || self.transport.connected_peer_ids().is_empty() {
            return None;
        }
        self.unnamed.next_want().map(|at| at + self.pull_patience())
    }

    /// The views whose leader sealed two different blocks, as this node saw
    /// them: evidence for the operator, nothing acts on it.
    pub fn seal_pairs(&self) -> Vec<SealPair> {
        self.unnamed.pairs().cloned().collect()
    }
}
