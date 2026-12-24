// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Judged bodies in the service (Profile 1; [`n42_h2_net::body_check`]), and
//! what follows a wrong one: it is an error of the bytes, never of the block
//! hash. The peer that sent it is counted and named, not paused and not
//! disconnected; a range it answered with one goes on with another peer, and
//! it is asked last for a while.

use std::time::{Duration, Instant};

use alloy_primitives::{Bytes, B256};
use n42_h2_execution::ExecutionLayer;
use n42_h2_net::{BlockChunk, BodyRoad, CheckedBody, RangeRequest, RawGossipBlock};
use tracing::{debug, info, warn};

use super::{H2Service, Header, PeerId, Served, ServiceEvent};
use crate::sync_pipeline::ASKED_LAST;

/// Wrong bodies are named at most once in this long.
const WRONG_BODY_LINE_EVERY: Duration = Duration::from_secs(10);

/// The wrong bodies this node was sent.
#[derive(Debug, Default)]
pub(super) struct WrongBodies {
    total: u64,
    named_at: Option<Instant>,
}

/// The bytes of a range's blocks up to which their transactions roots are
/// computed on the loop.
const ROOTS_ON_LOOP: usize = 512 << 10;

/// The transactions roots of pulled bodies, computed off the loop.
#[derive(Debug, Default)]
pub(super) struct PulledRoots {
    /// The bodies judged, and whether each has its header's root. Held, so that
    /// their address says which they are.
    judged: Vec<(Bytes, bool)>,
    /// The ranges being judged.
    under_way: usize,
}

impl PulledRoots {
    /// Whether blocks of a pull are being judged.
    pub(super) const fn under_way(&self) -> bool {
        self.under_way > 0
    }

    /// The pull is over: what is left of it is not needed.
    pub(super) fn forget(&mut self) {
        self.judged.clear();
    }

    #[cfg(test)]
    pub(super) const fn is_empty(&self) -> bool {
        self.judged.is_empty()
    }

    fn note(&mut self, judged: Vec<(Bytes, bool)>) {
        // Nobody else has it any more: its range was dropped.
        self.judged.retain(|(rlp, _)| !rlp.0.is_unique());
        self.judged.extend(judged);
    }

    /// The verdict on these very bytes, once.
    fn take(&mut self, rlp: &Bytes) -> Option<bool> {
        let same = |(known, _): &(Bytes, bool)| known.as_ptr() == rlp.as_ptr() && known.len() == rlp.len();
        let at = self.judged.iter().position(same)?;
        Some(self.judged.swap_remove(at).1)
    }
}

/// Whether `transactions` are those of `header`.
fn has_its_transactions(header: &Header, transactions: &[Bytes]) -> bool {
    alloy_consensus::proofs::ordered_trie_root_encoded(transactions) == header.transactions_root
}

impl<E: ExecutionLayer> H2Service<E> {
    /// The answer to a range, or a refusal. On Profile 1 the transactions roots
    /// of one with more than [`ROOTS_ON_LOOP`] bytes are computed on the
    /// blocking pool first; it comes back as [`Served::Pulled`].
    pub(super) fn range_came(&mut self, peer: PeerId, request: RangeRequest, reply: Result<Vec<BlockChunk>, String>) {
        match reply {
            Ok(chunks)
                if self.header_rules.is_profile1()
                    && chunks.iter().map(|chunk| chunk.rlp.len()).sum::<usize>() > ROOTS_ON_LOOP =>
            {
                self.judge_apart(peer, request, chunks);
            }
            reply => self.take_range(peer, request, reply),
        }
    }

    fn judge_apart(&mut self, peer: PeerId, request: RangeRequest, chunks: Vec<BlockChunk>) {
        self.pulled_roots.under_way += 1;
        let (profile, back) = (self.header_profile, self.served_txns.0.clone());
        let limits = self.header_rules.body_limits();
        tokio::task::spawn_blocking(move || {
            let judge = |chunk: &BlockChunk| {
                let rlp = &chunk.rlp;
                // One that does not read is the loop's to refuse.
                let read = n42_h2_consensus::decode_raw_block_body_within(rlp, Some(rlp), profile, true, limits);
                read.ok().map(|block| (rlp.clone(), has_its_transactions(&block.header, &block.transactions)))
            };
            let judge_all = || chunks.iter().filter_map(judge).collect();
            // Without a verdict the loop computes the root itself.
            let judged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(judge_all)).unwrap_or_default();
            // A closed channel (shutdown) just ends it.
            let _ = back.blocking_send(Served::Pulled { peer, request, chunks, judged });
        });
    }

    /// A range judged off the loop is back. With its pull over, nothing of it
    /// is kept.
    pub(super) fn range_judged(
        &mut self,
        peer: PeerId,
        request: RangeRequest,
        chunks: Vec<BlockChunk>,
        judged: Vec<(Bytes, bool)>,
    ) {
        self.pulled_roots.under_way -= 1;
        if self.catch_up.is_none() {
            return;
        }
        self.pulled_roots.note(judged);
        self.take_range(peer, request, Ok(chunks));
    }

    /// A body whose header, seal and lists were checked on its way here: as
    /// one that arrives unjudged, without checking those again.
    pub(super) fn take_checked_body(&mut self, road: BodyRoad, body: CheckedBody) {
        self.keep_checked_body(road, body, n42_h2_execution::body_once());
    }

    /// [`Self::take_checked_body`]; `once`: the execution layer is handed the
    /// body as it came, not a payload.
    pub(super) fn keep_checked_body(&mut self, road: BodyRoad, body: CheckedBody, once: bool) {
        if self.safety_halt.is_some() {
            return;
        }
        let CheckedBody { block, rlp } = body;
        let hash = block.block_hash;
        let number = block.header.number;
        if matches!(road, BodyRoad::Fetched { .. }) && self.body_store.contains_key(&hash) {
            debug!(target: "n42.h2.node", ?road, "a requested block this node no longer needs");
            return;
        }
        // What only this node's own state can say: the parent, the QC's place.
        if let Some(reason) = self.profile1_header_refusal(&block.header, Some(rlp.len()), false) {
            self.note_block_refused(hash, &reason);
            debug!(target: "n42.h2.node", block_hash = ?hash, ?road, %reason, "dropped a block body refused by profile 1");
            return;
        }
        if let Some(peer) = road.sender() {
            self.note_peer_height(peer, number);
        }
        if !self.takes_judged_body(hash, &block.header, &rlp, road.sender(), true) {
            return;
        }
        let stored = self.body_store.contains_key(&hash);
        if stored && matches!(road, BodyRoad::Push { .. }) {
            return;
        }
        let txs = block.transactions.len();
        if !stored {
            self.remember_block(hash, &block.header);
            // Its header may show the conflict: nothing of the block is kept.
            if self.safety_halt.is_some() {
                return;
            }
            self.remember_body(hash, rlp.clone());
        }
        if !self.driver.has_payload(&hash) && !self.driver.has_body(&hash) {
            if once {
                self.driver.cache_body(n42_h2_execution::ForeignBody {
                    block_hash: hash,
                    number,
                    timestamp: block.header.timestamp,
                    profile: self.header_profile,
                    rlp,
                    compact: false,
                    source: None,
                });
            } else {
                self.driver.cache_payload(hash, block.execution_data());
            }
        }
        match road {
            BodyRoad::Fetched { .. } => self.import_eagerly(hash),
            BodyRoad::Topic { .. } | BodyRoad::Push { .. } => self.import_unsolicited(hash, number),
        }
        if matches!(road, BodyRoad::Topic { .. }) {
            self.body_arrived.insert(hash, Instant::now());
            info!(target: "n42.h2.node", block_hash = ?hash, txs, "block body received");
        }
        self.received_bodies.push(hash);
    }

    /// `peer` delivered a body that is wrong. A named block that is not here
    /// is asked for further, of the others first.
    pub(super) fn wrong_body_came(&mut self, peer: PeerId, road: BodyRoad, block_hash: Option<B256>, reason: &str) {
        self.count_wrong_body(peer, reason);
        let wanted = match road {
            BodyRoad::Fetched { hash, .. } => Some(hash),
            BodyRoad::Topic { .. } | BodyRoad::Push { .. } => block_hash,
        };
        if let Some(hash) = wanted {
            self.note_wrong_copy(hash, Some(peer));
        }
    }

    fn count_wrong_body(&mut self, peer: PeerId, reason: &str) {
        metrics::counter!(crate::ops::METRIC_WRONG_BODIES_TOTAL).increment(1);
        self.wrong_bodies.total += 1;
        if self.wrong_bodies.named_at.is_none_or(|at| at.elapsed() >= WRONG_BODY_LINE_EVERY) {
            self.wrong_bodies.named_at = Some(Instant::now());
            warn!(target: "n42.h2.node", %peer, reason, total = self.wrong_bodies.total, "a peer sent a wrong block body");
        }
    }

    /// Why a pulled `block`, read from `rlp`, is not the body of its own header,
    /// on Profile 1. The rewards were checked when it was decoded.
    pub(super) fn pulled_body_unbound(&mut self, block: &RawGossipBlock, rlp: &Bytes) -> Option<&'static str> {
        if !self.header_rules.is_profile1() {
            return None;
        }
        let holds =
            self.pulled_roots.take(rlp).unwrap_or_else(|| has_its_transactions(&block.header, &block.transactions));
        (!holds).then_some("block transactions root mismatch")
    }

    /// `peer` answered a range with a wrong body at `number`, `rest` blocks
    /// before the end of its answer: the pull goes on at once from that block
    /// with another peer, and `peer` is asked last for [`ASKED_LAST`]. With
    /// no other peer to ask it is asked again after a pause. `later` are the
    /// answers behind this one.
    pub(super) fn range_body_wrong(
        &mut self,
        peer: PeerId,
        number: u64,
        rest: u64,
        reason: &str,
        later: Vec<(PeerId, RangeRequest, Vec<BlockChunk>)>,
        events: &mut Vec<ServiceEvent>,
    ) {
        self.count_wrong_body(peer, reason);
        let now = Instant::now();
        self.asked_last.insert(peer, now + ASKED_LAST);
        if let Some(sched) = self.catch_up.as_mut().and_then(|c| c.sched.as_mut()) {
            sched.set_aside(peer, (number, rest), now);
            for (from, request, chunks) in later {
                if from == peer {
                    sched.give_back(request.start, chunks.len() as u64);
                } else {
                    sched.put_back(from, request.start, chunks);
                }
            }
            info!(target: "n42.h2.node", %peer, number, "a pulled body was wrong; its range goes to the others");
            self.pipeline_assign();
            return;
        }
        let other = self
            .pipeline_peers()
            .into_iter()
            .filter(|(other, height)| *height >= number && !self.asked_last.contains_key(other))
            .max_by_key(|(_, height)| *height);
        if let Some((other, _)) = other
            && let Some(catch_up) = self.catch_up.as_mut()
        {
            info!(target: "n42.h2.node", %peer, %other, number, "a pulled body was wrong; the pull goes on with another peer");
            catch_up.peer = other;
            catch_up.busy = 0;
            self.request_next_range();
            return;
        }
        // The end of a pull lowers the peer's height to what it served; this
        // peer still has the rest, and is asked for it after the pause.
        let known = self.peer_heights.get(&peer).copied();
        self.finish_catch_up(events, false);
        if let Some(known) = known {
            self.peer_heights.insert(peer, known);
        }
    }
}
