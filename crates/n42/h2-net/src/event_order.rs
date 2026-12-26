// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The order in which the caller is given what the network brought.
//!
//! The swarm yields one stream: a vote behind two hundred transaction
//! batches is read after them. Here the stream is read a little ahead and
//! split in two queues, consensus and the rest, and the caller is given
//! consensus first. Within one queue the order is the swarm's, so what one
//! peer sent of one kind keeps its order.
//!
//! Neither queue holds up the other: after [`CONSENSUS_RUN`] consensus events
//! in a row one of the rest goes out, so requests are still answered and
//! bodies still arrive however many consensus messages come in.
//!
//! The rest is bounded, in events and in bytes. At the bound a *gossiped*
//! event is dropped, which costs a delay and never a block: a body is fetched
//! by hash when a proposal names it, and transactions are best effort. A body
//! nobody asked for, pushed or gossiped, goes the same way; a judged one leaves
//! its hash. Once the queue is half full, each peer has a bound
//! of its own for transaction messages ([`TXS_PER_PEER`]), so that one peer's do
//! not fill it.
//!
//! An answer to a request of this node has a bound of its own kind, and none
//! stops the reading either:
//! - a body asked for by hash: past [`ANSWERS_BYTES`] the first answer for each
//!   hash is taken and further ones are dropped. Past [`FIRST_ANSWERS_BYTES`]
//!   the oldest gives way, but not one the caller named
//!   ([`EventOrder::keep_bodies`]);
//! - a range: past [`REST_BYTES`] it becomes [`TransportEvent::RangeNoRoom`];
//! - named transactions: past [`TXNS_BYTES`] they become a failed request;
//! - a commit QC is always taken: a pull asks for one, once.
//!
//! One range and one list of transactions is always taken, whatever its size.
//! A request of a peer is kept while the peer waits for the answer. It holds
//! its stream until then, and a connection has at most 100 of one protocol, so
//! those kept are at most 632 a connection. One whose stream has ended (its
//! time is up, or the connection closed) is forgotten and not handed out.
//! Requests do not count towards [`HARD_CAPACITY`], the events past which the
//! swarm is not read ahead.

use std::collections::{HashMap, VecDeque};

use alloy_primitives::B256;
use libp2p::PeerId;

use crate::body_check::BodyRoad;
use crate::transport::TransportEvent;

/// Swarm events read ahead per event handed out.
pub(crate) const READ_AHEAD: usize = 64;

/// Consensus events handed out in a row while something else waits.
const CONSENSUS_RUN: usize = 16;

/// Events of the rest above which a gossiped one is dropped.
const REST_CAPACITY: usize = 2048;

/// Transaction messages of one peer that wait in a queue more than half full,
/// an eighth of it, and
/// their payload bytes, an eighth of those of all gossip.
const TXS_PER_PEER: usize = REST_CAPACITY / 8;
const TX_BYTES_PER_PEER: usize = REST_BYTES / 8;

/// Payload bytes of one kind (gossip and pushes, bodies by hash, ranges) held
/// in the rest above which another gives way. One payload is always taken,
/// whatever its size.
pub(crate) const REST_BYTES: usize = 256 << 20;

/// The same of named transactions: two of the largest answers.
const TXNS_BYTES: usize = 2 * crate::rpc::MAX_BLOCK_TXNS_BYTES as usize;

/// Events in both queues, requests aside, above which the swarm is not read
/// ahead.
pub(crate) const HARD_CAPACITY: usize = 8192;

/// Bytes of the bodies by hash past which no further answer for a hash is
/// taken: two of the largest.
const ANSWERS_BYTES: usize = 2 * crate::rpc::MAX_BLOCK_CHUNK as usize;

/// Bytes of the bodies by hash, first answers included: the two that do not
/// give way ([`EventOrder::keep_bodies`]) and one more of the largest.
const FIRST_ANSWERS_BYTES: usize = 3 * crate::rpc::MAX_BLOCK_CHUNK as usize;

/// Requests that wait before those nobody waits for any more are looked for;
/// after that when they have doubled.
pub(crate) const REQUESTS_KEPT: usize = 2048;

/// Whether the event goes first: what a view needs to move, and the
/// connection events those are judged by. All of them are small. The match
/// names every kind, so a new one needs a decision here.
const fn goes_first(event: &TransportEvent) -> bool {
    match event {
        TransportEvent::Held { .. }
        | TransportEvent::Envelope { .. }
        | TransportEvent::Native { .. }
        | TransportEvent::DirectVote { .. }
        | TransportEvent::VoteHello { .. }
        | TransportEvent::ConsensusMsgRequest { .. }
        | TransportEvent::ConsensusMsgSent { .. }
        | TransportEvent::ViewCertRequest { .. }
        | TransportEvent::ViewCertFetched { .. }
        | TransportEvent::ViewReportRequest { .. }
        | TransportEvent::ViewReportFetched { .. }
        | TransportEvent::PeerConnected(_)
        | TransportEvent::PeerDisconnected(_)
        | TransportEvent::StatusExchanged { .. }
        | TransportEvent::Subscribed
        | TransportEvent::Listening(_)
        | TransportEvent::DialFailed { .. } => true,
        TransportEvent::Rejected { .. }
        | TransportEvent::Transactions { .. }
        | TransportEvent::Block { .. }
        | TransportEvent::BlockPushed { .. }
        | TransportEvent::BodyChecked { .. }
        | TransportEvent::BodyRefused { .. }
        | TransportEvent::BodyDropped { .. }
        | TransportEvent::BlockRequest { .. }
        | TransportEvent::BlockFetched { .. }
        | TransportEvent::BlockFetchFailed { .. }
        | TransportEvent::BlockTxnsRequested { .. }
        | TransportEvent::BlockTxnsFetched { .. }
        | TransportEvent::RangeRequest { .. }
        | TransportEvent::RangeV2Request { .. }
        | TransportEvent::RangeFetched { .. }
        | TransportEvent::RangeNoRoom { .. }
        | TransportEvent::CommitQcRequest { .. }
        | TransportEvent::CommitQcFetched { .. }
        | TransportEvent::MobilePacket { .. }
        | TransportEvent::MobileRegistration { .. } => false,
    }
}

/// For a request that is nothing but a question: whether its peer still waits
/// for the answer. A consensus message is worth its content without one.
pub(crate) fn asker_waits(event: &TransportEvent) -> Option<bool> {
    Some(match event {
        TransportEvent::BlockRequest { channel, .. } => channel.0.is_open(),
        TransportEvent::BlockTxnsRequested { channel, .. } => channel.0.is_open(),
        TransportEvent::RangeRequest { channel, .. } => channel.0.is_open(),
        TransportEvent::RangeV2Request { channel, .. } => channel.0.is_open(),
        TransportEvent::CommitQcRequest { channel, .. } => channel.0.is_open(),
        TransportEvent::ViewReportRequest { channel, .. } => channel.0.is_open(),
        TransportEvent::ViewCertRequest { channel, .. } => channel.0.is_open(),
        _ => return None,
    })
}

/// Who brought a transaction message.
const fn transactions_of(event: &TransportEvent) -> Option<PeerId> {
    match event {
        TransportEvent::Transactions { from, .. } => *from,
        _ => None,
    }
}

/// The payload bytes of an event that may be dropped at the bound, `None`
/// for one that may not.
pub(crate) fn droppable(event: &TransportEvent) -> Option<usize> {
    match event {
        TransportEvent::Transactions { data, .. }
        | TransportEvent::Block { data, .. }
        | TransportEvent::MobilePacket { data, .. }
        | TransportEvent::MobileRegistration { data, .. } => Some(data.len()),
        TransportEvent::BlockPushed { chunk, .. } => Some(chunk.rlp.len()),
        TransportEvent::BodyChecked { road: BodyRoad::Topic { .. } | BodyRoad::Push { .. }, body } => Some(body.rlp.len()),
        TransportEvent::Rejected { reason, .. }
        | TransportEvent::BodyRefused { road: BodyRoad::Topic { .. } | BodyRoad::Push { .. }, reason, .. } => {
            Some(reason.len())
        }
        TransportEvent::BodyDropped { .. } => Some(0),
        _ => None,
    }
}

/// Whether the event is dropped rather than waited for: nobody asked for it.
pub(crate) fn gives_way(event: &TransportEvent) -> bool {
    droppable(event).is_some()
}

/// What a judged body leaves when it is dropped: who delivered it, and its
/// hash.
pub(crate) fn left_of(event: &TransportEvent) -> Option<(PeerId, B256)> {
    match event {
        TransportEvent::BodyChecked { road, body } => Some((road.peer(), body.block.block_hash)),
        _ => None,
    }
}

/// A body that came by hash: who answered, for which hash, its bytes, and
/// whether it was judged good.
fn by_hash(event: &TransportEvent) -> Option<(PeerId, B256, usize, bool)> {
    match event {
        TransportEvent::BlockFetched { peer, hash, reply: Ok(chunk) } => Some((*peer, *hash, chunk.rlp.len(), false)),
        TransportEvent::BodyChecked { road: BodyRoad::Fetched { peer, hash }, body } => {
            Some((*peer, *hash, body.rlp.len(), true))
        }
        _ => None,
    }
}

/// The payload bytes of the blocks of a range.
fn range_bytes(event: &TransportEvent) -> Option<usize> {
    match event {
        TransportEvent::RangeFetched { reply: Ok(chunks), .. } => Some(chunks.iter().map(|chunk| chunk.rlp.len()).sum()),
        _ => None,
    }
}

/// The payload bytes of named transactions.
fn txns_bytes(event: &TransportEvent) -> Option<usize> {
    match event {
        TransportEvent::BlockTxnsFetched { reply: Ok(txs), .. } => Some(txs.iter().map(|tx| tx.len()).sum()),
        _ => None,
    }
}

/// The answers of one kind in the rest.
#[derive(Debug, Default)]
struct Answers {
    count: usize,
    bytes: usize,
}

impl Answers {
    const fn has_room(&self, bytes: usize, most: usize) -> bool {
        self.count == 0 || self.bytes.saturating_add(bytes) <= most
    }

    const fn add(&mut self, bytes: usize) {
        self.count += 1;
        self.bytes += bytes;
    }

    const fn remove(&mut self, bytes: usize) {
        self.count -= 1;
        self.bytes -= bytes;
    }
}

/// The two queues; see the module docs.
#[derive(Debug, Default)]
pub(crate) struct EventOrder {
    consensus: VecDeque<TransportEvent>,
    rest: VecDeque<TransportEvent>,
    /// Payload bytes of the droppable events in `rest`.
    rest_bytes: usize,
    /// The transaction messages in `rest`, by the peer that brought them.
    transactions: HashMap<PeerId, Answers>,
    /// The bodies in `rest` that came by hash.
    bodies: Answers,
    /// The same by hash: how many, and how many of them judged good.
    hashes: HashMap<B256, (usize, usize)>,
    /// The ranges in `rest`.
    ranges: Answers,
    /// The named transactions in `rest`.
    txns: Answers,
    /// Hashes whose bodies do not give way.
    keep: [Option<B256>; 2],
    /// Blocks whose bodies give way after all others but those.
    keep_longer: Vec<B256>,
    /// The requests in `consensus`.
    first_requests: usize,
    /// The requests in `rest`.
    rest_requests: usize,
    /// The requests in both at which gone ones are looked for next, above
    /// [`REQUESTS_KEPT`].
    forget_at: usize,
    /// Consensus events handed out since the last of the rest.
    run: usize,
    /// Gossiped events dropped at the bound.
    dropped: u64,
}

impl EventOrder {
    pub(crate) fn is_empty(&self) -> bool {
        self.consensus.is_empty() && self.rest.is_empty()
    }

    /// Whether the swarm may be read ahead. By count alone, requests aside:
    /// what weighs has given way before.
    pub(crate) fn has_room(&self) -> bool {
        let requests = self.first_requests + self.rest_requests;
        self.consensus.len() + self.rest.len() - requests < HARD_CAPACITY
    }

    /// The bodies of these hashes do not give way to others asked for later.
    pub(crate) fn keep_bodies(&mut self, named: [Option<B256>; 2], waiting: impl Iterator<Item = B256>) {
        self.keep = named;
        self.keep_longer.clear();
        self.keep_longer.extend(waiting);
    }

    /// The requests that wait, and the other events.
    #[cfg(test)]
    pub(crate) fn requests(&self) -> (usize, usize) {
        let requests = self.first_requests + self.rest_requests;
        (requests, self.consensus.len() + self.rest.len() - requests)
    }

    /// Forgets the requests nobody waits for any more.
    pub(crate) fn forget_gone(&mut self) {
        for (queue, requests) in
            [(&mut self.consensus, &mut self.first_requests), (&mut self.rest, &mut self.rest_requests)]
        {
            let before = queue.len();
            queue.retain(|event| asker_waits(event) != Some(false));
            *requests -= before - queue.len();
        }
        self.forget_at = 2 * (self.first_requests + self.rest_requests);
    }

    /// Queues `event`, or what is left of it. The queues may be empty after.
    pub(crate) fn push(&mut self, event: TransportEvent) {
        if asker_waits(&event).is_some() {
            if goes_first(&event) {
                self.consensus.push_back(event);
                self.first_requests += 1;
            } else {
                self.rest.push_back(event);
                self.rest_requests += 1;
            }
            if self.first_requests + self.rest_requests >= self.forget_at.max(REQUESTS_KEPT) {
                self.forget_gone();
            }
            return;
        }
        if goes_first(&event) {
            self.consensus.push_back(event);
            return;
        }
        if let Some(bytes) = droppable(&event) {
            let waiting = self.rest.len() - self.rest_requests;
            let brought_by = transactions_of(&event);
            let filling = waiting >= REST_CAPACITY / 2 || self.rest_bytes.saturating_add(bytes) > REST_BYTES / 2;
            let peer_full = filling && brought_by.and_then(|peer| self.transactions.get(&peer)).is_some_and(|share| {
                share.count >= TXS_PER_PEER || !share.has_room(bytes, TX_BYTES_PER_PEER)
            });
            let full = peer_full || waiting >= REST_CAPACITY || self.rest_bytes.saturating_add(bytes) > REST_BYTES;
            if full && waiting > 0 {
                self.dropped += 1;
                if self.dropped.is_power_of_two() {
                    tracing::warn!(target: "n42.h2.net", dropped = self.dropped, waiting, "gossip dropped: the node reads slower than the network sends");
                }
                // A judged body leaves its hash while there is a place.
                if waiting < REST_CAPACITY
                    && let Some((peer, block_hash)) = left_of(&event)
                {
                    self.rest.push_back(TransportEvent::BodyDropped { peer, block_hash });
                }
                return;
            }
            if let Some(peer) = brought_by {
                self.transactions.entry(peer).or_default().add(bytes);
            }
            self.rest_bytes += bytes;
            self.rest.push_back(event);
            return;
        }
        if let Some(event) = self.answer(event) {
            self.rest.push_back(event);
        }
    }

    /// What is queued for an answer, its bytes counted.
    fn answer(&mut self, event: TransportEvent) -> Option<TransportEvent> {
        if let Some((_, hash, bytes, good)) = by_hash(&event) {
            // One judged good is all there is to a hash. Of others the first
            // may be wrong: the next are taken too while there is room.
            let here = self.hashes.get(&hash).copied();
            let full = !self.bodies.has_room(bytes, ANSWERS_BYTES);
            if here.is_some_and(|(_, judged)| judged > 0 || full) {
                return None;
            }
            while self.bodies.bytes.saturating_add(bytes) > FIRST_ANSWERS_BYTES && self.drop_oldest_body() {}
            self.bodies.add(bytes);
            let (count, judged) = self.hashes.entry(hash).or_default();
            *count += 1;
            *judged += usize::from(good);
        } else if let Some(bytes) = range_bytes(&event) {
            if !self.ranges.has_room(bytes, REST_BYTES)
                && let TransportEvent::RangeFetched { peer, request, .. } = event
            {
                return Some(TransportEvent::RangeNoRoom { peer, request });
            }
            self.ranges.add(bytes);
        } else if let Some(bytes) = txns_bytes(&event) {
            if !self.txns.has_room(bytes, TXNS_BYTES)
                && let TransportEvent::BlockTxnsFetched { peer, request, .. } = event
            {
                let reply = Err("no room for the answer here".to_owned());
                return Some(TransportEvent::BlockTxnsFetched { peer, request, reply });
            }
            self.txns.add(bytes);
        }
        Some(event)
    }

    /// The oldest body that came by hash and is not to be kept leaves its hash
    /// in its place. Whether there was one.
    fn drop_oldest_body(&mut self) -> bool {
        let bodies = || self.rest.iter().enumerate().filter_map(|(at, event)| Some((at, by_hash(event)?)));
        let oldest = |longer: bool| {
            bodies().find(|(_, (_, hash, ..))| {
                !self.keep.contains(&Some(*hash)) && self.keep_longer.contains(hash) == longer
            })
        };
        let Some((at, (peer, hash, bytes, good))) = oldest(false).or_else(|| oldest(true)) else {
            return false;
        };
        self.body_left(hash, bytes, good);
        if let Some(event) = self.rest.get_mut(at) {
            *event = TransportEvent::BodyDropped { peer, block_hash: hash };
        }
        true
    }

    fn body_left(&mut self, hash: B256, bytes: usize, good: bool) {
        self.bodies.remove(bytes);
        if let Some((count, judged)) = self.hashes.get_mut(&hash) {
            *count -= 1;
            *judged -= usize::from(good);
            if *count == 0 {
                self.hashes.remove(&hash);
            }
        }
    }

    /// The next event; a request whose peer waits no more is passed over.
    pub(crate) fn pop(&mut self) -> Option<TransportEvent> {
        loop {
            let event = self.pop_any()?;
            if asker_waits(&event) != Some(false) {
                return Some(event);
            }
        }
    }

    fn pop_any(&mut self) -> Option<TransportEvent> {
        let rest_is_due = self.run >= CONSENSUS_RUN && !self.rest.is_empty();
        if !rest_is_due && let Some(event) = self.consensus.pop_front() {
            self.run += 1;
            self.first_requests -= usize::from(asker_waits(&event).is_some());
            return Some(event);
        }
        self.run = 0;
        let event = self.rest.pop_front()?;
        self.rest_requests -= usize::from(asker_waits(&event).is_some());
        if let Some(bytes) = droppable(&event) {
            self.rest_bytes -= bytes;
            if let Some(peer) = transactions_of(&event)
                && let Some(share) = self.transactions.get_mut(&peer)
            {
                share.remove(bytes);
                if share.count == 0 {
                    self.transactions.remove(&peer);
                }
            }
        } else if let Some((_, hash, bytes, good)) = by_hash(&event) {
            self.body_left(hash, bytes, good);
        } else if let Some(bytes) = range_bytes(&event) {
            self.ranges.remove(bytes);
        } else if let Some(bytes) = txns_bytes(&event) {
            self.txns.remove(bytes);
        }
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first() -> TransportEvent {
        TransportEvent::VoteHello { peer: PeerId::random(), index: 0, signature: [0; 96] }
    }

    fn numbered(index: u32) -> TransportEvent {
        TransportEvent::VoteHello { peer: PeerId::random(), index, signature: [0; 96] }
    }

    fn gossip(data: Vec<u8>) -> TransportEvent {
        TransportEvent::Transactions { from: None, data }
    }

    fn answer() -> TransportEvent {
        TransportEvent::BlockFetchFailed {
            peer: PeerId::random(),
            hash: alloy_primitives::B256::ZERO,
            reason: String::new(),
        }
    }

    #[test]
    fn a_consensus_event_overtakes_the_rest_and_each_kind_keeps_its_order() {
        let mut order = EventOrder::default();
        for n in 0..200u8 {
            order.push(gossip(vec![n]));
        }
        order.push(numbered(1));
        order.push(numbered(2));
        for want in [1, 2] {
            assert!(matches!(order.pop(), Some(TransportEvent::VoteHello { index, .. }) if index == want));
        }
        for n in 0..200u8 {
            assert!(matches!(order.pop(), Some(TransportEvent::Transactions { data, .. }) if data == [n]));
        }
        assert!(order.pop().is_none());
        assert!(order.is_empty());
        assert_eq!(order.rest_bytes, 0);
    }

    /// A peer that sends without end keeps no other peer's transactions out.
    #[test]
    fn one_peer_does_not_fill_the_queue_with_transactions() {
        let (loud, quiet) = (PeerId::random(), PeerId::random());
        let mut order = EventOrder::default();
        let from = |peer: PeerId, data: Vec<u8>| TransportEvent::Transactions { from: Some(peer), data };
        // Alone it has half the queue, and no more.
        let half = REST_CAPACITY / 2;
        for _ in 0..half + 10 {
            order.push(from(loud, vec![1]));
        }
        assert_eq!((order.rest.len(), order.dropped), (half, 10));
        for _ in 0..TXS_PER_PEER + 5 {
            order.push(from(quiet, vec![2]));
        }
        assert_eq!((order.rest.len(), order.dropped), (half + TXS_PER_PEER, 15));
        while order.pop().is_some() {}
        assert!(order.transactions.is_empty());
        // By bytes too.
        order.push(from(loud, vec![0; REST_BYTES / 2]));
        order.push(from(loud, vec![1]));
        order.push(from(quiet, vec![2]));
        assert_eq!((order.rest.len(), order.dropped), (2, 16));
    }

    /// However many consensus events keep coming, the rest still moves.
    #[test]
    fn many_consensus_events_do_not_hold_up_the_rest() {
        let mut order = EventOrder::default();
        order.push(answer());
        for _ in 0..CONSENSUS_RUN * 4 {
            order.push(first());
        }
        for _ in 0..CONSENSUS_RUN {
            assert!(matches!(order.pop(), Some(TransportEvent::VoteHello { .. })));
        }
        assert!(matches!(order.pop(), Some(TransportEvent::BlockFetchFailed { .. })));
    }

    /// At the bound gossip is dropped; consensus and answers never are.
    #[test]
    fn at_the_bound_only_gossip_is_dropped() {
        let mut order = EventOrder::default();
        for _ in 0..REST_CAPACITY + 10 {
            order.push(gossip(vec![0]));
        }
        assert_eq!((order.rest.len(), order.dropped), (REST_CAPACITY, 10));
        order.push(answer());
        order.push(first());
        assert_eq!((order.rest.len(), order.consensus.len(), order.dropped), (REST_CAPACITY + 1, 1, 10));
    }

    fn chunk(len: usize) -> crate::rpc::BlockChunk {
        crate::rpc::BlockChunk { fork_digest: [0; 4], rlp: alloy_primitives::Bytes::from(vec![0; len]) }
    }

    fn body(hash: u64, chunk: &crate::rpc::BlockChunk) -> TransportEvent {
        TransportEvent::BlockFetched { peer: PeerId::random(), hash: B256::from(alloy_primitives::U256::from(hash)), reply: Ok(chunk.clone()) }
    }

    fn range(chunk: &crate::rpc::BlockChunk) -> TransportEvent {
        let request = crate::rpc::RangeRequest { start: 1, count: 1, step: 1 };
        TransportEvent::RangeFetched { peer: PeerId::random(), request, reply: Ok(vec![chunk.clone()]) }
    }

    /// Bodies pushed unasked and not judged give way like gossip.
    #[test]
    fn pushed_bodies_not_judged_give_way() {
        let mut order = EventOrder::default();
        let chunk = chunk(REST_BYTES / 4);
        for _ in 0..40 {
            order.push(TransportEvent::BlockPushed { peer: PeerId::random(), chunk: chunk.clone() });
        }
        assert_eq!((order.rest.len(), order.dropped), (4, 36));
        assert!(order.has_room());
        while order.pop().is_some() {}
        assert_eq!(order.rest_bytes, 0);
    }

    /// Past the bound a range tells that there was no room, and one range is
    /// taken again once those here are gone.
    #[test]
    fn ranges_at_the_bound_say_so_and_do_not_stop_the_reading() {
        let mut order = EventOrder::default();
        let half = chunk(REST_BYTES / 2);
        for _ in 0..10 {
            order.push(range(&half));
        }
        assert!(order.has_room());
        assert_eq!((order.ranges.count, order.ranges.bytes, order.rest.len()), (2, REST_BYTES, 10));
        let (mut taken, mut no_room) = (0, 0);
        while let Some(event) = order.pop() {
            match event {
                TransportEvent::RangeFetched { reply: Ok(_), .. } => taken += 1,
                TransportEvent::RangeNoRoom { .. } => no_room += 1,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!((taken, no_room, order.ranges.count, order.ranges.bytes), (2, 8, 0, 0));
        order.push(range(&chunk(REST_BYTES + 1)));
        assert_eq!(order.ranges.count, 1, "one is taken whatever its size");
    }

    /// With every kind at its bound the first answer for a hash is taken, a
    /// second one is not, and past 192 MiB the oldest gives way, but not the
    /// two the caller named.
    #[test]
    fn the_first_answer_for_each_hash_is_taken_with_the_queue_full() {
        let named = |hash: u64| B256::from(alloy_primitives::U256::from(hash));
        let mut order = EventOrder::default();
        let largest = chunk(crate::rpc::MAX_BLOCK_CHUNK as usize);
        for _ in 0..REST_CAPACITY {
            order.push(gossip(vec![0]));
        }
        for hash in 1..=2 {
            order.push(range(&largest));
            order.push(range(&largest));
            order.push(body(hash, &largest));
        }
        assert_eq!((order.ranges.bytes, order.bodies.bytes), (REST_BYTES, ANSWERS_BYTES));
        order.push(body(3, &largest));
        order.push(body(3, &largest));
        assert_eq!((order.bodies.count, order.hashes.len()), (3, 3), "the first, not the second");
        order.keep_bodies([Some(named(1)), Some(named(3))], std::iter::empty());
        for hash in 4..=8 {
            order.push(body(hash, &largest));
        }
        assert_eq!((order.bodies.count, order.bodies.bytes), (3, FIRST_ANSWERS_BYTES));
        assert!(order.has_room());
        let (mut hashes, mut gone) = (Vec::new(), Vec::new());
        while let Some(event) = order.pop() {
            match event {
                TransportEvent::BlockFetched { hash, .. } => hashes.push(hash),
                TransportEvent::BodyDropped { block_hash, .. } => gone.push(block_hash),
                _ => {}
            }
        }
        assert_eq!(gone, [2, 4, 5, 6, 7].map(named), "the oldest that were not named left their hashes");
        assert_eq!(hashes, [1, 3, 8].map(named));
        assert_eq!((order.bodies.count, order.bodies.bytes, order.hashes.len()), (0, 0, 0));
    }

    /// The body of a commit that waits gives way after the others, and before
    /// the two the caller named.
    #[test]
    fn a_body_kept_longer_gives_way_last() {
        let named = |hash: u64| B256::from(alloy_primitives::U256::from(hash));
        let gone = |order: &EventOrder| -> Vec<B256> {
            let hash = |event: &TransportEvent| match event {
                TransportEvent::BodyDropped { block_hash, .. } => Some(*block_hash),
                _ => None,
            };
            order.rest.iter().filter_map(hash).collect()
        };
        let mut order = EventOrder::default();
        let largest = chunk(crate::rpc::MAX_BLOCK_CHUNK as usize);
        order.keep_bodies([Some(named(3)), None], [named(1)].into_iter());
        for hash in 1..=4 {
            order.push(body(hash, &largest));
        }
        assert_eq!(gone(&order), [named(2)], "not the oldest");
        order.keep_bodies([Some(named(3)), Some(named(4))], [named(1)].into_iter());
        order.push(body(5, &largest));
        assert_eq!(gone(&order), [1, 2].map(named), "no other was left");
    }

    /// Many small bodies that fill the bytes do not all leave for a large one.
    #[test]
    fn a_large_body_makes_only_the_room_it_needs() {
        let mut order = EventOrder::default();
        let small = chunk(ANSWERS_BYTES / 32);
        for hash in 0..32 {
            order.push(body(hash, &small));
        }
        for hash in 32..34 {
            order.push(body(hash, &chunk(crate::rpc::MAX_BLOCK_CHUNK as usize)));
        }
        assert_eq!(order.bodies.bytes, FIRST_ANSWERS_BYTES);
        assert_eq!(order.hashes.len(), 16 + 2, "64 MiB of small ones made room for the second");
    }

    /// With room, a second answer that was not judged is taken: the first may
    /// be wrong.
    #[test]
    fn a_second_answer_not_judged_is_taken_while_there_is_room() {
        let mut order = EventOrder::default();
        let small = chunk(1);
        order.push(body(1, &small));
        order.push(body(1, &small));
        assert_eq!((order.bodies.count, order.hashes.len()), (2, 1));
    }

    /// The bound in bytes, and one payload above it that finds the queue
    /// empty: it is taken, or a large block could never arrive by gossip.
    #[test]
    fn the_byte_bound_holds_and_one_payload_is_always_taken() {
        let mut order = EventOrder::default();
        order.push(gossip(vec![0; REST_BYTES + 1]));
        assert_eq!((order.rest.len(), order.dropped), (1, 0));
        order.push(gossip(vec![0]));
        assert_eq!((order.rest.len(), order.dropped), (1, 1));
        assert!(order.pop().is_some());
        order.push(gossip(vec![0]));
        assert_eq!((order.rest.len(), order.rest_bytes), (1, 1));
    }

    /// Judged bodies nobody asked for never stop the swarm from being read,
    /// however many come; one that finds no room leaves its hash.
    #[test]
    fn pushed_bodies_give_way_and_consensus_messages_do_not() {
        let peer = PeerId::random();
        let refused = || TransportEvent::BodyRefused {
            peer,
            road: BodyRoad::Push { peer },
            block_hash: None,
            reason: "wrong".into(),
        };
        let mut order = EventOrder::default();
        for index in 0..2 * HARD_CAPACITY as u32 {
            order.push(refused());
            if index % 64 == 0 {
                order.push(numbered(index));
            }
        }
        assert!(order.has_room());
        assert_eq!(order.consensus.len(), 2 * HARD_CAPACITY / 64);
        assert_eq!(order.rest.len(), REST_CAPACITY);
    }

    /// A judged body of the topic that finds no room leaves its hash, with the
    /// peer that delivered it, though the message names no author.
    #[test]
    fn a_judged_body_of_the_topic_that_finds_no_room_leaves_its_hash() {
        let peer = PeerId::random();
        let hash = B256::repeat_byte(5);
        let block = crate::block_gossip::RawGossipBlock {
            block_hash: hash,
            header: Default::default(),
            transactions: Vec::new(),
            rewards: Vec::new(),
            withdrawals: Vec::new(),
            bal: None,
        };
        let body = Box::new(crate::body_check::CheckedBody { block, rlp: vec![0].into() });
        let mut order = EventOrder::default();
        order.push(gossip(vec![0; REST_BYTES]));
        order.push(TransportEvent::BodyChecked { road: BodyRoad::Topic { peer, from: None }, body });
        assert!(matches!(order.pop(), Some(TransportEvent::Transactions { .. })));
        let left = order.pop();
        assert!(
            matches!(left, Some(TransportEvent::BodyDropped { peer: from, block_hash }) if from == peer && block_hash == hash),
            "{left:?}"
        );
        assert!(order.pop().is_none());
    }
}
