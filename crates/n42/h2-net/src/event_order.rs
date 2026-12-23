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
//! by hash when a proposal names it, and transactions are best effort. A
//! request or an answer is never dropped (request-response bounds those per
//! connection); past [`HARD_CAPACITY`] events or [`HARD_BYTES`] the swarm is not
//! read ahead.

use std::collections::VecDeque;

use crate::transport::TransportEvent;

/// Swarm events read ahead per event handed out.
pub(crate) const READ_AHEAD: usize = 64;

/// Consensus events handed out in a row while something else waits.
const CONSENSUS_RUN: usize = 16;

/// Events of the rest above which a gossiped one is dropped.
const REST_CAPACITY: usize = 2048;

/// Gossip payload bytes held in the rest above which another is dropped. One
/// payload is always taken, whatever its size.
const REST_BYTES: usize = 256 << 20;

/// Events in both queues above which the swarm is not read ahead.
const HARD_CAPACITY: usize = 8192;

/// Payload bytes in the rest, of every kind, above which the swarm is not read
/// ahead. Above [`REST_BYTES`], so gossip is dropped before reading stops. A
/// pushed body is answered at once, so nothing else bounds its sender.
const HARD_BYTES: usize = REST_BYTES + (128 << 20);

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
        | TransportEvent::BlockRequest { .. }
        | TransportEvent::BlockFetched { .. }
        | TransportEvent::BlockFetchFailed { .. }
        | TransportEvent::BlockTxnsRequested { .. }
        | TransportEvent::BlockTxnsFetched { .. }
        | TransportEvent::RangeRequest { .. }
        | TransportEvent::RangeV2Request { .. }
        | TransportEvent::RangeFetched { .. }
        | TransportEvent::CommitQcRequest { .. }
        | TransportEvent::CommitQcFetched { .. }
        | TransportEvent::MobilePacket { .. }
        | TransportEvent::MobileRegistration { .. } => false,
    }
}

/// The payload bytes of an event that may be dropped at the bound, `None`
/// for one that may not.
fn droppable(event: &TransportEvent) -> Option<usize> {
    match event {
        TransportEvent::Transactions { data, .. }
        | TransportEvent::Block { data, .. }
        | TransportEvent::MobilePacket { data, .. }
        | TransportEvent::MobileRegistration { data, .. } => Some(data.len()),
        TransportEvent::Rejected { reason, .. } => Some(reason.len()),
        _ => None,
    }
}

/// The payload bytes of any event of the rest.
fn payload(event: &TransportEvent) -> usize {
    match event {
        TransportEvent::BlockPushed { chunk, .. } | TransportEvent::BlockFetched { reply: Ok(chunk), .. } => chunk.rlp.len(),
        TransportEvent::RangeFetched { reply: Ok(chunks), .. } => chunks.iter().map(|chunk| chunk.rlp.len()).sum(),
        TransportEvent::BlockTxnsFetched { reply: Ok(txs), .. } => txs.iter().map(|tx| tx.len()).sum(),
        TransportEvent::CommitQcFetched { reply: Ok(qc), .. } => qc.len(),
        _ => droppable(event).unwrap_or(0),
    }
}

/// The two queues; see the module docs.
#[derive(Debug, Default)]
pub(crate) struct EventOrder {
    consensus: VecDeque<TransportEvent>,
    rest: VecDeque<TransportEvent>,
    /// Payload bytes of the droppable events in `rest`.
    rest_bytes: usize,
    /// Payload bytes of all of `rest`.
    held_bytes: usize,
    /// Consensus events handed out since the last of the rest.
    run: usize,
    /// Gossiped events dropped at the bound.
    dropped: u64,
}

impl EventOrder {
    pub(crate) fn is_empty(&self) -> bool {
        self.consensus.is_empty() && self.rest.is_empty()
    }

    /// Whether the swarm may be read ahead.
    pub(crate) fn has_room(&self) -> bool {
        self.consensus.len() + self.rest.len() < HARD_CAPACITY && self.held_bytes < HARD_BYTES
    }

    pub(crate) fn push(&mut self, event: TransportEvent) {
        if goes_first(&event) {
            self.consensus.push_back(event);
            return;
        }
        if let Some(bytes) = droppable(&event) {
            let full = self.rest.len() >= REST_CAPACITY || self.rest_bytes.saturating_add(bytes) > REST_BYTES;
            if full && !self.rest.is_empty() {
                self.dropped += 1;
                if self.dropped.is_power_of_two() {
                    tracing::warn!(target: "n42.h2.net", dropped = self.dropped, waiting = self.rest.len(), "gossip dropped: the node reads slower than the network sends");
                }
                return;
            }
            self.rest_bytes += bytes;
        }
        self.held_bytes += payload(&event);
        self.rest.push_back(event);
    }

    pub(crate) fn pop(&mut self) -> Option<TransportEvent> {
        let rest_is_due = self.run >= CONSENSUS_RUN && !self.rest.is_empty();
        if !rest_is_due && let Some(event) = self.consensus.pop_front() {
            self.run += 1;
            return Some(event);
        }
        self.run = 0;
        let event = self.rest.pop_front()?;
        self.rest_bytes -= droppable(&event).unwrap_or(0);
        self.held_bytes -= payload(&event);
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::PeerId;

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

    /// Pushed bodies are never dropped, but with enough of them in hand the
    /// swarm is not read ahead, and it is again once they are taken.
    #[test]
    fn bodies_in_hand_stop_the_reading_ahead() {
        let mut order = EventOrder::default();
        let rlp = alloy_primitives::Bytes::from(vec![0; HARD_BYTES / 4]);
        for _ in 0..4 {
            assert!(order.has_room());
            let chunk = crate::rpc::BlockChunk { fork_digest: [0; 4], rlp: rlp.clone() };
            order.push(TransportEvent::BlockPushed { peer: PeerId::random(), chunk });
        }
        assert!(!order.has_room());
        assert_eq!((order.rest.len(), order.dropped), (4, 0));
        assert!(order.pop().is_some());
        assert!(order.has_room());
        while order.pop().is_some() {}
        assert_eq!((order.held_bytes, order.rest_bytes), (0, 0));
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
}
