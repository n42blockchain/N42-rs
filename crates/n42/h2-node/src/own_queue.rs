// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The messages that name this member's own key, from above the vote floor that
//! an operator gave it and that it waits under, until each one's own signature
//! was looked at.
//!
//! They have places of their own, counted for each peer that brought them, and
//! go before everything else. A peer whose gossip fills its places is paused at
//! the transport, which then takes nothing more of it, before the ids are noted
//! as seen: another peer's copy of the same bytes still comes. What was under
//! way when it was paused is kept, up to a hard bound. Beyond that a message is
//! lost, and no copy of it comes. On the other roads nothing notes a message as
//! seen, so there one beyond the places is just left out.
//!
//! All peers together have a bound in bytes: from there on the peers with the
//! most waiting are paused, one with each message that arrives.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use n42_h2_net::PeerId;

/// The time between two lines on messages that were dropped unchecked.
pub(crate) const SAY_EVERY: Duration = Duration::from_secs(60);

/// The bounds of the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    /// The places of one peer: with as many of its gossip waiting it is paused.
    pub(crate) places: usize,
    /// With no more than this left it is taken again.
    pub(crate) again: usize,
    /// How many of one peer are kept at most.
    pub(crate) most: usize,
    /// With as many bytes waiting the peers with the most are paused.
    pub(crate) pause_bytes: usize,
    /// How many bytes are kept at most.
    pub(crate) most_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { places: 64, again: 32, most: 16_384, pause_bytes: 16 << 20, most_bytes: 64 << 20 }
    }
}

/// What became of a message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Put<T> {
    /// It waits for its look.
    Waits,
    /// Its road has no place for it, and lets a copy come again.
    LeftOut(T),
    /// It is over the hard bound, and no copy of it comes.
    Lost(T),
}

#[derive(Debug)]
struct Waiting<T> {
    message: T,
    bytes: usize,
    gossip: bool,
}

#[derive(Debug)]
struct Peer<T> {
    waiting: VecDeque<Waiting<T>>,
    /// How many of them came by gossip.
    gossip: usize,
    bytes: usize,
    paused: bool,
}

impl<T> Default for Peer<T> {
    fn default() -> Self {
        Self { waiting: VecDeque::new(), gossip: 0, bytes: 0, paused: false }
    }
}

/// The queue; see the module docs.
#[derive(Debug)]
pub(crate) struct OwnQueue<T> {
    limits: Limits,
    /// Peers with something waiting.
    peers: HashMap<PeerId, Peer<T>>,
    /// Whose turn it is.
    turn: VecDeque<PeerId>,
    bytes: usize,
    to_pause: Vec<PeerId>,
    to_resume: Vec<PeerId>,
    /// Dropped unchecked since the last line.
    dropped: BTreeMap<PeerId, u64>,
    said: Option<Instant>,
}

impl<T> OwnQueue<T> {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            peers: HashMap::new(),
            turn: VecDeque::new(),
            bytes: 0,
            to_pause: Vec::new(),
            to_resume: Vec::new(),
            dropped: BTreeMap::new(),
            said: None,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.turn.is_empty()
    }

    /// Takes `message` of `bytes` that `peer` brought.
    pub(crate) fn put(&mut self, peer: PeerId, gossip: bool, bytes: usize, message: T) -> Put<T> {
        let (waits, by_gossip) = self.peers.get(&peer).map_or((0, 0), |held| (held.waiting.len(), held.gossip));
        let all = self.bytes.saturating_add(bytes);
        let full = if gossip {
            by_gossip >= self.limits.most || all > self.limits.most_bytes
        } else {
            waits - by_gossip >= self.limits.places || all > self.limits.pause_bytes
        };
        if full {
            *self.dropped.entry(peer).or_default() += 1;
            return if gossip { Put::Lost(message) } else { Put::LeftOut(message) };
        }
        let held = self.peers.entry(peer).or_default();
        if held.waiting.is_empty() {
            self.turn.push_back(peer);
        }
        held.waiting.push_back(Waiting { message, bytes, gossip });
        held.gossip += usize::from(gossip);
        held.bytes += bytes;
        self.bytes = all;
        if held.gossip >= self.limits.places {
            self.pause(peer);
        }
        if self.bytes >= self.limits.pause_bytes {
            let open = self.peers.iter().filter(|(_, held)| !held.paused && held.gossip > 0);
            if let Some(most) = open.max_by_key(|(_, held)| held.bytes).map(|(peer, _)| *peer) {
                self.pause(most);
            }
        }
        Put::Waits
    }

    fn pause(&mut self, peer: PeerId) {
        if let Some(held) = self.peers.get_mut(&peer).filter(|held| !held.paused) {
            held.paused = true;
            self.to_pause.push(peer);
        }
    }

    /// The next message to look at, the peers by turns.
    pub(crate) fn pop(&mut self) -> Option<(PeerId, T)> {
        let peer = self.turn.pop_front()?;
        let held = self.peers.get_mut(&peer)?;
        let next = held.waiting.pop_front()?;
        held.gossip -= usize::from(next.gossip);
        held.bytes -= next.bytes;
        self.bytes -= next.bytes;
        if !held.waiting.is_empty() {
            self.turn.push_back(peer);
        }
        let (again, room) = (self.limits.again, self.bytes <= self.limits.pause_bytes / 2);
        let to_resume = &mut self.to_resume;
        self.peers.retain(|peer, held| {
            if held.paused && (held.gossip == 0 || (room && held.gossip <= again)) {
                held.paused = false;
                to_resume.push(*peer);
            }
            !held.waiting.is_empty()
        });
        Some((peer, next.message))
    }

    /// Everything that waits, when the wait is over; every pause ends.
    pub(crate) fn take_all(&mut self) -> Vec<(PeerId, T)> {
        let mut out = Vec::new();
        while let Some(next) = self.pop() {
            out.push(next);
        }
        out
    }

    /// The transport has ended the pause of `peer` with its connection. What
    /// waits of it stays, in its places.
    pub(crate) fn pause_ended(&mut self, peer: &PeerId) {
        if let Some(held) = self.peers.get_mut(peer) {
            held.paused = false;
        }
        self.to_pause.retain(|paused| paused != peer);
    }

    /// Whether this queue holds `peer` paused.
    pub(crate) fn holds_paused(&self, peer: &PeerId) -> bool {
        self.peers.get(peer).is_some_and(|held| held.paused)
    }

    /// The peers to pause since the last call.
    pub(crate) fn take_paused(&mut self) -> Vec<PeerId> {
        std::mem::take(&mut self.to_pause)
    }

    /// The peers to take again since the last call.
    pub(crate) fn take_resumed(&mut self) -> Vec<PeerId> {
        std::mem::take(&mut self.to_resume)
    }

    /// When the next line on dropped messages is due, if there is one.
    pub(crate) fn say_at(&self, now: Instant) -> Option<Instant> {
        (!self.dropped.is_empty()).then(|| self.said.map_or(now, |said| said + SAY_EVERY))
    }

    /// What was dropped by each peer since the last line, once a minute.
    pub(crate) fn take_dropped(&mut self, now: Instant) -> Option<BTreeMap<PeerId, u64>> {
        self.say_at(now).filter(|at| *at <= now)?;
        self.said = Some(now);
        Some(std::mem::take(&mut self.dropped))
    }

    /// How many messages of `peer` wait.
    #[cfg(test)]
    pub(crate) fn waiting(&self, peer: &PeerId) -> usize {
        self.peers.get(peer).map_or(0, |held| held.waiting.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { places: 4, again: 2, most: 6, pause_bytes: 100, most_bytes: 200 };

    fn peers<const N: usize>() -> [PeerId; N] {
        std::array::from_fn(|_| PeerId::random())
    }

    #[test]
    fn a_peer_is_paused_at_its_places_and_taken_again_when_they_are_free() {
        let [a, b] = peers();
        let mut queue = OwnQueue::new(LIMITS);
        for n in 0..6 {
            assert_eq!(queue.put(a, true, 1, n), Put::Waits, "what was under way is kept");
            assert_eq!(queue.holds_paused(&a), n >= 3);
        }
        assert_eq!(queue.take_paused(), [a], "once");
        assert_eq!(queue.put(a, true, 1, 6), Put::Lost(6));
        assert_eq!(queue.put(b, true, 1, 10), Put::Waits, "the places are the peer's own");
        let mut order = Vec::new();
        for left in [5, 5, 4, 3] {
            order.push(queue.pop().expect("one").1);
            assert_eq!((queue.waiting(&a), queue.take_resumed()), (left, vec![]));
        }
        assert_eq!(order, [0, 10, 1, 2], "by turns");
        queue.pop();
        assert_eq!((queue.take_resumed(), queue.holds_paused(&a)), (vec![a], false));
        for n in [7, 8] {
            assert_eq!(queue.put(a, true, 1, n), Put::Waits);
        }
        assert_eq!(queue.take_paused(), [a], "again");
    }

    #[test]
    fn another_road_has_its_own_places_and_pauses_nobody() {
        let [a] = peers();
        let mut queue = OwnQueue::new(LIMITS);
        for n in 0..4 {
            assert_eq!(queue.put(a, false, 1, n), Put::Waits);
        }
        assert_eq!(queue.put(a, false, 1, 4), Put::LeftOut(4));
        assert_eq!((queue.put(a, true, 1, 5), queue.take_paused()), (Put::Waits, vec![]));
        assert_eq!(queue.put(a, false, 95, 6), Put::LeftOut(6));
    }

    /// Over the bound of all together those with the most are paused first. One
    /// is taken again when it has nothing left, or when there is room.
    #[test]
    fn the_peers_with_the_most_bytes_are_paused_first() {
        let [a, b, c] = peers();
        let mut queue = OwnQueue::new(LIMITS);
        queue.put(a, true, 30, 0);
        queue.put(b, true, 60, 1);
        assert_eq!(queue.take_paused(), []);
        queue.put(c, true, 10, 2);
        assert_eq!(queue.take_paused(), [b]);
        queue.put(c, true, 1, 3);
        assert_eq!(queue.take_paused(), [a]);
        assert_eq!(queue.put(c, true, 100, 4), Put::Lost(4), "over the hard bound");
        assert_eq!(queue.pop().expect("one").0, a);
        assert_eq!(queue.take_resumed(), [a], "nothing of it is left");
        queue.pop();
        assert_eq!(queue.take_resumed(), [b]);
    }

    /// A paused peer with little left waits until all together have room.
    #[test]
    fn a_pause_for_the_bytes_ends_with_room() {
        let [a, b] = peers();
        let mut queue = OwnQueue::new(LIMITS);
        queue.put(a, true, 35, 0);
        queue.put(a, true, 35, 1);
        queue.put(b, true, 30, 2);
        assert_eq!(queue.take_paused(), [a]);
        queue.pop();
        assert_eq!(queue.take_resumed(), [], "65 bytes wait");
        queue.pop();
        assert_eq!(queue.take_resumed(), [a], "35 do");
    }

    #[test]
    fn every_pause_ends_with_the_wait_and_with_the_connection() {
        let [a, b] = peers();
        let mut queue = OwnQueue::new(LIMITS);
        for n in 0..4 {
            queue.put(a, true, 1, n);
            queue.put(b, true, 1, 10 + n);
        }
        queue.pause_ended(&b);
        assert_eq!(queue.take_paused(), [a]);
        assert!(!queue.holds_paused(&b));
        queue.put(b, true, 1, 14);
        assert_eq!(queue.take_paused(), [b], "the new connection finds its places full");
        assert_eq!(queue.take_all().len(), 9);
        let mut resumed = queue.take_resumed();
        resumed.sort_unstable();
        let mut both = vec![a, b];
        both.sort_unstable();
        assert_eq!((resumed, queue.is_empty()), (both, true));
    }

    #[test]
    fn dropped_messages_are_named_once_a_minute() {
        let [a, b] = peers();
        let mut queue = OwnQueue::new(LIMITS);
        let now = Instant::now();
        assert_eq!(queue.take_dropped(now), None);
        for n in 0..8 {
            queue.put(a, true, 1, n);
        }
        assert_eq!(queue.take_dropped(now), Some(BTreeMap::from([(a, 2)])));
        queue.put(b, true, 300, 9);
        assert_eq!((queue.take_dropped(now + SAY_EVERY / 2), queue.say_at(now)), (None, Some(now + SAY_EVERY)));
        assert_eq!(queue.take_dropped(now + SAY_EVERY), Some(BTreeMap::from([(b, 1)])));
        assert_eq!(queue.say_at(now), None);
    }
}
