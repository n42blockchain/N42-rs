// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The gossiped transactions that wait for the pool's forwarder, by the peer
//! that brought them.
//!
//! The peers take turns, so what one peer brings never waits behind all that
//! another one brought. When there is no room, the oldest transaction of the
//! peer with the largest part is dropped. A single peer may use all the room.

use alloy_primitives::Bytes;
use n42_h2_net::PeerId;
use std::collections::VecDeque;

/// One peer's transactions, oldest first.
#[derive(Debug)]
struct Share {
    peer: Option<PeerId>,
    waiting: VecDeque<Bytes>,
    bytes: usize,
}

/// See the module's text.
#[derive(Debug)]
pub(crate) struct TxShares {
    /// The next turn is the first one's. None is empty.
    shares: VecDeque<Share>,
    count: usize,
    bytes: usize,
    max_count: usize,
    max_bytes: usize,
}

impl TxShares {
    pub(crate) const fn new(max_count: usize, max_bytes: usize) -> Self {
        Self { shares: VecDeque::new(), count: 0, bytes: 0, max_count, max_bytes }
    }

    pub(crate) const fn len(&self) -> usize {
        self.count
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(crate) fn clear(&mut self) {
        self.shares.clear();
        (self.count, self.bytes) = (0, 0);
    }

    /// Takes `raw` in from `peer` and answers how many were dropped for it.
    pub(crate) fn push(&mut self, peer: Option<PeerId>, raw: Bytes) -> usize {
        self.count += 1;
        self.bytes += raw.len();
        let place = self.shares.iter().position(|share| share.peer == peer).unwrap_or_else(|| {
            self.shares.push_back(Share { peer, waiting: VecDeque::new(), bytes: 0 });
            self.shares.len() - 1
        });
        let share = &mut self.shares[place];
        share.bytes += raw.len();
        share.waiting.push_back(raw);
        let mut dropped = 0;
        while self.count > self.max_count || self.bytes > self.max_bytes {
            let by_count = self.count > self.max_count;
            let part = |share: &Share| if by_count { share.waiting.len() } else { share.bytes };
            let Some(largest) = (0..self.shares.len()).max_by_key(|place| part(&self.shares[*place])) else { break };
            self.pop(largest);
            dropped += 1;
        }
        dropped
    }

    /// The oldest of the share at `place`; an emptied share goes.
    fn pop(&mut self, place: usize) -> Option<Bytes> {
        let share = self.shares.get_mut(place)?;
        let raw = share.waiting.pop_front()?;
        share.bytes -= raw.len();
        self.count -= 1;
        self.bytes -= raw.len();
        if share.waiting.is_empty() {
            self.shares.remove(place);
        }
        Some(raw)
    }

    /// Up to `most` transactions, one of each peer in turn, each peer's in the
    /// order they came.
    pub(crate) fn take(&mut self, most: usize) -> Vec<Bytes> {
        let mut taken = Vec::with_capacity(most.min(self.count));
        while taken.len() < most {
            let shares = self.shares.len();
            let Some(raw) = self.pop(0) else { break };
            taken.push(raw);
            // Not emptied: its next turn comes after the others'.
            if self.shares.len() == shares {
                self.shares.rotate_left(1);
            }
        }
        taken
    }

    /// What waits, peer after peer.
    #[cfg(test)]
    pub(crate) fn all(&self) -> Vec<Bytes> {
        self.shares.iter().flat_map(|share| share.waiting.iter().cloned()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(peer: u8, n: u8) -> Bytes {
        vec![peer, n].into()
    }

    #[test]
    fn the_peers_take_turns_and_each_ones_order_stays() {
        let (a, b) = (Some(PeerId::random()), Some(PeerId::random()));
        let mut shares = TxShares::new(100, 1_000);
        for n in 0..5 {
            assert_eq!(shares.push(a, tx(1, n)), 0);
        }
        for n in 0..2 {
            assert_eq!(shares.push(b, tx(2, n)), 0);
        }
        assert_eq!(shares.take(3), [tx(1, 0), tx(2, 0), tx(1, 1)]);
        assert_eq!(shares.take(10), [tx(2, 1), tx(1, 2), tx(1, 3), tx(1, 4)]);
        assert!(shares.is_empty() && shares.take(1).is_empty());
        assert_eq!((shares.bytes, shares.shares.len()), (0, 0));
    }

    #[test]
    fn a_full_queue_drops_the_oldest_of_the_largest_share() {
        let (loud, quiet) = (Some(PeerId::random()), Some(PeerId::random()));
        let mut shares = TxShares::new(10, 1_000);
        shares.push(quiet, tx(2, 0));
        for n in 0..50 {
            shares.push(loud, tx(1, n));
        }
        assert_eq!(shares.len(), 10);
        assert_eq!(shares.push(quiet, tx(2, 1)), 1);
        let left = shares.all();
        assert!(left.contains(&tx(2, 0)) && left.contains(&tx(2, 1)));
        assert_eq!(left.iter().filter(|raw| raw[0] == 1).count(), 8);
        assert!(left.contains(&tx(1, 49)) && !left.contains(&tx(1, 41)));
    }

    #[test]
    fn the_bytes_are_bounded_too() {
        let (large, small) = (Some(PeerId::random()), Some(PeerId::random()));
        let mut shares = TxShares::new(100, 1_000);
        for n in 0..20 {
            shares.push(small, tx(2, n));
        }
        for n in 0..5 {
            shares.push(large, vec![n; 400].into());
        }
        assert_eq!((shares.len(), shares.bytes), (22, 840), "of the large ones the last two are left");
        // One that is larger than all the room does not stay.
        assert_eq!(TxShares::new(100, 1_000).push(None, vec![0; 1_001].into()), 1);
        shares.clear();
        assert_eq!((shares.len(), shares.bytes), (0, 0));
    }
}
