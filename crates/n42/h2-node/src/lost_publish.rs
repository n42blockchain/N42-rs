// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Consensus messages gossipsub refused because every peer's send queue was
//! full.
//!
//! It has noted their ids as published by then: for the seen time the same
//! bytes come back as a duplicate although nobody got them. They are kept
//! here until that time is over and then published again, unless the node has
//! left their view.
//!
//! gossipsub forgets an expired id only when it notes another one, so on a
//! silent network the same bytes are still a duplicate after that time. Such
//! a message stays here and is tried again until something else has passed.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use n42_h2_primitives::consensus::{ConsensusMessage, ViewNumber};

use crate::service::DuplicateTimeout;

/// gossipsub's seen time and a second, so that the retry is after its end.
const RETRY_AFTER: Duration = n42_h2_net::config::SEEN_MESSAGES_TTL.saturating_add(Duration::from_secs(1));

/// The next try of one that was still a duplicate after the seen time.
const AGAIN_AFTER: Duration = Duration::from_secs(2);

/// Messages kept; past it the oldest goes.
const CAPACITY: usize = 256;

/// See the module docs.
#[derive(Debug, Default)]
pub(crate) struct LostMessages(VecDeque<(Instant, ConsensusMessage, DuplicateTimeout)>);

impl LostMessages {
    /// Keeps a message just refused with every queue full. `to`: where it was
    /// to go directly, and will be when it is tried again.
    pub(crate) fn keep(&mut self, message: ConsensusMessage, to: DuplicateTimeout, now: Instant) {
        self.push(now + RETRY_AFTER, message, to);
    }

    /// Keeps one that was tried again and met its own old id.
    pub(crate) fn keep_again(&mut self, message: ConsensusMessage, to: DuplicateTimeout, now: Instant) {
        self.push(now + AGAIN_AFTER, message, to);
    }

    fn push(&mut self, due: Instant, message: ConsensusMessage, to: DuplicateTimeout) {
        if self.0.len() >= CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back((due, message, to));
    }

    /// The messages to publish again now; those of a view below `current`
    /// are of no use any more and are dropped.
    pub(crate) fn take_due(&mut self, now: Instant, current: ViewNumber) -> Vec<(ConsensusMessage, DuplicateTimeout)> {
        let mut due = Vec::new();
        for (at, message, to) in std::mem::take(&mut self.0) {
            if message.view() < current {
                continue;
            }
            if at <= now {
                due.push((message, to));
            } else {
                self.0.push_back((at, message, to));
            }
        }
        due
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use n42_h2_primitives::bls::BlsSecretKey;
    use n42_h2_primitives::consensus::Vote;

    fn vote(view: u64) -> ConsensusMessage {
        let signature = BlsSecretKey::from_bytes(&[7; 32]).expect("key").sign(b"any");
        ConsensusMessage::Vote(Vote { view, block_hash: B256::ZERO, voter: 0, signature })
    }

    #[test]
    fn a_message_comes_back_once_after_the_seen_time_and_not_for_a_left_view() {
        let start = Instant::now();
        let mut lost = LostMessages::default();
        lost.keep(vote(5), DuplicateTimeout::Drop, start);
        lost.keep(vote(6), DuplicateTimeout::Drop, start);
        let before = start + n42_h2_net::config::SEEN_MESSAGES_TTL;
        assert!(lost.take_due(before, 6).is_empty(), "still a duplicate to gossipsub");
        let due = lost.take_due(start + RETRY_AFTER, 6);
        assert_eq!(due.iter().map(|(message, to)| (message.view(), *to)).collect::<Vec<_>>(), [(6, DuplicateTimeout::Drop)]);
        assert_eq!(lost.len(), 0);
        lost.keep(vote(8), DuplicateTimeout::Drop, start);
        lost.keep_again(vote(7), DuplicateTimeout::Drop, start);
        assert_eq!(lost.take_due(start + AGAIN_AFTER, 6).len(), 1, "the later one is due first");
        assert_eq!(lost.len(), 1);
    }

    #[test]
    fn at_the_bound_the_oldest_goes() {
        let start = Instant::now();
        let mut lost = LostMessages::default();
        for view in 0..CAPACITY as u64 + 2 {
            lost.keep(vote(view), DuplicateTimeout::Drop, start);
        }
        let due = lost.take_due(start + RETRY_AFTER, 0);
        assert_eq!((due.len(), due[0].0.view()), (CAPACITY, 2));
    }
}
