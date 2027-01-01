// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The room this node has for serving ranges.
//!
//! Every peer shares [`MAX_SERVES_IN_FLIGHT`] places and [`MAX_SERVE_BYTES`].
//! Beside those, places are kept for the listed members, each with room for
//! two of the chain's largest blocks, held until the reply has been sent. A
//! member's request waits for a place and for its byte rate up to
//! [`RANGE_WAIT`] before it is refused; any other peer's is refused at once.
//!
//! This node's own bounds never end a reply after one block while it holds the
//! next: a second block that finds no room is waited for within the same time,
//! and a member's first block too, when its place is one of everybody's. While
//! a block waits, nothing else that was read for the reply is kept.
//! The asker's `max_bytes` is its own bound and is kept as it is.
//!
//! These bounds are for replies. What one read of the execution layer returns
//! ([`Allowance::most_read`]) is not counted in them, but in the peer's byte
//! bucket, sent or not.

use super::*;
use std::time::Instant;

/// Places kept for listed members, at most.
const KEPT_PLACES: usize = 16;

/// Kept places one member may hold.
const KEPT_PER_PEER: usize = 2;

/// The bytes the kept places may hold together. With a largest block of which
/// two times [`KEPT_PLACES`] are more, there are fewer places (five at a gas
/// limit of 480M, sixteen up to 166M).
const MAX_KEPT_BYTES: usize = 512 << 20;

/// How long a request waits here, for its place, its byte rate and the room of
/// its first two blocks together. A pull gives a range at least 2 s
/// (`sync_pipeline`), of which this leaves half for reading and sending.
pub(super) const RANGE_WAIT: Duration = Duration::from_secs(1);

/// Requests of one member that may wait.
const WAITING_PER_PEER: usize = 2;

/// Requests that may wait in all. One holds its channel, no block.
const MAX_WAITING: usize = 16;

/// How often a waiting request looks again.
const LOOK_AGAIN: Duration = Duration::from_millis(20);

/// A peer's byte bucket with its rate and burst.
type Meter = (SharedBucket, (f64, f64));

/// The places kept for listed members, and the requests that wait.
#[derive(Debug)]
pub(super) struct RangeRoom {
    pub(super) kept: SharedServeSlots,
    pub(super) waiting: SharedServeSlots,
    /// What a kept place has room for: two of the largest blocks.
    pub(super) place_bytes: usize,
}

impl RangeRoom {
    /// The room on a chain whose largest block has `largest` bytes.
    pub(super) fn new(largest: usize) -> Self {
        let place_bytes = largest.max(1).saturating_mul(2);
        let places = (MAX_KEPT_BYTES / place_bytes).clamp(1, KEPT_PLACES);
        Self {
            kept: ServeSlots::shared(KEPT_PER_PEER, places),
            waiting: ServeSlots::shared(WAITING_PER_PEER, MAX_WAITING),
            place_bytes,
        }
    }
}

/// What a reply may use beside the shared bytes.
#[derive(Debug, Default)]
pub(super) struct Allowance {
    /// The asking peer's byte bucket.
    pub(super) meter: Option<Meter>,
    /// The bytes of the kept place it is served in.
    pub(super) kept: usize,
    /// Until when its second block may wait for room. `None`: not at all.
    pub(super) until: Option<Instant>,
    /// Whether its first block may wait as the second does.
    pub(super) first_waits: bool,
}

impl Allowance {
    /// Room for block number `blocks` (from 0) of `len` bytes, after `bytes`:
    /// the kept place's, or a share of `budget`. `Err` when there is none.
    /// `ahead` is what was read beyond this block: let go before a wait, and
    /// read again after it.
    pub(super) async fn room<T>(
        &self,
        budget: &Arc<tokio::sync::Semaphore>,
        blocks: usize,
        bytes: usize,
        len: usize,
        ahead: &mut Option<T>,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
        if bytes.saturating_add(len) <= self.kept {
            return Ok(None);
        }
        let waits = blocks == 1 || (blocks == 0 && self.first_waits);
        let kib = u32::try_from(len.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
        loop {
            // Never queued in the semaphore: a queued request would take what
            // comes free from replies that need less.
            if let Ok(permit) = Arc::clone(budget).try_acquire_many_owned(kib) {
                return Ok(Some(permit));
            }
            if !waits || self.until.is_none_or(|until| Instant::now() >= until) {
                return Err(());
            }
            *ahead = None;
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    /// The bytes one read of the execution layer may return for an asker that
    /// takes `wanted`: no more than the peer's bucket holds. It ends after the
    /// block that reaches them, so one is always read.
    pub(super) fn most_read(&self, wanted: usize) -> usize {
        let holds = self.meter.as_ref().map_or(usize::MAX, |(bucket, _)| {
            bucket.lock().unwrap_or_else(std::sync::PoisonError::into_inner).tokens.max(1.0) as usize
        });
        BULK_RANGE_READ_BYTES.min(wanted).min(holds)
    }

    /// Takes `len` from the peer's bucket: whether the reply, now of `blocks`
    /// blocks, ends for it. Not before the second.
    pub(super) fn spent(&self, blocks: usize, len: usize) -> bool {
        self.meter.as_ref().is_some_and(|(bucket, rate)| !ByteBucket::spend(bucket, *rate, len)) && blocks >= 2
    }
}

/// A place a request is served in.
#[derive(Debug)]
pub(super) struct Place {
    pub(super) slot: ServeSlot,
    /// The bytes that belong to it; 0 for a place of everybody's.
    kept: usize,
}

/// A request that has its place, or waits for one.
#[derive(Debug)]
pub(super) struct Admitted {
    peer: PeerId,
    place: Option<Place>,
    /// The share of the waiting it holds, when it waits.
    waiting: Option<ServeSlot>,
    kept: Option<(SharedServeSlots, usize)>,
    shared: SharedServeSlots,
    meter: Option<Meter>,
    until: Instant,
}

impl Admitted {
    /// Whether the peer's byte rate lets it be served now.
    fn within_rate(&self) -> bool {
        self.meter.as_ref().is_none_or(|(bucket, rate)| ByteBucket::allows(bucket, *rate))
    }

    /// A place that is free now: a kept one first.
    fn free_place(&self) -> Option<Place> {
        let kept = self.kept.as_ref().and_then(|(slots, bytes)| {
            ServeSlot::take(slots, self.peer).map(|slot| Place { slot, kept: *bytes })
        });
        kept.or_else(|| ServeSlot::take(&self.shared, self.peer).map(|slot| Place { slot, kept: 0 }))
    }

    /// The place, waited for if need be while `asked` says that the peer is
    /// still there, and what the reply may use. `Err` when the time is over,
    /// with whether the byte rate was the reason.
    pub(super) async fn place(mut self, asked: impl Fn() -> bool + Send) -> Result<(ServeSlot, Allowance), bool> {
        let place = loop {
            if let Some(place) = self.place.take() {
                break place;
            }
            if !asked() {
                return Err(false);
            }
            let rated = !self.within_rate();
            if !rated && let Some(place) = self.free_place() {
                break place;
            }
            if Instant::now() >= self.until {
                return Err(rated);
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        };
        drop(self.waiting.take());
        let first_waits = self.kept.is_some();
        Ok((place.slot, Allowance { meter: self.meter, kept: place.kept, until: Some(self.until), first_waits }))
    }
}

/// A question about ranges that is not served.
pub(super) enum Unserved {
    /// Over `bodies_by_range/1`.
    V1(n42_h2_net::RangeRequestChannel),
    /// Over `bodies_by_range/2`.
    V2(n42_h2_net::sync_v11::peers::RangeV2Channel),
    /// Over `commit_qc/1`.
    CommitQc(n42_h2_net::sync_v11::peers::CommitQcChannel),
}

impl<E: ExecutionLayer> H2Service<E> {
    /// Lets a request of `peer` in: with a place when one is free, and a listed
    /// member's to wait for one otherwise. `metered`: its answer counts
    /// against the peer's byte rate. `Err` when it is refused, with whether
    /// for that rate.
    pub(super) fn admit_range(&mut self, peer: PeerId, metered: bool) -> Result<Admitted, bool> {
        let rated = metered && !self.range_bucket_allows(peer);
        let meter = metered.then(|| self.range_buckets.get(&peer)).flatten();
        let mut admitted = Admitted {
            peer,
            place: None,
            waiting: None,
            kept: None,
            shared: Arc::clone(&self.serve_slots),
            meter: meter.map(|bucket| (Arc::clone(bucket), self.range_rate)),
            until: Instant::now() + RANGE_WAIT,
        };
        let listed = self.is_member_peer(&peer);
        if listed {
            admitted.kept = Some((Arc::clone(&self.range_room.kept), self.range_room.place_bytes));
        }
        if !rated {
            admitted.place = admitted.free_place();
        }
        if admitted.place.is_none() {
            admitted.waiting = listed.then(|| ServeSlot::take(&self.range_room.waiting, peer)).flatten();
            if admitted.waiting.is_none() {
                return Err(rated);
            }
        }
        Ok(admitted)
    }

    /// Refuses a request of `peer`; `rated`: for its byte rate.
    pub(super) fn refuse_range(&mut self, peer: PeerId, to: Unserved, rated: bool) {
        if rated {
            self.range_rate_limited += 1;
        }
        debug!(target: "n42.h2.node", %peer, rated, "no room to serve a range now; refused");
        match to {
            Unserved::V1(channel) => {
                let reason = if rated { "server busy: rate limited" } else { "server busy" };
                self.transport.respond_range_error(channel, reason.to_owned());
            }
            Unserved::V2(channel) => {
                let refused = n42_h2_net::sync_v11::bodies::RangeV2Reply::Refused(sync_v11_rate_limited());
                self.transport.respond_range_v2(channel, refused, None);
            }
            Unserved::CommitQc(channel) => self.transport.respond_commit_qc(channel, Err(sync_v11_rate_limited())),
        }
    }
}
