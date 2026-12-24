// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a node does with blocks nobody has named (Profile 1).
//!
//! A body may arrive before the proposal that names it, and executing it at
//! once saves the wait. But the leader's seal alone does not make a block the
//! one of its view: a leader can seal any number of them. So of the blocks no
//! consensus message has named, one is executed per view, for the views close
//! to their turn; every other one waits here as bytes, bounded, until a
//! message names it. A block that found no room is fetched by hash once it is
//! named; that it was dropped is held against nobody.
//!
//! This module is the bookkeeping alone: which block has a view's place, which
//! wait, which named ones are missing, and the views a leader sealed twice.
//! What a name is, is the engine's ([`n42_h2_consensus::ConsensusEngine::block_name`]);
//! [`crate::service::H2Service`] does the storing, the fetching and the
//! executing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::RangeInclusive;
use std::time::{Duration, Instant, SystemTime};

use alloy_primitives::{Bytes, B256};
use n42_h2_consensus::N42Header;
use n42_h2_net::PeerId;

/// Bodies of one view that may wait.
pub const WAITING_PER_VIEW: usize = 2;
/// Bodies that may wait in all.
pub const WAITING_MAX: usize = 16;
/// Bytes of the bodies that may wait in all; a single larger one may wait
/// alone (a block may have 64 MiB).
pub const WAITING_BYTES_MAX: usize = 32 << 20;
/// How far below the engine's view a waiting block's view may be: a block
/// proposed again after a timeout keeps the view it was built in.
const WAITING_BEHIND: u64 = 16;
/// How far above the last near view it may be: no more than below. A node
/// farther behind than this gets its blocks by the pull and by hash.
pub const WAITING_AHEAD: u64 = 16;
/// Dropped blocks remembered, to fetch one as soon as it is named.
const DROPPED_KEPT: usize = 256;
/// Names by descent from a certified block, and from the journal.
const LINEAGE_KEPT: usize = 1024;
/// Views whose first sealed header is kept.
const FIRST_SEALS_KEPT: usize = 256;
/// Views sealed twice, kept as pairs of headers.
pub const SEAL_PAIRS_KEPT: usize = 64;
/// Certified blocks remembered as not imported, the lowest ones.
const OPEN_KEPT: usize = 1024;
/// Named blocks refused with their own bodies, remembered.
const REFUSED_KEPT: usize = 256;
/// Named blocks asked for by hash at once.
const WANTED_MAX: usize = 64;
/// The longest pause between two asks for one block.
pub const WANTED_PAUSE_MAX: Duration = Duration::from_secs(6);
/// The first pause between two starts of one open block.
const START_PAUSE: Duration = Duration::from_millis(750);
/// Open blocks whose last start is remembered.
const STARTS_KEPT: usize = 256;
/// Peers remembered as senders of a wrong copy of one block.
const WRONG_SENDERS_KEPT: usize = 16;

/// A sealed header, with the time this node first saw it.
#[derive(Debug, Clone)]
pub struct SeenHeader {
    /// The block.
    pub hash: B256,
    /// Its header.
    pub header: N42Header,
    /// When it was first seen here.
    pub at: SystemTime,
}

/// Two different headers of one view, both sealed by its leader. Not a fault
/// by itself: a leader that builds anew seals twice.
#[derive(Debug, Clone)]
pub struct SealPair {
    /// The view.
    pub view: u64,
    /// The header seen first.
    pub first: SeenHeader,
    /// The other one.
    pub second: SeenHeader,
}

/// The one unnamed block of a view that may be executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    hash: B256,
    started: bool,
}

/// A block kept as its bytes until it is named or its turn comes.
#[derive(Debug, Clone)]
pub struct Waiting {
    /// The block.
    pub hash: B256,
    /// The view its header names.
    pub view: u64,
    /// Its header.
    pub header: N42Header,
    /// The body as it arrived.
    pub rlp: Bytes,
}

/// What became of a body that was to wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parked {
    /// It waits, or did already.
    Kept,
    /// There was no room for it.
    Dropped,
}

/// A named block that is not here.
#[derive(Debug, Clone)]
struct Wanted {
    /// Not asked for before this.
    next: Instant,
    pause: Duration,
    asks: u32,
    /// The execution layer was asked for it.
    looked_up: bool,
    /// A certificate stands behind it, not a proposal alone.
    certified: bool,
    /// Who sent a wrong copy since the last ask.
    wrong_from: Vec<PeerId>,
}

/// A bounded set, the oldest entry out first.
#[derive(Debug, Default)]
struct Recent {
    set: HashSet<B256>,
    order: VecDeque<B256>,
}

impl Recent {
    fn insert(&mut self, hash: B256, most: usize) -> bool {
        if !self.set.insert(hash) {
            return false;
        }
        self.order.push_back(hash);
        if self.order.len() > most
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        true
    }

    fn remove(&mut self, hash: &B256) {
        if self.set.remove(hash) {
            self.order.retain(|held| held != hash);
        }
    }
}

/// See the module docs.
#[derive(Debug, Default)]
pub struct UnnamedGate {
    /// By view; kept while the view is near, whatever became of the block.
    places: BTreeMap<u64, Place>,
    /// In the order of arrival.
    waiting: Vec<Waiting>,
    dropped: Recent,
    /// Blocks named by a certified descendant or by the journal: a bound of
    /// their own, so they push out no name by a message.
    lineage: Recent,
    first_seals: BTreeMap<u64, SeenHeader>,
    pairs: VecDeque<SealPair>,
    pairs_total: u64,
    wanted: HashMap<B256, Wanted>,
    /// Certified blocks of known height not imported yet. Whatever became of
    /// their bodies or of the asking, they are looked at again as the tip
    /// comes near: nothing else would name them a second time.
    open: BTreeSet<(u64, B256)>,
    /// When an open block, or an ancestor of one, may be started again from
    /// the body that is here, and the pause after that.
    starts: HashMap<B256, (Instant, Duration)>,
    /// Named blocks the execution layer found invalid with the body that is
    /// their header's: every other copy is the same block, so none is asked
    /// for. A pull past a commit at their height does not look here.
    refused: Recent,
    /// The node halted: nobody settles a wish any more, so none is made.
    halted: bool,
    /// Blocks stored as unnamed: their bodies have a room of their own.
    spare: HashSet<B256>,
}

impl UnnamedGate {
    /// Forgets the places of the views below `near`, and the waiting blocks
    /// too far below it to be proposed again.
    pub fn advance(&mut self, near: &RangeInclusive<u64>) {
        let current = *near.start();
        self.places = self.places.split_off(&current);
        self.waiting.retain(|block| block.view.saturating_add(WAITING_BEHIND) >= current);
    }

    /// Whether `view` still has its one execution.
    pub fn has_place(&self, view: u64, near: &RangeInclusive<u64>) -> bool {
        near.contains(&view) && !self.places.contains_key(&view)
    }

    /// Gives `view`'s place to `hash`.
    pub fn take_place(&mut self, view: u64, hash: B256) {
        self.places.insert(view, Place { hash, started: false });
    }

    /// Whether `hash` has its view's place and was not handed to the
    /// execution layer yet.
    pub fn may_start(&self, hash: &B256) -> bool {
        self.places.values().any(|place| place.hash == *hash && !place.started)
    }

    /// `hash` goes to the execution layer.
    pub fn note_started(&mut self, hash: &B256) {
        for place in self.places.values_mut().filter(|place| place.hash == *hash) {
            place.started = true;
        }
    }

    /// Keeps a body until it is named: at most [`WAITING_PER_VIEW`] of a view
    /// (a third one goes itself), [`WAITING_MAX`] and [`WAITING_BYTES_MAX`] in
    /// all (the view farthest from the engine's goes, the higher of two as
    /// far).
    pub fn park(&mut self, hash: B256, view: u64, header: &N42Header, rlp: &[u8], current: u64) -> Parked {
        if self.is_waiting(&hash) {
            return Parked::Kept;
        }
        if !self.room_for(view, rlp.len(), current) {
            self.note_dropped(hash);
            return Parked::Dropped;
        }
        let far = |view: u64| (view.abs_diff(current), view);
        while !Self::has_room(self.waiting.len(), self.waiting_bytes(), rlp.len()) {
            let farthest = self.waiting.iter().enumerate().max_by_key(|(_, block)| far(block.view)).map(|(at, _)| at);
            let Some(at) = farthest else { break };
            let gone = self.waiting.remove(at);
            self.dropped.insert(gone.hash, DROPPED_KEPT);
        }
        self.dropped.remove(&hash);
        // The bytes are copied only for a block that stays.
        self.waiting.push(Waiting { hash, view, header: header.clone(), rlp: Bytes::copy_from_slice(rlp) });
        Parked::Kept
    }

    /// Whether [`Self::park`] would keep a body of `len` bytes.
    fn room_for(&self, view: u64, len: usize, current: u64) -> bool {
        if view.saturating_add(WAITING_BEHIND) < current
            || self.waiting.iter().filter(|block| block.view == view).count() >= WAITING_PER_VIEW
        {
            return false;
        }
        let far = |view: u64| (view.abs_diff(current), view);
        // The nearer blocks stay whatever comes; what they leave is this one's.
        let nearer = self.waiting.iter().filter(|block| far(block.view) <= far(view));
        let (count, bytes) = nearer.fold((0, 0), |(count, bytes), block| (count + 1, bytes + block.rlp.len()));
        Self::has_room(count, bytes, len)
    }

    /// Whether a body of `len` bytes may wait at all: its view is no farther
    /// from the `near` ones than a waiting block's may be, and there is room.
    pub fn may_wait(&self, view: u64, len: usize, near: &RangeInclusive<u64>) -> bool {
        view <= near.end().saturating_add(WAITING_AHEAD) && self.room_for(view, len, *near.start())
    }

    /// `hash` found no place: fetched as soon as it is named.
    pub fn note_dropped(&mut self, hash: B256) {
        self.dropped.insert(hash, DROPPED_KEPT);
    }

    /// Whether a body of `len` bytes fits beside `count` others of `bytes`.
    const fn has_room(count: usize, bytes: usize, len: usize) -> bool {
        count == 0 || (count < WAITING_MAX && bytes.saturating_add(len) <= WAITING_BYTES_MAX)
    }

    /// The bytes that wait.
    fn waiting_bytes(&self) -> usize {
        self.waiting.iter().map(|block| block.rlp.len()).sum()
    }

    /// Whether `hash` waits.
    pub fn is_waiting(&self, hash: &B256) -> bool {
        self.waiting.iter().any(|block| block.hash == *hash)
    }

    /// The waiting blocks, in the order of arrival.
    pub fn waiting(&self) -> impl Iterator<Item = &Waiting> {
        self.waiting.iter()
    }

    /// The body of a waiting block, shared.
    pub fn waiting_body(&self, hash: &B256) -> Option<Bytes> {
        self.waiting.iter().find(|block| block.hash == *hash).map(|block| block.rlp.clone())
    }

    /// Takes a waiting block out.
    pub fn unpark(&mut self, hash: &B256) -> Option<Waiting> {
        let at = self.waiting.iter().position(|block| block.hash == *hash)?;
        Some(self.waiting.remove(at))
    }

    /// The dropped blocks remembered.
    pub fn dropped(&self) -> impl Iterator<Item = &B256> {
        self.dropped.order.iter()
    }

    /// `hash` is a named block's ancestor, or stood in the journal. `false`
    /// when that was known.
    pub fn name_by_lineage(&mut self, hash: B256) -> bool {
        self.lineage.insert(hash, LINEAGE_KEPT)
    }

    /// Whether [`Self::name_by_lineage`] named `hash`.
    pub fn named_by_lineage(&self, hash: &B256) -> bool {
        self.lineage.set.contains(hash)
    }

    /// Notes a header sealed by its view's leader. The pair when it is the
    /// view's second, the first time.
    pub fn note_seal(&mut self, view: u64, hash: B256, header: &N42Header, current: u64) -> Option<&SealPair> {
        let first = match self.first_seals.get(&view) {
            Some(first) if first.hash == hash => return None,
            Some(first) => first.clone(),
            None => {
                self.first_seals.insert(view, SeenHeader { hash, header: header.clone(), at: SystemTime::now() });
                if self.first_seals.len() > FIRST_SEALS_KEPT {
                    let far = |view: u64| (view.abs_diff(current), view);
                    if let Some(farthest) = self.first_seals.keys().copied().max_by_key(|view| far(*view)) {
                        self.first_seals.remove(&farthest);
                    }
                }
                return None;
            }
        };
        if self.pairs.iter().any(|pair| pair.view == view) {
            return None;
        }
        self.pairs_total += 1;
        if self.pairs.len() >= SEAL_PAIRS_KEPT {
            self.pairs.pop_front();
        }
        let second = SeenHeader { hash, header: header.clone(), at: SystemTime::now() };
        self.pairs.push_back(SealPair { view, first, second });
        self.pairs.back()
    }

    /// The views sealed twice, oldest first.
    pub fn pairs(&self) -> impl Iterator<Item = &SealPair> {
        self.pairs.iter()
    }

    /// Views sealed twice since the start.
    pub const fn pairs_total(&self) -> u64 {
        self.pairs_total
    }

    /// `hash` is named and not here: asked for from `at` on until it is. When
    /// the list is full, the block asked for the most often makes room, one
    /// only a proposal names before a certified one.
    pub fn want(&mut self, hash: B256, at: Instant, pause: Duration, certified: bool) {
        self.dropped.remove(&hash);
        if self.halted || self.refused.set.contains(&hash) {
            return;
        }
        if let Some(wanted) = self.wanted.get_mut(&hash) {
            wanted.certified |= certified;
            return;
        }
        if self.wanted.len() >= WANTED_MAX {
            let gone = self
                .wanted
                .iter()
                .filter(|(_, wanted)| certified || !wanted.certified)
                .max_by_key(|(_, wanted)| (!wanted.certified, wanted.asks))
                .map(|(hash, _)| *hash);
            let Some(gone) = gone else { return };
            self.wanted.remove(&gone);
        }
        let wanted = Wanted { next: at, pause, asks: 0, looked_up: false, certified, wrong_from: Vec::new() };
        self.wanted.insert(hash, wanted);
    }

    /// The wanted `hash` is not on its way here: its first ask does not wait.
    pub fn hurry(&mut self, hash: &B256, now: Instant) {
        if let Some(wanted) = self.wanted.get_mut(hash)
            && wanted.asks == 0
        {
            wanted.next = wanted.next.min(now);
        }
    }

    /// The certified block `hash` of height `number` is not imported.
    pub fn open(&mut self, number: u64, hash: B256) {
        if self.halted || self.refused.set.contains(&hash) {
            return;
        }
        self.open.insert((number, hash));
        if self.open.len() > OPEN_KEPT {
            self.open.pop_last();
        }
    }

    /// The named block `hash` was found invalid with its own body: neither
    /// wanted nor open from here on.
    pub fn refuse(&mut self, hash: B256) {
        self.refused.insert(hash, REFUSED_KEPT);
        self.wanted.remove(&hash);
        self.open.retain(|(_, open)| *open != hash);
    }

    /// Whether [`Self::refuse`] was told of `hash`.
    pub fn is_refused(&self, hash: &B256) -> bool {
        self.refused.set.contains(hash)
    }

    /// Forgets the open blocks `settled` says are done with.
    pub fn close(&mut self, settled: impl Fn(u64, &B256) -> bool) {
        self.open.retain(|(number, hash)| !settled(*number, hash));
    }

    /// Whether `hash`, or its descendant that is open, may be started from the
    /// body that is here, or a refused `hash` asked for again: at once the first time, then after a pause that
    /// doubles up to [`WANTED_PAUSE_MAX`]. `true` counts as a start.
    pub fn start_due(&mut self, hash: B256, now: Instant) -> bool {
        let pause = match self.starts.get(&hash) {
            Some((next, _)) if now < *next => return false,
            Some((_, pause)) => (*pause * 2).min(WANTED_PAUSE_MAX),
            None => START_PAUSE,
        };
        if self.starts.len() >= STARTS_KEPT {
            self.starts.retain(|_, (next, _)| now < *next);
        }
        if self.starts.len() >= STARTS_KEPT {
            return false;
        }
        self.starts.insert(hash, (now + pause, pause));
        true
    }

    /// The open blocks up to height `last`, the lowest first.
    pub fn open_up_to(&self, last: u64) -> Vec<(u64, B256)> {
        self.open.iter().take_while(|(number, _)| *number <= last).copied().collect()
    }

    /// `peer` sent a wrong copy of a wanted block.
    pub fn note_wrong(&mut self, hash: &B256, peer: PeerId) {
        if let Some(wanted) = self.wanted.get_mut(hash)
            && wanted.wrong_from.len() < WRONG_SENDERS_KEPT
            && !wanted.wrong_from.contains(&peer)
        {
            wanted.wrong_from.push(peer);
        }
    }

    /// Whether `peer` sent a wrong copy of `hash` since the last ask.
    pub fn sent_wrong(&self, hash: &B256, peer: &PeerId) -> bool {
        self.wanted.get(hash).is_some_and(|wanted| wanted.wrong_from.contains(peer))
    }

    /// Not before `at`; no ask was made.
    pub fn want_later(&mut self, hash: &B256, at: Instant) {
        if let Some(wanted) = self.wanted.get_mut(hash) {
            wanted.next = at;
        }
    }

    /// The wanted blocks.
    pub fn wanted(&self) -> Vec<B256> {
        self.wanted.keys().copied().collect()
    }

    /// `hash` is here, or not worth asking for.
    pub fn end_want(&mut self, hash: &B256) {
        self.wanted.remove(hash);
    }

    /// Whether the execution layer is still to be asked for `hash`; asked once.
    pub fn look_up(&mut self, hash: &B256) -> bool {
        self.wanted.get_mut(hash).is_some_and(|wanted| !std::mem::replace(&mut wanted.looked_up, true))
    }

    /// Whether `hash` is to be asked for now, `patience` past its time.
    pub fn want_due(&self, hash: &B256, now: Instant, patience: Duration) -> bool {
        self.wanted.get(hash).is_some_and(|wanted| wanted.next + patience <= now)
    }

    /// `hash` was asked for: again after a pause that doubles up to
    /// [`WANTED_PAUSE_MAX`], until it is here.
    pub fn note_asked(&mut self, hash: &B256, now: Instant) {
        if let Some(wanted) = self.wanted.get_mut(hash) {
            wanted.asks = wanted.asks.saturating_add(1);
            wanted.next = now + wanted.pause;
            wanted.pause = (wanted.pause * 2).min(WANTED_PAUSE_MAX);
            wanted.wrong_from.clear();
        }
    }

    /// When the next wanted block is due.
    pub fn next_want(&self) -> Option<Instant> {
        self.wanted.values().map(|wanted| wanted.next).min()
    }

    /// Marks `hash` as stored in the room of the unnamed.
    pub fn mark_spare(&mut self, hash: B256) {
        self.spare.insert(hash);
    }

    /// The blocks stored in the room of the unnamed.
    pub const fn spare(&self) -> &HashSet<B256> {
        &self.spare
    }

    /// `hash` is named, or no longer stored.
    pub fn end_spare(&mut self, hash: &B256) {
        self.spare.remove(hash);
    }

    /// Nothing is executed any more: the bodies and wishes go and no wish is
    /// made again, the evidence stays.
    pub fn halt(&mut self) {
        self.halted = true;
        self.waiting.clear();
        self.wanted.clear();
        self.open.clear();
        self.starts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(n: u64) -> B256 {
        B256::from(alloy_primitives::U256::from(n + 1))
    }

    fn park(gate: &mut UnnamedGate, n: u64, view: u64, current: u64) -> Parked {
        gate.park(hash(n), view, &N42Header::default(), &[0], current)
    }

    #[test]
    fn a_view_has_one_place_while_it_is_near_and_keeps_it_when_the_block_has_run() {
        let mut gate = UnnamedGate::default();
        let near = 5..=15;
        assert!(!gate.has_place(4, &near) && !gate.has_place(16, &near), "only near views");
        assert!(gate.has_place(5, &near));
        gate.take_place(5, hash(1));
        assert!(!gate.has_place(5, &near));
        assert!(gate.may_start(&hash(1)) && !gate.may_start(&hash(2)));
        gate.note_started(&hash(1));
        assert!(!gate.may_start(&hash(1)), "once");
        gate.advance(&near);
        assert!(!gate.has_place(5, &near), "kept while the view is near");
        gate.advance(&(6..=15));
        assert!(gate.places.is_empty(), "forgotten when the engine passes it");
    }

    #[test]
    fn waiting_is_bounded_per_view_and_in_all_and_the_farthest_view_goes_first() {
        let mut gate = UnnamedGate::default();
        let current = 100;
        assert_eq!(park(&mut gate, 0, 100, current), Parked::Kept);
        assert_eq!(park(&mut gate, 1, 100, current), Parked::Kept);
        assert_eq!(park(&mut gate, 0, 100, current), Parked::Kept, "the same block again");
        assert_eq!(park(&mut gate, 2, 100, current), Parked::Dropped, "a third of the view");
        assert!(gate.dropped().any(|gone| *gone == hash(2)));
        for n in 0..14 {
            assert_eq!(park(&mut gate, 10 + n, 101 + n / 2, current), Parked::Kept);
        }
        assert_eq!(gate.waiting().count(), WAITING_MAX);
        assert_eq!(park(&mut gate, 30, 120, current), Parked::Dropped, "farther out than all");
        assert_eq!(park(&mut gate, 31, 98, current), Parked::Kept, "nearer: the farthest goes");
        assert_eq!(gate.waiting().count(), WAITING_MAX);
        assert_eq!(gate.waiting().filter(|block| block.view == 107).count(), 1);
        assert_eq!(park(&mut gate, 32, 1, current), Parked::Dropped, "far below: never proposed again");
        gate.advance(&(200..=215));
        assert_eq!(gate.waiting().count(), 0);
    }

    #[test]
    fn the_bytes_that_wait_are_bounded_and_the_largest_block_fits_alone() {
        let mut gate = UnnamedGate::default();
        let mut park = |n: u64, view: u64, len: usize| {
            let kept = gate.park(hash(n), view, &N42Header::default(), &vec![0; len], 10);
            let waiting: Vec<u64> = gate.waiting().map(|block| block.view).collect();
            assert!(gate.waiting_bytes() <= WAITING_BYTES_MAX || waiting.len() == 1);
            (kept, waiting)
        };
        let third = WAITING_BYTES_MAX / 3;
        assert_eq!(park(0, 11, third), (Parked::Kept, vec![11]));
        assert_eq!(park(1, 13, third), (Parked::Kept, vec![11, 13]));
        assert_eq!(park(2, 14, third), (Parked::Kept, vec![11, 13, 14]));
        assert_eq!(park(3, 15, third), (Parked::Dropped, vec![11, 13, 14]), "farther out than all");
        assert_eq!(park(4, 12, 2 * third), (Parked::Kept, vec![11, 12]), "the farthest go, as many as it takes");
        assert_eq!(park(5, 13, 2 * third), (Parked::Dropped, vec![11, 12]), "nobody goes for one that does not fit");
        let largest = n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES as usize;
        assert_eq!(park(6, 12, largest), (Parked::Dropped, vec![11, 12]));
        assert_eq!(park(7, 10, largest), (Parked::Kept, vec![10]), "alone, a block of any size a chain admits");
    }

    #[test]
    fn a_view_sealed_twice_is_one_pair_and_sixty_four_are_kept() {
        let mut gate = UnnamedGate::default();
        let header = N42Header::default();
        assert!(gate.note_seal(1, hash(0), &header, 1).is_none());
        assert!(gate.note_seal(1, hash(0), &header, 1).is_none(), "the same block again");
        let pair = gate.note_seal(1, hash(1), &header, 1).expect("a pair");
        assert_eq!((pair.view, pair.first.hash, pair.second.hash), (1, hash(0), hash(1)));
        assert!(gate.note_seal(1, hash(2), &header, 1).is_none(), "one pair a view");
        for view in 2..=70 {
            gate.note_seal(view, hash(0), &header, view);
            assert!(gate.note_seal(view, hash(1), &header, view).is_some());
        }
        assert_eq!((gate.pairs().count(), gate.pairs_total()), (SEAL_PAIRS_KEPT, 70));
        assert_eq!(gate.pairs().next().map(|pair| pair.view), Some(7), "the oldest went");
        for view in 1_000..2_000 {
            gate.note_seal(view, hash(0), &header, 1_000);
        }
        assert_eq!(gate.first_seals.len(), FIRST_SEALS_KEPT);
        assert!(gate.first_seals.contains_key(&1_000), "the near views stay");
    }

    #[test]
    fn a_wanted_block_is_asked_for_with_growing_pauses_until_it_is_here() {
        let mut gate = UnnamedGate::default();
        let mut now = Instant::now();
        gate.want(hash(1), now, Duration::from_millis(750), true);
        assert!(gate.look_up(&hash(1)) && !gate.look_up(&hash(1)));
        let peer = PeerId::random();
        gate.note_wrong(&hash(1), peer);
        assert!(gate.sent_wrong(&hash(1), &peer));
        let mut pauses = Vec::new();
        for _ in 0..100 {
            assert!(gate.want_due(&hash(1), now, Duration::ZERO));
            assert!(!gate.want_due(&hash(1), now, Duration::from_millis(1)));
            gate.note_asked(&hash(1), now);
            assert!(!gate.sent_wrong(&hash(1), &peer), "left out of one ask");
            let next = gate.next_want().expect("asked for again");
            pauses.push((next - now).as_millis());
            now = next;
        }
        assert_eq!(pauses[..5], [750, 1500, 3000, 6000, 6000]);
        assert_eq!(pauses[99], 6000);
        gate.end_want(&hash(1));
        assert!(gate.next_want().is_none());
    }

    #[test]
    fn a_full_list_of_wishes_makes_room_and_proposals_push_out_no_certified_one() {
        let mut gate = UnnamedGate::default();
        let now = Instant::now();
        let pause = Duration::from_secs(1);
        let wanted = |gate: &UnnamedGate, n: u64| gate.wanted().contains(&hash(n));
        for n in 0..WANTED_MAX as u64 {
            gate.want(hash(n), now, pause, n != 5);
        }
        gate.note_asked(&hash(7), now);
        gate.want(hash(100), now, pause, false);
        assert!(!wanted(&gate, 5) && wanted(&gate, 100), "the one only a proposal named went");
        gate.want(hash(101), now, pause, true);
        assert!(!wanted(&gate, 100) && wanted(&gate, 101));
        gate.want(hash(102), now, pause, false);
        assert!(!wanted(&gate, 102), "a proposal pushes out no certified one");
        gate.want(hash(103), now, pause, true);
        assert!(!wanted(&gate, 7) && wanted(&gate, 103), "the one asked for the most often went");
        assert_eq!(gate.wanted().len(), WANTED_MAX);
    }

    #[test]
    fn the_lowest_open_blocks_are_kept_until_they_are_settled() {
        let mut gate = UnnamedGate::default();
        for n in (0..OPEN_KEPT as u64 + 10).rev() {
            gate.open(n, hash(n));
        }
        assert_eq!(gate.open_up_to(u64::MAX).len(), OPEN_KEPT);
        assert_eq!(gate.open_up_to(2), [(0, hash(0)), (1, hash(1)), (2, hash(2))]);
        gate.close(|number, block| number < 2 && *block != hash(0));
        assert_eq!(gate.open_up_to(2), [(0, hash(0)), (2, hash(2))]);
    }

    #[test]
    fn names_by_descent_are_bounded() {
        let mut gate = UnnamedGate::default();
        for n in 0..=LINEAGE_KEPT as u64 {
            assert!(gate.name_by_lineage(hash(n)));
        }
        assert!(!gate.named_by_lineage(&hash(0)) && gate.named_by_lineage(&hash(1)));
    }

    #[test]
    fn a_refused_block_is_neither_wanted_nor_open_and_the_list_is_bounded() {
        let mut gate = UnnamedGate::default();
        let (now, pause) = (Instant::now(), Duration::from_secs(1));
        gate.open(1, hash(1));
        gate.want(hash(1), now, pause, true);
        for _ in 0..2 {
            gate.refuse(hash(1));
            assert!(gate.wanted().is_empty() && gate.open_up_to(9).is_empty());
            gate.open(1, hash(1));
            gate.want(hash(1), now, pause, true);
        }
        assert!(gate.wanted().is_empty() && gate.open_up_to(9).is_empty());
        for n in 2..=REFUSED_KEPT as u64 + 1 {
            gate.refuse(hash(n));
        }
        assert_eq!(gate.refused.set.len(), REFUSED_KEPT);
        gate.want(hash(1), now, pause, true);
        assert_eq!(gate.wanted(), [hash(1)], "the oldest went");
    }

    #[test]
    fn an_open_block_is_started_at_growing_pauses_and_the_list_is_bounded() {
        let mut gate = UnnamedGate::default();
        let t = Instant::now();
        let mut starts = Vec::new();
        for ms in (0..20_000).step_by(50) {
            if gate.start_due(hash(1), t + Duration::from_millis(ms)) {
                starts.push(ms);
            }
        }
        assert_eq!(starts, [0, 750, 2_250, 5_250, 11_250, 17_250]);
        let mut gate = UnnamedGate::default();
        let begun = (0..2 * STARTS_KEPT as u64).filter(|n| gate.start_due(hash(*n), t)).count();
        assert_eq!((begun, gate.starts.len()), (STARTS_KEPT, STARTS_KEPT));
        assert!(gate.start_due(hash(9_999), t + START_PAUSE), "their pauses are over");
    }

    #[test]
    fn a_halt_ends_every_wish_and_none_is_made_after_it() {
        let mut gate = UnnamedGate::default();
        let (now, pause) = (Instant::now(), Duration::from_secs(1));
        for _ in 0..2 {
            gate.want(hash(1), now, pause, true);
            gate.open(1, hash(1));
            gate.start_due(hash(1), now);
            gate.halt();
            assert!(gate.wanted().is_empty() && gate.next_want().is_none());
            assert!(gate.open_up_to(9).is_empty() && gate.starts.is_empty());
        }
        gate.want(hash(1), now, pause, true);
        gate.open(1, hash(1));
        assert!(gate.next_want().is_none() && gate.open_up_to(9).is_empty());
    }
}
