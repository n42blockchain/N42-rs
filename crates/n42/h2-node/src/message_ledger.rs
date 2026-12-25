// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What is known of the consensus messages checked so far.
//!
//! Three things, each kept only for messages whose signatures were checked,
//! and each bounded:
//!
//! * the verdict on the exact bytes (without the TC a vote or a timeout
//!   carries beside it, which nobody signs), so a second copy costs nothing;
//! * per member, view and kind, which blocks it signed and what has been sent
//!   on. A signature leaves fields out, so one signature can stand under many
//!   messages that all hold; only a few of them are sent on;
//! * how many such messages one connection brought, because each one costs a
//!   check and none of them fails.
//!
//! The [`Repeats`]: the other members' Timeouts, to be passed on again.
//!
//! And the [`FarLane`]: messages of views too far ahead to be used, whose
//! certificates may still show a node that it is behind.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_net::PeerId;
use n42_h2_primitives::bls::BlsSignature;
use n42_h2_wire::h2_v4::H2V4Envelope;
use n42_h2_wire::h2_wire::{H2Message, H2MessageKind};

/// Entries of each table; the oldest goes first.
const REMEMBERED: usize = 8192;

/// Messages of one member, view, kind and block that are sent on.
const SENT_ON: u8 = 3;

/// The same for a proposal: copies with different justify QCs.
const PROPOSALS_SENT_ON: usize = 4;

/// Justify QCs remembered for one signed proposal. One beyond it is checked
/// each time it comes, at the cost of the connection that brings it.
const JUSTIFIES_KNOWN: usize = 16;

/// Messages of one member, view and kind that hold and cost one connection
/// nothing. An honest relay brings no more: for each of two blocks what is
/// sent on, of a proposal also one below the lock.
const fn variants_free(kind: H2MessageKind) -> u8 {
    match kind {
        H2MessageKind::Proposal => 2 * (PROPOSALS_SENT_ON as u8 + 1),
        _ => 2 * SENT_ON,
    }
}

/// The time between two messages of one signer the [`FarLane`] lets out.
const FAR_INTERVAL: Duration = Duration::from_secs(1);

/// The signer written for a message that has none.
pub(crate) const NO_SENDER: u32 = u32::MAX;

/// A map that forgets its oldest entry when it is full.
#[derive(Debug)]
struct Recent<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> Default for Recent<K, V> {
    fn default() -> Self {
        Self { map: HashMap::new(), order: VecDeque::new() }
    }
}

impl<K: Copy + Eq + Hash, V: Default> Recent<K, V> {
    fn entry(&mut self, key: K) -> &mut V {
        if !self.map.contains_key(&key) {
            if self.order.len() >= REMEMBERED
                && let Some(oldest) = self.order.pop_front()
            {
                self.map.remove(&oldest);
            }
            self.order.push_back(key);
        }
        self.map.entry(key).or_default()
    }
}

/// What a message is, read from the fields that say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Subject {
    pub(crate) kind: H2MessageKind,
    pub(crate) view: u64,
    /// [`NO_SENDER`] for a `PrepareQC` and a Decide.
    pub(crate) sender: u32,
}

/// The views of the certificates a message carries outside its sender's
/// signature, the one that counts first: a relay can put an older true one in
/// their place, so copies of one signed part are told apart by it.
pub(crate) type Rank = (u64, u64);

/// The block of a proposal's justify QC. With the QC's view it tells the copies
/// of one signed proposal apart: the justify has to fit the block, so a higher
/// one is not a better one. Zero for the other kinds, where the highest counts.
pub(crate) const fn justify_of(message: &H2Message) -> B256 {
    match message {
        H2Message::Proposal(m) => m.justify_qc.block_hash,
        _ => B256::ZERO,
    }
}

/// The [`Subject`] of `message`, the block it names and its [`Rank`].
pub(crate) fn subject_of(message: &H2Message) -> (Subject, B256, Rank) {
    let (view, sender, block, rank) = match message {
        H2Message::Proposal(m) => {
            (m.view, m.proposer, m.block_hash, (m.justify_qc.view, m.prepare_qc.as_ref().map_or(0, |qc| qc.view)))
        }
        H2Message::Vote(m) | H2Message::CommitVote(m) => (m.view, m.voter, m.block_hash, (0, 0)),
        H2Message::PrepareQc(m) => (m.view, NO_SENDER, m.block_hash, (0, 0)),
        H2Message::Timeout(m) => (m.view, m.sender, B256::ZERO, (m.high_qc.view, 0)),
        H2Message::NewView(m) => {
            let tc = &m.timeout_certificate;
            (m.view, m.leader, B256::ZERO, (tc.high_qc.view, tc.view))
        }
        H2Message::Decide(m) => (m.view, NO_SENDER, m.block_hash, (0, 0)),
    };
    (Subject { kind: message.kind(), view, sender }, block, rank)
}

#[derive(Debug, Default, Clone, Copy)]
struct Verdict {
    /// `None` for one of which only the certificates could be checked.
    holds: Option<bool>,
    /// Sent on by gossip.
    sent_on: bool,
    /// When the engine was last given it.
    given: Option<Instant>,
}

/// One signed part that held.
#[derive(Debug)]
struct Signed {
    block: B256,
    /// The highest of the copies that held.
    rank: Rank,
    /// How many copies were sent on, and the last of them.
    sent: u8,
    last_sent: Option<Rank>,
    /// Of a proposal, the justify QCs (view and block) that held, each with
    /// the view of the highest `PrepareQC` beside it.
    justifies: Vec<(u64, B256, u64)>,
    /// Of a proposal, the justify QCs sent on.
    justifies_sent: Vec<(u64, B256)>,
    /// This node's lock before the first copy was used. A proposal's copies
    /// are held against it: a true higher justify in one copy lifts the lock,
    /// and the leader's own copy after it must still go on.
    lock_before: u64,
    /// Of a proposal, whether one below that lock was sent on, as the first.
    sent_below_lock: bool,
}

impl Signed {
    const fn new(block: B256, rank: Rank, lock_before: u64) -> Self {
        Self {
            block,
            rank,
            sent: 0,
            last_sent: None,
            justifies: Vec::new(),
            justifies_sent: Vec::new(),
            lock_before,
            sent_below_lock: false,
        }
    }

    /// Whether a copy with these certificates may still be sent on. A copy
    /// that was only used here, having come by another road or beside a bad
    /// TC, takes nothing from the ones after it.
    fn may_go(&self, subject: &Subject, rank: Rank, justify: &B256) -> bool {
        if subject.kind != H2MessageKind::Proposal {
            let known = subject.sender != NO_SENDER && self.last_sent.is_some_and(|sent| rank <= sent);
            self.sent < SENT_ON && !known
        } else if rank.0 < self.lock_before {
            !self.sent_below_lock && self.justifies_sent.is_empty()
        } else {
            self.justifies_sent.len() < PROPOSALS_SENT_ON && !self.justifies_sent.contains(&(rank.0, *justify))
        }
    }
}

/// What of one [`Subject`] held: a part for each block signed. A third one is
/// not looked at, two are the evidence.
#[derive(Debug, Default)]
struct Held {
    signed: Vec<Signed>,
}

/// A member's Timeout as it was checked.
#[derive(Debug)]
struct KeptTimeout {
    rank: Rank,
    envelope: H2V4Envelope,
    /// The view the engine was in and the time when it was last given it.
    given: Option<(u64, Instant)>,
}

/// See the module docs.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    verdicts: Recent<B256, Verdict>,
    held: Recent<Subject, Held>,
    variants: Recent<(PeerId, Subject), u8>,
    /// Of each Timeout the copy with the highest certificate, of views that
    /// are over too.
    timeouts: Recent<Subject, Option<KeptTimeout>>,
}

impl Ledger {
    /// The verdict on these bytes, if they were checked.
    pub(crate) fn verdict(&self, id: &B256) -> Option<bool> {
        self.verdicts.map.get(id).and_then(|verdict| verdict.holds)
    }

    /// Keeps the verdict on a message; one that holds with its signed part.
    /// `lock`: before the message is used.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note(&mut self, id: B256, subject: Subject, block: B256, rank: Rank, justify: B256, lock: u64, holds: bool) {
        self.verdicts.entry(id).holds = Some(holds);
        if !holds {
            return;
        }
        let signed = &mut self.held.entry(subject).signed;
        let at = signed.iter().position(|part| part.block == block).unwrap_or_else(|| {
            signed.push(Signed::new(block, rank, lock));
            signed.len() - 1
        });
        let part = &mut signed[at];
        part.rank = part.rank.max(rank);
        if subject.kind == H2MessageKind::Proposal {
            if let Some(known) = part.justifies.iter_mut().find(|known| (known.0, known.1) == (rank.0, justify)) {
                known.2 = known.2.max(rank.1);
            } else if part.justifies.len() < JUSTIFIES_KNOWN {
                part.justifies.push((rank.0, justify, rank.1));
            }
        }
    }

    /// Whether `sender` has already signed two other blocks here: there is
    /// nothing a third can add.
    pub(crate) fn is_third_block(&self, subject: &Subject, block: &B256) -> bool {
        self.held
            .map
            .get(subject)
            .is_some_and(|held| held.signed.len() >= 2 && !held.signed.iter().any(|part| part.block == *block))
    }

    /// Whether a copy of the same signed part held that says all this one
    /// does: certificates at least as high, of a proposal the same justify QC
    /// (`rank.0` and `justify`); or this one's are below `lock`, of a proposal
    /// below the lock as it was before the first copy. A
    /// `PrepareQC` and a Decide are their certificate; they have no copies.
    /// `to_send`: this one can be sent on; then it is older only when what was
    /// sent on says as much, and not for what was only used here.
    pub(crate) fn is_older_copy(
        &self,
        subject: &Subject,
        block: &B256,
        rank: Rank,
        justify: &B256,
        lock: u64,
        to_send: bool,
    ) -> bool {
        subject.sender != NO_SENDER
            && self
                .held
                .map
                .get(subject)
                .and_then(|held| held.signed.iter().find(|part| part.block == *block))
                .is_some_and(|part| {
                    if to_send && part.may_go(subject, rank, justify) {
                        return false;
                    }
                    if subject.kind == H2MessageKind::Proposal {
                        rank.0 < part.lock_before
                            || part.justifies.iter().any(|known| (known.0, known.1) == (rank.0, *justify) && rank.1 <= known.2)
                    } else {
                        rank.0 < lock || rank <= part.rank
                    }
                })
    }

    #[cfg(test)]
    pub(crate) fn holds_block(&self, subject: &Subject, block: &B256) -> bool {
        self.held.map.get(subject).is_some_and(|held| held.signed.iter().any(|part| part.block == *block))
    }

    /// Whether a message that holds, and came by gossip, is to be sent on;
    /// counts it when it is. The same bytes once; another copy of the same
    /// signed part only with a higher certificate, [`SENT_ON`] in all. A
    /// proposal's copies in any order, one for each justify QC,
    /// [`PROPOSALS_SENT_ON`] in all; one below the lock only as the first, for
    /// those who are behind, and without taking a place.
    pub(crate) fn sends_on(&mut self, id: B256, subject: Subject, block: B256, rank: Rank, justify: B256) -> bool {
        let verdict = self.verdicts.entry(id);
        let held = self.held.entry(subject);
        let Some(part) = held.signed.iter_mut().find(|part| part.block == block) else { return false };
        if verdict.holds != Some(true) || verdict.sent_on {
            return false;
        }
        if !part.may_go(&subject, rank, &justify) {
            return false;
        }
        if subject.kind != H2MessageKind::Proposal {
            part.sent += 1;
            part.last_sent = Some(rank);
        } else if rank.0 < part.lock_before {
            part.sent_below_lock = true;
        } else {
            part.justifies_sent.push((rank.0, justify));
        }
        verdict.sent_on = true;
        true
    }

    #[cfg(test)]
    pub(crate) fn was_given(&self, id: &B256) -> bool {
        self.verdicts.map.get(id).is_some_and(|verdict| verdict.given.is_some())
    }

    #[cfg(test)]
    pub(crate) fn was_sent_on(&self, id: &B256) -> bool {
        self.verdicts.map.get(id).is_some_and(|verdict| verdict.sent_on)
    }

    #[cfg(test)]
    pub(crate) fn brought(&self, peer: PeerId, subject: Subject) -> bool {
        self.variants.map.contains_key(&(peer, subject))
    }

    /// Whether the engine is to be given these bytes: not again within `ttl`.
    pub(crate) fn give(&mut self, id: B256, now: Instant, ttl: Duration) -> bool {
        let verdict = self.verdicts.entry(id);
        if verdict.given.is_some_and(|at| now.saturating_duration_since(at) < ttl) {
            return false;
        }
        verdict.given = Some(now);
        true
    }

    /// Keeps a Timeout that holds. `given`: the engine is given it now, in
    /// that view.
    pub(crate) fn keep_timeout(&mut self, subject: Subject, rank: Rank, envelope: &H2V4Envelope, given: Option<(u64, Instant)>) {
        let kept = self.timeouts.entry(subject);
        match kept {
            Some(kept) => {
                if rank > kept.rank {
                    (kept.rank, kept.envelope) = (rank, envelope.clone());
                }
                kept.given = given.or(kept.given);
            }
            None => *kept = Some(KeptTimeout { rank, envelope: envelope.clone(), given }),
        }
    }

    /// Whether `signature` is the one of the checked Timeout.
    pub(crate) fn has_timeout(&self, subject: &Subject, signature: &BlsSignature) -> bool {
        let kept = self.timeouts.map.get(subject).and_then(Option::as_ref);
        kept.is_some_and(|kept| matches!(&kept.envelope.message, H2Message::Timeout(checked) if checked.signature == *signature))
    }

    /// The checked Timeout to give the engine for another copy of it that
    /// carries the same signature: once in each view the engine is in, and
    /// again after `ttl`. `now`: that view and the time.
    pub(crate) fn timeout_to_give(
        &mut self,
        subject: &Subject,
        signature: &BlsSignature,
        now: (u64, Instant),
        ttl: Duration,
    ) -> Option<H2V4Envelope> {
        let kept = self.timeouts.map.get_mut(subject)?.as_mut()?;
        let H2Message::Timeout(checked) = &kept.envelope.message else { return None };
        let lately = kept.given.is_some_and(|(view, at)| view == now.0 && now.1.saturating_duration_since(at) < ttl);
        if checked.signature != *signature || lately {
            return None;
        }
        kept.given = Some(now);
        Some(kept.envelope.clone())
    }

    /// Counts a checked message that held against `peer`, which brought it;
    /// true when it brought so many under one signature that each now costs
    /// it as much as a false one.
    pub(crate) fn costs(&mut self, peer: PeerId, subject: Subject) -> bool {
        let brought = self.variants.entry((peer, subject));
        *brought = brought.saturating_add(1);
        *brought > variants_free(subject.kind)
    }
}

/// The time between two passings-on of one member's unchanged Timeout.
const REPEAT_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Repeat<T> {
    rank: Rank,
    message: T,
    /// When it was last passed on, by gossip or by request.
    passed: Option<Instant>,
    /// It came again and is due: the peer that brought it.
    due_from: Option<PeerId>,
}

/// The other members' Timeouts of the views not over yet: of each the copy
/// with the highest certificate, as it was checked.
///
/// A member that is timed out repeats its Timeout. Where not everybody is
/// connected to everybody one that missed the first copy has only this to get
/// it by, and gossip does not carry the same bytes twice.
#[derive(Debug)]
pub(crate) struct Repeats<T> {
    kept: HashMap<(u64, u32), Repeat<T>>,
}

impl<T> Default for Repeats<T> {
    fn default() -> Self {
        Self { kept: HashMap::new() }
    }
}

impl<T: Clone> Repeats<T> {
    /// Keeps a Timeout that holds. The caller bounds the views.
    pub(crate) fn keep(&mut self, view: u64, sender: u32, rank: Rank, message: &T) {
        match self.kept.get_mut(&(view, sender)) {
            Some(kept) if rank <= kept.rank => {}
            Some(kept) => (kept.rank, kept.message) = (rank, message.clone()),
            None => {
                self.kept.insert((view, sender), Repeat { rank, message: message.clone(), passed: None, due_from: None });
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, view: u64, sender: u32) -> Option<&T> {
        self.kept.get(&(view, sender)).map(|kept| &kept.message)
    }

    /// It went on by gossip.
    pub(crate) fn passed(&mut self, view: u64, sender: u32, now: Instant) {
        if let Some(kept) = self.kept.get_mut(&(view, sender)) {
            (kept.passed, kept.due_from) = (Some(now), None);
        }
    }

    /// `from` brought it again.
    pub(crate) fn came_again(&mut self, view: u64, sender: u32, from: PeerId, now: Instant) {
        if let Some(kept) = self.kept.get_mut(&(view, sender))
            && kept.passed.is_none_or(|at| now.saturating_duration_since(at) >= REPEAT_INTERVAL)
        {
            kept.due_from = Some(from);
        }
    }

    #[cfg(test)]
    pub(crate) fn age(&mut self, by: Duration) {
        for kept in self.kept.values_mut() {
            kept.passed = kept.passed.and_then(|at| at.checked_sub(by));
        }
    }

    /// Forgets the views below `view`.
    pub(crate) fn forget_below(&mut self, view: u64) {
        self.kept.retain(|(of, _), _| *of >= view);
    }

    /// What is to be passed on now, each with the peer it is not to go to.
    pub(crate) fn take_due(&mut self, now: Instant) -> Vec<(PeerId, T)> {
        self.kept
            .values_mut()
            .filter_map(|kept| {
                let from = kept.due_from.take()?;
                kept.passed = Some(now);
                Some((from, kept.message.clone()))
            })
            .collect()
    }
}

#[derive(Debug)]
struct Place<T> {
    /// When the last one was let out.
    last: Option<Instant>,
    /// At most one of a kind.
    waiting: Vec<(H2MessageKind, u64, T)>,
}

/// Messages of views too far ahead, or of a view whose set is not known.
///
/// A fleet that has moved on sends nothing else, so they are not refused;
/// but one member signing views without end must not fill the checks. Per
/// connection and signer one goes out a second, the highest view first, and
/// of each kind only the highest waits.
#[derive(Debug)]
pub(crate) struct FarLane<T> {
    places: HashMap<(PeerId, u32), Place<T>>,
}

impl<T> Default for FarLane<T> {
    fn default() -> Self {
        Self { places: HashMap::new() }
    }
}

impl<T> FarLane<T> {
    /// Takes `item`; gives back the one that has to go for it.
    pub(crate) fn put(&mut self, peer: PeerId, subject: Subject, item: T) -> Option<T> {
        let place = self.places.entry((peer, subject.sender)).or_insert_with(|| Place { last: None, waiting: Vec::new() });
        match place.waiting.iter_mut().find(|(kind, ..)| *kind == subject.kind) {
            Some((_, view, waiting)) if subject.view > *view => {
                *view = subject.view;
                Some(std::mem::replace(waiting, item))
            }
            Some(_) => Some(item),
            None => {
                place.waiting.push((subject.kind, subject.view, item));
                None
            }
        }
    }

    /// What may go out at `now`: everything that is no longer `far`, and one
    /// of each signer whose interval has passed.
    pub(crate) fn due(&mut self, now: Instant, far: impl Fn(u64) -> bool) -> Vec<(PeerId, T)> {
        let mut out = Vec::new();
        self.places.retain(|(peer, _), place| {
            let mut at = 0;
            while at < place.waiting.len() {
                if far(place.waiting[at].1) {
                    at += 1;
                } else {
                    out.push((*peer, place.waiting.swap_remove(at).2));
                }
            }
            let open = place.last.is_none_or(|last| now.saturating_duration_since(last) >= FAR_INTERVAL);
            if open && let Some(at) = (0..place.waiting.len()).max_by_key(|at| place.waiting[*at].1) {
                place.last = Some(now);
                out.push((*peer, place.waiting.swap_remove(at).2));
                return true;
            }
            !open || !place.waiting.is_empty()
        });
        out
    }

    /// Everything that waits. The times stay.
    pub(crate) fn take_waiting(&mut self) -> Vec<(PeerId, T)> {
        self.places
            .iter_mut()
            .flat_map(|((peer, _), place)| place.waiting.drain(..).map(|(.., item)| (*peer, item)))
            .collect()
    }

    /// When [`Self::due`] has something again.
    pub(crate) fn wake_at(&self, now: Instant) -> Option<Instant> {
        self.places
            .values()
            .filter(|place| !place.waiting.is_empty())
            .map(|place| place.last.map_or(now, |last| last + FAR_INTERVAL))
            .min()
    }

    /// Gives back what waits of a connection that is gone. The times stay, or
    /// a reconnect would buy new checks.
    pub(crate) fn forget(&mut self, peer: &PeerId) -> Vec<T> {
        let mut out = Vec::new();
        for ((of, _), place) in &mut self.places {
            if of == peer {
                out.extend(place.waiting.drain(..).map(|(.., item)| item));
            }
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.places.values().map(|place| place.waiting.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn subject(kind: H2MessageKind, view: u64, sender: u32) -> Subject {
        Subject { kind, view, sender }
    }

    const fn id(byte: u8) -> B256 {
        B256::repeat_byte(byte)
    }

    /// A Timeout goes on three times, each with a higher QC; the same bytes
    /// once, a false one never.
    #[test]
    fn a_timeout_is_sent_on_three_times_each_with_a_higher_qc() {
        let mut ledger = Ledger::default();
        let s = subject(H2MessageKind::Timeout, 9, 2);
        ledger.note(id(1), s, B256::ZERO, (8, 0), B256::ZERO, 0, false);
        assert!(!ledger.sends_on(id(1), s, B256::ZERO, (8, 0), B256::ZERO), "false");
        for (n, qc_view, want) in [(2, 3, true), (2, 3, false), (3, 3, false), (4, 2, false), (5, 5, true), (6, 6, true), (7, 7, false)] {
            ledger.note(id(n), s, B256::ZERO, (qc_view, 0), B256::ZERO, 0, true);
            assert_eq!(ledger.sends_on(id(n), s, B256::ZERO, (qc_view, 0), B256::ZERO), want, "message {n}");
        }
        let next = subject(H2MessageKind::Timeout, 10, 2);
        ledger.note(id(8), next, B256::ZERO, (1, 0), B256::ZERO, 0, true);
        assert!(ledger.sends_on(id(8), next, B256::ZERO, (1, 0), B256::ZERO), "another view");
    }

    /// Two blocks under one member's signatures are the evidence; a third is
    /// not looked at. A block of a false message is none of them.
    #[test]
    fn a_third_block_of_one_signer_is_not_looked_at() {
        let mut ledger = Ledger::default();
        let s = subject(H2MessageKind::Vote, 9, 2);
        ledger.note(id(9), s, id(0xf), (0, 0), B256::ZERO, 0, false);
        for (n, block) in [(1, id(0xa)), (2, id(0xb))] {
            assert!(!ledger.is_third_block(&s, &block));
            ledger.note(id(n), s, block, (0, 0), B256::ZERO, 0, true);
            assert!(ledger.sends_on(id(n), s, block, (0, 0), B256::ZERO));
        }
        assert!(ledger.is_third_block(&s, &id(0xc)));
        assert!(!ledger.is_third_block(&s, &id(0xa)));
        assert!(!ledger.is_third_block(&subject(H2MessageKind::Vote, 9, 3), &id(0xc)));
    }

    /// A copy with an older certificate in it does not stand for the
    /// sender's message; one that is not higher says nothing new.
    #[test]
    fn copies_of_one_signed_part_are_told_apart_by_their_certificate() {
        let mut ledger = Ledger::default();
        for kind in [H2MessageKind::NewView, H2MessageKind::Timeout] {
            let s = subject(kind, 9, 2);
            assert!(!ledger.is_older_copy(&s, &id(1), (3, 0), &B256::ZERO, 5, false), "the first is looked at whatever it carries");
            ledger.note(id(1), s, id(1), (3, 0), B256::ZERO, 0, true);
            assert!(ledger.is_older_copy(&s, &id(1), (3, 0), &B256::ZERO, 0, false));
            assert!(ledger.is_older_copy(&s, &id(1), (2, 9), &B256::ZERO, 0, false));
            assert!(!ledger.is_older_copy(&s, &id(1), (3, 1), &B256::ZERO, 0, false));
            assert!(!ledger.is_older_copy(&s, &id(1), (8, 0), &B256::ZERO, 8, false));
            assert!(ledger.is_older_copy(&s, &id(1), (7, 0), &B256::ZERO, 8, false), "below the lock");
            assert!(!ledger.is_older_copy(&s, &id(2), (1, 0), &B256::ZERO, 0, false), "another block is no copy");
        }
        let s = subject(H2MessageKind::Decide, 9, NO_SENDER);
        ledger.note(id(3), s, id(1), (0, 0), B256::ZERO, 0, true);
        assert!(!ledger.is_older_copy(&s, &id(1), (0, 0), &B256::ZERO, 0, false));
    }

    /// A copy that was only used here does not keep the next one from being
    /// sent on; one that was sent on does.
    #[test]
    fn a_copy_not_sent_on_does_not_stand_for_the_next() {
        for kind in [H2MessageKind::Timeout, H2MessageKind::NewView, H2MessageKind::Proposal] {
            let mut ledger = Ledger::default();
            let s = subject(kind, 9, 2);
            // The same justify, for a proposal; the second part differs.
            ledger.note(id(1), s, id(1), (7, 5), id(7), 6, true);
            let older = |ledger: &Ledger, to_send| ledger.is_older_copy(&s, &id(1), (7, 4), &id(7), 7, to_send);
            assert!(older(&ledger, false) && !older(&ledger, true), "{kind:?}");
            ledger.note(id(2), s, id(1), (7, 4), id(7), 7, true);
            assert!(ledger.sends_on(id(2), s, id(1), (7, 4), id(7)), "{kind:?}");
            assert!(older(&ledger, true), "{kind:?}: sent on now");
        }
    }

    /// Copies of one proposal go on in any order, one for each justify QC, four
    /// in all; one below the lock is known and takes no place.
    #[test]
    fn copies_of_a_proposal_are_told_apart_by_their_justify_in_any_order() {
        let mut ledger = Ledger::default();
        let s = subject(H2MessageKind::Proposal, 20, 2);
        let block = id(1);
        // The lock: 10 before the first copy, then lifted by the higher ones.
        let mut lock = 10;
        let mut n = 0;
        // `known` before the check, then whether it goes on.
        let mut comes = |ledger: &mut Ledger, rank: Rank, justify: B256| {
            n += 1;
            let known = ledger.is_older_copy(&s, &block, rank, &justify, lock, false);
            if known {
                return (true, false);
            }
            ledger.note(id(0x40 + n), s, block, rank, justify, lock, true);
            lock = lock.max(rank.0);
            (false, ledger.sends_on(id(0x40 + n), s, block, rank, justify))
        };
        let (new, known) = ((false, true), (true, false));
        assert_eq!(comes(&mut ledger, (9, 0), id(9)), new, "the first, below the lock: for those behind");
        assert_eq!(comes(&mut ledger, (8, 0), id(8)), known, "below the lock");
        assert_eq!(comes(&mut ledger, (18, 0), id(18)), new);
        assert_eq!(comes(&mut ledger, (12, 0), id(12)), new, "lower, not below the lock as it was");
        assert_eq!(comes(&mut ledger, (12, 0), id(12)), known, "the same justify");
        assert_eq!(comes(&mut ledger, (12, 5), id(12)), (false, false), "a PrepareQC beside it: for the engine alone");
        assert_eq!(comes(&mut ledger, (12, 5), id(12)), known);
        assert_eq!(comes(&mut ledger, (15, 0), id(15)), new);
        assert_eq!(comes(&mut ledger, (10, 0), id(10)), new, "the fourth, at the lock as it was");
        assert_eq!(comes(&mut ledger, (16, 0), id(16)), (false, false), "the fifth");
        assert!(!ledger.is_older_copy(&s, &id(2), (9, 0), &id(9), 10, false), "another block is no copy");
    }

    #[test]
    fn variants_of_one_signature_cost_the_connection_that_brings_them() {
        let mut ledger = Ledger::default();
        let (relay, busy) = (PeerId::random(), PeerId::random());
        let s = subject(H2MessageKind::Proposal, 9, 1);
        assert!((0..variants_free(s.kind)).all(|_| !ledger.costs(busy, s)));
        assert!(ledger.costs(busy, s));
        assert!(!ledger.costs(relay, s), "each connection for itself");
        assert!(!ledger.costs(busy, subject(H2MessageKind::Proposal, 10, 1)), "another view");
    }

    /// One below the lock goes on for those behind, one alone.
    #[test]
    fn a_proposal_below_the_lock_goes_on_once() {
        let mut ledger = Ledger::default();
        let s = subject(H2MessageKind::Proposal, 20, 2);
        let block = id(1);
        for (n, goes) in [(1, true), (2, false)] {
            let rank = (4 + u64::from(n), 0);
            ledger.note(id(0x40 + n), s, block, rank, id(n), 10, true);
            assert_eq!(ledger.sends_on(id(0x40 + n), s, block, rank, id(n)), goes, "copy {n}");
        }
        assert!(ledger.is_older_copy(&s, &block, (8, 0), &id(8), 10, true), "and a third is not checked");
    }

    #[test]
    fn the_tables_are_bounded_and_the_engine_is_given_a_message_once_a_window() {
        let mut ledger = Ledger::default();
        let now = Instant::now();
        let ttl = Duration::from_secs(6);
        assert!(ledger.give(id(1), now, ttl));
        assert!(!ledger.give(id(1), now + ttl / 2, ttl));
        assert!(ledger.give(id(1), now + ttl, ttl));
        for n in 0..REMEMBERED as u64 + 10 {
            ledger.note(B256::left_padding_from(&n.to_be_bytes()), subject(H2MessageKind::Vote, n, 0), id(1), (0, 0), B256::ZERO, 0, true);
        }
        assert_eq!((ledger.verdicts.map.len(), ledger.verdicts.order.len()), (REMEMBERED, REMEMBERED));
        assert_eq!(ledger.held.map.len(), REMEMBERED);
    }

    /// The same Timeout goes on once in thirty seconds, the first time counted
    /// from gossip; the copy kept is the one with the highest certificate.
    #[test]
    fn an_unchanged_timeout_is_due_once_in_thirty_seconds() {
        let start = Instant::now();
        let (peer, other) = (PeerId::random(), PeerId::random());
        let mut repeats = Repeats::default();
        repeats.keep(9, 2, (5, 0), &'a');
        repeats.passed(9, 2, start);
        repeats.keep(9, 2, (4, 0), &'b');
        repeats.came_again(9, 2, peer, start + REPEAT_INTERVAL / 2);
        assert!(repeats.take_due(start).is_empty());
        let due = start + REPEAT_INTERVAL;
        repeats.came_again(9, 2, peer, due);
        repeats.came_again(9, 2, other, due);
        assert_eq!(repeats.take_due(due), [(other, 'a')]);
        repeats.came_again(9, 2, peer, due + REPEAT_INTERVAL / 2);
        assert!(repeats.take_due(due).is_empty());
        // Not passed on yet at all: due at once. A view that is over: never.
        repeats.keep(10, 3, (5, 0), &'c');
        repeats.came_again(10, 3, peer, start);
        repeats.came_again(9, 2, peer, due + REPEAT_INTERVAL);
        repeats.forget_below(10);
        assert_eq!(repeats.take_due(start), [(peer, 'c')]);
        assert_eq!((repeats.get(9, 2), repeats.get(10, 3)), (None, Some(&'c')));
    }

    /// One member signs ten thousand views ahead: one message a second is
    /// let out, the highest, and one waits. Another member beside it is not
    /// held up, and what comes near goes out at once.
    #[test]
    fn far_views_go_out_one_a_second_the_highest_first() {
        let start = Instant::now();
        let mut lane = FarLane::default();
        let (peer, other) = (PeerId::random(), PeerId::random());
        let far = |view: u64| view > 60;
        let mut dropped = 0;
        for view in 1_000..11_000u64 {
            dropped += usize::from(lane.put(peer, subject(H2MessageKind::Timeout, view, 1), view).is_some());
        }
        assert_eq!((dropped, lane.waiting()), (9_999, 1));
        assert_eq!(lane.wake_at(start), Some(start));
        assert_eq!(lane.due(start, far), [(peer, 10_999)]);
        assert_eq!(lane.put(peer, subject(H2MessageKind::Timeout, 500, 1), 500), None);
        assert_eq!(lane.put(other, subject(H2MessageKind::Timeout, 400, 2), 400), None);
        assert_eq!(lane.due(start, far), [(other, 400)]);
        assert_eq!(lane.wake_at(start), Some(start + FAR_INTERVAL));
        assert_eq!(lane.due(start, |view| view > 500), [(peer, 500)], "near now");
        assert_eq!(lane.wake_at(start), None);
        lane.put(peer, subject(H2MessageKind::Vote, 700, 1), 700);
        assert_eq!(lane.forget(&peer), [700]);
        assert!(lane.due(start + FAR_INTERVAL, far).is_empty());
        assert!(lane.places.is_empty(), "nothing is kept for good");
    }
}
