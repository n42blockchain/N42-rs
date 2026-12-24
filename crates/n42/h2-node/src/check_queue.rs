// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Whose consensus message is checked next, and how many false ones a
//! connection may cost.
//!
//! A signature check costs about a millisecond, a message nothing. So every
//! connection has a queue of its own and a budget of *failed* checks that
//! refills with time. A message in hand reserves one unit, a check that fails
//! spends it. A connection without a unit left is in debt; the others go on.
//!
//! `GossipSub` notes a message as seen before it gives it out, and an honest
//! peer's copy of what waits here would not reach this node. So a connection
//! in debt is paused: its gossip is then refused before it is noted, and
//! comes from the others at once. What a member had under way by then does
//! not wait either: it is checked, and paid for with a longer pause. What
//! came by request waits until the debt is paid, no list keeps a copy of that
//! away.
//!
//! That is for strangers, and for a member that only proved itself by its key.
//! A *configured* member, one on the operator's list, may pass on
//! messages it did not check itself, and what it says itself may come from
//! nobody else. In debt it is served later, not paused:
//! while others wait one check in [`LATE_EVERY`] is for such members, and they
//! never have more than `late_at_once` checks under way together. Its gossip
//! is paused only by a full queue, until half of it is worked off.
//!
//! A stranger's messages always wait for its budget: a new peer id must not
//! buy a queue full of checks. It is disconnected when its queue is full and
//! it has spent units, and when it goes on with false ones after a pause.
//! A pause ends with half the budget back and half the queue worked off.
//!
//! All strangers together draw on one more budget, because a stranger comes
//! back with a new peer id for a new one of its own.
//!
//! The verdict falls on the connection that delivered the message, never on
//! the member the message names: anyone can write a member's index.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use n42_h2_net::PeerId;

/// One check in so many is for configured members in debt while others wait.
const LATE_EVERY: u32 = 4;

/// A budget of failed checks: at most `burst` at once, `per_sec` over time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Rate {
    pub(crate) burst: f64,
    pub(crate) per_sec: f64,
}

/// What a [`CheckQueue`] allows.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Limits {
    /// Messages one connection may have waiting.
    pub(crate) queue: usize,
    /// Failed checks of one configured member's connection.
    pub(crate) member: Rate,
    /// Failed checks of one stranger's connection.
    pub(crate) stranger: Rate,
    /// Failed checks of all strangers together.
    pub(crate) strangers: Rate,
    /// Messages of all strangers together that may wait.
    pub(crate) strangers_queue: usize,
    /// Checks under way at once for all configured members in debt together.
    pub(crate) late_at_once: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            queue: 256,
            member: Rate { burst: 64.0, per_sec: 50.0 },
            stranger: Rate { burst: 16.0, per_sec: 10.0 },
            strangers: Rate { burst: 64.0, per_sec: 130.0 },
            strangers_queue: 4096,
            late_at_once: 4,
        }
    }
}

/// What to do with the connection a message was just taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Taken<T> {
    /// Queued.
    Queued,
    /// Not queued: a paused connection's messages still in flight went past
    /// twice the limit. Worth an alarm; the message is lost to this node.
    Refused(T),
    /// Not queued: close the stranger's connection and refuse it for a time.
    Disconnect(T),
}

#[derive(Debug, Clone, Copy)]
struct Budget {
    units: f64,
    at: Instant,
}

impl Budget {
    const fn full(rate: Rate, now: Instant) -> Self {
        Self { units: rate.burst, at: now }
    }

    fn refill(&mut self, rate: Rate, now: Instant) {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.units = passed.mul_add(rate.per_sec, self.units).min(rate.burst);
        self.at = self.at.max(now);
    }

    /// Until `units` are there.
    fn wait(&self, units: f64, rate: Rate) -> Duration {
        Duration::from_secs_f64((units - self.units).max(0.0) / rate.per_sec)
    }
}

#[derive(Debug)]
struct Connection<T> {
    member: bool,
    /// On the operator's list.
    configured: bool,
    /// Gossip of a member: checked in debt, too.
    seen: VecDeque<T>,
    queue: VecDeque<T>,
    /// What failed checks have left; below zero for a member at most.
    budget: Budget,
    /// Messages given out and not settled.
    in_hand: usize,
    paused: bool,
    /// Whether `queue` had its turn before `seen` the last time.
    own_turn: bool,
    /// Was in debt since its budget was last full.
    was_in_debt: bool,
}

impl<T> Connection<T> {
    fn waiting(&self) -> usize {
        self.seen.len() + self.queue.len()
    }

    fn refill(&mut self, rate: Rate, now: Instant) {
        self.budget.refill(rate, now);
        if self.budget.units >= rate.burst {
            self.was_in_debt = false;
        }
    }

    /// A configured member in debt.
    fn is_late(&self) -> bool {
        self.configured && self.budget.units < 1.0
    }

    /// Whether a unit is left beside those reserved.
    fn has_unit(&self) -> bool {
        self.budget.units - self.in_hand as f64 >= 1.0
    }
}

/// The queues; see the module docs. The caller owns the clock, the checks and
/// the transport.
#[derive(Debug)]
pub(crate) struct CheckQueue<T> {
    limits: Limits,
    /// The members on the operator's list.
    configured: HashSet<PeerId>,
    /// Messages given out since the last one of a configured member in debt.
    since_late: u32,
    connections: HashMap<PeerId, Connection<T>>,
    /// Every connection with something waiting, once, in turn.
    turn: VecDeque<PeerId>,
    strangers: Budget,
    /// Messages of strangers given out and not settled.
    strangers_in_hand: usize,
    /// Messages of strangers waiting.
    strangers_waiting: usize,
    /// Connections to pause and strangers to disconnect, until taken.
    to_pause: Vec<PeerId>,
    to_disconnect: Vec<PeerId>,
}

impl<T> CheckQueue<T> {
    pub(crate) fn new(limits: Limits, now: Instant) -> Self {
        Self {
            limits,
            configured: HashSet::new(),
            since_late: 0,
            connections: HashMap::new(),
            turn: VecDeque::new(),
            strangers: Budget::full(limits.strangers, now),
            strangers_in_hand: 0,
            strangers_waiting: 0,
            to_pause: Vec::new(),
            to_disconnect: Vec::new(),
        }
    }

    /// The members on the operator's list; before the first message.
    pub(crate) fn configure(&mut self, members: impl IntoIterator<Item = PeerId>) {
        self.configured = members.into_iter().collect();
    }

    /// Whether configured members in debt have all the checks they may have.
    fn late_is_full(&self) -> bool {
        self.connections.values().filter(|c| c.is_late()).map(|c| c.in_hand).sum::<usize>() >= self.limits.late_at_once
    }

    const fn rate(limits: &Limits, member: bool) -> Rate {
        if member { limits.member } else { limits.stranger }
    }

    fn connection<'a>(
        connections: &'a mut HashMap<PeerId, Connection<T>>,
        configured: &HashSet<PeerId>,
        limits: &Limits,
        peer: PeerId,
        member: bool,
        now: Instant,
    ) -> &'a mut Connection<T> {
        connections.entry(peer).or_insert_with(|| Connection {
            member,
            configured: configured.contains(&peer),
            seen: VecDeque::new(),
            queue: VecDeque::new(),
            budget: Budget::full(Self::rate(limits, member), now),
            in_hand: 0,
            paused: false,
            own_turn: false,
            was_in_debt: false,
        })
    }

    /// Everything that waits, whatever the budgets say. The caller checks it
    /// and reserves a unit for each message ([`Self::reserve`]).
    pub(crate) fn take_waiting(&mut self) -> Vec<(PeerId, T)> {
        self.strangers_waiting = 0;
        let mut out = Vec::new();
        for peer in std::mem::take(&mut self.turn) {
            if let Some(connection) = self.connections.get_mut(&peer) {
                out.extend(connection.seen.drain(..).chain(connection.queue.drain(..)).map(|message| (peer, message)));
            }
        }
        out
    }

    /// Reserves a unit for a message that did not come from [`Self::pop`],
    /// also when none is left; [`Self::checked`] settles it.
    pub(crate) fn reserve(&mut self, peer: PeerId, member: bool, now: Instant) {
        let connection = Self::connection(&mut self.connections, &self.configured, &self.limits, peer, member, now);
        connection.in_hand += 1;
        self.strangers_in_hand += usize::from(!connection.member);
    }

    /// Takes a message that `peer`, a configured `member` or not, delivered;
    /// by `gossip` or on a stream of its own.
    pub(crate) fn push(&mut self, peer: PeerId, member: bool, gossip: bool, message: T, now: Instant) -> Taken<T> {
        let limits = self.limits;
        let connection = Self::connection(&mut self.connections, &self.configured, &limits, peer, member, now);
        // A peer may prove itself a member only after it connected.
        if member && !connection.member {
            connection.member = true;
            self.strangers_waiting -= connection.queue.len();
            self.strangers_in_hand -= connection.in_hand;
        }
        connection.refill(Self::rate(&limits, connection.member), now);
        let waiting = connection.waiting();
        let full = waiting >= limits.queue;
        if !connection.member {
            let has_spent = connection.budget.units < limits.stranger.burst;
            let strangers_full = self.strangers_waiting >= limits.strangers_queue;
            if (full && has_spent) || strangers_full {
                return Taken::Disconnect(message);
            }
        }
        if waiting >= limits.queue.saturating_mul(2) {
            return Taken::Refused(message);
        }
        if waiting == 0 {
            self.turn.push_back(peer);
        }
        if connection.member && gossip {
            connection.seen.push_back(message);
        } else {
            connection.queue.push_back(message);
        }
        self.strangers_waiting += usize::from(!connection.member);
        // In debt here: it came back before it had paid.
        if !connection.paused && (waiting + 1 >= limits.queue || (connection.budget.units < 1.0 && !connection.configured)) {
            connection.paused = true;
            self.to_pause.push(peer);
        }
        Taken::Queued
    }

    /// The next message to check, with one unit of its connection's budget
    /// reserved: [`Self::checked`] settles it.
    pub(crate) fn pop(&mut self, now: Instant) -> Option<(PeerId, T)> {
        self.strangers.refill(self.limits.strangers, now);
        let late_first = self.since_late >= LATE_EVERY - 1;
        self.pop_of(late_first, now).or_else(|| self.pop_of(!late_first, now))
    }

    /// [`Self::pop`] of the configured members in debt, or of all others.
    fn pop_of(&mut self, late: bool, now: Instant) -> Option<(PeerId, T)> {
        if late && self.late_is_full() {
            return None;
        }
        // Those of the other kind keep their place in the turn.
        let mut skipped = Vec::new();
        let found = self.next_of(late, now, &mut skipped);
        for peer in skipped.into_iter().rev() {
            self.turn.push_front(peer);
        }
        found
    }

    fn next_of(&mut self, late: bool, now: Instant, skipped: &mut Vec<PeerId>) -> Option<(PeerId, T)> {
        for _ in 0..self.turn.len() {
            let peer = self.turn.pop_front()?;
            let Some(connection) = self.connections.get_mut(&peer) else { continue };
            connection.refill(Self::rate(&self.limits, connection.member), now);
            if connection.is_late() != late {
                skipped.push(peer);
                continue;
            }
            let shared = connection.member || self.strangers.units - self.strangers_in_hand as f64 >= 1.0;
            // What a configured member sends itself takes turns with the gossip
            // it passes on, which may never end.
            connection.own_turn = !connection.own_turn;
            let own_first = connection.configured && connection.own_turn;
            let own = if own_first { connection.queue.pop_front() } else { None };
            let message = match own.or_else(|| connection.seen.pop_front()) {
                Some(message) => Some(message),
                None if connection.configured || (connection.has_unit() && shared) => connection.queue.pop_front(),
                None => None,
            };
            if connection.waiting() > 0 {
                self.turn.push_back(peer);
            }
            let Some(message) = message else { continue };
            connection.in_hand += 1;
            self.since_late = if late { 0 } else { self.since_late.saturating_add(1) };
            if !connection.member {
                self.strangers_in_hand += 1;
                self.strangers_waiting -= 1;
            }
            return Some((peer, message));
        }
        None
    }

    /// The outcome of a message [`Self::pop`] gave out. Whatever is false in
    /// it, signature or certificate, spends the unit.
    pub(crate) fn checked(&mut self, peer: &PeerId, holds: bool) {
        let Some(connection) = self.connections.get_mut(peer) else { return };
        connection.in_hand = connection.in_hand.saturating_sub(1);
        if !connection.member {
            self.strangers_in_hand = self.strangers_in_hand.saturating_sub(1);
        }
        if holds {
            return;
        }
        connection.budget.units -= 1.0;
        if connection.configured {
            // No deeper, so that it is out of debt soon after the last one.
            connection.budget.units = connection.budget.units.max(-self.limits.member.burst);
            return;
        }
        if !connection.member {
            self.strangers.units -= 1.0;
        }
        if connection.budget.units < 1.0 && !connection.paused {
            connection.paused = true;
            if !connection.member && connection.was_in_debt {
                self.to_disconnect.push(*peer);
            } else {
                self.to_pause.push(*peer);
            }
            connection.was_in_debt = true;
        }
    }

    /// Whether this queue holds `peer` paused.
    pub(crate) fn holds_paused(&self, peer: &PeerId) -> bool {
        self.connections.get(peer).is_some_and(|connection| connection.paused)
    }

    /// When [`Self::pop`] or [`Self::take_resumed`] is worth asking again
    /// though nothing arrives; `None` when nothing waits.
    pub(crate) fn wake_at(&self, now: Instant) -> Option<Instant> {
        let late_is_full = self.late_is_full();
        self.connections
            .values()
            .filter_map(|connection| {
                let mut own = connection.budget;
                let rate = Self::rate(&self.limits, connection.member);
                own.refill(rate, now);
                let resume = (connection.paused && connection.waiting() <= self.limits.queue / 2)
                    .then(|| if connection.configured { Duration::ZERO } else { own.wait(rate.burst / 2.0, rate) });
                if connection.configured {
                    // With all its checks under way the next result wakes the loop.
                    let waits = connection.waiting() > 0 && !(own.units < 1.0 && late_is_full);
                    return resume.or_else(|| waits.then_some(Duration::ZERO));
                }
                let next = if !connection.seen.is_empty() {
                    Some(Duration::ZERO)
                } else if connection.queue.is_empty() {
                    None
                } else {
                    // What is reserved comes back with a result, not with
                    // time, and the result wakes the loop by itself.
                    let left = own.units - connection.in_hand as f64;
                    if connection.in_hand > 0 && left < 1.0 {
                        return resume;
                    }
                    let own = own.wait(1.0, rate);
                    let mut all = self.strangers;
                    all.refill(self.limits.strangers, now);
                    let left = all.units - self.strangers_in_hand as f64;
                    if !connection.member && self.strangers_in_hand > 0 && left < 1.0 {
                        return resume;
                    }
                    Some(if connection.member { own } else { own.max(all.wait(1.0, self.limits.strangers)) })
                };
                resume.into_iter().chain(next).min()
            })
            .min()
            .map(|wait| now + wait)
    }

    /// The messages of `peer` waiting and the units it has left.
    #[cfg(test)]
    pub(crate) fn state_of(&self, peer: &PeerId) -> (usize, f64) {
        self.connections.get(peer).map_or((0, f64::NAN), |c| (c.waiting(), c.budget.units))
    }

    /// Connections whose gossip is not to be taken for now.
    pub(crate) fn take_paused(&mut self) -> Vec<PeerId> {
        std::mem::take(&mut self.to_pause)
    }

    /// Strangers that went on with false messages after a pause.
    pub(crate) fn take_disconnected(&mut self) -> Vec<PeerId> {
        std::mem::take(&mut self.to_disconnect)
    }

    /// Connections that may be read again.
    pub(crate) fn take_resumed(&mut self, now: Instant) -> Vec<PeerId> {
        let limits = self.limits;
        let mut resumed = Vec::new();
        for (peer, connection) in self.connections.iter_mut().filter(|(_, connection)| connection.paused) {
            let rate = Self::rate(&limits, connection.member);
            connection.refill(rate, now);
            // A hair less, or rounding would wake the loop for nothing.
            let paid = connection.configured || connection.budget.units >= rate.burst / 2.0 - 1e-6;
            if connection.waiting() <= limits.queue / 2 && paid {
                connection.paused = false;
                resumed.push(*peer);
            }
        }
        resumed
    }

    /// The caller ends `peer`'s pause at the transport, whatever this queue
    /// knew of it. The debt stays: the next message pauses again.
    pub(crate) fn pause_ended(&mut self, peer: &PeerId) {
        if let Some(connection) = self.connections.get_mut(peer) {
            connection.paused = false;
        }
    }

    /// `peer` is gone, and the caller ends its pause at the transport.
    /// A stranger's waiting messages go with it, unless `keep`; a member's
    /// stay, they may be the only copy. The budget stays until it is full
    /// again, or a reconnect would buy a new one.
    /// Returns what goes, in order.
    pub(crate) fn disconnected(&mut self, peer: &PeerId, keep: bool, now: Instant) -> Vec<T> {
        let mut dropped = Vec::new();
        if let Some(connection) = self.connections.get_mut(peer) {
            connection.paused = false;
            if !connection.member && !keep {
                dropped = std::mem::take(&mut connection.queue).into();
                self.strangers_waiting -= dropped.len();
                self.turn.retain(|waiting| waiting != peer);
            }
        }
        let limits = self.limits;
        self.connections.retain(|_, connection| {
            let rate = Self::rate(&limits, connection.member);
            connection.refill(rate, now);
            connection.waiting() > 0 || connection.in_hand > 0 || connection.budget.units < rate.burst
        });
        dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        queue: 8,
        member: Rate { burst: 4.0, per_sec: 2.0 },
        stranger: Rate { burst: 2.0, per_sec: 1.0 },
        strangers: Rate { burst: 3.0, per_sec: 1.0 },
        strangers_queue: 100,
        late_at_once: 2,
    };

    fn queue(now: Instant) -> CheckQueue<u32> {
        CheckQueue::new(LIMITS, now)
    }

    /// Checks everything that may be checked at `now`, each as `holds` says.
    fn work_off(queue: &mut CheckQueue<u32>, now: Instant, holds: impl Fn(&PeerId) -> bool) -> Vec<(PeerId, u32)> {
        let mut done = Vec::new();
        while let Some((peer, message)) = queue.pop(now) {
            queue.checked(&peer, holds(&peer));
            done.push((peer, message));
        }
        done
    }

    /// Good messages cost nothing, however many: the budget is of failures.
    #[test]
    fn a_connection_with_true_messages_never_waits() {
        let now = Instant::now();
        let mut queue = queue(now);
        let peer = PeerId::random();
        for round in 0..100 {
            assert_eq!(queue.push(peer, false, false, round, now), Taken::Queued);
            assert_eq!(work_off(&mut queue, now, |_| true), [(peer, round)]);
        }
        assert_eq!(queue.wake_at(now), None);
    }

    /// The transport's pause ended with the connection: the debt did not, so
    /// the next message pauses the new one.
    #[test]
    fn a_debt_pauses_the_next_connection_too() {
        let now = Instant::now();
        let mut queue = queue(now);
        let peer = PeerId::random();
        for n in 0..4 {
            queue.push(peer, true, true, n, now);
        }
        work_off(&mut queue, now, |_| false);
        assert_eq!(queue.take_paused(), [peer]);
        queue.push(peer, true, true, 4, now);
        assert!(queue.take_paused().is_empty(), "paused already");
        queue.pause_ended(&peer);
        queue.push(peer, true, true, 5, now);
        assert_eq!(queue.take_paused(), [peer]);
    }

    /// A stranger that sends false ones spends its budget and waits; the
    /// member beside it is served at once, and what waits is not lost.
    #[test]
    fn a_connection_over_its_budget_waits_and_the_others_do_not() {
        let now = Instant::now();
        let mut queue = queue(now);
        let (stranger, member) = (PeerId::random(), PeerId::random());
        for n in 0..5 {
            queue.push(stranger, false, false, n, now);
        }
        assert_eq!(work_off(&mut queue, now, |_| false), [(stranger, 0), (stranger, 1)]);
        queue.push(member, true, false, 100, now);
        assert_eq!(work_off(&mut queue, now, |_| true), [(member, 100)]);
        assert_eq!(queue.wake_at(now), Some(now + Duration::from_secs(1)));
        // The one unit that came back shows a true message: it is given back,
        // and the rest follows at once.
        let later = now + Duration::from_secs(1);
        assert_eq!(work_off(&mut queue, later, |_| true), [(stranger, 2), (stranger, 3), (stranger, 4)]);
    }

    /// While checks are out that hold the rest of the budget, time brings
    /// nothing: their results wake the loop, and it does not spin for them.
    #[test]
    fn what_is_in_hand_is_not_waited_for_by_time() {
        let now = Instant::now();
        let mut queue = queue(now);
        let peer = PeerId::random();
        for n in 0..3 {
            queue.push(peer, false, false, n, now);
        }
        assert!(queue.pop(now).is_some() && queue.pop(now).is_some());
        assert_eq!(queue.pop(now), None);
        assert_eq!(queue.wake_at(now), None);
        queue.checked(&peer, true);
        assert_eq!(queue.wake_at(now), Some(now));
    }

    /// New peer ids do not buy new checks.
    #[test]
    fn strangers_share_one_budget() {
        let now = Instant::now();
        let mut queue = queue(now);
        for n in 0..20 {
            let peer = PeerId::random();
            queue.push(peer, false, false, n, now);
        }
        assert_eq!(work_off(&mut queue, now, |_| false).len(), 3);
        let member = PeerId::random();
        queue.push(member, true, false, 100, now);
        assert_eq!(work_off(&mut queue, now, |_| true), [(member, 100)]);
    }

    /// Two connections with work take turns, whoever came first.
    #[test]
    fn connections_take_turns() {
        let now = Instant::now();
        let mut queue = queue(now);
        let (a, b) = (PeerId::random(), PeerId::random());
        for n in 0..3 {
            queue.push(a, true, false, n, now);
        }
        queue.push(b, true, false, 10, now);
        assert_eq!(work_off(&mut queue, now, |_| true), [(a, 0), (b, 10), (a, 1), (a, 2)]);
    }

    #[test]
    fn a_full_queue_disconnects_a_stranger_and_only_pauses_a_member() {
        let now = Instant::now();
        let mut queue = queue(now);
        let (stranger, member) = (PeerId::random(), PeerId::random());
        // One false message, then a full queue.
        queue.push(stranger, false, false, 100, now);
        assert_eq!(work_off(&mut queue, now, |_| false), [(stranger, 100)]);
        for n in 0..7 {
            assert_eq!(queue.push(stranger, false, false, n, now), Taken::Queued);
        }
        assert_eq!(queue.push(stranger, false, false, 7, now), Taken::Queued);
        assert_eq!(queue.take_paused(), [stranger]);
        assert_eq!(queue.push(stranger, false, false, 8, now), Taken::Disconnect(8));
        assert_eq!(queue.disconnected(&stranger, false, now).len(), 8);
        assert_eq!((queue.pop(now), queue.strangers_waiting), (None, 0), "its messages went with it");

        for n in 0..7 {
            assert_eq!(queue.push(member, true, false, n, now), Taken::Queued);
        }
        assert_eq!(queue.push(member, true, false, 7, now), Taken::Queued);
        assert_eq!(queue.take_paused(), [member]);
        // What was in flight when the pause began is still taken, up to twice
        // the limit.
        for n in 8..16 {
            assert_eq!(queue.push(member, true, false, n, now), Taken::Queued);
        }
        assert_eq!(queue.push(member, true, false, 16, now), Taken::Refused(16));
        for left in (0..16).rev() {
            assert!(queue.take_resumed(now).is_empty(), "{left} waiting");
            let (peer, _) = queue.pop(now).expect("a member's true messages do not wait");
            queue.checked(&peer, true);
            if left == 4 {
                assert_eq!(queue.take_resumed(now), [member]);
                break;
            }
        }
    }

    /// A stranger that sent nothing false is not disconnected because others
    /// used up what strangers share; it is paused. All strangers together
    /// hold no more than their bound.
    #[test]
    fn a_stranger_without_a_false_message_is_only_paused() {
        let now = Instant::now();
        let mut queue = queue(now);
        for n in 0..3 {
            queue.push(PeerId::random(), false, false, n, now);
        }
        assert_eq!(work_off(&mut queue, now, |_| false).len(), 3, "the shared budget is gone");
        let honest = PeerId::random();
        for n in 0..7 {
            assert_eq!(queue.push(honest, false, false, n, now), Taken::Queued);
        }
        assert_eq!(queue.push(honest, false, false, 7, now), Taken::Queued);
        assert!(queue.take_paused().contains(&honest));
        assert_eq!(queue.push(honest, false, false, 8, now), Taken::Queued);
        let mut last = Taken::Queued;
        for n in 0..100 {
            last = queue.push(PeerId::random(), false, false, n, now);
        }
        assert_eq!((last, queue.strangers_waiting), (Taken::Disconnect(99), 100));
        // It proves to be a member: it no longer waits for the strangers'.
        assert_eq!(queue.push(honest, true, false, 9, now), Taken::Queued);
        assert_eq!(queue.strangers_waiting, 91);
        assert_eq!(work_off(&mut queue, now, |_| true).iter().filter(|(peer, _)| *peer == honest).count(), 10);
    }

    /// Disconnecting does not refill a budget.
    #[test]
    fn a_reconnect_does_not_buy_a_new_budget() {
        let now = Instant::now();
        let mut queue = queue(now);
        let member = PeerId::random();
        for n in 0..6 {
            queue.push(member, true, false, n, now);
        }
        assert_eq!(work_off(&mut queue, now, |_| false).len(), 4);
        queue.disconnected(&member, false, now);
        queue.push(member, true, false, 6, now);
        assert_eq!(queue.pop(now), None);
        // Once the budget is full and nothing waits, the entry goes.
        let later = now + Duration::from_secs(10);
        assert_eq!(work_off(&mut queue, later, |_| true).len(), 3);
        queue.disconnected(&member, false, later);
        assert!(queue.connections.is_empty());
    }

    /// `GossipSub` gives an honest peer's copy of what waits here to nobody. So
    /// nothing a member's gossip brought waits: in debt, what was under way
    /// is checked all the same, the member is paused, and the pause is as
    /// long as what it cost.
    #[test]
    fn a_member_in_debt_is_paused_and_what_it_had_under_way_does_not_wait() {
        let now = Instant::now();
        let mut queue = queue(now);
        let member = PeerId::random();
        for n in 0..8 {
            queue.push(member, true, true, n, now);
        }
        queue.push(member, true, false, 100, now);
        let done = work_off(&mut queue, now, |_| false);
        assert_eq!(done.len(), 8, "all of its gossip, and not the request: {done:?}");
        assert_eq!(queue.state_of(&member), (1, -4.0));
        assert_eq!(queue.take_paused(), [member]);
        // -4 to the half of 4 at 2 a second: 3 s; the request goes at 2.5 s.
        assert_eq!(queue.wake_at(now), Some(now + Duration::from_millis(2_500)));
        let paid = now + Duration::from_millis(2_500);
        assert!(queue.take_resumed(paid).is_empty());
        assert_eq!(work_off(&mut queue, paid, |_| true), [(member, 100)]);
        let over = queue.wake_at(paid).expect("the end of the pause");
        assert_eq!(queue.take_resumed(over), [member]);
        assert_eq!(queue.wake_at(over), None);
    }

    /// Checks under way are not spent: a connection with only true messages
    /// is never in debt, however many are in hand.
    #[test]
    fn what_is_in_hand_is_no_debt() {
        let now = Instant::now();
        let mut queue = queue(now);
        let member = PeerId::random();
        for n in 0..6 {
            queue.push(member, true, false, n, now);
        }
        let in_hand: Vec<_> = std::iter::from_fn(|| queue.pop(now)).collect();
        assert_eq!(in_hand.len(), 4, "one unit reserved for each");
        for (peer, _) in in_hand {
            queue.checked(&peer, true);
        }
        assert!(queue.take_paused().is_empty());
        assert_eq!(work_off(&mut queue, now, |_| true).len(), 2);
    }

    /// A stranger that goes on with false messages after its pause goes.
    #[test]
    fn a_stranger_that_goes_on_is_disconnected() {
        let mut now = Instant::now();
        let mut queue = queue(now);
        let stranger = PeerId::random();
        for round in 0..2 {
            for n in 0..3 {
                queue.push(stranger, false, true, n, now);
            }
            work_off(&mut queue, now, |_| false);
            assert_eq!(queue.take_paused().len(), usize::from(round == 0), "round {round}");
            assert_eq!(queue.take_disconnected().len(), usize::from(round == 1), "round {round}");
            now += Duration::from_millis(1_500);
            queue.take_resumed(now);
        }
    }

    /// A configured member in debt goes on being heard: at once when nobody
    /// else waits, and one check in four beside others.
    #[test]
    fn a_configured_member_in_debt_is_served_later_and_not_paused() {
        let now = Instant::now();
        let mut queue = queue(now);
        let (old, other) = (PeerId::random(), PeerId::random());
        queue.configure([old]);
        for n in 0..50 {
            queue.push(old, true, n % 2 == 0, n, now);
            assert_eq!(queue.wake_at(now), Some(now), "it is served at once");
            assert_eq!(work_off(&mut queue, now, |_| false).len(), 1);
        }
        assert_eq!(queue.state_of(&old), (0, -4.0), "every one is charged, the debt has a floor");
        assert!(queue.take_paused().is_empty());
        for n in 0..6 {
            queue.push(other, true, true, 100 + n, now);
            queue.push(old, true, n > 0, n, now);
        }
        let order: Vec<bool> = work_off(&mut queue, now, |_| true).iter().map(|(peer, _)| *peer == old).collect();
        let (t, f) = (true, false);
        assert_eq!(order, [f, f, f, t, f, f, f, t, t, t, t, t]);
        assert!(queue.take_paused().is_empty());
    }

    /// Configured members in debt never have more checks under way together
    /// than their bound; the next result wakes the loop, not a timer.
    #[test]
    fn configured_members_in_debt_share_a_few_checks() {
        let now = Instant::now();
        let mut queue = queue(now);
        let (one, two, other) = (PeerId::random(), PeerId::random(), PeerId::random());
        queue.configure([one, two]);
        for peer in [one, two] {
            for n in 0..4 {
                queue.push(peer, true, true, n, now);
            }
        }
        work_off(&mut queue, now, |_| false);
        for n in 0..3 {
            queue.push(one, true, true, n, now);
            queue.push(two, true, true, n, now);
        }
        let in_hand: Vec<_> = std::iter::from_fn(|| queue.pop(now)).map(|(peer, _)| peer).collect();
        assert_eq!(in_hand.len(), LIMITS.late_at_once);
        assert_eq!(queue.wake_at(now), None);
        queue.push(other, true, true, 9, now);
        assert_eq!(queue.pop(now), Some((other, 9)), "the others have the rest");
        queue.checked(&in_hand[0], true);
        assert_eq!(queue.wake_at(now), Some(now));
        assert!(queue.pop(now).is_some());
    }

    /// Only a full queue pauses it, and half of it worked off ends the pause,
    /// whatever its debt.
    #[test]
    fn a_configured_member_is_paused_by_its_queue_alone() {
        let now = Instant::now();
        let mut queue = queue(now);
        let old = PeerId::random();
        queue.configure([old]);
        for n in 0..8 {
            assert!(queue.take_paused().is_empty());
            queue.push(old, true, true, n, now);
        }
        assert_eq!(queue.take_paused(), [old]);
        for left in (0..8).rev() {
            assert_eq!(queue.pop(now), Some((old, 7 - left)));
            queue.checked(&old, false);
            assert_eq!(queue.take_resumed(now).len(), usize::from(left == 4), "{left} left");
        }
        assert_eq!(queue.wake_at(now), None);
        assert!(queue.take_paused().is_empty());
    }

    /// What a configured member sends itself is not held up by gossip that
    /// never ends, in debt or not.
    #[test]
    fn a_configured_members_own_message_takes_turns_with_its_gossip() {
        let now = Instant::now();
        for holds in [true, false] {
            let mut queue = queue(now);
            let old = PeerId::random();
            queue.configure([old]);
            for n in 0..4 {
                queue.push(old, true, true, n, now);
            }
            queue.push(old, true, false, 99, now);
            let mut served = Vec::new();
            for n in 10..20 {
                let (peer, message) = queue.pop(now).unwrap();
                queue.checked(&peer, holds);
                served.push(message);
                queue.push(old, true, true, n, now);
            }
            assert!(served[..2].contains(&99), "{served:?}");
        }
    }

    /// Checks go round among those in debt and among the others, whatever
    /// waits at the other kind.
    #[test]
    fn a_connection_passed_over_keeps_its_place() {
        let now = Instant::now();
        let mut queue = queue(now);
        let peers: Vec<_> = (0..5).map(|_| PeerId::random()).collect();
        queue.configure([peers[0], peers[1]]);
        for peer in &peers[..2] {
            for n in 0..4 {
                queue.push(*peer, true, true, n, now);
            }
        }
        work_off(&mut queue, now, |_| false);
        for peer in &peers {
            queue.push(*peer, true, true, 0, now);
        }
        let mut served = HashMap::<PeerId, u32>::new();
        for _ in 0..80 {
            let (peer, _) = queue.pop(now).unwrap();
            queue.checked(&peer, true);
            *served.entry(peer).or_default() += 1;
            queue.push(peer, true, true, 0, now);
        }
        let served: Vec<u32> = peers.iter().map(|peer| served.get(peer).copied().unwrap_or(0)).collect();
        assert_eq!(served, [10, 10, 20, 20, 20]);
    }
}
