// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The way of a consensus message from the network to the engine on a
//! Profile-1 node: nothing of it is used, noted or sent on before its
//! signatures were checked, and the checks run beside the event loop.
//!
//! Every road ends here: gossip ([`TransportEvent::Held`]), the vote protocol
//! and `/rpc/consensus_msg/1`. In order:
//!
//! 1. what costs nothing: the fields ([`consensus_verdict_for`]), bytes
//!    checked before, a copy whose certificates are no higher than those of
//!    one that held, a third block under one member's signatures;
//! 2. a view too far ahead, or one whose set is not known, waits in the
//!    [`FarLane`];
//! 3. the queue of the connection that brought it ([`CheckQueue`]); one above
//!    its budget is paused, so that `GossipSub` takes what it has from others,
//!    or, on the operator's list, served later;
//! 4. the sender's signature, then the certificates, then the TC beside the
//!    message, on the blocking pool;
//! 5. the verdict to `GossipSub`, then the engine. It makes the same checks
//!    again and finds their results (`n42_h2_consensus`'s `verified`).
//!
//! The TC a vote or a timeout carries beside it (`high_tc`) is signed by
//! nobody and stands by itself: false, it alone is dropped, and paid for by
//! the connection that brought it.
//!
//! While this member waits under a floor that an operator gave it, a message that
//! names its own key above that floor goes first ([`OwnQueue`]): the signature of
//! the key alone is looked at, in places and a slot of its own, and what it shows
//! counts whatever becomes of the message. Any other message may be lost then
//! without the floor being given up.
//!
//! What only waits is not known, not counted and not noted. A member's
//! unchanged Timeout that comes again is passed on again, by
//! `/rpc/consensus_msg/1` ([`H2Service::pass_on_repeats`]).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_consensus::protocol::message_check::MessageVerdict;
use n42_h2_consensus::OnRecord;
use n42_h2_execution::ExecutionLayer;
use n42_h2_net::validate::{consensus_verdict_for, drop_bad_high_tc};
use n42_h2_net::{ConsensusMsgChannel, GossipCheck, GossipDelivery, GossipVerdict, PeerId};
use n42_h2_primitives::consensus::{ConsensusMessage, TimeoutCertificate};
use n42_h2_wire::h2_v4::{encode_envelope, H2V4Envelope};
use n42_h2_wire::h2_wire::{H2Message, H2MessageKind, H2TimeoutCertificate};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use super::{report_engine_error, wire_bridge, H2Service};
use crate::consensus_msgs::MAX_BLS_IN_FLIGHT;
use crate::check_queue::{CheckQueue, Limits, Taken};
use crate::own_queue::{self, OwnQueue, Put};
use crate::message_ledger::{subject_of, justify_of, FarLane, Ledger, Rank, Repeats, Subject};

/// Checks beside the loop at once, at most; see [`checks_at_once`].
const MAX_CHECKS: usize = 16;

/// Results settled in one go. Each may start the next check, so without a
/// bound one call could work off whole queues while the node's own events wait;
/// the loop comes back for the rest.
const MAX_SETTLED: usize = 32;

/// Copies that may wait for the check of the same bytes under way.
const MAX_JOINED: usize = 64;

/// How long a peer is refused: a stranger whose failed checks used up its
/// budget, or one that lost a message ([`H2Service::lose_message`]).
const REFUSED_FOR: Duration = Duration::from_secs(60);

/// One core is left to the loop.
fn checks_at_once() -> usize {
    std::thread::available_parallelism().map_or(1, |cores| cores.get().saturating_sub(1)).clamp(1, MAX_CHECKS)
}

/// A quarter of the checks this machine has, rounded up, and at most `limit`.
fn late_at_once(limit: usize, checks: usize) -> usize {
    checks.div_ceil(4).min(limit)
}

/// How a message came, and with it who is to be told the outcome.
#[derive(Debug)]
pub(super) enum Road {
    /// By gossip; it is sent on or not.
    Gossip(GossipDelivery),
    /// Over the vote protocol.
    Direct,
    /// Over `/rpc/consensus_msg/1`; it is answered. By a stranger: it holds
    /// one of the [`MAX_BLS_IN_FLIGHT`] places.
    Request { channel: ConsensusMsgChannel, stranger: bool },
}

/// A message on its way through the checks.
#[derive(Debug)]
pub(super) struct Arrived {
    peer: PeerId,
    road: Road,
    /// Without the TC beside the message.
    envelope: H2V4Envelope,
    high_tc: Option<H2TimeoutCertificate>,
    /// The TC that was beside it and leads nowhere here.
    idle_tc: Option<H2TimeoutCertificate>,
    /// The TC beside it cannot be read: the message is used without it.
    malformed_tc: bool,
    /// The hash of `envelope`.
    id: B256,
    subject: Subject,
    block: B256,
    rank: Rank,
    /// Too far ahead, or of a view whose set is not known.
    far: bool,
    /// Between which marks it came ([`Checks::mark`]); held as long as the
    /// message is anywhere on its way.
    epoch: Arc<()>,
}

/// A message back from its checks.
#[derive(Debug)]
pub(super) struct Checked {
    arrived: Arrived,
    message: ConsensusMessage,
    /// `None`: the message was known to hold, only its TC was checked.
    verdict: Option<MessageVerdict>,
    /// The sender's set is known, so the verdict is on the whole message.
    pub(super) whole: bool,
    /// The TC beside it and whether it holds.
    high_tc: Option<(TimeoutCertificate, bool)>,
    /// No signature was looked at.
    free: bool,
    /// The check ended without a verdict: nothing is known of the message.
    broken: bool,
    /// Only the signature of this member's key was looked at.
    own_look: bool,
}

/// The time between two lines of [`H2Service::report_checks`].
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// What the checks came to since the start.
#[derive(Debug, Default)]
pub(super) struct Totals {
    pub(super) checked: u64,
    pub(super) charged: u64,
    paused: u64,
    disconnected: u64,
    last_charged: Option<PeerId>,
    told: Option<Instant>,
}

/// The state of the checks.
#[derive(Debug)]
pub(super) struct Checks {
    pub(super) queue: CheckQueue<Arrived>,
    pub(super) far: FarLane<Arrived>,
    pub(super) ledger: Ledger,
    pub(super) repeats: Repeats<H2V4Envelope>,
    /// The bytes being checked, and the copies that came meanwhile.
    pub(super) under_way: HashMap<B256, Vec<Arrived>>,
    pub(super) at_once: usize,
    /// Requests of strangers in hand.
    pub(super) requests: usize,
    pub(super) back: (mpsc::UnboundedSender<Checked>, mpsc::UnboundedReceiver<Checked>),
    /// What waited at a mark and is checked before everything else.
    marked: VecDeque<(PeerId, Arrived)>,
    /// What came since the last mark holds this.
    epoch: Arc<()>,
    /// The epochs before the last mark, until all of them is settled.
    before: Vec<Weak<()>>,
    pub(super) totals: Totals,
    /// The messages that name this member's key, before everything else.
    pub(super) own: OwnQueue<Arrived>,
    /// One of them is being looked at.
    pub(super) own_under_way: bool,
    /// A message that names this member's key could not be looked at: from which
    /// peer, what it is, and when it is said again.
    pub(super) unread: Option<(PeerId, Subject, Instant)>,
    /// The next check breaks off.
    #[cfg(test)]
    pub(super) break_next: bool,
}

impl Checks {
    pub(super) fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    pub(super) fn with_limits(mut limits: Limits) -> Self {
        limits.late_at_once = late_at_once(limits.late_at_once, checks_at_once());
        Self {
            queue: CheckQueue::new(limits, Instant::now()),
            far: FarLane::default(),
            ledger: Ledger::default(),
            repeats: Repeats::default(),
            under_way: HashMap::new(),
            at_once: checks_at_once(),
            requests: 0,
            back: mpsc::unbounded_channel(),
            marked: VecDeque::new(),
            epoch: Arc::default(),
            before: Vec::new(),
            totals: Totals::default(),
            own: OwnQueue::new(own_queue::Limits::default()),
            own_under_way: false,
            unread: None,
            #[cfg(test)]
            break_next: false,
        }
    }

    /// Sets a mark behind every message that has arrived, wherever it waits.
    /// Those that wait for a budget or for their second go first from now on,
    /// so nothing that comes later delays them. A failed check is still paid
    /// for by its connection.
    pub(super) fn mark(&mut self) {
        let epoch = std::mem::take(&mut self.epoch);
        self.before.push(Arc::downgrade(&epoch));
        self.marked.extend(self.queue.take_waiting());
        self.marked.extend(self.far.take_waiting());
    }

    /// How many epochs before the last mark still have a message on its way.
    pub(super) fn before_mark(&mut self) -> usize {
        self.before.retain(|epoch| epoch.strong_count() > 0);
        self.before.len()
    }

    /// When something waits for time to pass alone.
    pub(super) fn wake_at(&self, now: Instant) -> Option<Instant> {
        // With every slot taken the next result starts the next check.
        let queue = (self.under_way.len() < self.at_once).then(|| self.queue.wake_at(now)).flatten();
        let own = (!self.own_under_way && !self.own.is_empty()).then_some(now);
        let said = self.own.say_at(now).into_iter().chain(self.unread.map(|(_, _, at)| at));
        queue.into_iter().chain(self.far.wake_at(now)).chain(own).chain(said).min()
    }
}

/// Takes the TC beside the message off it.
fn take_high_tc(message: &mut H2Message) -> Option<H2TimeoutCertificate> {
    drop_bad_high_tc(message);
    match message {
        H2Message::Vote(v) | H2Message::CommitVote(v) => v.high_tc.take(),
        H2Message::Timeout(t) => t.high_tc.take(),
        _ => None,
    }
}

impl<E: ExecutionLayer> H2Service<E> {
    /// A request that passed the receiver's cheap steps.
    pub(super) fn request_arrived(&mut self, peer: PeerId, channel: ConsensusMsgChannel, envelope: H2V4Envelope) {
        let stranger = !self.is_member_peer(&peer);
        if stranger && self.checks.requests >= MAX_BLS_IN_FLIGHT {
            debug!(target: "n42.h2.node", %peer, "consensus_msg: every place for a stranger's request is taken; answered 2");
            let code = self.consensus_msgs.busy();
            self.transport.respond_consensus_msg(channel, code);
            return;
        }
        self.checks.requests += usize::from(stranger);
        self.message_arrived(peer, Road::Request { channel, stranger }, envelope);
    }

    /// A consensus message `peer` brought by `road`.
    pub(super) fn message_arrived(&mut self, peer: PeerId, road: Road, mut envelope: H2V4Envelope) {
        // Gossip and requests had this look already.
        if matches!(road, Road::Direct)
            && let Some(commit_view) = self.commit_view_hint.as_ref().map(n42_h2_net::CommitViewHint::get)
            && let GossipVerdict::Reject(reason) = consensus_verdict_for(&envelope.message, self.validator_count, commit_view)
        {
            debug!(target: "n42.h2.node", %peer, reason, "direct message refused");
            return;
        }
        let high_tc = take_high_tc(&mut envelope.message);
        let bytes = encode_envelope(&envelope);
        let id = alloy_primitives::keccak256(bytes.as_deref().unwrap_or_default());
        let (subject, block, rank) = subject_of(&envelope.message);
        let far = self.is_far(&subject);
        let arrived = Arrived { peer, road, envelope, high_tc, idle_tc: None, malformed_tc: false, id, subject, block, rank, far, epoch: Arc::clone(&self.checks.epoch) };
        // The changes hash of the envelope is signed by nobody and zero on this
        // profile. A copy with another must not go on in the true one's place.
        // Bytes that do not encode are not possible for what was just decoded.
        if bytes.is_err() || arrived.envelope.changes_hash != B256::ZERO {
            return self.refuse_message(arrived, GossipCheck::Unjudged);
        }
        self.void_source(Some(peer));
        if self.refuses_wire_message(&arrived.envelope.message, arrived.high_tc.as_ref()) {
            return self.refuse_message(arrived, GossipCheck::Unjudged);
        }
        if self.names_own_key(&arrived.subject) {
            let len = bytes.map_or(0, |bytes| bytes.len());
            let beside = arrived.high_tc.as_ref().map_or(0, |tc| {
                [&tc.aggregate_signature, &tc.signers_bitmap, &tc.high_qc.aggregate_signature, &tc.high_qc.signers_bitmap].map(Vec::len).iter().sum()
            });
            self.queue_own(arrived, len.saturating_add(beside));
        } else {
            self.route_message(arrived);
        }
        self.start_checks();
    }

    /// Whether a message names this member's key in a view that is news to it
    /// while it waits under an operator's floor.
    fn names_own_key(&self, subject: &Subject) -> bool {
        self.engine.may_be_own_key(subject.sender, subject.view)
            && self.engine.own_message_counts_above().is_some_and(|above| subject.view > above)
    }

    /// Puts a message that names this member's key where it waits for its look.
    /// One that is lost, so that no copy of it comes, may have been a true one:
    /// the floor is given up then.
    fn queue_own(&mut self, arrived: Arrived, bytes: usize) {
        let peer = arrived.peer;
        let gossip = matches!(arrived.road, Road::Gossip(_));
        match self.checks.own.put(peer, gossip, bytes, arrived) {
            Put::Waits => {}
            Put::LeftOut(arrived) => self.refuse_message(arrived, GossipCheck::Unjudged),
            Put::Lost(arrived) => {
                self.transport.refuse_for(peer, REFUSED_FOR);
                self.collect_floor_anew();
                self.refuse_message(arrived, GossipCheck::Unjudged);
            }
        }
    }

    /// Starts the next look at a message that names this member's key, one at a
    /// time and beside the other checks. When the wait is over they go the way of
    /// all messages, and every pause ends.
    fn look_at_own(&mut self) {
        if self.engine.own_message_counts_above().is_none() {
            for (_, arrived) in self.checks.own.take_all() {
                self.route_message(arrived);
            }
        }
        while !self.checks.own_under_way
            && let Some((peer, arrived)) = self.checks.own.pop()
        {
            let message = self.names_own_key(&arrived.subject).then(|| wire_bridge::to_engine(&arrived.envelope, self.validator_count).ok()).flatten();
            let Some((message, check)) = message.and_then(|message| self.engine.own_signature_check(&message).map(|check| (message, check))) else {
                self.route_message(arrived);
                continue;
            };
            self.checks.own_under_way = true;
            self.checks.queue.reserve(peer, self.is_member_peer(&peer), Instant::now());
            let back = self.checks.back.0.clone();
            #[cfg(test)]
            let breaks = std::mem::take(&mut self.checks.break_next);
            tokio::task::spawn_blocking(move || {
                let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(test)]
                    assert!(!breaks, "a check that breaks off");
                    check.verify()
                }));
                let (verdict, broken) = (checked.as_ref().ok().copied(), checked.is_err());
                // A closed channel (shutdown) just ends it.
                let _ = back.send(Checked { arrived, message, verdict, whole: false, high_tc: None, free: false, broken, own_look: true });
            });
        }
        for peer in self.checks.own.take_paused() {
            warn!(target: "n42.h2.node", %peer, "a peer brings messages that name this member's key faster than they are looked at; its gossip is paused");
            self.transport.pause(peer);
        }
        for peer in self.checks.own.take_resumed() {
            if !self.checks.queue.holds_paused(&peer) {
                self.transport.resume(peer);
            }
        }
        let now = Instant::now();
        if let Some(dropped) = self.checks.own.take_dropped(now) {
            let (count, peers) = (dropped.values().sum::<u64>(), dropped.iter().map(|(peer, count)| format!("{peer}: {count}")).collect::<Vec<_>>().join(", "));
            warn!(target: "n42.h2.node", count, peers, "messages that name this member's key were dropped unchecked");
        }
        if let Some((peer, subject, at)) = self.checks.unread
            && at <= now
        {
            self.checks.unread = Some((peer, subject, now + own_queue::SAY_EVERY));
            error!(target: "n42.h2.node", %peer, ?subject,
                "a message that names this member's key could not be looked at: nothing is signed by this process. Start it again, the look begins anew then");
        }
    }

    /// A message that names this member's key could not be judged. That says
    /// nothing against it, so this run signs nothing any more.
    fn wait_unread(&mut self, peer: PeerId, subject: Subject) {
        self.engine.sign_nothing_in_this_run();
        self.checks.unread.get_or_insert_with(|| (peer, subject, Instant::now()));
    }

    /// The look at a message that names this member's key is done. One that the key
    /// signed counts, whatever stands beside the signature, and goes on like any
    /// other message.
    fn settle_own_look(&mut self, arrived: Arrived, message: &ConsensusMessage, verdict: Option<MessageVerdict>) {
        self.checks.own_under_way = false;
        let (peer, subject) = (arrived.peer, arrived.subject);
        let holds = verdict == Some(MessageVerdict::Holds);
        self.checks.queue.checked(&peer, holds || verdict.is_none());
        self.checks.totals.checked += 1;
        if holds {
            self.engine.note_own_message(message);
            self.route_message(arrived);
        } else if verdict.is_none() {
            error!(target: "n42.h2.node", %peer, ?subject, "the look at a message that names this member's key broke off");
            self.wait_unread(peer, subject);
            self.give_back(arrived);
        } else {
            debug!(target: "n42.h2.node", %peer, ?subject, "a message names this member's key, which did not sign it");
            self.checks.totals.charged += 1;
            self.checks.totals.last_charged = Some(peer);
            metrics::counter!(crate::ops::METRIC_CHECK_CHARGED_TOTAL).increment(1);
            self.refuse_message(arrived, GossipCheck::Forged);
        }
        self.start_checks();
    }

    /// Too far ahead to be used, or of a view whose set is not known.
    fn is_far(&self, subject: &Subject) -> bool {
        subject.view > self.engine.current_view().saturating_add(n42_h2_consensus::FUTURE_VIEW_WINDOW)
            || self.engine.epoch_manager().known_validator_set_for_view(subject.view).is_none()
    }

    /// Settles a message that needs no check, else puts it where it waits.
    fn route_message(&mut self, mut arrived: Arrived) {
        // One that leads nowhere is not looked at by the engine either.
        if arrived
            .high_tc
            .as_ref()
            .is_some_and(|tc| !self.engine.tc_leads_on(tc.view, tc.high_qc.view))
        {
            arrived.idle_tc = arrived.high_tc.take();
        }
        match self.checks.ledger.verdict(&arrived.id) {
            Some(false) => return self.refuse_message(arrived, GossipCheck::Forged),
            Some(true) if arrived.high_tc.is_none() => return self.take_known_message(arrived),
            Some(true) => {}
            None => {
                // A floor covers the certificates of these too: what is new
                // in one is looked at, whoever signed two others.
                let abstaining = self.engine.vote_floor().is_abstaining();
                if !abstaining && self.checks.ledger.is_third_block(&arrived.subject, &arrived.block) {
                    return self.refuse_message(arrived, GossipCheck::Unjudged);
                }
                let lock = self.engine.locked_qc().view;
                let justify = justify_of(&arrived.envelope.message);
                let to_send = !arrived.far && matches!(&arrived.road, Road::Gossip(delivery) if delivery.is_open());
                let brings_more = arrived.high_tc.is_some() || arrived.subject.kind == H2MessageKind::Proposal;
                if !(abstaining && brings_more) && self.checks.ledger.is_older_copy(&arrived.subject, &arrived.block, arrived.rank, &justify, lock, to_send) {
                    return self.take_older_copy(arrived);
                }
            }
        }
        // One that waited for the check of the same bytes at a mark.
        if !Arc::ptr_eq(&arrived.epoch, &self.checks.epoch) {
            self.checks.marked.push_back((arrived.peer, arrived));
            return;
        }
        if arrived.far {
            let (peer, subject) = (arrived.peer, arrived.subject);
            if let Some(dropped) = self.checks.far.put(peer, subject, arrived) {
                // The view that ranks them is only claimed: the certificate in
                // the one that has to go may be the higher.
                if self.engine.vote_floor().is_abstaining() {
                    self.queue_message(dropped);
                } else {
                    self.refuse_message(dropped, GossipCheck::Unjudged);
                }
            }
            return;
        }
        self.queue_message(arrived);
    }

    fn queue_message(&mut self, arrived: Arrived) {
        let peer = arrived.peer;
        let member = self.is_member_peer(&peer);
        let gossip = matches!(arrived.road, Road::Gossip(_));
        let taken = self.checks.queue.push(peer, member, gossip, arrived, Instant::now());
        let dropped = match taken {
            Taken::Queued => return,
            Taken::Refused(dropped) => {
                error!(target: "n42.h2.node", %peer, member, "a paused peer's queue is full; a consensus message is lost");
                dropped
            }
            Taken::Disconnect(dropped) => {
                self.disconnect_stranger(peer);
                dropped
            }
        };
        self.lose_message(dropped);
    }

    /// A message for which its connection's own places are full. By gossip it
    /// may be another member's, and its bytes are noted as seen, so nobody
    /// else's copy comes: while this member abstains the floor is collected
    /// anew then, but for one that an operator gave: only messages of this
    /// member's key count against that one, and they were looked at before
    /// ([`Self::queue_own`]). The connection ends for a while, so that one peer
    /// does not start round after round.
    fn lose_message(&mut self, arrived: Arrived) {
        if matches!(arrived.road, Road::Gossip(_)) && self.engine.vote_floor().is_abstaining() {
            self.transport.refuse_for(arrived.peer, REFUSED_FOR);
            self.bar_by_a_loss(&arrived);
            if self.engine.own_message_counts_above().is_none() {
                self.collect_floor_anew();
            }
        }
        self.refuse_message(arrived, GossipCheck::Unjudged);
    }

    /// Whether `arrived` may show that this member's key signed above what is on
    /// record: by its sender, or by a certificate in it or beside it. Nothing is
    /// verified here.
    fn may_show_own_key(&self, arrived: &Arrived, on_record: OnRecord) -> bool {
        let subject = arrived.subject;
        let above = on_record.signed;
        // A NewView has no mark of its own.
        let sent_above = if subject.kind == H2MessageKind::NewView { on_record.entered } else { above };
        let beside = arrived.high_tc.as_ref().and_then(|tc| wire_bridge::tc_to_engine(tc, self.validator_count).ok());
        (subject.view > sent_above && self.engine.may_be_own_key(subject.sender, subject.view))
            || wire_bridge::to_engine(&arrived.envelope, self.validator_count)
                .is_ok_and(|message| self.engine.certificates_name_own_key_above(&message, beside.as_ref(), above))
    }

    /// `arrived` is lost unchecked. Where a halt has put a given floor out of force
    /// it is barred for the time after the halt, if the message may be news of this
    /// member's key.
    fn bar_by_a_loss(&mut self, arrived: &Arrived) {
        let above = self.engine.own_message_bars_above().map(|above| OnRecord { signed: above, entered: above });
        if above.is_some_and(|above| self.may_show_own_key(arrived, above)) {
            self.engine.bar_given_floor();
        }
    }

    fn disconnect_stranger(&mut self, peer: PeerId) {
        warn!(target: "n42.h2.node", %peer, "the failed checks of a peer used up its budget; disconnected");
        metrics::counter!(crate::ops::METRIC_CHECK_DISCONNECTS_TOTAL).increment(1);
        self.checks.totals.disconnected += 1;
        self.transport.refuse_for(peer, REFUSED_FOR);
    }

    /// A configured fleet member, a member the set names a peer for, or one
    /// that proved its key on this connection.
    pub(super) fn is_member_peer(&self, peer: &PeerId) -> bool {
        self.transport.fleet_peer_ids().contains(peer)
            || self.view_certs.is_member(peer)
            || self.engine.epoch_manager().current_validator_set().names_peer(&peer.to_string())
    }

    /// Starts what the budgets and the free slots allow, and lets go on what
    /// is worked off.
    pub(super) fn start_checks(&mut self) {
        self.look_at_own();
        let now = Instant::now();
        let near = self.engine.current_view().saturating_add(n42_h2_consensus::FUTURE_VIEW_WINDOW);
        for (_, mut arrived) in self.checks.far.due(now, |view| view > near) {
            arrived.far = self.is_far(&arrived.subject);
            self.queue_message(arrived);
        }
        while self.checks.under_way.len() < self.checks.at_once
            && let Some((peer, mut arrived)) = self.checks.marked.pop_front()
        {
            arrived.far = self.is_far(&arrived.subject);
            self.checks.queue.reserve(peer, self.is_member_peer(&peer), now);
            self.start_check(peer, arrived);
        }
        while self.checks.under_way.len() < self.checks.at_once
            && let Some((peer, arrived)) = self.checks.queue.pop(now)
        {
            self.start_check(peer, arrived);
        }
        for peer in self.checks.queue.take_paused() {
            let member = self.is_member_peer(&peer);
            error!(target: "n42.h2.node", %peer, member,
                "a peer's consensus messages fail their checks or come faster than they are checked; its gossip is paused");
            metrics::counter!(crate::ops::METRIC_CHECK_PAUSES_TOTAL).increment(1);
            self.checks.totals.paused += 1;
            self.transport.pause(peer);
        }
        for peer in self.checks.queue.take_disconnected() {
            self.disconnect_stranger(peer);
        }
        for peer in self.checks.queue.take_resumed(now) {
            warn!(target: "n42.h2.node", %peer, "the paused peer's gossip is taken again");
            if !self.checks.own.holds_paused(&peer) {
                self.transport.resume(peer);
            }
        }
    }

    fn start_check(&mut self, peer: PeerId, mut arrived: Arrived) {
        let known = self.checks.ledger.verdict(&arrived.id);
        if known == Some(false) {
            self.checks.queue.checked(&peer, true);
            return self.refuse_message(arrived, GossipCheck::Forged);
        }
        // The same bytes are being checked: this copy goes by their verdict.
        // Only a check under way is waited for, never a queue: that is how
        // long another connection's budget lets it be.
        // The TC beside it is its own: under a floor to come nobody's copies
        // take the places of another connection's.
        let abstaining = self.engine.vote_floor().is_abstaining();
        if let Some(joined) = self.checks.under_way.get_mut(&arrived.id) {
            if joined.iter().filter(|copy| !abstaining || copy.peer == peer).count() < MAX_JOINED {
                joined.push(arrived);
                self.checks.queue.checked(&peer, true);
            } else {
                self.checks.queue.checked(&peer, true);
                self.lose_message(arrived);
            }
            return;
        }
        let message = match wire_bridge::to_engine(&arrived.envelope, self.validator_count) {
            Ok(message) => message,
            Err(err) => {
                self.checks.queue.checked(&peer, true);
                self.say_untranslatable(&err);
                return self.refuse_message(arrived, GossipCheck::Unjudged);
            }
        };
        let high_tc = arrived.high_tc.as_ref().and_then(|tc| wire_bridge::tc_to_engine(tc, self.validator_count).ok());
        arrived.malformed_tc = arrived.high_tc.is_some() && high_tc.is_none();
        let tc_check = high_tc.as_ref().and_then(|tc| self.engine.high_tc_check(tc));
        let (check, whole) = match known {
            Some(_) => (None, true),
            None => match self.engine.message_check(&message) {
                Some(check) => (Some(check), true),
                // The certificates alone may still say something.
                None => (self.engine.certificates_check(&message), false),
            },
        };
        let refused = check.as_ref().and_then(|check| check.refused());
        self.checks.under_way.insert(arrived.id, Vec::new());
        let back = self.checks.back.0.clone();
        if refused.is_some() || (check.is_none() && tc_check.is_none()) {
            let verdict = refused.or_else(|| (known.is_none()).then_some(MessageVerdict::Holds));
            let _ = back.send(Checked { arrived, message, verdict, whole, high_tc: None, free: true, broken: false, own_look: false });
            return;
        }
        #[cfg(test)]
        let breaks = std::mem::take(&mut self.checks.break_next);
        tokio::task::spawn_blocking(move || {
            // One that breaks off says so, or its message would count as settled.
            let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(test)]
                assert!(!breaks, "a check that breaks off");
                let verdict = check.map(|check| check.verify());
                let used = verdict.is_none_or(|verdict| verdict == MessageVerdict::Holds);
                let high_tc = high_tc
                    .zip(tc_check.filter(|_| used))
                    .map(|(tc, check)| (tc, check.verify() == MessageVerdict::Holds));
                (verdict, high_tc)
            }));
            let broken = checked.is_err();
            let (verdict, high_tc) = checked.unwrap_or_default();
            // A closed channel (shutdown) just ends it.
            let _ = back.send(Checked { arrived, message, verdict, whole, high_tc, free: false, broken, own_look: false });
        });
    }

    /// Settles checks that are done, [`MAX_SETTLED`] at most, without waiting.
    pub(super) fn drain_checks(&mut self) {
        for _ in 0..MAX_SETTLED {
            let Ok(checked) = self.checks.back.1.try_recv() else { break };
            self.settle_check(checked);
        }
    }

    pub(super) fn settle_check(&mut self, checked: Checked) {
        let Checked { arrived, message, verdict, whole, high_tc, free, broken, own_look } = checked;
        if own_look {
            return self.settle_own_look(arrived, &message, verdict);
        }
        let (peer, id, subject) = (arrived.peer, arrived.id, arrived.subject);
        if broken {
            error!(target: "n42.h2.node", %peer, ?subject, "the check of a consensus message broke off; the message is lost");
            self.checks.queue.checked(&peer, true);
            let above = self.engine.own_key_news_above();
            // The TC beside each copy is its own.
            let mut lost = self.checks.under_way.remove(&id).unwrap_or_default();
            lost.insert(0, arrived);
            let names_own_key = above.is_some_and(|above| lost.iter().any(|copy| self.may_show_own_key(copy, above)));
            for copy in lost {
                self.bar_by_a_loss(&copy);
                self.give_back(copy);
            }
            if names_own_key {
                self.wait_unread(peer, subject);
            } else if above.is_none() {
                self.collect_floor_anew();
            }
            return self.start_checks();
        }
        let holds = verdict.is_none_or(|verdict| verdict == MessageVerdict::Holds);
        // A false or malformed TC beside a true message: the message counts,
        // these bytes are not sent on. The next copy without it is.
        let false_tc = high_tc.as_ref().is_some_and(|(_, holds)| !holds);
        let clean = !false_tc && !arrived.malformed_tc;
        let mut costs = !holds || false_tc;
        if whole && verdict.is_some() {
            let justify = justify_of(&arrived.envelope.message);
            let lock = self.engine.locked_qc().view;
            self.checks.ledger.note(id, subject, arrived.block, arrived.rank, justify, lock, holds);
            costs |= holds && self.checks.ledger.costs(peer, subject);
            // True messages out of history hold without end; only the first
            // copy of one gets here, so a member far behind pays one unit.
            let over = subject.view.saturating_add(n42_h2_consensus::FUTURE_VIEW_WINDOW) < self.engine.current_view();
            costs |= holds && over;
        }
        if !free {
            self.checks.totals.checked += 1;
            if costs {
                self.checks.totals.charged += 1;
                self.checks.totals.last_charged = Some(peer);
                metrics::counter!(crate::ops::METRIC_CHECK_CHARGED_TOTAL).increment(1);
            }
        }
        self.checks.queue.checked(&peer, free || !costs);
        if holds {
            let high_tc = high_tc.and_then(|(tc, holds)| holds.then_some(tc));
            // Whatever the engine makes of it: a floor covers what it shows.
            if whole {
                self.engine.note_shown(&message, high_tc.as_ref());
            } else if verdict.is_some() {
                self.engine.note_own_certificates(&message, high_tc.as_ref());
            }
            self.take_message(arrived, message, high_tc, clean, whole.then_some(verdict.is_some()));
        } else {
            debug!(target: "n42.h2.node", %peer, ?subject, ?verdict, "a consensus message failed its check");
            self.refuse_message(arrived, GossipCheck::Forged);
        }
        let abstaining = self.engine.vote_floor().is_abstaining();
        for copy in self.checks.under_way.remove(&id).unwrap_or_default() {
            // The TC beside a copy is its own, and a floor has to cover it.
            if whole || (abstaining && copy.high_tc.is_some()) {
                self.route_message(copy);
            } else {
                self.give_back(copy);
            }
        }
        self.start_checks();
    }

    /// A message that only waited, for a connection that is gone or for a check
    /// that says nothing of it. Its sender may ask again at once.
    fn give_back(&mut self, arrived: Arrived) {
        if matches!(arrived.road, Road::Request { .. }) {
            self.consensus_msgs.release(&arrived.peer, arrived.subject.view, arrived.subject.sender);
        }
        self.refuse_message(arrived, GossipCheck::Unjudged);
    }

    /// A message of which nothing is used. A request keeps its rate-limit
    /// entry: it was decoded, and a peer that has its messages dropped, by
    /// ever higher views or a full queue, must not have more decoded for it.
    fn refuse_message(&mut self, arrived: Arrived, check: GossipCheck) {
        match arrived.road {
            Road::Gossip(delivery) => self.transport.report_gossip(delivery, check),
            Road::Direct => {}
            Road::Request { channel, stranger } => {
                self.checks.requests -= usize::from(stranger);
                let code = match check {
                    GossipCheck::Forged => self.consensus_msgs.invalid(),
                    _ => self.consensus_msgs.busy(),
                };
                self.transport.respond_consensus_msg(channel, code);
            }
        }
    }

    /// Bytes that held before, with nothing new beside them.
    fn take_known_message(&mut self, arrived: Arrived) {
        match wire_bridge::to_engine(&arrived.envelope, self.validator_count) {
            Ok(message) => self.take_message(arrived, message, None, true, Some(false)),
            Err(_) => self.refuse_message(arrived, GossipCheck::Unjudged),
        }
    }

    /// Another copy of a signed part that held, with no higher certificate in
    /// it. It is not checked, so nothing of it is used. But a member that is
    /// timed out sends its Timeout again, perhaps in the very bytes a relay
    /// put a newer certificate into on their first way here; what is done for
    /// a repeat is done with the copy that was checked. Also for a view that
    /// is over here: that is how a member behind asks for the way on.
    fn take_older_copy(&mut self, arrived: Arrived) {
        let Arrived { peer, road, subject, envelope, .. } = arrived;
        match road {
            Road::Gossip(delivery) => self.transport.report_gossip(delivery, GossipCheck::Unjudged),
            Road::Direct => {}
            Road::Request { channel, stranger } => {
                self.checks.requests -= usize::from(stranger);
                let code = self.consensus_msgs.known();
                self.transport.respond_consensus_msg(channel, code);
            }
        }
        let H2Message::Timeout(timeout) = &envelope.message else { return };
        let now = Instant::now();
        let window = crate::consensus_msgs::rate_limit_window(self.engine.pacemaker().timeout_duration(0));
        // Anyone can write the member's index. Only its own signature sets off
        // the passing-on, which the next copy then has to wait for.
        if self.checks.ledger.has_timeout(&subject, &timeout.signature) {
            self.checks.repeats.came_again(subject.view, subject.sender, peer, now);
        }
        let given = (self.engine.current_view(), now);
        if let Some(checked) = self.checks.ledger.timeout_to_give(&subject, &timeout.signature, given, window)
            && let Ok(message) = wire_bridge::to_engine(&checked, self.validator_count)
        {
            self.accept_message(message);
        }
        self.pass_on_repeats();
    }

    /// A message that holds: sent on when it is due, answered, and given to
    /// the engine after the TC beside it, as gov5 orders them. `clean`: nothing
    /// false stands beside it. `checked`: `None` when its sender's set is not
    /// known, else whether these bytes were not known before.
    fn take_message(
        &mut self,
        arrived: Arrived,
        message: ConsensusMessage,
        high_tc: Option<TimeoutCertificate>,
        clean: bool,
        checked: Option<bool>,
    ) {
        let (whole, first) = (checked.is_some(), checked == Some(true));
        let Arrived { peer, road, envelope, id, subject, block, rank, far, idle_tc, .. } = arrived;
        let now = Instant::now();
        let window = crate::consensus_msgs::rate_limit_window(self.engine.pacemaker().timeout_duration(0));
        self.consensus_msgs.set_delivered_ttl(window);
        // The Timeout of another member, of a view that is not over.
        let repeats = subject.kind == H2MessageKind::Timeout
            && whole
            && !far
            && subject.view >= self.engine.current_view()
            && subject.sender != self.engine.my_index();
        if repeats {
            self.checks.repeats.keep(subject.view, subject.sender, rank, &envelope);
        }
        // A justify that cannot be the block's: nobody votes on this copy, so
        // it takes no place among those sent on. The engine gets it: its QC
        // is true and lifts the lock like any other.
        let misfit = match &message {
            ConsensusMessage::Proposal(p) => self.engine.justify_cannot_fit(p.block_hash, &p.justify_qc),
            _ => false,
        };
        let direct = matches!(road, Road::Direct);
        let mut answered = None;
        match road {
            Road::Gossip(delivery) => {
                // Marked as sent on only when gossipsub still lets it through.
                let sends_on = whole
                    && clean
                    && delivery.is_open()
                    && !far
                    && !misfit
                    && idle_tc.is_none_or(|tc| wire_bridge::tc_to_engine(&tc, self.validator_count).is_ok())
                    && self.checks.ledger.sends_on(id, subject, block, rank, justify_of(&envelope.message));
                self.transport.report_gossip(delivery, if sends_on { GossipCheck::Signed } else { GossipCheck::Unjudged });
                if sends_on {
                    self.gossiped_timeouts.note(&envelope.message);
                    self.checks.repeats.passed(subject.view, subject.sender, now);
                }
            }
            Road::Direct => self.direct_votes.note_direct(),
            Road::Request { channel, stranger } => {
                self.checks.requests -= usize::from(stranger);
                let judged = self.consensus_msgs.finish(envelope.clone(), true, self.identity.genesis_hash, now);
                self.transport.respond_consensus_msg(channel, judged.code);
                answered = Some(judged.envelope.is_some());
            }
        }
        if repeats && !first {
            self.checks.repeats.came_again(subject.view, subject.sender, peer, now);
        }
        if let Some(tc) = high_tc
            && let Err(err) = self.engine.adopt_embedded_tc(&tc)
        {
            report_engine_error(&err, "piggybacked TC", &mut self.fatal);
        }
        self.halt_on_found_conflict();
        // The engine may have had no use for an earlier copy (a view it had
        // not reached), so a repeat is given to it again, but not each one.
        let fresh = match answered {
            Some(fresh) => fresh,
            None if subject.kind == H2MessageKind::Timeout => {
                !self.consensus_msgs.gossip_timeout(self.identity.genesis_hash, &envelope, now)
            }
            None => self.checks.ledger.give(id, now, window),
        };
        if subject.kind == H2MessageKind::Timeout && whole {
            let given = fresh.then(|| (self.engine.current_view(), now));
            self.checks.ledger.keep_timeout(subject, rank, &envelope, given);
        }
        if fresh {
            self.arriving_direct = direct;
            self.accept_message(message);
            self.arriving_direct = false;
        }
        self.pass_on_repeats();
    }

    /// Passes the other members' Timeouts that came again to every peer but
    /// the one that brought them, by request: gossip does not take the same
    /// bytes twice.
    ///
    /// This node's own repeat goes first. A receiver that counts a peer's
    /// Timeouts of a view as one would refuse it after another's, so nothing
    /// is passed on within one window before it is due; it then goes when the
    /// own one was sent (`drain_outputs`).
    pub(super) fn pass_on_repeats(&mut self) {
        self.checks.repeats.forget_below(self.engine.current_view());
        let pacemaker = self.engine.pacemaker();
        let (own, window) =
            (pacemaker.remaining(), crate::consensus_msgs::rate_limit_window(pacemaker.timeout_duration(0)));
        if self.safety_halt.is_some() || (!own.is_zero() && own <= window) {
            return;
        }
        for (from, envelope) in self.checks.repeats.take_due(Instant::now()) {
            let mut peers = self.transport.connected_peer_ids();
            peers.retain(|peer| *peer != from);
            debug!(target: "n42.h2.node", view = subject_of(&envelope.message).0.view, sender = subject_of(&envelope.message).0.sender,
                peers = peers.len(), "a member's repeated Timeout is passed on");
            self.send_consensus_msg(&envelope, &peers);
        }
    }

    /// Says once a minute what the checks came to, also when that is nothing:
    /// `charged=0 paused=0` on a node that checks is what shows that no peer
    /// brings it false messages. `true` when it did.
    pub(super) fn report_checks(&mut self, now: Instant) -> bool {
        let totals = &mut self.checks.totals;
        if !self.consensus_msg_on || totals.told.is_some_and(|at| now.saturating_duration_since(at) < REPORT_EVERY) {
            return false;
        }
        totals.told = Some(now);
        info!(target: "n42.h2.node", checked = totals.checked, charged = totals.charged, paused = totals.paused,
            disconnected = totals.disconnected, last_charged = ?totals.last_charged, "consensus message checks since the start");
        true
    }

    /// `peer` is connected anew. What was left of its last connection may
    /// have put it in debt while it was away, and the transport cannot pause a
    /// peer that is not there: without this the queue took it for paused and
    /// would not pause it again.
    pub(super) fn checks_of_connected(&mut self, peer: &PeerId) {
        self.checks.queue.pause_ended(peer);
        self.checks.own.pause_ended(peer);
        self.transport.resume(*peer);
    }

    /// `peer` is gone. The transport ended its pause with the connection, but
    /// it may be back already, and a check of its older messages that failed
    /// since then paused the new connection. The queue forgets that pause
    /// here, so it ends at the transport too; [`Self::checks_of_connected`]
    /// does the same when the new connection is read of. No pause earned on
    /// that one is lost: its messages are read after both.
    pub(super) fn forget_checks_of(&mut self, peer: &PeerId) {
        self.transport.resume(*peer);
        self.checks.own.pause_ended(peer);
        // While this member abstains what waits stays and is checked, for a
        // floor has to cover it. It keeps the places and the budget of its
        // peer, or those all strangers share, so nothing is won by coming back.
        let keep = self.engine.vote_floor().is_abstaining();
        let far = if keep { Vec::new() } else { self.checks.far.forget(peer) };
        for arrived in self.checks.queue.disconnected(peer, keep, Instant::now()).into_iter().chain(far) {
            self.give_back(arrived);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::late_at_once;

    /// Members in debt never hold every slot, but for a machine that has one.
    #[test]
    fn members_in_debt_have_a_quarter_of_the_checks() {
        let of = |checks| late_at_once(4, checks);
        assert_eq!([1, 2, 3, 4, 5, 7, 8, 9, 15, 63].map(of), [1, 1, 1, 1, 2, 2, 2, 3, 4, 4]);
    }
}
