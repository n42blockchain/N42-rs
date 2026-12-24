// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The AM42 transport in the node (`/rpc/consensus_msg/1/ssz_snappy`,
//! `docs/AM42_CONSENSUS_MSG_DESIGN.md`, as ruled by n42-52 on 2026-12-08).
//!
//! **Receiver.** A receiver that is not ready answers `2` (n42-52 ruling,
//! 2026-12-09). Its consensus loop or engine is not started
//! ([`ReceiveContext::ready`]): answered first, before the rate limit, decode
//! and BLS, with no budget entry, so a retry once it is ready is judged as a
//! first request. Or the committee of the view a Timeout's header names is
//! not known to it ([`ReceiveContext::committee_known`]: a future epoch's set
//! it does not have gets `2`, never `1`): answered after the rate limit (the
//! request counts as one request of its peer) and after the envelope decode
//! and AM36's stateless checks (a failure there gets `1` whatever the view),
//! before the checks against a committee: the sender index, the bitmap
//! widths, the verify slot and the signature. Where a not-ready receiver answers is not
//! pinned; this one answers at the earliest point it can.
//! The order is fixed: rate limit by transport peer id, decode and AM36's
//! stateless checks (a well-formed message of a kind other than Timeout is
//! dropped with `0` here), the committee lookup, AM36's checks against the
//! set (for a Timeout, together the AM36 verdict gossip gives the same
//! bytes), the queue of the connection, every signature, the
//! delivered-to-engine set, engine. The signatures are checked off the event
//! loop, on the road all consensus messages take (`service_checks.rs`),
//! between [`ConsensusMsgs::admit_and_decode`] and [`ConsensusMsgs::finish`].
//! - The rate limit's key is `(transport peer, message kind, view)`, for a
//!   Timeout with its signer as well: a member passes the others' on, and
//!   they must not use up what its own needs. It is read without decoding;
//!   a Timeout whose signer cannot be read, or is not in the committee, is
//!   answered `1` and leaves no entry. Without a known committee every signer
//!   shares one entry. The window is `base_eff / 2`, the live
//!   effective base timeout halved (6 s on chain 94). The entry is recorded
//!   before decoding, so a request that fails decode or the signature check
//!   still consumes the peer's budget. Each peer holds at most
//!   [`PER_PEER_KEYS`] live keys for each member of the committee (a full peer is answered `2`, others are
//!   not affected). There is no view bound either way: a stale message goes
//!   through the same order (its AM36 Ignore still reaches the engine, which
//!   answers a member's stale Timeout, AM42 item 6). A backstop over all peers is sized from the transport's
//!   connection limits ([`ConsensusMsgs::with_peer_limit`]), so the peers
//!   one node can be connected to cannot fill it. A request dropped because
//!   its connection ended while it waited gives its entry back
//!   ([`ConsensusMsgs::release`]); one that a later request of the same
//!   connection replaced, or that found its queue full, does not.
//! - Delivery over rpc never suppresses gossip forwarding (n42-52, amended
//!   2026-12-08): gossip validation and its verdict are the transport's own
//!   and never read anything this path fills. A separate delivered-to-engine
//!   set only keeps either path from handing the engine a Timeout the other
//!   already did: the rpc path checks and fills it after the signature
//!   (answering `0` either way), the gossip path checks and fills it after
//!   its verdict.
//! - Nothing received here is republished on gossip.
//! - Only a Timeout reaches the engine: the sender side carries nothing
//!   else, and a Timeout's signature is the one checked here. Any other
//!   kind that passes AM36 is answered `0` and dropped (no state change).
//!
//! **Sender.** Peers that answered `UnsupportedProtocols` are skipped until
//! they reconnect; peers not known to speak it keep the `/n42/vote/1`
//! fallback for a Timeout gossip refused as a duplicate.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use n42_h2_net::consensus_msg::{peek_kind_and_view, peek_timeout_signer, RESULT_INVALID, RESULT_RATE_LIMITED, RESULT_TAKEN};
use n42_h2_net::validate::{check_stateless_fields, consensus_verdict_for, envelope_error_verdict};
use n42_h2_net::{GossipVerdict, PeerId};
use n42_h2_wire::h2_v4::{decode_envelope, encode_envelope, H2V4ChainIdentity, H2V4Envelope};
use n42_h2_wire::h2_wire::H2MessageKind;
#[cfg(test)]
use n42_h2_wire::h2_wire::H2Message;

/// Live rate-limit keys one transport peer may hold within a window, for each
/// member of the committee; a new key above it is answered `2` for that peer
/// only (an honest member needs two or three of each signer: the Timeout of
/// the view, perhaps the next view's).
pub const PER_PEER_KEYS: usize = 16;
/// Consecutive sends without an answer after which a peer is treated as not
/// speaking the protocol until it reconnects (an observer, a stuck peer).
pub const MAX_SEND_FAILURES: u32 = 3;
/// Requests of all peers that are no configured members in hand at once, from
/// the decode to the answer; one more is answered `2`, its budget entry kept.
/// A member's request waits instead: strangers must not take its place.
pub const MAX_BLS_IN_FLIGHT: usize = 32;
/// Delivered-to-engine entries held at most (oldest dropped first).
pub const DELIVERED_CAP: usize = 8192;

/// A gov5 message id (20 bytes).
pub type MessageId = [u8; n42_h2_net::message_id::MESSAGE_ID_LEN];

/// The delivered-set key of a consensus envelope: gov5's message id over the
/// chain-bound v4 topic and the uncompressed envelope bytes. Both paths
/// compute it from the canonical envelope encoding, so a message that came
/// on the native topic (re-wrapped with a zero changes hash) and one that
/// came over rpc get the same key.
pub fn envelope_id(genesis_hash: alloy_primitives::B256, envelope_bytes: &[u8]) -> MessageId {
    n42_h2_net::gov5_message_id_parts(genesis_hash, n42_h2_net::H2_V4_TOPIC, envelope_bytes)
}

/// The window of the rate limit: half the effective base timeout.
pub fn rate_limit_window(base_eff: Duration) -> Duration {
    base_eff / 2
}

/// The signer in the key of a message that has none there.
const ANY_SIGNER: u32 = u32::MAX;

/// What the rate limit counts per transport peer: kind, view, signer.
type Key = (u8, u64, u32);

/// What the receiver decided for one request.
#[derive(Debug)]
pub struct Judged {
    /// The result byte to answer with.
    pub code: u8,
    /// The envelope to hand to the engine, when there is one.
    pub envelope: Option<H2V4Envelope>,
}

impl Judged {
    const fn answer(code: u8) -> Self {
        Self { code, envelope: None }
    }
}

/// What the receiver needs of the node for one request.
#[derive(Debug, Clone, Copy)]
pub struct ReceiveContext {
    /// This chain's identity.
    pub identity: H2V4ChainIdentity,
    /// The genesis set's size (AM36's bitmap width).
    pub validator_count: usize,
    /// The latest commit view on a profile-1 chain (AM36 applies), `None`
    /// elsewhere (accepted once it decodes, as gossip does).
    pub commit_view: Option<u64>,
    /// The rate limit's window.
    pub window: Duration,
    /// This node's current view (entries are pruned when it advances).
    pub current_view: u64,
    /// Whether the consensus loop and engine are started (not-ready cause
    /// (i) of the n42-52 ruling, 2026-12-09). False: answered `2` before
    /// anything else, garbage included. A member catching up with a running
    /// loop is ready: it verifies and uses the Timeout.
    pub ready: bool,
    /// Whether this node knows the committee that governs the view the
    /// request's header names (cause (ii)); see [`committee_known_for`].
    /// False: a Timeout that decodes and names views in range is answered
    /// `2` whatever its sender index, never
    /// `1`, because a signature verdict may only follow a check against the
    /// committee that actually governs the view.
    pub committee_known: bool,
}

/// [`ReceiveContext::committee_known`] for request `bytes`: `known(view)` for
/// the view the envelope header names. True when the bytes name no view
/// (they are answered `1` as not an envelope).
pub fn committee_known_for(bytes: &[u8], known: impl FnOnce(u64) -> bool) -> bool {
    // Only a Timeout is a committee question (the ruling's "the Timeout's
    // view"): a well-formed message of another kind is dropped with `0`.
    peek_kind_and_view(bytes).is_none_or(|(kind, view)| kind != H2MessageKind::Timeout as u8 || known(view))
}

/// What the receiver does next with a request that passed the rate limit,
/// decode and the stateless AM36 checks.
#[derive(Debug)]
pub enum Admitted {
    /// Answer now: nothing more to check, nothing for the engine.
    Answer(u8),
    /// A Timeout whose signature is to be checked (off the loop), then
    /// passed to [`ConsensusMsgs::finish`].
    Verify(Box<H2V4Envelope>),
}

/// The node's AM42 transport state: rate limit, delivered set, peer support.
#[derive(Debug)]
pub struct ConsensusMsgs {
    /// Rate-limit entries held at most over all peers.
    rate_limit_cap: usize,
    /// And by one peer.
    per_peer: usize,
    /// Per transport peer: the key -> when it was taken.
    limits: HashMap<PeerId, HashMap<Key, Instant>>,
    /// Entries in `limits`, over every peer.
    entries: usize,
    /// Peers that disconnected while holding entries, and when: their
    /// entries stay until they expire (a reconnect inherits the spent
    /// budget) and are the first evicted when the backstop is full.
    departed: HashMap<PeerId, Instant>,
    pruned_at_view: u64,
    send_failures: HashMap<PeerId, u32>,
    /// Timeouts handed to the engine by either path, and when. An entry
    /// lives `delivered_ttl` (`base_eff / 2`): the engine may have
    /// discarded the copy (a future view outside its buffer, catching up),
    /// so the next re-send, one `base_eff` later, is handed over again.
    delivered: HashMap<MessageId, Instant>,
    delivered_ttl: Duration,
    delivered_order: VecDeque<(MessageId, Instant)>,
    /// Peers skipped: `None` until they reconnect (no protocol), `Some(t)`
    /// until `t` as well (sends left unanswered).
    unsupported: HashMap<PeerId, Option<Instant>>,
    supported: HashSet<PeerId>,
    /// Requests answered, by result byte.
    pub answered: [u64; 3],
    /// Requests answered `2` because this node was not ready (counted in
    /// `answered[2]` as well): loop or engine not started, or no committee
    /// for the view.
    pub not_ready: u64,
    /// Gossip Timeouts not handed to the engine again because the rpc path
    /// delivered them (still validated and forwarded by gossip).
    pub gossip_dropped: u64,
    /// rpc Timeouts answered `0` but not handed to the engine again.
    pub rpc_redelivered: u64,
    /// Messages sent.
    pub sent: u64,
    /// Requests that went on to decode (past the rate limit and the lower
    /// bound): what a peer can make this node spend.
    pub decoded: u64,
}

impl Default for ConsensusMsgs {
    /// Sized for the transport's default inbound cap and no fleet.
    fn default() -> Self {
        Self::with_peer_limit(n42_h2_net::transport::max_inbound_connections() as usize)
    }
}

impl ConsensusMsgs {
    /// State whose backstop holds twice [`PER_PEER_KEYS`] for each of
    /// `max_peers` peers: the transport's inbound plus its outbound
    /// connection cap ([`n42_h2_net::H2V4Transport::max_connected_peers`]).
    pub fn with_peer_limit(max_peers: usize) -> Self {
        Self::sized(max_peers, 1)
    }

    /// The same for a committee of `members`: each peer may pass on the
    /// Timeouts of all.
    pub fn sized(max_peers: usize, members: usize) -> Self {
        let per_peer = PER_PEER_KEYS.saturating_mul(members.max(1));
        Self {
            // A 2x margin for churn, as gov5 sizes it: a departed peer's
            // entries are evicted first when it is full, so connected peers
            // always fit.
            rate_limit_cap: per_peer.saturating_mul(max_peers.max(1)).saturating_mul(2),
            per_peer,
            limits: HashMap::new(),
            entries: 0,
            departed: HashMap::new(),
            pruned_at_view: 0,
            send_failures: HashMap::new(),
            delivered: HashMap::new(),
            delivered_ttl: rate_limit_window(Duration::from_secs(12)),
            delivered_order: VecDeque::new(),
            unsupported: HashMap::new(),
            supported: HashSet::new(),
            answered: [0; 3],
            not_ready: 0,
            gossip_dropped: 0,
            rpc_redelivered: 0,
            sent: 0,
            decoded: 0,
        }
    }

    /// Rate-limit entries held at most over all peers.
    pub const fn rate_limit_cap(&self) -> usize {
        self.rate_limit_cap
    }

    /// The rate limit: whether `key` may be taken from `peer` at
    /// `now`; records the entry when it may. Each peer has its own budget of
    /// live keys, and nothing live is evicted to make room,
    /// so a peer cannot cycle views to buy more decodes and BLS checks.
    fn admit(&mut self, peer: PeerId, key: Key, now: Instant, window: Duration) -> bool {
        let live = |at: &Instant| now.saturating_duration_since(*at) < window;
        let held = self.limits.get(&peer).map_or(0, HashMap::len);
        if let Some(keys) = self.limits.get_mut(&peer) {
            // What counted without a committee counts for every signer.
            if keys.get(&key).is_some_and(live) || keys.get(&(key.0, key.1, ANY_SIGNER)).is_some_and(live) {
                return false;
            }
            keys.retain(|_, at| live(at));
        }
        let now_held = self.limits.get(&peer).map_or(0, HashMap::len);
        self.entries -= held - now_held;
        if now_held >= self.per_peer {
            return false;
        }
        // A request means the peer is connected again: its entries are its
        // own budget, never evicted.
        self.departed.remove(&peer);
        if self.entries >= self.rate_limit_cap {
            self.prune(now, window);
            self.evict_departed();
            if self.entries >= self.rate_limit_cap {
                return false;
            }
        }
        if self.limits.entry(peer).or_default().insert(key, now).is_none() {
            self.entries += 1;
        }
        true
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        for keys in self.limits.values_mut() {
            keys.retain(|_, at| now.saturating_duration_since(*at) < window);
        }
        self.limits.retain(|_, keys| !keys.is_empty());
        self.entries = self.limits.values().map(HashMap::len).sum();
        let limits = &self.limits;
        self.departed.retain(|peer, _| limits.contains_key(peer));
    }

    /// Under pressure, after expired entries: departed peers' entries,
    /// oldest departure first, until one entry fits. A connected peer's
    /// entries are never evicted.
    fn evict_departed(&mut self) {
        if self.entries < self.rate_limit_cap {
            return;
        }
        let mut order: Vec<(Instant, PeerId)> = self.departed.iter().map(|(peer, at)| (*at, *peer)).collect();
        order.sort_unstable_by_key(|(at, _)| *at);
        for (_, peer) in order {
            if self.entries < self.rate_limit_cap {
                break;
            }
            self.departed.remove(&peer);
            if let Some(keys) = self.limits.remove(&peer) {
                self.entries -= keys.len();
            }
        }
    }

    /// Rate-limit entries held.
    pub const fn rate_limit_entries(&self) -> usize {
        self.entries
    }

    /// Records `id` as delivered to the engine; true when it was not.
    pub fn note_delivered(&mut self, id: MessageId, now: Instant) -> bool {
        let ttl = self.delivered_ttl;
        while let Some((old, at)) = self.delivered_order.front().copied() {
            if now.saturating_duration_since(at) < ttl && self.delivered_order.len() < DELIVERED_CAP {
                break;
            }
            self.delivered_order.pop_front();
            if self.delivered.get(&old) == Some(&at) {
                self.delivered.remove(&old);
            }
        }
        let fresh = self.delivered.get(&id).is_none_or(|at| now.saturating_duration_since(*at) >= ttl);
        if fresh {
            self.delivered.insert(id, now);
            self.delivered_order.push_back((id, now));
        }
        fresh
    }

    /// Whether `id` was delivered to the engine.
    pub fn delivered(&self, id: &MessageId, now: Instant) -> bool {
        self.delivered.get(id).is_some_and(|at| now.saturating_duration_since(*at) < self.delivered_ttl)
    }

    /// Sets how long a delivered-set entry lives: `base_eff / 2`, the rate
    /// limit's window, from the live timer ([`rate_limit_window`]).
    pub const fn set_delivered_ttl(&mut self, ttl: Duration) {
        self.delivered_ttl = ttl;
    }

    /// The gossip path, after the transport gave the copy its own AM36
    /// verdict (and forwarded it on Accept): true when the rpc path already
    /// handed this Timeout to the engine, so it is not handed again. Fills
    /// the set otherwise.
    pub fn gossip_timeout(&mut self, genesis_hash: alloy_primitives::B256, envelope: &H2V4Envelope, now: Instant) -> bool {
        let Ok(bytes) = encode_envelope(envelope) else { return false };
        let delivered = !self.note_delivered(envelope_id(genesis_hash, &bytes), now);
        if delivered {
            self.gossip_dropped += 1;
        }
        delivered
    }

    /// One request from `peer`, in the ruled order, with the signature
    /// checked inline by `verify` (true = valid). The node runs the two
    /// halves itself, the check on the blocking pool.
    pub fn receive(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        now: Instant,
        ctx: ReceiveContext,
        verify: impl FnOnce(&H2V4Envelope) -> bool,
    ) -> Judged {
        match self.admit_and_decode(peer, bytes, now, ctx) {
            Admitted::Answer(code) => Judged::answer(code),
            Admitted::Verify(envelope) => {
                let valid = verify(&envelope);
                self.finish(*envelope, valid, ctx.identity.genesis_hash, now)
            }
        }
    }

    /// The first half of the ruled order: readiness, rate limit, decode,
    /// stateless AM36, committee lookup, AM36 against the set. An answer given here is counted.
    pub fn admit_and_decode(&mut self, peer: PeerId, bytes: &[u8], now: Instant, ctx: ReceiveContext) -> Admitted {
        let admitted = self.judge(peer, bytes, now, ctx);
        if let Admitted::Answer(code) = admitted {
            self.count(code);
        }
        admitted
    }

    /// The second half, once the signature was checked: the delivered set,
    /// then the engine. A Timeout the engine already has (from gossip, or
    /// an earlier request) is answered `0` without a second delivery.
    pub fn finish(
        &mut self,
        envelope: H2V4Envelope,
        signature_valid: bool,
        genesis_hash: alloy_primitives::B256,
        now: Instant,
    ) -> Judged {
        let judged = if signature_valid {
            let fresh = encode_envelope(&envelope)
                .map(|bytes| self.note_delivered(envelope_id(genesis_hash, &bytes), now))
                .unwrap_or(true);
            if fresh {
                Judged { code: RESULT_TAKEN, envelope: Some(envelope) }
            } else {
                self.rpc_redelivered += 1;
                Judged::answer(RESULT_TAKEN)
            }
        } else {
            Judged::answer(RESULT_INVALID)
        };
        self.count(judged.code);
        judged
    }

    /// A request that passed decode and AM36 but found no room in its
    /// connection's queue: answered `2`, counted, its rate-limit entry kept.
    pub fn busy(&mut self) -> u8 {
        self.count(RESULT_RATE_LIMITED);
        RESULT_RATE_LIMITED
    }

    /// Takes back the entry of a request that was dropped while it waited:
    /// nothing of it was looked at, so its next copy is a first one.
    pub fn release(&mut self, peer: &PeerId, view: u64, signer: u32) {
        if let Some(keys) = self.limits.get_mut(peer)
            && keys.remove(&(H2MessageKind::Timeout as u8, view, signer)).is_some()
        {
            self.entries -= 1;
        }
    }

    /// A Timeout that says nothing new: answered `0`, counted.
    pub fn known(&mut self) -> u8 {
        self.count(RESULT_TAKEN);
        RESULT_TAKEN
    }

    /// A request whose message failed its check: answered `1`, counted.
    pub fn invalid(&mut self) -> u8 {
        self.count(RESULT_INVALID);
        RESULT_INVALID
    }

    fn count(&mut self, code: u8) {
        if let Some(count) = self.answered.get_mut(usize::from(code)) {
            *count += 1;
        }
    }

    fn judge(&mut self, peer: PeerId, bytes: &[u8], now: Instant, ctx: ReceiveContext) -> Admitted {
        self.delivered_ttl = ctx.window;
        if ctx.current_view > self.pruned_at_view {
            self.pruned_at_view = ctx.current_view;
            self.prune(now, ctx.window);
        }
        // 0. Not ready (n42-52, 2026-12-09): before the rate limit, decode
        // and BLS, and no budget entry is recorded for it.
        if !ctx.ready {
            self.not_ready += 1;
            return Admitted::Answer(RESULT_RATE_LIMITED);
        }
        // 1. Rate limit, on the header alone. Bytes too short to name a kind
        // and a view cannot be keyed and are not an envelope.
        let Some((kind, view)) = peek_kind_and_view(bytes) else {
            return Admitted::Answer(RESULT_INVALID);
        };
        let signer = if kind == H2MessageKind::Timeout as u8 && ctx.committee_known {
            match peek_timeout_signer(bytes) {
                Some(signer) if (signer as usize) < ctx.validator_count => signer,
                _ => return Admitted::Answer(RESULT_INVALID),
            }
        } else {
            ANY_SIGNER
        };
        if !self.admit(peer, (kind, view, signer), now, ctx.window) {
            return Admitted::Answer(RESULT_RATE_LIMITED);
        }
        self.decoded += 1;
        // 2. Decode, and the verdict gossip gives the same bytes (AM36).
        let envelope = match decode_envelope(bytes, ctx.identity) {
            Ok(envelope) => envelope,
            Err(err) => {
                return Admitted::Answer(match envelope_error_verdict(&err) {
                    GossipVerdict::Reject(_) => RESULT_INVALID,
                    // Another chain's identity: ignored, as on gossip.
                    GossipVerdict::Ignore(_) | GossipVerdict::Accept => RESULT_TAKEN,
                });
            }
        };
        // 2a. AM36's stateless checks (views in range): `1` whatever the view.
        if check_stateless_fields(&envelope.message).is_err() {
            return Admitted::Answer(RESULT_INVALID);
        }
        // Only a Timeout goes on from here (n42-52, 2026-12-09): the rate
        // limit, the decode and the stateless checks apply to every kind,
        // and only then a well-formed message of another kind is dropped
        // with `0`.
        if envelope.message.kind() != H2MessageKind::Timeout {
            tracing::debug!(target: "n42.h2.node", %peer, kind = ?envelope.message.kind(),
                "consensus_msg: not a Timeout; well-formed, dropped");
            return Admitted::Answer(RESULT_TAKEN);
        }
        // 2b. No committee for the Timeout's view (n42-52, 2026-12-09, the
        // order pinned for a ready receiver: rate limit, decode and the
        // stateless AM36 checks, committee lookup (absent -> `2`), verify
        // slot, BLS). The request counted as one request of its peer. The
        // sender index and the bitmap widths are checks against a committee
        // (there is no absolute sender bound), so they come after this, and
        // the signature is never checked against another epoch's set.
        if !ctx.committee_known {
            self.not_ready += 1;
            return Admitted::Answer(RESULT_RATE_LIMITED);
        }
        // 2c. AM36's checks against the set.
        if let Some(commit_view) = ctx.commit_view
            && let GossipVerdict::Reject(_) = consensus_verdict_for(&envelope.message, ctx.validator_count, commit_view)
        {
            return Admitted::Answer(RESULT_INVALID);
        }
        // An Ignore (a stale view) still reaches the engine, as on gossip
        // (AM34 item 6).
        // 3. The sender's signature, before any state change: the caller's.
        Admitted::Verify(Box::new(envelope))
    }

    /// A send's outcome at `now`. A peer that does not speak the protocol is
    /// skipped until it reconnects; one that left [`MAX_SEND_FAILURES`] sends
    /// in a row unanswered is skipped until it reconnects or `retry_after`
    /// has passed (a receiver that stalled while catching up is tried
    /// again; the node passes 4 x `base_eff`). Only an answer `0` marks a
    /// peer as taking it (which turns off the `/n42/vote/1` fallback); `1`
    /// and `2` do not.
    pub fn on_sent(&mut self, peer: PeerId, answer: Option<u8>, unsupported: bool, now: Instant, retry_after: Duration) {
        if unsupported {
            self.mark_unsupported(peer, None);
            return;
        }
        match answer {
            Some(code) => {
                self.send_failures.remove(&peer);
                if code == RESULT_TAKEN {
                    self.supported.insert(peer);
                }
            }
            None => {
                let failures = self.send_failures.entry(peer).or_default();
                *failures += 1;
                if *failures >= MAX_SEND_FAILURES {
                    self.mark_unsupported(peer, Some(now + retry_after));
                }
            }
        }
    }

    fn mark_unsupported(&mut self, peer: PeerId, until: Option<Instant>) {
        self.supported.remove(&peer);
        self.send_failures.remove(&peer);
        self.unsupported.insert(peer, until);
    }

    /// Forgets what a disconnected peer was known to speak. Its rate-limit
    /// entries stay until they expire, marked as a departed peer's, so a
    /// reconnect under the same id inherits the spent budget (a handshake
    /// is cheap, 16 BLS checks are not); under pressure they are evicted
    /// first.
    pub fn forget_peer(&mut self, peer: &PeerId) {
        self.forget_peer_at(peer, Instant::now());
    }

    /// [`Self::forget_peer`] at `now`.
    pub fn forget_peer_at(&mut self, peer: &PeerId, now: Instant) {
        if self.limits.contains_key(peer) {
            self.departed.insert(*peer, now);
        }
        self.unsupported.remove(peer);
        self.supported.remove(peer);
        self.send_failures.remove(peer);
    }

    /// The peers of `peers` a message goes to over the AM42 transport.
    pub fn rpc_peers(&mut self, peers: &[PeerId], now: Instant) -> Vec<PeerId> {
        self.unsupported.retain(|_, until| until.is_none_or(|until| now < until));
        peers.iter().filter(|peer| !self.unsupported.contains_key(peer)).copied().collect()
    }

    /// The peers of `peers` that keep the `/n42/vote/1` fallback: every one
    /// not known to speak the AM42 transport.
    pub fn fallback_peers(&self, peers: &[PeerId]) -> Vec<PeerId> {
        peers.iter().filter(|peer| !self.supported.contains(peer)).copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256};
    use n42_h2_consensus::wire_bridge;
    use n42_h2_consensus::{ConsensusEngine, ConsensusEvent, EpochManager, ValidatorInfo, ValidatorSet};
    use n42_h2_primitives::consensus::ConsensusMessage;
    use n42_h2_primitives::{BlsPublicKey, BlsSecretKey};
    use serde_json::Value;
    use std::sync::Arc;

    fn v13() -> Value {
        serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/AM42/consensus_msg.json")).expect("V13")
    }

    fn v6() -> Value {
        serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/gov5/V6/consensus_messages_v6_2.json"))
            .expect("V6")
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex").trim_start_matches("0x")).expect("hex")
    }

    fn chain94(v: &Value) -> H2V4ChainIdentity {
        H2V4ChainIdentity {
            chain_id: v["chainId"].as_u64().expect("chain"),
            genesis_hash: B256::from_slice(&hex_bytes(&v["genesisHash"])),
        }
    }

    /// The V1/V6 test keys (secret, public), in index order.
    fn test_keys() -> Vec<(BlsSecretKey, BlsPublicKey)> {
        v6()["validators"]
            .as_array()
            .expect("validators")
            .iter()
            .map(|v| {
                let sk: [u8; 32] = hex_bytes(&v["blsSecretKey"]).try_into().expect("32");
                let pk: [u8; 48] = hex_bytes(&v["blsPublicKey"]).try_into().expect("48");
                (BlsSecretKey::from_bytes(&sk).expect("sk"), BlsPublicKey::from_bytes(&pk).expect("pk"))
            })
            .collect()
    }

    /// A chain-94 engine of the four test keys with V13's explicit `base_eff`
    /// (12 s, AM45's; AM46 derives 6 s, and V13 is not regenerated).
    fn engine(identity: H2V4ChainIdentity) -> ConsensusEngine {
        engine_with_epoch_length(identity, 0)
    }

    /// [`engine`] with epochs of `epoch_length` views (0: one fixed set, as
    /// Profile 1 runs) and nothing staged.
    fn engine_with_epoch_length(identity: H2V4ChainIdentity, epoch_length: u64) -> ConsensusEngine {
        let keys = test_keys();
        let infos: Vec<ValidatorInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, (_, pk))| ValidatorInfo {
                address: Address::with_last_byte(i as u8 + 1),
                bls_public_key: pk.clone(),
                p2p_peer_id: None,
            })
            .collect();
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        // The outputs are not read here, but the engine needs its channel open.
        std::mem::forget(rx);
        let mut engine = ConsensusEngine::with_epoch_manager_and_vote_log(
            0,
            keys[0].0.clone(),
            EpochManager::with_epoch_length(ValidatorSet::new(&infos, 1), epoch_length),
            12_000,
            60_000,
            tx,
            Arc::new(n42_h2_consensus::NoopVoteLog),
        );
        engine.enable_h2_v4_signing(identity);
        engine
    }

    fn verifier(engine: &ConsensusEngine) -> impl Fn(&H2V4Envelope) -> bool + '_ {
        move |envelope| match wire_bridge::to_engine(envelope, 4) {
            Ok(ConsensusMessage::Timeout(timeout)) => engine.verify_timeout_signature(&timeout),
            _ => false,
        }
    }

    fn ctx(identity: H2V4ChainIdentity, engine: &ConsensusEngine) -> ReceiveContext {
        ReceiveContext {
            identity,
            validator_count: 4,
            commit_view: Some(0),
            window: rate_limit_window(engine.pacemaker().timeout_duration(0)),
            current_view: engine.current_view(),
            ready: true,
            committee_known: true,
        }
    }

    /// [`ctx`] with the committee check the node makes for `bytes`.
    fn ctx_for(identity: H2V4ChainIdentity, engine: &ConsensusEngine, bytes: &[u8]) -> ReceiveContext {
        ReceiveContext {
            committee_known: committee_known_for(bytes, |view| {
                engine.epoch_manager().known_validator_set_for_view(view).is_some()
            }),
            ..ctx(identity, engine)
        }
    }

    #[test]
    fn the_window_is_half_the_live_base_eff() {
        let v = v13();
        let engine = engine(chain94(&v));
        assert_eq!(engine.pacemaker().timeout_duration(0), Duration::from_millis(12_000));
        assert_eq!(ctx(chain94(&v), &engine).window, Duration::from_millis(v["windowMs"].as_u64().expect("ms")));
        assert_eq!(rate_limit_window(Duration::from_millis(24_000)), Duration::from_secs(12), "derived, not a constant");
        // AM46 item 3: chain 94's live base_eff is 6 s, so its window is 3 s.
        let (base_eff, _) = n42_h2_consensus::profile1_effective_timeouts_ms(6_000, 30_000, 8_000);
        assert_eq!(rate_limit_window(Duration::from_millis(base_eff)), Duration::from_secs(3));
    }

    /// Vector V13: every case's result bytes, each case from an empty receiver.
    #[test]
    fn the_v13_cases_give_their_results() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let start = Instant::now();
        let mut checked = 0;
        for case in v["cases"].as_array().expect("cases") {
            let name = case["name"].as_str().expect("name");
            let mut msgs = ConsensusMsgs::default();
            let peers: HashMap<&str, PeerId> = [("A", PeerId::random()), ("B", PeerId::random())].into_iter().collect();
            // When each bytes were last handed to the engine.
            let mut handed: HashMap<Vec<u8>, Instant> = HashMap::new();
            for step in case["steps"].as_array().expect("steps") {
                let bytes = hex_bytes(&v["messages"][step["message"].as_str().expect("message")]["envelope"]);
                let now = start + Duration::from_millis(step["atMs"].as_u64().expect("at"));
                let peer = peers[step["peer"].as_str().expect("peer")];
                // `receiverReady: false` and `committeeKnown: false` (n42-52
                // ruling 2026-12-09, causes (i) and (ii)): the receiver's
                // not-ready inputs; (i) is answered 2 before the rate limit,
                // (ii) after it, the decode and the stateless AM36 checks.
                let mut step_ctx = ctx(identity, &engine);
                step_ctx.ready = step["receiverReady"].as_bool().unwrap_or(true);
                step_ctx.committee_known = step["committeeKnown"].as_bool().unwrap_or(true);
                // `checksInFlight` at the slot limit: no free slot, so the
                // request is answered 2 after the loop's steps, its budget
                // entry consumed (the node's `prepare_consensus_msg`).
                let busy = step["checksInFlight"].as_u64().unwrap_or(0) >= MAX_BLS_IN_FLIGHT as u64;
                let judged = if busy {
                    match msgs.admit_and_decode(peer, &bytes, now, step_ctx) {
                        Admitted::Answer(code) => Judged::answer(code),
                        Admitted::Verify(_) => Judged::answer(msgs.busy()),
                    }
                } else {
                    msgs.receive(peer, &bytes, now, step_ctx, verifier(&engine))
                };
                let want = step["result"].as_u64().expect("result") as u8;
                assert_eq!(judged.code, want, "{name} at {}", step["atMs"]);
                // Only a taken Timeout reaches the engine, and once per
                // base_eff / 2 (the delivered set; a repeat inside it is
                // answered 0 all the same).
                let window = ctx(identity, &engine).window;
                let due = handed.get(&bytes).is_none_or(|at| now.saturating_duration_since(*at) >= window);
                let is_timeout = v["messages"][step["message"].as_str().expect("message")]["kind"].as_u64() == Some(5);
                assert_eq!(judged.envelope.is_some(), want == RESULT_TAKEN && due && is_timeout, "{name}: engine delivery");
                if judged.envelope.is_some() {
                    handed.insert(bytes.clone(), now);
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 28, "every step, the not-ready ones included");
        assert_eq!(v["verifySlots"].as_u64(), Some(MAX_BLS_IN_FLIGHT as u64), "the standard's 32 slots");
    }

    /// The same envelope bytes get the same accept or reject on both paths:
    /// the AM36 verdict is the gossip topic's function, and the signature the
    /// rpc path refuses is the one the engine refuses for a gossip copy.
    #[test]
    fn gossip_and_rpc_agree_on_the_same_bytes() {
        let v = v13();
        let identity = chain94(&v);
        let keys = test_keys();
        let rpc_engine = engine(identity);
        let view = rpc_engine.current_view();
        let profile1 = n42_h2_net::Profile1Gossip::new(4, n42_h2_net::HeaderProfile::default());
        for (signer_view, valid) in [(view, true), (view + 1, false)] {
            // A fresh engine each time: a sender already counted is dropped
            // before its signature is checked.
            let mut gossip_engine = engine(identity);
            let timeout = ConsensusMessage::Timeout(n42_h2_primitives::consensus::TimeoutMessage {
                view,
                high_qc: n42_h2_primitives::consensus::QuorumCertificate::genesis(),
                sender: 1,
                signature: keys[1].0.sign_h2_v4(&n42_h2_wire::h2_v4::timeout_signing_message(identity, signer_view)),
            });
            let envelope = wire_bridge::to_wire(&timeout, identity, B256::ZERO).expect("wire");
            let bytes = encode_envelope(&envelope).expect("encode");
            // AM36: one verdict for both.
            let decoded = decode_envelope(&bytes, identity).expect("decode");
            assert_eq!(profile1.consensus_verdict(&decoded.message), consensus_verdict_for(&decoded.message, 4, 0));
            // The rpc path.
            let mut msgs = ConsensusMsgs::default();
            let judged =
                msgs.receive(PeerId::random(), &bytes, Instant::now(), ctx(identity, &rpc_engine), verifier(&rpc_engine));
            // The gossip path: the engine's own verdict on the same message.
            let gossip = gossip_engine.process_event(ConsensusEvent::Message(
                wire_bridge::to_engine(&decoded, 4).expect("engine message"),
            ));
            assert_eq!(judged.code == RESULT_TAKEN, gossip.is_ok(), "valid {valid}: {gossip:?}");
            assert_eq!(judged.code == RESULT_TAKEN, valid);
        }
    }

    /// The amended rule (n42-52, 2026-12-08): an rpc delivery followed by
    /// the same bytes on gossip. The gossip copy gets its own AM36 verdict
    /// (Accept: forwarded) from state the rpc path never touches, and is not
    /// handed to the engine a second time.
    #[test]
    fn an_rpc_delivery_then_gossip_is_accepted_for_forwarding_and_not_redelivered() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let view = v["messages"]["timeout"]["view"].as_u64().expect("view");
        let now = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert!(judged.envelope.is_some(), "rpc hands it to the engine");
        assert!(msgs.delivered(&envelope_id(identity.genesis_hash, &bytes), now));
        // The transport's validation of the gossip copy: decode, then AM36.
        let compressed = n42_h2_wire::h2_v4::encode_gossip(&decode_envelope(&bytes, identity).expect("decode")).expect("snappy");
        let gossip = n42_h2_wire::h2_v4::decode_gossip(&compressed, identity).expect("gossip decode");
        assert_eq!(consensus_verdict_for(&gossip.message, 4, view.saturating_sub(1)), GossipVerdict::Accept, "forwarded");
        // The service's step after the verdict: no second delivery.
        assert!(msgs.gossip_timeout(identity.genesis_hash, &gossip, now), "not handed to the engine again");
        assert_eq!(msgs.gossip_dropped, 1);
        // A native-topic copy re-wrapped with a zero changes hash has the same key.
        let rewrapped = H2V4Envelope { identity, changes_hash: B256::ZERO, message: gossip.message.clone() };
        assert_eq!(encode_envelope(&rewrapped).expect("encode"), bytes);
    }

    /// Fifth review pass, #6: the engine discarded the first gossip copy (a
    /// future view outside its buffer, or catching up). The delivered entry
    /// lives `base_eff` / 2 only, so the next rpc re-send, one `base_eff` later,
    /// is handed to the engine again; a copy inside the window is not.
    #[test]
    fn a_re_send_after_a_discarded_gossip_copy_reaches_the_engine() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let envelope = decode_envelope(&bytes, identity).expect("decode");
        let base_eff = engine.pacemaker().timeout_duration(0);
        let now = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        msgs.set_delivered_ttl(rate_limit_window(base_eff));
        // Handed to the engine by gossip, which discards it.
        assert!(!msgs.gossip_timeout(identity.genesis_hash, &envelope, now));
        // Another member's copy within the window: not handed again.
        let judged = msgs.receive(PeerId::random(), &bytes, now + base_eff / 4, ctx(identity, &engine), verifier(&engine));
        assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_TAKEN, true));
        // The re-send, one base_eff later: handed to the engine.
        let judged = msgs.receive(PeerId::random(), &bytes, now + base_eff, ctx(identity, &engine), verifier(&engine));
        assert_eq!((judged.code, judged.envelope.is_some()), (RESULT_TAKEN, true), "the re-send reaches the engine");
    }

    /// F1 (coordinator, AM42 follow-ups): the rpc copy was handed to the
    /// engine, which discarded it (a future view outside its buffer, or
    /// catching up). A gossip copy inside the delivered set's TTL
    /// (`base_eff / 2`) is still not handed over -- n42-rs's documented
    /// local policy -- but the gossip copy that arrives once the TTL has
    /// passed is handed to the engine.
    #[test]
    fn a_gossip_copy_after_the_ttl_reaches_the_engine_when_the_rpc_copy_was_discarded() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let envelope = decode_envelope(&bytes, identity).expect("decode");
        let ttl = rate_limit_window(engine.pacemaker().timeout_duration(0));
        let now = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        msgs.set_delivered_ttl(ttl);
        // Over rpc first: handed to the engine (which then discards it).
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!((judged.code, judged.envelope.is_some()), (RESULT_TAKEN, true), "the rpc copy reaches the engine");
        // Gossip copies inside the TTL: suppressed, and they do not extend it.
        assert!(msgs.gossip_timeout(identity.genesis_hash, &envelope, now + ttl / 2), "suppressed inside the TTL");
        assert!(msgs.gossip_timeout(identity.genesis_hash, &envelope, now + ttl - Duration::from_millis(1)), "still inside");
        assert_eq!(msgs.gossip_dropped, 2);
        // At the TTL the gossip copy is handed to the engine.
        assert!(!msgs.gossip_timeout(identity.genesis_hash, &envelope, now + ttl), "delivered after the TTL");
        assert_eq!(msgs.gossip_dropped, 2);
        // And that delivery starts a fresh TTL of its own.
        assert!(msgs.gossip_timeout(identity.genesis_hash, &envelope, now + ttl + ttl / 2));
    }

    /// The reverse: a Timeout gossip delivered first, then the same bytes over
    /// rpc. Answered `0` after the ruled order (the signature is still
    /// checked), and not handed to the engine twice.
    #[test]
    fn a_gossip_delivery_then_rpc_is_answered_zero_and_not_redelivered() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let envelope = decode_envelope(&bytes, identity).expect("decode");
        let now = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        assert!(!msgs.gossip_timeout(identity.genesis_hash, &envelope, now), "first copy goes to the engine");
        let mut verified = false;
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), |e| {
            verified = true;
            verifier(&engine)(e)
        });
        assert!(verified, "BLS still runs in the ruled order");
        assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_TAKEN, true));
        assert_eq!(msgs.rpc_redelivered, 1);
        // A second rpc copy from another peer: the same.
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_TAKEN, true));
        // A bad copy is still answered 1, delivered set or not.
        let mut corrupt = ConsensusMsgs::default();
        let judged = corrupt.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), |_| false);
        assert_eq!(judged.code, RESULT_INVALID);
    }

    #[test]
    fn the_backstop_is_capped_and_pruned_when_the_view_advances() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::with_peer_limit(4);
        let now = Instant::now();
        let window = Duration::from_secs(6);
        for _ in 0..8 {
            let peer = PeerId::random();
            for view in 0..PER_PEER_KEYS as u64 {
                assert!(msgs.admit(peer, (5, view, ANY_SIGNER), now, window));
            }
        }
        assert_eq!(msgs.rate_limit_entries(), msgs.rate_limit_cap());
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_RATE_LIMITED, "above the backstop");
        // Once the window has passed, a view advance prunes the table.
        let mut later = ctx(identity, &engine);
        later.current_view += 1;
        let judged = msgs.receive(PeerId::random(), &bytes, now + window, later, verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
        assert_eq!(msgs.rate_limit_entries(), 1);
    }

    /// Re-review #1: the backstop is sized from the connection limits, so
    /// 64 throwaway peers at a full budget each do not refuse an honest
    /// member's re-send.
    #[test]
    fn sixty_four_full_junk_peers_do_not_refuse_an_honest_re_send() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::default();
        assert_eq!(msgs.rate_limit_cap(), 2 * PER_PEER_KEYS * n42_h2_net::transport::max_inbound_connections() as usize);
        let now = Instant::now();
        let window = Duration::from_secs(6);
        for _ in 0..64 {
            let peer = PeerId::random();
            for view in 0..PER_PEER_KEYS as u64 {
                assert!(msgs.admit(peer, (5, view, ANY_SIGNER), now, window));
            }
        }
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
    }

    /// gov5's check of re-review #1: 200 throwaway ids, each connecting,
    /// spending its whole budget and disconnecting within one window, never
    /// make an honest member's re-send be answered 2.
    #[test]
    fn two_hundred_churning_peers_do_not_refuse_an_honest_re_send() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::with_peer_limit(7);
        let now = Instant::now();
        let window = Duration::from_secs(6);
        let honest = PeerId::random();
        for round in 0..200u64 {
            let peer = PeerId::random();
            for view in 0..PER_PEER_KEYS as u64 {
                assert!(msgs.admit(peer, (5, view, ANY_SIGNER), now, window));
            }
            msgs.forget_peer_at(&peer, now);
            let judged = msgs.receive(honest, &bytes, now, ctx(identity, &engine), verifier(&engine));
            let want = if round == 0 { RESULT_TAKEN } else { RESULT_RATE_LIMITED };
            assert_eq!(judged.code, want, "round {round}: only the honest peer's own repeat is limited");
            assert!(msgs.rate_limit_entries() <= msgs.rate_limit_cap());
        }
        // Another honest member's re-send is taken.
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
    }

    /// Third review pass: the same peer id that disconnects and reconnects
    /// within a window keeps its spent budget and is answered 2.
    #[test]
    fn a_reconnect_within_the_window_keeps_the_spent_budget() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::with_peer_limit(7);
        let now = Instant::now();
        let window = Duration::from_secs(6);
        let peer = PeerId::random();
        for view in 0..PER_PEER_KEYS as u64 {
            assert!(msgs.admit(peer, (5, view, ANY_SIGNER), now, window));
        }
        msgs.forget_peer_at(&peer, now);
        assert_eq!(msgs.rate_limit_entries(), PER_PEER_KEYS, "kept after the disconnect");
        let later = now + Duration::from_secs(1);
        let judged = msgs.receive(peer, &bytes, later, ctx(identity, &engine), |_| panic!("not verified"));
        assert_eq!(judged.code, RESULT_RATE_LIMITED);
        // After the window the budget is back.
        let judged = msgs.receive(peer, &bytes, now + window, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
    }

    /// Third review pass: 200 throwaway ids, each spending 16 and leaving,
    /// never refuse a connected member; eviction of departed peers makes the
    /// room, oldest first.
    #[test]
    fn churning_departed_peers_are_evicted_for_a_connected_member() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::with_peer_limit(7);
        let start = Instant::now();
        let window = Duration::from_secs(6);
        let mut first = None;
        for round in 0..200u32 {
            let at = start + Duration::from_millis(u64::from(round));
            let peer = PeerId::random();
            first.get_or_insert(peer);
            for view in 0..PER_PEER_KEYS as u64 {
                assert!(msgs.admit(peer, (5, view, ANY_SIGNER), at, window), "round {round}");
            }
            msgs.forget_peer_at(&peer, at);
            assert!(msgs.rate_limit_entries() <= msgs.rate_limit_cap());
            let judged = msgs.receive(PeerId::random(), &bytes, at, ctx(identity, &engine), verifier(&engine));
            assert_eq!(judged.code, RESULT_TAKEN, "round {round}");
        }
        let first = first.expect("a first peer");
        assert!(!msgs.limits.contains_key(&first), "the oldest departed peer went first");
    }

    /// Third review pass: a connected peer's entries are never evicted; a
    /// full table of connected peers refuses a newcomer instead.
    #[test]
    fn a_connected_peers_entries_are_never_evicted() {
        let mut msgs = ConsensusMsgs::with_peer_limit(1);
        let now = Instant::now();
        let window = Duration::from_secs(6);
        let connected = PeerId::random();
        let departed = PeerId::random();
        for view in 0..PER_PEER_KEYS as u64 {
            assert!(msgs.admit(connected, (5, view, ANY_SIGNER), now, window));
            assert!(msgs.admit(departed, (5, view, ANY_SIGNER), now, window));
        }
        assert_eq!(msgs.rate_limit_entries(), msgs.rate_limit_cap());
        msgs.forget_peer_at(&departed, now);
        // The departed peer makes room; the connected one keeps everything.
        assert!(msgs.admit(PeerId::random(), (5, 0, ANY_SIGNER), now, window));
        assert_eq!(msgs.limits.get(&connected).map(HashMap::len), Some(PER_PEER_KEYS));
        assert!(!msgs.limits.contains_key(&departed));
        // Fill the rest with connected peers: a newcomer is now refused,
        // and no connected entry is evicted.
        let other = PeerId::random();
        for view in 0..(PER_PEER_KEYS - 1) as u64 {
            assert!(msgs.admit(other, (5, view, ANY_SIGNER), now, window));
        }
        assert_eq!(msgs.rate_limit_entries(), msgs.rate_limit_cap());
        assert!(!msgs.admit(PeerId::random(), (5, 0, ANY_SIGNER), now, window));
        assert_eq!(msgs.limits.get(&connected).map(HashMap::len), Some(PER_PEER_KEYS));
    }

    /// A member passes the others' Timeouts on beside its own, so
    /// each signer has a key of its own. One outside the committee has none,
    /// and without a committee all signers share one.
    #[test]
    fn signers_are_counted_apart_only_within_a_known_committee() {
        let v = v13();
        let identity = chain94(&v);
        let keys = test_keys();
        let engine = engine(identity);
        let peer = PeerId::random();
        let now = Instant::now();
        let of = |signer: u32| {
            let key = &keys[signer as usize % keys.len()].0;
            let timeout = ConsensusMessage::Timeout(n42_h2_primitives::consensus::TimeoutMessage {
                view: 5,
                high_qc: n42_h2_primitives::consensus::QuorumCertificate::genesis(),
                sender: signer,
                signature: key.sign_h2_v4(&n42_h2_wire::h2_v4::timeout_signing_message(identity, 5)),
            });
            encode_envelope(&wire_bridge::to_wire(&timeout, identity, B256::ZERO).expect("wire")).expect("encode")
        };
        let mut msgs = ConsensusMsgs::sized(7, 4);
        // Made-up signers first: they fill no cap.
        for signer in 4..500 {
            let judged = msgs.receive(peer, &of(signer), now, ctx(identity, &engine), |_| panic!("no signature is looked at"));
            assert_eq!(judged.code, RESULT_INVALID, "{signer}");
        }
        assert_eq!((msgs.rate_limit_entries(), msgs.decoded), (0, 0));
        for signer in 0..4 {
            let judged = msgs.receive(peer, &of(signer), now, ctx(identity, &engine), verifier(&engine));
            assert_eq!(judged.code, RESULT_TAKEN, "{signer}");
            let again = msgs.receive(peer, &of(signer), now, ctx(identity, &engine), verifier(&engine));
            assert_eq!(again.code, RESULT_RATE_LIMITED, "{signer}");
        }
        assert_eq!(msgs.rate_limit_entries(), 4);
        // One dropped while it waited is a first one when it comes again.
        msgs.release(&peer, 5, 2);
        assert_eq!(msgs.receive(peer, &of(2), now, ctx(identity, &engine), verifier(&engine)).code, RESULT_TAKEN);

        let mut msgs = ConsensusMsgs::sized(7, 4);
        let mut unknown = ctx(identity, &engine);
        unknown.committee_known = false;
        for signer in 0..100 {
            let judged = msgs.receive(peer, &of(signer), now, unknown, |_| panic!("no signature is looked at"));
            assert_eq!(judged.code, RESULT_RATE_LIMITED, "{signer}");
        }
        assert_eq!((msgs.rate_limit_entries(), msgs.decoded), (1, 1));
    }

    /// Review #1: one peer's junk at a thousand views costs at most its own
    /// budget of decodes and signature checks, and another peer's honest
    /// re-send is still taken.
    #[test]
    fn a_peer_that_used_its_budget_costs_little_and_does_not_affect_another() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let good = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let bad = hex_bytes(&v["messages"]["timeout_corrupted_signature"]["envelope"]);
        let (junk_peer, honest) = (PeerId::random(), PeerId::random());
        let mut msgs = ConsensusMsgs::default();
        let now = Instant::now();
        let verifications = std::cell::Cell::new(0u32);
        let counting = |envelope: &H2V4Envelope| {
            verifications.set(verifications.get() + 1);
            verifier(&engine)(envelope)
        };
        let view_at = |base: &[u8], view: u64| {
            let mut bytes = base.to_vec();
            let at = n42_h2_wire::h2_v4::ENVELOPE_HEADER_LEN + 5;
            bytes[at..at + 8].copy_from_slice(&view.to_le_bytes());
            bytes
        };
        let mut codes = [0usize; 3];
        for view in 1_000..2_000u64 {
            let judged = msgs.receive(junk_peer, &view_at(&bad, view), now, ctx(identity, &engine), counting);
            codes[usize::from(judged.code)] += 1;
        }
        assert_eq!(codes, [0, PER_PEER_KEYS, 1_000 - PER_PEER_KEYS], "only its budget gets past the rate limit");
        assert_eq!(msgs.decoded, PER_PEER_KEYS as u64);
        assert!(verifications.get() as usize <= PER_PEER_KEYS);
        // The other peer is not affected.
        let judged = msgs.receive(honest, &good, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
        // Nothing live is evicted: the junk peer is still full a moment later.
        let judged = msgs.receive(junk_peer, &good, now + Duration::from_secs(1), ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_RATE_LIMITED);
        // A window later its budget is back.
        let judged = msgs.receive(junk_peer, &good, now + Duration::from_secs(6), ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
    }

    /// Re-review #2: malformed bytes whose header names a view below the
    /// commit view are decoded like any other and answered 1, the verdict
    /// gossip gives the same payload.
    #[test]
    fn malformed_bytes_at_a_stale_header_view_are_answered_one_on_both_paths() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let mut bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let view = v["messages"]["timeout"]["view"].as_u64().expect("view");
        bytes.push(0); // a trailing byte: the declared wire length no longer matches
        let mut stale = ctx(identity, &engine);
        stale.commit_view = Some(view + 1);
        let mut msgs = ConsensusMsgs::default();
        let judged = msgs.receive(PeerId::random(), &bytes, Instant::now(), stale, |_| panic!("not verified"));
        assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_INVALID, true));
        assert_eq!(msgs.decoded, 1);
        // Gossip decompresses, then runs the same envelope decoder.
        let err = decode_envelope(&bytes, identity).expect_err("malformed");
        assert!(matches!(envelope_error_verdict(&err), GossipVerdict::Reject(_)));
    }

    /// 4 x `base_eff` on chain 94.
    const RETRY: Duration = Duration::from_secs(48);

    #[test]
    fn an_unsupported_peer_is_skipped_until_it_reconnects() {
        let t0 = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        let (a, b) = (PeerId::random(), PeerId::random());
        assert_eq!(msgs.rpc_peers(&[a, b], t0), vec![a, b]);
        assert_eq!(msgs.fallback_peers(&[a, b]), vec![a, b], "unknown peers keep the vote/1 fallback");
        msgs.on_sent(a, None, true, t0, RETRY);
        msgs.on_sent(b, Some(RESULT_TAKEN), false, t0, RETRY);
        assert_eq!(msgs.rpc_peers(&[a, b], t0), vec![b]);
        assert_eq!(msgs.fallback_peers(&[a, b]), vec![a]);
        msgs.forget_peer(&a);
        assert_eq!(msgs.rpc_peers(&[a, b], t0), vec![a, b]);
    }

    /// Review #1(b): only an answer 0 turns the vote/1 fallback off.
    #[test]
    fn answers_one_and_two_do_not_mark_a_peer_as_taking_it() {
        let t0 = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        let peer = PeerId::random();
        msgs.on_sent(peer, Some(RESULT_INVALID), false, t0, RETRY);
        msgs.on_sent(peer, Some(RESULT_RATE_LIMITED), false, t0, RETRY);
        assert_eq!(msgs.fallback_peers(&[peer]), vec![peer]);
        assert_eq!(msgs.rpc_peers(&[peer], t0), vec![peer], "still sent to");
        msgs.on_sent(peer, Some(RESULT_TAKEN), false, t0, RETRY);
        assert!(msgs.fallback_peers(&[peer]).is_empty());
    }

    /// Review #5: three sends in a row without an answer (an observer)
    /// stop the re-sends until the peer reconnects; an answer resets it.
    #[test]
    fn three_unanswered_sends_in_a_row_skip_the_peer_until_it_reconnects_or_four_base_eff() {
        let t0 = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        let peer = PeerId::random();
        msgs.on_sent(peer, None, false, t0, RETRY);
        msgs.on_sent(peer, None, false, t0, RETRY);
        msgs.on_sent(peer, Some(RESULT_RATE_LIMITED), false, t0, RETRY);
        msgs.on_sent(peer, None, false, t0, RETRY);
        msgs.on_sent(peer, None, false, t0, RETRY);
        assert_eq!(msgs.rpc_peers(&[peer], t0), vec![peer], "the answer reset the count");
        msgs.on_sent(peer, None, false, t0, RETRY);
        assert!(msgs.rpc_peers(&[peer], t0).is_empty());
        msgs.forget_peer(&peer);
        assert_eq!(msgs.rpc_peers(&[peer], t0), vec![peer]);
        // Without a reconnect, the skip expires after `retry_after`.
        for _ in 0..MAX_SEND_FAILURES {
            msgs.on_sent(peer, None, false, t0, RETRY);
        }
        assert!(msgs.rpc_peers(&[peer], t0 + RETRY - Duration::from_millis(1)).is_empty());
        assert_eq!(msgs.rpc_peers(&[peer], t0 + RETRY), vec![peer], "tried again");
        // A peer without the protocol waits for its reconnect.
        msgs.on_sent(peer, None, true, t0, RETRY);
        assert!(msgs.rpc_peers(&[peer], t0 + RETRY * 10).is_empty());
    }

    /// A vote-domain QC of view `view` over `block` by the test keys 0..2.
    fn quorum_qc(identity: H2V4ChainIdentity, view: u64, block: B256) -> n42_h2_wire::h2_wire::H2QuorumCertificate {
        let keys = test_keys();
        let message = n42_h2_wire::h2_v4::vote_signing_message(identity, view, block);
        let signatures: Vec<_> = keys[..3].iter().map(|(sk, _)| sk.sign_h2_v4(&message)).collect();
        let refs: Vec<_> = signatures.iter().collect();
        let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate");
        n42_h2_wire::h2_wire::H2QuorumCertificate {
            view,
            block_hash: block,
            aggregate_signature: aggregate.to_bytes().to_vec(),
            signers_bitmap: vec![4, 0, 0b0111],
        }
    }

    /// Validator 1's Timeout of `view` carrying `high_qc`, signed over
    /// `signed_view` (another view = a bad signature).
    fn timeout_envelope(
        identity: H2V4ChainIdentity,
        view: u64,
        signed_view: u64,
        high_qc: n42_h2_wire::h2_wire::H2QuorumCertificate,
    ) -> (H2V4Envelope, Vec<u8>) {
        let keys = test_keys();
        let signature = keys[1].0.sign_h2_v4(&n42_h2_wire::h2_v4::timeout_signing_message(identity, signed_view));
        let envelope = H2V4Envelope {
            identity,
            changes_hash: B256::ZERO,
            message: H2Message::Timeout(n42_h2_wire::h2_wire::H2Timeout { view, high_qc, sender: 1, signature, high_tc: None }),
        };
        let bytes = encode_envelope(&envelope).expect("encode");
        (envelope, bytes)
    }

    /// Review #2: a Timeout with a bad signature but a valid `HighQC`: refused
    /// on both paths, and its `HighQC` raises no lock. The rpc path answers 1
    /// (ruling 1); on gossip the engine refuses it.
    #[test]
    fn a_bad_signature_timeout_is_refused_on_both_paths_and_raises_no_lock() {
        let identity = chain94(&v13());
        let rpc_engine = engine(identity);
        let mut gossip_engine = engine(identity);
        let view = gossip_engine.current_view().max(1);
        let qc = quorum_qc(identity, view, B256::repeat_byte(0x77));
        let (envelope, bytes) = timeout_envelope(identity, view, view + 1, qc);
        let mut msgs = ConsensusMsgs::default();
        let judged = msgs.receive(PeerId::random(), &bytes, Instant::now(), ctx(identity, &rpc_engine), verifier(&rpc_engine));
        assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_INVALID, true));
        assert_eq!(rpc_engine.locked_qc().view, 0, "nothing reached the rpc side's engine");
        assert!(!msgs.delivered(&envelope_id(identity.genesis_hash, &bytes), Instant::now()), "nor its delivered set");

        assert_eq!(consensus_verdict_for(&envelope.message, 4, 0), GossipVerdict::Accept);
        let result = gossip_engine.process_event(ConsensusEvent::Message(wire_bridge::to_engine(&envelope, 4).expect("engine")));
        assert!(result.is_err(), "the engine refuses the Timeout: {result:?}");
        assert_eq!(gossip_engine.locked_qc().view, 0, "and takes nothing of it");
    }

    /// Review #2: a Timeout below the latest commit view. Both paths give
    /// AM36's Ignore and hand it to the engine (AM34 item 6), which takes its
    /// QC; the rpc path checks its signature first.
    #[test]
    fn a_stale_view_timeout_reaches_the_engine_on_both_paths() {
        let identity = chain94(&v13());
        let rpc_engine = engine(identity);
        let mut gossip_engine = engine(identity);
        let view = gossip_engine.current_view().max(1);
        let qc = quorum_qc(identity, view, B256::repeat_byte(0x78));
        let (envelope, bytes) = timeout_envelope(identity, view, view, qc);
        let commit_view = view + 1;
        let mut stale = ctx(identity, &rpc_engine);
        stale.commit_view = Some(commit_view);
        let mut msgs = ConsensusMsgs::default();
        let judged = msgs.receive(PeerId::random(), &bytes, Instant::now(), stale, verifier(&rpc_engine));
        assert_eq!((judged.code, judged.envelope.is_some()), (RESULT_TAKEN, true), "handed to the engine");
        assert_eq!(msgs.decoded, 1);

        assert!(matches!(consensus_verdict_for(&envelope.message, 4, commit_view), GossipVerdict::Ignore(_)));
        let result = gossip_engine.process_event(ConsensusEvent::Message(wire_bridge::to_engine(&envelope, 4).expect("engine")));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(gossip_engine.locked_qc().view, view, "the engine took its QC");
    }

    /// V13's framing note: the data chunk type is free. The vector's
    /// request is one uncompressed chunk (0x01); snap's frame encoder, like
    /// gov5's writer, emits a compressed one (0x00). Both decode to the same
    /// envelope and get the same answer.
    #[test]
    fn a_compressed_chunk_framing_decodes_to_the_same_envelope_and_answer() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let message = &v["messages"]["timeout"];
        let envelope = hex_bytes(&message["envelope"]);
        let vector_framing = hex_bytes(&message["framedRequest"]);
        let snap_framing = n42_h2_net::status::frame_payload(&envelope).expect("frame");
        // varint, then the 10-byte stream identifier, then the data chunk's type.
        let varint = n42_h2_net::status::encode_varint(envelope.len() as u64);
        let chunk_type = |framed: &[u8]| framed[varint.len() + 10];
        assert_eq!(&vector_framing[..varint.len() + 10], &snap_framing[..varint.len() + 10], "varint and identifier fixed");
        assert_eq!(chunk_type(&vector_framing), 0x01);
        assert_eq!(chunk_type(&snap_framing), 0x00, "snap compresses this envelope");
        let mut answers = Vec::new();
        for framed in [&vector_framing, &snap_framing] {
            let decoded = n42_h2_net::status::unframe_payload(framed).expect("a conformant reader takes it");
            assert_eq!(decoded, envelope);
            let mut msgs = ConsensusMsgs::default();
            let judged = msgs.receive(PeerId::random(), &decoded, Instant::now(), ctx(identity, &engine), verifier(&engine));
            answers.push(judged.code);
        }
        assert_eq!(answers, vec![RESULT_TAKEN, RESULT_TAKEN]);
    }

    /// The n42-52 ruling of 2026-12-09, cause (i): a receiver whose loop or
    /// engine is not started answers 2 before anything else (garbage
    /// included), decodes nothing, checks no signature and records no budget
    /// entry, so the sender's retry as soon as it is ready is taken even
    /// inside the window.
    #[test]
    fn a_receiver_not_ready_answers_two_before_decode_and_keeps_no_budget() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let timeout = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::default();
        let peer = PeerId::random();
        let t0 = Instant::now();
        let mut not_ready = ctx(identity, &engine);
        not_ready.ready = false;
        let never = |_: &H2V4Envelope| -> bool { panic!("no signature check while not ready") };
        for bytes in [vec![], vec![0xff; 3], vec![0xab; 200], timeout.clone()] {
            let judged = msgs.receive(peer, &bytes, t0, not_ready, never);
            assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_RATE_LIMITED, true), "{bytes:02x?}");
        }
        assert_eq!(msgs.decoded, 0, "nothing decoded");
        assert_eq!(msgs.rate_limit_entries(), 0, "no budget entry");
        assert_eq!((msgs.not_ready, msgs.answered), (4, [0, 0, 4]));

        // Ready a moment later, well inside the window: taken.
        let window = ctx(identity, &engine).window;
        let retry = t0 + Duration::from_millis(1);
        assert!(retry < t0 + window);
        let judged = msgs.receive(peer, &timeout, retry, ctx(identity, &engine), verifier(&engine));
        assert_eq!((judged.code, judged.envelope.is_some()), (RESULT_TAKEN, true), "the retry reaches the engine");
        assert_eq!((msgs.decoded, msgs.rate_limit_entries()), (1, 1));
        // From here the rate limit applies as before: that request's entry
        // refuses a repeat inside the window, and that is not a not-ready.
        let judged = msgs.receive(peer, &timeout, retry + Duration::from_millis(1), ctx(identity, &engine), never);
        assert_eq!(judged.code, RESULT_RATE_LIMITED);
        assert_eq!((msgs.not_ready, msgs.answered), (4, [1, 0, 5]));
    }

    /// Cause (ii): a Timeout for a view two epochs ahead, whose set this
    /// receiver does not have, is answered 2 and never checked: the current
    /// set (`validator_set_for_view`'s fallback) would have judged it, 0 for
    /// one signed by a current member and 1 for a bad signature.
    #[test]
    fn a_view_whose_committee_is_unknown_is_answered_two_never_one() {
        const EPOCH: u64 = 10;
        let identity = chain94(&v13());
        let engine = engine_with_epoch_length(identity, EPOCH);
        let view = engine.current_view().max(1);
        let ahead = view + 2 * EPOCH;
        let epochs = engine.epoch_manager();
        assert_eq!(epochs.epoch_for_view(ahead), epochs.current_epoch() + 2);
        assert!(epochs.known_validator_set_for_view(ahead).is_none());
        let never = |_: &H2V4Envelope| -> bool { panic!("not checked against another epoch's set") };
        let mut msgs = ConsensusMsgs::default();
        let t0 = Instant::now();
        for (signed_view, fallback_says) in [(ahead, true), (ahead + 1, false)] {
            let (envelope, bytes) = timeout_envelope(identity, ahead, signed_view, quorum_qc(identity, view, B256::repeat_byte(0x79)));
            assert_eq!(verifier(&engine)(&envelope), fallback_says, "what the current set would say");
            let unknown = ctx_for(identity, &engine, &bytes);
            assert!(!unknown.committee_known);
            let judged = msgs.receive(PeerId::random(), &bytes, t0, unknown, never);
            assert_eq!((judged.code, judged.envelope.is_none()), (RESULT_RATE_LIMITED, true));
        }
        // Each request counted as one request of its peer (a budget entry)
        // and was decoded, but never checked against a set.
        assert_eq!((msgs.decoded, msgs.rate_limit_entries(), msgs.not_ready), (2, 2, 2));
        assert_eq!(msgs.answered, [0, 0, 2], "never 1");

        // The rate limit comes first: one peer repeating a future-epoch
        // Timeout inside the window is refused by the limit, not judged
        // again, and after the window it is one request again.
        let peer = PeerId::random();
        let (_, bytes) = timeout_envelope(identity, ahead, ahead, quorum_qc(identity, view, B256::repeat_byte(0x79)));
        let window = ctx_for(identity, &engine, &bytes).window;
        let mut codes = Vec::new();
        for at in [t0, t0 + Duration::from_millis(1), t0 + window / 2, t0 + window + Duration::from_millis(1)] {
            codes.push(msgs.receive(peer, &bytes, at, ctx_for(identity, &engine, &bytes), never).code);
        }
        assert_eq!(codes, [RESULT_RATE_LIMITED; 4]);
        assert_eq!((msgs.decoded, msgs.not_ready), (4, 4), "the two repeats inside the window met the rate limit");
        assert_eq!(msgs.answered, [0, 0, 6], "never 1");

        // A request that does not decode is `1` whatever its view: that
        // check does not depend on the committee.
        let cut = &bytes[..bytes.len() - 2];
        assert!(!ctx_for(identity, &engine, cut).committee_known);
        let judged = msgs.receive(PeerId::random(), cut, t0, ctx_for(identity, &engine, cut), never);
        assert_eq!(judged.code, RESULT_INVALID);
        assert_eq!(msgs.not_ready, 4);

        // A view of the current epoch is judged as before.
        let (_, bytes) = timeout_envelope(identity, view, view + 1, quorum_qc(identity, view, B256::repeat_byte(0x79)));
        let known = ctx_for(identity, &engine, &bytes);
        assert!(known.committee_known);
        assert_eq!(msgs.receive(PeerId::random(), &bytes, t0, known, verifier(&engine)).code, RESULT_INVALID);
    }

    /// On Profile 1 the set is fixed (`epoch_length == 0`, AM5): every view
    /// has its committee, so cause (ii) never fires there.
    #[test]
    fn a_profile1_receiver_always_knows_the_committee() {
        let identity = chain94(&v13());
        let engine = engine(identity);
        assert!(!engine.epoch_manager().epochs_enabled());
        let qc = quorum_qc(identity, 1, B256::repeat_byte(0x7a));
        let mut msgs = ConsensusMsgs::default();
        for view in [1, 2, 21, 1_000_000, u64::MAX / 2] {
            let (_, bytes) = timeout_envelope(identity, view, view, qc.clone());
            let context = ctx_for(identity, &engine, &bytes);
            assert!(context.committee_known, "view {view}");
            assert_ne!(msgs.receive(PeerId::random(), &bytes, Instant::now(), context, verifier(&engine)).code, RESULT_RATE_LIMITED);
        }
        assert_eq!(msgs.not_ready, 0);
        // Bytes that name no view are not a committee question either.
        assert!(committee_known_for(&[0xff; 3], |_| false));
    }

    /// Cause (ii) is about a Timeout's view only: the same header with
    /// another kind byte is not answered `2` for an unknown committee.
    #[test]
    fn only_a_timeout_asks_for_its_committee() {
        let identity = chain94(&v13());
        let qc = quorum_qc(identity, 1, B256::repeat_byte(0x7a));
        let (_, timeout) = timeout_envelope(identity, 21, 21, qc);
        let (kind, view) = peek_kind_and_view(&timeout).expect("header");
        assert_eq!((kind, view), (H2MessageKind::Timeout as u8, 21));
        assert!(!committee_known_for(&timeout, |_| false));
        // The kind byte is the first byte after the envelope header.
        let at = n42_h2_wire::h2_v4::ENVELOPE_HEADER_LEN;
        for other in (0..=u8::MAX).filter(|k| *k != H2MessageKind::Timeout as u8) {
            let mut bytes = timeout.clone();
            bytes[at] = other;
            assert!(committee_known_for(&bytes, |_| false), "kind {other}");
        }
    }
}
