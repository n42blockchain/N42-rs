// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The AM42 transport in the node (`/rpc/consensus_msg/1/ssz_snappy`,
//! `docs/AM42_CONSENSUS_MSG_DESIGN.md`, as ruled by n42-52 on 2026-12-08).
//!
//! **Receiver.** The order is fixed: rate limit by transport peer id, decode
//! (with the AM36 verdict gossip gives the same bytes), BLS verify, seen-cache
//! fill, engine.
//! - The rate limit's key is `(transport peer, message kind, view)`, read
//!   from the envelope header alone; the window is `base_eff / 2`, the live
//!   effective base timeout halved (6 s on chain 94). The entry is recorded
//!   before decoding, so a request that fails decode or the signature check
//!   still consumes the peer's budget. At most [`RATE_LIMIT_CAP`] entries.
//! - The rpc path does not skip on the seen-cache: a byte-identical repeat
//!   goes on to the engine, where a duplicate Timeout is a no-op. It fills
//!   the cache, and gossip drops a Timeout the rpc path delivered.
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

use n42_h2_net::consensus_msg::{peek_kind_and_view, RESULT_INVALID, RESULT_RATE_LIMITED, RESULT_TAKEN};
use n42_h2_net::validate::{consensus_verdict_for, envelope_error_verdict};
use n42_h2_net::{GossipVerdict, PeerId};
use n42_h2_wire::h2_v4::{decode_envelope, encode_envelope, H2V4ChainIdentity, H2V4Envelope};
use n42_h2_wire::h2_wire::H2MessageKind;

/// Rate-limit entries held at most; a new key above it is answered `2`.
pub const RATE_LIMIT_CAP: usize = 4096;
/// Seen-cache entries held at most (oldest dropped first).
pub const SEEN_CAP: usize = 8192;

/// A gov5 message id (20 bytes).
pub type MessageId = [u8; n42_h2_net::message_id::MESSAGE_ID_LEN];

/// The seen-cache key of a consensus envelope: gov5's message id over the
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
}

/// The node's AM42 transport state: rate limit, seen-cache, peer support.
#[derive(Debug, Default)]
pub struct ConsensusMsgs {
    limits: HashMap<(PeerId, u8, u64), Instant>,
    pruned_at_view: u64,
    seen: HashMap<MessageId, Instant>,
    seen_order: VecDeque<(MessageId, Instant)>,
    unsupported: HashSet<PeerId>,
    supported: HashSet<PeerId>,
    /// Requests answered, by result byte.
    pub answered: [u64; 3],
    /// Gossip Timeouts dropped because the rpc path delivered them.
    pub gossip_dropped: u64,
    /// Messages sent.
    pub sent: u64,
}

impl ConsensusMsgs {
    /// The rate limit: whether `(peer, kind, view)` may be taken at `now`;
    /// records the entry when it may.
    fn admit(&mut self, key: (PeerId, u8, u64), now: Instant, window: Duration) -> bool {
        if let Some(at) = self.limits.get(&key) {
            if now.saturating_duration_since(*at) < window {
                return false;
            }
        } else if self.limits.len() >= RATE_LIMIT_CAP {
            self.prune(now, window);
            if self.limits.len() >= RATE_LIMIT_CAP {
                return false;
            }
        }
        self.limits.insert(key, now);
        true
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        self.limits.retain(|_, at| now.saturating_duration_since(*at) < window);
    }

    /// Rate-limit entries held.
    pub fn rate_limit_entries(&self) -> usize {
        self.limits.len()
    }

    /// Records `id` in the seen-cache; true when it was not there.
    pub fn note_seen(&mut self, id: MessageId, now: Instant) -> bool {
        let ttl = n42_h2_net::config::SEEN_MESSAGES_TTL;
        while let Some((old, at)) = self.seen_order.front().copied() {
            if now.saturating_duration_since(at) < ttl && self.seen_order.len() < SEEN_CAP {
                break;
            }
            self.seen_order.pop_front();
            if self.seen.get(&old) == Some(&at) {
                self.seen.remove(&old);
            }
        }
        let fresh = self.seen.get(&id).is_none_or(|at| now.saturating_duration_since(*at) >= ttl);
        self.seen.insert(id, now);
        self.seen_order.push_back((id, now));
        fresh
    }

    /// Whether `id` is in the seen-cache.
    pub fn seen(&self, id: &MessageId, now: Instant) -> bool {
        self.seen.get(id).is_some_and(|at| now.saturating_duration_since(*at) < n42_h2_net::config::SEEN_MESSAGES_TTL)
    }

    /// The gossip path's side of the shared seen-cache for a Timeout that
    /// came by gossip: true when the rpc path delivered it already (the
    /// engine has it; gossip drops it). Fills the cache either way.
    pub fn gossip_timeout(&mut self, genesis_hash: alloy_primitives::B256, envelope: &H2V4Envelope, now: Instant) -> bool {
        let Ok(bytes) = encode_envelope(envelope) else { return false };
        let delivered = !self.note_seen(envelope_id(genesis_hash, &bytes), now);
        if delivered {
            self.gossip_dropped += 1;
        }
        delivered
    }

    /// One request from `peer`, in the ruled order. `verify` checks a
    /// decoded Timeout's signature against the engine's set (true = valid).
    pub fn receive(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        now: Instant,
        ctx: ReceiveContext,
        verify: impl FnOnce(&H2V4Envelope) -> bool,
    ) -> Judged {
        let judged = self.judge(peer, bytes, now, ctx, verify);
        if let Some(count) = self.answered.get_mut(usize::from(judged.code)) {
            *count += 1;
        }
        judged
    }

    fn judge(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        now: Instant,
        ctx: ReceiveContext,
        verify: impl FnOnce(&H2V4Envelope) -> bool,
    ) -> Judged {
        if ctx.current_view > self.pruned_at_view {
            self.pruned_at_view = ctx.current_view;
            self.prune(now, ctx.window);
        }
        // 1. Rate limit, on the header alone. Bytes too short to name a kind
        // and a view cannot be keyed and are not an envelope.
        let Some((kind, view)) = peek_kind_and_view(bytes) else {
            return Judged::answer(RESULT_INVALID);
        };
        if !self.admit((peer, kind, view), now, ctx.window) {
            return Judged::answer(RESULT_RATE_LIMITED);
        }
        // 2. Decode, and the verdict gossip gives the same bytes (AM36).
        let envelope = match decode_envelope(bytes, ctx.identity) {
            Ok(envelope) => envelope,
            Err(err) => {
                return Judged::answer(match envelope_error_verdict(&err) {
                    GossipVerdict::Reject(_) => RESULT_INVALID,
                    // Another chain's identity: ignored, as on gossip.
                    GossipVerdict::Ignore(_) | GossipVerdict::Accept => RESULT_TAKEN,
                });
            }
        };
        if let Some(commit_view) = ctx.commit_view
            && let GossipVerdict::Reject(_) = consensus_verdict_for(&envelope.message, ctx.validator_count, commit_view)
        {
            return Judged::answer(RESULT_INVALID);
        }
        // An Ignore (a stale view) still reaches the engine, as on gossip
        // (AM34 item 6). Only a Timeout goes on from here.
        if envelope.message.kind() != H2MessageKind::Timeout {
            return Judged::answer(RESULT_TAKEN);
        }
        // 3. The sender's signature, before any state change.
        if !verify(&envelope) {
            return Judged::answer(RESULT_INVALID);
        }
        // 4. The seen-cache: filled, not consulted.
        self.note_seen(envelope_id(ctx.identity.genesis_hash, bytes), now);
        // 5. The engine.
        Judged { code: RESULT_TAKEN, envelope: Some(envelope) }
    }

    /// A send's outcome: a peer that does not speak the protocol is
    /// skipped until it reconnects; one that answered speaks it.
    pub fn on_sent(&mut self, peer: PeerId, answered: bool, unsupported: bool) {
        if unsupported {
            self.supported.remove(&peer);
            self.unsupported.insert(peer);
        } else if answered {
            self.supported.insert(peer);
        }
    }

    /// Forgets what a disconnected peer was known to speak.
    pub fn forget_peer(&mut self, peer: &PeerId) {
        self.unsupported.remove(peer);
        self.supported.remove(peer);
    }

    /// The peers of `peers` a message goes to over the AM42 transport.
    pub fn rpc_peers(&self, peers: &[PeerId]) -> Vec<PeerId> {
        peers.iter().filter(|peer| !self.unsupported.contains(peer)).copied().collect()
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
        serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/gov5/V6/consensus_messages_v6.json"))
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

    /// A chain-94 engine of the four test keys with AM45's base_eff (12 s).
    fn engine(identity: H2V4ChainIdentity) -> ConsensusEngine {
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
            EpochManager::new(ValidatorSet::new(&infos, 1)),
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
        }
    }

    #[test]
    fn the_window_is_half_the_live_base_eff() {
        let v = v13();
        let engine = engine(chain94(&v));
        assert_eq!(engine.pacemaker().timeout_duration(0), Duration::from_millis(12_000));
        assert_eq!(ctx(chain94(&v), &engine).window, Duration::from_millis(v["windowMs"].as_u64().expect("ms")));
        assert_eq!(rate_limit_window(Duration::from_millis(24_000)), Duration::from_secs(12), "derived, not a constant");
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
            for step in case["steps"].as_array().expect("steps") {
                let bytes = hex_bytes(&v["messages"][step["message"].as_str().expect("message")]["envelope"]);
                let now = start + Duration::from_millis(step["atMs"].as_u64().expect("at"));
                let peer = peers[step["peer"].as_str().expect("peer")];
                let judged = msgs.receive(peer, &bytes, now, ctx(identity, &engine), verifier(&engine));
                let want = step["result"].as_u64().expect("result") as u8;
                assert_eq!(judged.code, want, "{name} at {}", step["atMs"]);
                assert_eq!(judged.envelope.is_some(), want == RESULT_TAKEN, "{name}: only a taken Timeout reaches the engine");
                checked += 1;
            }
        }
        assert!(checked >= 9, "{checked}");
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

    /// Change 1 (gov5's review): the rpc path fills the seen-cache but does
    /// not skip on it; gossip drops a Timeout the rpc path delivered.
    #[test]
    fn the_seen_cache_is_filled_by_both_paths_and_skipped_only_by_gossip() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let envelope = decode_envelope(&bytes, identity).expect("decode");
        let now = Instant::now();
        let mut msgs = ConsensusMsgs::default();
        // Seen on gossip first: an rpc copy still reaches the engine.
        assert!(!msgs.gossip_timeout(identity.genesis_hash, &envelope, now), "first copy");
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
        assert!(judged.envelope.is_some(), "not skipped on the seen-cache");
        // Delivered over rpc first: the gossip copy is dropped.
        let mut msgs = ConsensusMsgs::default();
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert!(judged.envelope.is_some());
        assert!(msgs.seen(&envelope_id(identity.genesis_hash, &bytes), now));
        assert!(msgs.gossip_timeout(identity.genesis_hash, &envelope, now), "gossip drops what rpc delivered");
        assert_eq!(msgs.gossip_dropped, 1);
        // A native-topic copy re-wrapped with a zero changes hash has the same key.
        let rewrapped = H2V4Envelope { identity, changes_hash: B256::ZERO, message: envelope.message.clone() };
        assert_eq!(encode_envelope(&rewrapped).expect("encode"), bytes);
    }

    #[test]
    fn the_table_is_capped_and_pruned_when_the_view_advances() {
        let v = v13();
        let identity = chain94(&v);
        let engine = engine(identity);
        let bytes = hex_bytes(&v["messages"]["timeout"]["envelope"]);
        let mut msgs = ConsensusMsgs::default();
        let now = Instant::now();
        let window = Duration::from_secs(6);
        for i in 0..RATE_LIMIT_CAP {
            assert!(msgs.admit((PeerId::random(), 5, i as u64), now, window));
        }
        assert_eq!(msgs.rate_limit_entries(), RATE_LIMIT_CAP);
        let judged = msgs.receive(PeerId::random(), &bytes, now, ctx(identity, &engine), verifier(&engine));
        assert_eq!(judged.code, RESULT_RATE_LIMITED, "above the cap");
        // Once the window has passed, a view advance prunes the table.
        let mut later = ctx(identity, &engine);
        later.current_view += 1;
        let judged = msgs.receive(PeerId::random(), &bytes, now + window, later, verifier(&engine));
        assert_eq!(judged.code, RESULT_TAKEN);
        assert_eq!(msgs.rate_limit_entries(), 1);
    }

    #[test]
    fn an_unsupported_peer_is_skipped_until_it_reconnects() {
        let mut msgs = ConsensusMsgs::default();
        let (a, b) = (PeerId::random(), PeerId::random());
        assert_eq!(msgs.rpc_peers(&[a, b]), vec![a, b]);
        assert_eq!(msgs.fallback_peers(&[a, b]), vec![a, b], "unknown peers keep the vote/1 fallback");
        msgs.on_sent(a, false, true);
        msgs.on_sent(b, true, false);
        assert_eq!(msgs.rpc_peers(&[a, b]), vec![b]);
        assert_eq!(msgs.fallback_peers(&[a, b]), vec![a]);
        msgs.forget_peer(&a);
        assert_eq!(msgs.rpc_peers(&[a, b]), vec![a, b]);
    }
}
