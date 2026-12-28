// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Flood fix phase 1 (cross-client ruling 2026-12-16): a Profile-1
//! validator holds connections only with configured peer ids.
//!
//! Real TCP + Noise swarms on loopback. An outsider is refused inbound and
//! outbound and nothing it sends reaches the validator (a message it sent
//! first is still delivered when a member sends it: it left nothing in the
//! duplicate cache); a configured member and a configured relay connect; an
//! empty list starts unenforced and reports; a stale member id is an ERROR.

use std::sync::atomic::Ordering;
use std::time::Duration;

use alloy_primitives::B256;
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId};
use n42_h2_net::{AllowlistConfig, H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use tokio::time::Instant;

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 1, genesis_hash: B256::repeat_byte(9) };

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Node {
    key: Keypair,
    id: PeerId,
    listen: Multiaddr,
}

impl Node {
    fn new() -> Self {
        let key = Keypair::generate_secp256k1();
        let id = key.public().to_peer_id();
        let listen = format!("/ip4/127.0.0.1/tcp/{}", free_port()).parse().unwrap();
        Self { key, id, listen }
    }

    fn addr(&self) -> Multiaddr {
        format!("{}/p2p/{}", self.listen, self.id).parse().unwrap()
    }

    fn transport(&self, peers: &[Multiaddr], allowlist: Option<AllowlistConfig>) -> H2V4Transport {
        self.transport_with(TransportConfig::new(IDENTITY), peers, allowlist)
    }

    fn transport_with(
        &self,
        config: TransportConfig,
        peers: &[Multiaddr],
        allowlist: Option<AllowlistConfig>,
    ) -> H2V4Transport {
        let mut config = config
            .with_listen_addr(self.listen.clone())
            .with_redial_interval(Duration::from_millis(300));
        for peer in peers {
            config = config.with_peer(peer.clone());
        }
        if let Some(allowlist) = allowlist {
            config = config.with_connection_allowlist(allowlist);
        }
        H2V4Transport::with_keypair(config, self.key.clone()).unwrap()
    }
}

/// Polls every transport for `dur`, returning (node index, event).
async fn run_for(nodes: &mut [&mut H2V4Transport], dur: Duration) -> Vec<(usize, TransportEvent)> {
    let deadline = Instant::now() + dur;
    let mut out = Vec::new();
    loop {
        let futures = nodes
            .iter_mut()
            .enumerate()
            .map(|(i, node)| Box::pin(async move { (i, node.next_event().await) }));
        match tokio::time::timeout_at(deadline, futures::future::select_all(futures)).await {
            Ok(((i, Some(event)), _, _)) => out.push((i, event)),
            Ok(((_, None), _, _)) => {}
            Err(_) => return out,
        }
    }
}

fn connected(events: &[(usize, TransportEvent)], node: usize, peer: PeerId) -> bool {
    events.iter().any(|(i, e)| *i == node && matches!(e, TransportEvent::PeerConnected(p) if *p == peer))
}

/// The deliveries of `payload` at `node` (anonymous gossip: no author).
fn received(events: &[(usize, TransportEvent)], node: usize, payload: &[u8]) -> Vec<Option<PeerId>> {
    events
        .iter()
        .filter_map(|(i, e)| match e {
            TransportEvent::Transactions { from, data } if *i == node && data == payload => Some(*from),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_outsider_is_refused_both_ways_while_a_member_and_a_relay_connect() {
    let (v, m, r, o) = (Node::new(), Node::new(), Node::new(), Node::new());
    let mut validator = v.transport(&[m.addr()], Some(AllowlistConfig::new(vec![r.id])));
    let mut member = m.transport(&[v.addr()], None);
    let mut relay = r.transport(&[v.addr()], None);
    // The outsider dials the validator again and again (redial every 300 ms).
    let mut outsider = o.transport(&[v.addr()], None);
    let stats = validator.allowlist_stats().expect("allowlist configured");
    assert!(stats.enforced());
    assert_eq!(stats.allowed.load(Ordering::Relaxed), 2);

    let mut events =
        run_for(&mut [&mut validator, &mut member, &mut relay, &mut outsider], Duration::from_secs(4)).await;
    assert!(connected(&events, 0, m.id), "the configured member connects");
    assert!(connected(&events, 0, r.id), "the configured relay connects");
    assert!(!connected(&events, 0, o.id), "the outsider never connects to the validator");
    // (The outsider's own side may see its Noise handshake complete for a
    // moment before the validator closes it; what it never gets is a stream.)
    assert!(stats.refused_inbound.load(Ordering::Relaxed) >= 1, "the outsider's dials are refused");
    assert_eq!(stats.empty_errors.load(Ordering::Relaxed), 0);

    // Outbound: a dial naming the outsider's id is refused before it starts,
    // one with no id is refused once the handshake names it.
    let before = stats.refused_outbound.load(Ordering::Relaxed);
    assert!(validator.dial(o.addr()).is_err(), "dial to an outsider by id is refused");
    validator.dial(o.listen.clone()).expect("an address without an id is dialled");
    events.extend(run_for(&mut [&mut validator, &mut member, &mut relay, &mut outsider], Duration::from_secs(2)).await);
    assert!(!connected(&events, 0, o.id), "no outbound connection to the outsider either");
    assert!(stats.refused_outbound.load(Ordering::Relaxed) >= before + 2, "both outbound refusals counted");

    // The outsider sends a message first: it has no connection, so nothing
    // of it reaches the validator, not even its duplicate cache. When the
    // member sends the same bytes they are delivered.
    let payload = b"an honest message the outsider saw first".to_vec();
    assert!(outsider.publish_transactions(payload.clone()).is_err(), "the outsider has no peer to send to");
    let events = run_for(&mut [&mut validator, &mut member, &mut relay, &mut outsider], Duration::from_millis(500)).await;
    assert!(received(&events, 0, &payload).is_empty());
    member.publish_transactions(payload.clone()).expect("member publishes");
    let relay_payload = b"a message through the operator's relay".to_vec();
    relay.publish_transactions(relay_payload.clone()).expect("relay publishes");
    let events = run_for(&mut [&mut validator, &mut member, &mut relay, &mut outsider], Duration::from_secs(3)).await;
    assert_eq!(received(&events, 0, &payload).len(), 1, "the member's copy is delivered");
    assert_eq!(received(&events, 0, &relay_payload).len(), 1, "the relay's message is delivered");
    assert!(received(&events, 3, &relay_payload).is_empty(), "nothing reaches the outsider through the validator");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_list_starts_unenforced_and_reports() {
    let (v, o) = (Node::new(), Node::new());
    let mut config = AllowlistConfig::new(Vec::new());
    config.empty_log_every = Duration::from_millis(300);
    let mut validator = v.transport(&[], Some(config));
    let mut outsider = o.transport(&[v.addr()], None);
    let stats = validator.allowlist_stats().expect("allowlist configured");
    assert!(!stats.enforced(), "an empty list is not enforced");
    assert_eq!(stats.allowed.load(Ordering::Relaxed), 0);
    let events = run_for(&mut [&mut validator, &mut outsider], Duration::from_secs(2)).await;
    assert!(connected(&events, 0, o.id), "the node starts and works as before");
    assert!(stats.empty_errors.load(Ordering::Relaxed) >= 3, "an ERROR at start and each interval after");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_member_id_is_an_error_and_the_others_connect() {
    let (v, m, other, stale) = (Node::new(), Node::new(), Node::new(), Node::new());
    // The configured address is the member's, the id an old one: the
    // handshake names another peer and the member is never connected.
    let stale_addr: Multiaddr = format!("{}/p2p/{}", m.listen, stale.id).parse().unwrap();
    let mut config = AllowlistConfig::new(Vec::new());
    config.stale_after = Duration::from_millis(400);
    let mut validator = v.transport(&[stale_addr, other.addr()], Some(config));
    let mut member = m.transport(&[], None);
    let mut other_member = other.transport(&[v.addr()], None);
    let stats = validator.allowlist_stats().expect("allowlist configured");
    let events = run_for(&mut [&mut validator, &mut member, &mut other_member], Duration::from_secs(2)).await;
    assert!(connected(&events, 0, other.id), "the correctly configured member connects");
    assert!(!connected(&events, 0, m.id), "the member's real id is not on the list");
    // One stale member, reported at most once per 400 ms over ~1.6 s.
    let errors = stats.stale_errors.load(Ordering::Relaxed);
    assert!((1..=5).contains(&errors), "the stale id is reported, and only it: {errors}");
}

#[tokio::test(flavor = "multi_thread")]
async fn connected_members_raise_no_stale_error() {
    let (v, m) = (Node::new(), Node::new());
    let mut config = AllowlistConfig::new(Vec::new());
    // Well past the time a connection takes on a busy host, and well under the run.
    config.stale_after = Duration::from_millis(1500);
    let mut validator = v.transport(&[m.addr()], Some(config));
    let mut member = m.transport(&[v.addr()], None);
    let stats = validator.allowlist_stats().expect("allowlist configured");
    let events = run_for(&mut [&mut validator, &mut member], Duration::from_secs(4)).await;
    assert!(connected(&events, 0, m.id));
    assert_eq!(stats.stale_errors.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile1_validator_without_the_opt_in_accepts_an_outsider() {
    // A frozen launcher: profile 1, --peer members, no --p2p.allowlist. Nothing changes.
    let (v, m, o) = (Node::new(), Node::new(), Node::new());
    let profile1 = n42_h2_net::Profile1Gossip::new(4, n42_h2_net::HeaderProfile::default());
    let mut validator = v.transport_with(TransportConfig::new(IDENTITY).with_profile1(profile1), &[m.addr()], None);
    let mut member = m.transport(&[v.addr()], None);
    let mut outsider = o.transport(&[v.addr()], None);
    assert!(validator.allowlist_stats().is_none(), "no allowlist, no ERROR line");
    let events = run_for(&mut [&mut validator, &mut member, &mut outsider], Duration::from_secs(3)).await;
    assert!(connected(&events, 0, m.id));
    assert!(connected(&events, 0, o.id), "the outsider connects as before");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vote_the_outsider_sent_first_is_delivered_when_a_member_sends_it() {
    use n42_h2_primitives::bls::BlsSecretKey;
    use n42_h2_wire::h2_wire::{H2Message, H2Vote};
    // Profile-1 transports: the vote passes the stateless gossip verdict.
    let profile1 = || n42_h2_net::Profile1Gossip::new(4, n42_h2_net::HeaderProfile::Gov5H2);
    let (v, m, o) = (Node::new(), Node::new(), Node::new());
    let mut validator = v.transport_with(
        TransportConfig::new(IDENTITY).with_profile1(profile1()),
        &[m.addr()],
        Some(AllowlistConfig::new(Vec::new())),
    );
    let mut member = m.transport_with(TransportConfig::new(IDENTITY).with_profile1(profile1()), &[v.addr()], None);
    let mut outsider = o.transport_with(TransportConfig::new(IDENTITY).with_profile1(profile1()), &[v.addr()], None);
    let key = BlsSecretKey::from_bytes(&[9; 32]).unwrap();
    let vote = H2Message::Vote(H2Vote {
        view: 20,
        block_hash: B256::repeat_byte(0x42),
        voter: 1,
        signature: key.sign(b"honest vote"),
        high_tc: None,
    });
    let is_vote = |e: &TransportEvent| matches!(e, TransportEvent::Native { message, .. } if **message == vote);

    let events = run_for(&mut [&mut validator, &mut member, &mut outsider], Duration::from_secs(3)).await;
    assert!(connected(&events, 0, m.id) && !connected(&events, 0, o.id));
    // The outsider sends the honest vote first, again and again.
    for _ in 0..5 {
        let _ = outsider.publish_native(&vote);
        let events = run_for(&mut [&mut validator, &mut member, &mut outsider], Duration::from_millis(200)).await;
        assert!(!events.iter().any(|(i, e)| *i == 0 && is_vote(e)), "nothing of the outsider's reaches the validator");
    }
    // The member sends the same bytes: same message id, still delivered.
    member.publish_native(&vote).expect("member publishes");
    let events = run_for(&mut [&mut validator, &mut member, &mut outsider], Duration::from_secs(3)).await;
    assert_eq!(events.iter().filter(|(i, e)| *i == 0 && is_vote(e)).count(), 1, "the member's copy is delivered once");
}
