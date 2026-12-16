// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify before forward on real sockets (phase 1). The test plays M's node:
//! M's transport hands every consensus message up unreported
//! ([`TransportEvent::Unvalidated`]) and forwards it only once the test
//! reports Accept; a non-member the test cuts is disconnected and blocked.
//!
//! * Only what is reported Accept reaches P.
//! * A non-member flooding ~5,000 votes a second that M's node finds bad is
//!   cut after 33 failures, within 5 s; none of the flood reaches P and every
//!   own vote does.
//! * A cut peer cannot reconnect; a member can never be cut.
//! * Inbound non-members are bounded per IP; a member on the same IP is not.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use futures::StreamExt;
use libp2p::gossipsub::{self, MessageAcceptance, MessageAuthenticity};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, SwarmBuilder};
use n42_h2_net::config::gov5_gossipsub_config;
use n42_h2_net::flood_guard::Refusal;
use n42_h2_net::topic::fork_scoped_topic;
use n42_h2_net::{H2V4Transport, TransportConfig, TransportEvent};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_wire::h2_wire::{encode_gov5_gossip_message, H2Message, H2Vote};

const ID: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 4343, genesis_hash: B256::repeat_byte(0x6b) };

/// The flooder's voter index; M's own votes carry another.
const FLOOD_VOTER: u32 = 1;
const OWN_VOTER: u32 = 0;
const OWN_VOTES: u32 = 40;
const FLOOD_SECS: u64 = 4;
/// Failures a non-member may cause per window before it is cut (the node's
/// `gossip_verify::MAX_FAILURES_NON_MEMBER`).
const FAILURE_BUDGET: u32 = 32;

#[derive(libp2p::swarm::NetworkBehaviour)]
struct FlooderBehaviour {
    gossipsub: gossipsub::Behaviour,
}

fn vote(voter: u32, nonce: u64) -> H2Message {
    let key = BlsSecretKey::from_bytes(&[7; 32]).expect("key");
    H2Message::Vote(H2Vote {
        view: 100 + nonce,
        block_hash: B256::left_padding_from(&nonce.to_be_bytes()),
        voter,
        signature: key.sign(&nonce.to_be_bytes()),
        high_tc: None,
    })
}

fn voter_of(event: &TransportEvent) -> Option<u32> {
    match event {
        TransportEvent::Native { message, .. } => match message.as_ref() {
            H2Message::Vote(v) => Some(v.voter),
            _ => None,
        },
        TransportEvent::Unvalidated { event, .. } => voter_of(event),
        _ => None,
    }
}

fn view_of(event: &TransportEvent) -> Option<u64> {
    match event {
        TransportEvent::Native { message, .. } => match message.as_ref() {
            H2Message::Vote(v) => Some(v.view),
            _ => None,
        },
        TransportEvent::Unvalidated { event, .. } => view_of(event),
        _ => None,
    }
}

/// Plays a node that accepts everything (P's role): reports Accept.
fn accept_all(transport: &mut H2V4Transport, event: &TransportEvent) {
    if let TransportEvent::Unvalidated { message_id, source, reported: false, .. } = event {
        transport.report_validation(message_id, source, MessageAcceptance::Accept, None, None);
    }
}

async fn listening(transport: &mut H2V4Transport) -> Multiaddr {
    loop {
        if let Some(TransportEvent::Listening(addr)) = transport.next_event().await {
            return addr.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
        }
    }
}

fn gossiper(key: libp2p::identity::Keypair) -> libp2p::Swarm<FlooderBehaviour> {
    SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .expect("tcp")
        .with_behaviour(|_| FlooderBehaviour {
            gossipsub: gossipsub::Behaviour::new(
                MessageAuthenticity::Anonymous,
                gov5_gossipsub_config(ID.genesis_hash).expect("config"),
            )
            .expect("gossipsub"),
        })
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

#[derive(Debug, Default)]
struct Outcome {
    /// Flood messages M's node found bad (reported Ignore).
    m_flood: u32,
    /// Flood messages P received (M forwarded them).
    p_flood: u32,
    /// M's own votes P received.
    p_own: HashSet<u64>,
    /// When F lost its connection to M, from the flood's start.
    f_disconnected: Option<Duration>,
    /// Whether M's cut of F took.
    cut: bool,
}

/// A transport listening on loopback, with its address.
async fn transport(config: TransportConfig) -> (H2V4Transport, Multiaddr) {
    let mut t = H2V4Transport::new(config.with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().expect("addr"))).expect("transport");
    let addr = tokio::time::timeout(Duration::from_secs(20), listening(&mut t)).await.expect("listens");
    (t, addr)
}

/// Only what M's node reports Accept is forwarded: G's even votes are, its
/// odd ones are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_what_is_reported_accept_is_forwarded() {
    const G_VOTER: u32 = 2;
    let (mut p, p_addr) = transport(TransportConfig::new(ID)).await;
    let (mut m, m_addr) = transport(TransportConfig::new(ID).with_peer(p_addr)).await;
    let mut g = gossiper(libp2p::identity::Keypair::generate_ed25519());
    let topic = fork_scoped_topic(ID.genesis_hash, "hotstuff_consensus");
    g.behaviour_mut().gossipsub.subscribe(&topic).expect("subscribe");
    g.dial(m_addr).expect("dial M");
    let (mut m_even, mut m_odd, mut p_even, mut p_odd) = (0u32, 0u32, 0u32, 0u32);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut nonce = 0u64;
    let end = Instant::now() + Duration::from_secs(15);
    while Instant::now() < end {
        tokio::select! {
            event = p.next_event() => if let Some(event) = event {
                accept_all(&mut p, &event);
                if voter_of(&event) == Some(G_VOTER) {
                    if view_of(&event).unwrap_or(0) % 2 == 0 { p_even += 1 } else { p_odd += 1 }
                }
            },
            event = m.next_event() => if let Some(TransportEvent::Unvalidated { message_id, source, event, reported: false }) = event {
                if voter_of(&event) == Some(G_VOTER) {
                    let even = view_of(&event).unwrap_or(0) % 2 == 0;
                    if even { m_even += 1 } else { m_odd += 1 }
                    let (acceptance, refusal) =
                        if even { (MessageAcceptance::Accept, None) } else { (MessageAcceptance::Ignore, Some(Refusal::Invalid)) };
                    m.report_validation(&message_id, &source, acceptance, refusal, Some(&event));
                }
            },
            _ = g.select_next_some() => {}
            _ = tick.tick() => {
                nonce += 1;
                let data = encode_gov5_gossip_message(&vote(G_VOTER, nonce)).expect("encode");
                let _ = g.behaviour_mut().gossipsub.publish(topic.clone(), data);
            }
        }
    }
    assert!(m_even >= 20 && m_odd >= 20, "M's node saw G's votes: {m_even} / {m_odd}");
    assert!(p_even >= 20, "the accepted ones were forwarded: {p_even}");
    assert_eq!(p_odd, 0, "an ignored one never was");
    assert_eq!(m.refusal_totals().map(|t| t[Refusal::Invalid as usize]), Some(u64::from(m_odd)));
}

async fn run_flood() -> Outcome {
    let (mut p, p_addr) = transport(TransportConfig::new(ID)).await;
    let f_key = libp2p::identity::Keypair::generate_ed25519();
    // P is M's configured member, so M can tell F apart.
    let (mut m, m_addr) = transport(TransportConfig::new(ID).with_peer(p_addr)).await;
    assert!(m.membership_configured());
    let m_id: PeerId = *m.local_peer_id();

    let topic = fork_scoped_topic(ID.genesis_hash, "hotstuff_consensus");
    let mut f = gossiper(f_key);
    f.behaviour_mut().gossipsub.subscribe(&topic).expect("subscribe");
    f.dial(m_addr).expect("F dials M");

    // Mesh: M's own probe votes reach P, and F has M on the topic.
    let mut out = Outcome::default();
    let mut own_nonce = 0u64;
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        let (mut p_heard, mut f_ready) = (false, false);
        loop {
            tokio::select! {
                event = p.next_event() => if let Some(event) = event {
                    accept_all(&mut p, &event);
                    if voter_of(&event) == Some(OWN_VOTER) {
                        p_heard = true;
                    }
                },
                _ = m.next_event() => {}
                event = f.select_next_some() => {
                    if let SwarmEvent::Behaviour(FlooderBehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { peer_id, .. })) = event
                        && peer_id == m_id {
                            f_ready = true;
                        }
                }
                _ = tick.tick() => {
                    own_nonce += 1;
                    let _ = m.publish_native(&vote(OWN_VOTER, 1_000_000 + own_nonce));
                    if p_heard && f_ready {
                        return;
                    }
                }
            }
        }
    })
    .await
    .expect("the mesh forms");

    // The flood: 50 votes every 10 ms; M publishes an own vote every 100 ms.
    let start = Instant::now();
    let mut flood_tick = tokio::time::interval(Duration::from_millis(10));
    let mut own_tick = tokio::time::interval(Duration::from_millis(100));
    let mut flood_nonce = 0u64;
    let mut own_sent = 0u32;
    let mut failures = 0u32;
    let end = start + Duration::from_secs(FLOOD_SECS);
    let drain_end = end + Duration::from_secs(3);
    loop {
        let now = Instant::now();
        if now >= drain_end {
            break;
        }
        tokio::select! {
            event = p.next_event() => {
                if let Some(event) = event {
                    accept_all(&mut p, &event);
                    match voter_of(&event) {
                        Some(FLOOD_VOTER) => out.p_flood += 1,
                        Some(OWN_VOTER) => {
                            if let Some(view) = view_of(&event) {
                                out.p_own.insert(view);
                            }
                        }
                        _ => {}
                    }
                }
            }
            event = m.next_event() => {
                // M's node: every flood vote fails its check.
                if let Some(TransportEvent::Unvalidated { message_id, source, event, reported }) = event
                    && voter_of(&event) == Some(FLOOD_VOTER)
                {
                    out.m_flood += 1;
                    if !reported {
                        m.report_validation(&message_id, &source, MessageAcceptance::Ignore, Some(Refusal::Invalid), None);
                    }
                    failures += 1;
                    if failures > FAILURE_BUDGET && !out.cut {
                        out.cut = m.cut_peer(source);
                    }
                }
            }
            event = f.select_next_some() => {
                if let SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } = event
                    && peer_id == m_id && out.f_disconnected.is_none() {
                        out.f_disconnected = Some(start.elapsed());
                    }
            }
            _ = flood_tick.tick(), if now < end => {
                for _ in 0..50 {
                    flood_nonce += 1;
                    let data = encode_gov5_gossip_message(&vote(FLOOD_VOTER, flood_nonce)).expect("encode");
                    let _ = f.behaviour_mut().gossipsub.publish(topic.clone(), data);
                }
            }
            _ = own_tick.tick(), if own_sent < OWN_VOTES => {
                own_sent += 1;
                let _ = m.publish_native(&vote(OWN_VOTER, 2_000_000 + u64::from(own_sent)));
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    // Only the votes sent during the flood count as own here.
    out.p_own.retain(|view| *view > 100 + 2_000_000);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_member_flooding_bad_votes_is_cut_and_own_votes_get_through() {
    let out = run_flood().await;
    assert!(out.cut, "M cut F: {out:?}");
    assert_eq!(out.p_flood, 0, "M forwarded none of the flood");
    assert_eq!(out.p_own.len(), OWN_VOTES as usize, "every own vote reached P: {out:?}");
    let took = out.f_disconnected.expect("F was disconnected");
    assert!(took < Duration::from_secs(5), "F disconnected within 5 s: {took:?}");
}

/// A cut peer cannot reconnect; a member is never cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_peer_cannot_reconnect_and_a_member_is_never_cut() {
    let (mut p, p_addr) = transport(TransportConfig::new(ID)).await;
    let p_id = *p.local_peer_id();
    let (mut m, m_addr) = transport(TransportConfig::new(ID).with_peer(p_addr)).await;
    let m_id = *m.local_peer_id();
    assert!(!m.cut_peer(p_id), "a member is never cut");
    let mut f = gossiper(libp2p::identity::Keypair::generate_ed25519());
    let f_id = *f.local_peer_id();
    f.dial(m_addr.clone()).expect("dial");
    let mut cut_at: Option<Instant> = None;
    let mut f_closed_after_cut = false;
    let mut m_saw_f_after_cut = 0u32;
    let mut redials = 0u32;
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        tokio::select! {
            event = p.next_event() => if let Some(event) = event { accept_all(&mut p, &event); },
            event = m.next_event() => match event {
                Some(TransportEvent::PeerConnected(peer)) if peer == f_id => {
                    if cut_at.is_some() {
                        m_saw_f_after_cut += 1;
                    } else {
                        assert!(m.cut_peer(f_id), "a non-member can be cut");
                        cut_at = Some(Instant::now());
                    }
                }
                _ => {}
            },
            event = f.select_next_some() => {
                if let SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } = event
                    && peer_id == m_id && cut_at.is_some()
                {
                    f_closed_after_cut = true;
                    if redials < 3 {
                        redials += 1;
                        let _ = f.dial(m_addr.clone());
                    }
                }
            }
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
    assert!(cut_at.is_some(), "F connected and was cut");
    assert!(f_closed_after_cut, "the cut closed F's connection");
    assert!(redials > 0, "F tried again");
    assert_eq!(m_saw_f_after_cut, 0, "a cut peer never connects again");
    assert_eq!(m.guard_stats().map(|g| g.cut), Some(1));
}

/// Fresh peer ids from one IP: at most two new non-member inbound peers per
/// window; a member on the same IP is always admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_member_inbound_is_rate_limited_per_ip_and_a_member_is_exempt() {
    let member_key = libp2p::identity::Keypair::generate_ed25519();
    let member_id = member_key.public().to_peer_id();
    let (mut m, m_addr) = transport(
        TransportConfig::new(ID).with_peer(format!("/ip4/127.0.0.1/tcp/9/p2p/{member_id}").parse().expect("addr")),
    )
    .await;
    let m_id = *m.local_peer_id();
    let mut strangers: Vec<_> = (0..4).map(|_| gossiper(libp2p::identity::Keypair::generate_ed25519())).collect();
    let mut member = gossiper(member_key);
    for s in &mut strangers {
        s.dial(m_addr.clone()).expect("dial");
    }
    member.dial(m_addr.clone()).expect("dial");
    let mut up = [false; 4];
    let mut member_up = false;
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        let [s0, s1, s2, s3] = &mut strangers[..] else { unreachable!() };
        tokio::select! {
            _ = m.next_event() => {}
            event = member.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == m_id => member_up = true,
                SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } if peer_id == m_id => member_up = false,
                _ => {}
            },
            event = s0.select_next_some() => track(&mut up[0], event, m_id),
            event = s1.select_next_some() => track(&mut up[1], event, m_id),
            event = s2.select_next_some() => track(&mut up[2], event, m_id),
            event = s3.select_next_some() => track(&mut up[3], event, m_id),
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
    let stats = m.guard_stats().expect("inline");
    assert_eq!(up.iter().filter(|u| **u).count(), 2, "two new non-members per IP per window: {up:?} {stats:?}");
    assert_eq!(stats.inbound_over_rate, 2, "{stats:?}");
    assert!(member_up, "a member on the same IP is admitted");
}

fn track(up: &mut bool, event: SwarmEvent<FlooderBehaviourEvent>, m_id: PeerId) {
    match event {
        SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == m_id => *up = true,
        SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } if peer_id == m_id => *up = false,
        _ => {}
    }
}
