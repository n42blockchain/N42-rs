// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The consensus-gossip flood guard on real sockets. M is a member with one
//! configured peer P (so M's members-only gate is on); F floods M's native
//! consensus topic with decodable votes at ~5,000 a second while M publishes
//! its own votes.
//!
//! * F a non-member: M hands none of the flood to its engine, forwards none
//!   to P, disconnects F within 5 s; every own vote reaches P.
//! * F a member (its peer id configured on M, as a gov5 or n42-26 member that
//!   relays what it cannot verify): F is never disconnected; M takes at most
//!   F's bucket into the engine and forwards at most that; every own vote
//!   reaches P.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use futures::StreamExt;
use libp2p::gossipsub::{self, MessageAuthenticity};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, SwarmBuilder};
use n42_h2_net::config::gov5_gossipsub_config;
use n42_h2_net::flood_guard::{bucket_rate_per_sec, BUCKET_BURST_SECS};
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
        _ => None,
    }
}

async fn listening(transport: &mut H2V4Transport) -> Multiaddr {
    loop {
        if let Some(TransportEvent::Listening(addr)) = transport.next_event().await {
            return addr.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
        }
    }
}

#[derive(Debug, Default)]
struct Outcome {
    /// Flood messages M handed up (its engine).
    m_flood: u32,
    /// Flood messages P received (M forwarded them).
    p_flood: u32,
    /// M's own votes P received.
    p_own: HashSet<u64>,
    /// When F lost its connection to M, from the flood's start.
    f_disconnected: Option<Duration>,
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

/// Phase 1 membership: G, a gov5 / n42-26-like member (its peer id in M's
/// static list, no hello, plain GossipSub), publishes votes at an honest
/// rate; N, a peer not listed, does the same. M hands G's votes up and
/// forwards them to P; N's go nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_member_without_a_hello_is_accepted_and_forwarded_and_an_unlisted_peer_is_not() {
    const G_VOTER: u32 = 2;
    const N_VOTER: u32 = 3;
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("addr");
    let mut p = H2V4Transport::new(TransportConfig::new(ID).with_listen_addr(loopback.clone())).expect("P");
    let p_addr = tokio::time::timeout(Duration::from_secs(20), listening(&mut p)).await.expect("P listens");
    let g_key = libp2p::identity::Keypair::generate_ed25519();
    let g_id = g_key.public().to_peer_id();
    let mut m = H2V4Transport::new(
        TransportConfig::new(ID)
            .with_listen_addr(loopback)
            .with_peer(p_addr)
            .with_peer(format!("/ip4/127.0.0.1/tcp/9/p2p/{g_id}").parse().expect("addr")),
    )
    .expect("M");
    m.set_guard_validators(4);
    let m_addr = tokio::time::timeout(Duration::from_secs(20), listening(&mut m)).await.expect("M listens");
    assert_eq!(m.is_member(&g_id), Some(true));
    let mut g = gossiper(g_key);
    let mut n = gossiper(libp2p::identity::Keypair::generate_ed25519());
    assert_eq!(m.is_member(n.local_peer_id()), Some(false));
    let topic = fork_scoped_topic(ID.genesis_hash, "hotstuff_consensus");
    for s in [&mut g, &mut n] {
        s.behaviour_mut().gossipsub.subscribe(&topic).expect("subscribe");
        s.dial(m_addr.clone()).expect("dial M");
    }
    let (mut m_g, mut m_n, mut p_g, mut p_n) = (0u32, 0u32, 0u32, 0u32);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut nonce = 0u64;
    let end = Instant::now() + Duration::from_secs(15);
    while Instant::now() < end {
        tokio::select! {
            event = p.next_event() => match event.as_ref().and_then(voter_of) {
                Some(G_VOTER) => p_g += 1,
                Some(N_VOTER) => p_n += 1,
                _ => {}
            },
            event = m.next_event() => match event.as_ref().and_then(voter_of) {
                Some(G_VOTER) => m_g += 1,
                Some(N_VOTER) => m_n += 1,
                _ => {}
            },
            _ = g.select_next_some() => {}
            _ = n.select_next_some() => {}
            _ = tick.tick() => {
                nonce += 1;
                let gv = encode_gov5_gossip_message(&vote(G_VOTER, nonce)).expect("encode");
                let nv = encode_gov5_gossip_message(&vote(N_VOTER, 10_000 + nonce)).expect("encode");
                let _ = g.behaviour_mut().gossipsub.publish(topic.clone(), gv);
                let _ = n.behaviour_mut().gossipsub.publish(topic.clone(), nv);
            }
        }
    }
    assert!(m_g >= 20, "M took the listed member's votes: {m_g}");
    assert!(p_g >= 20, "M forwarded the listed member's votes to P: {p_g}");
    assert_eq!(m_n, 0, "M took none of the unlisted peer's votes");
    assert_eq!(p_n, 0, "M forwarded none of the unlisted peer's votes");
}

async fn run(flooder_is_member: bool) -> Outcome {
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("addr");
    let mut p = H2V4Transport::new(TransportConfig::new(ID).with_listen_addr(loopback.clone())).expect("P");
    let p_addr = tokio::time::timeout(Duration::from_secs(20), listening(&mut p)).await.expect("P listens");

    let f_key = libp2p::identity::Keypair::generate_ed25519();
    let f_id = f_key.public().to_peer_id();
    let mut m_config = TransportConfig::new(ID).with_listen_addr(loopback).with_peer(p_addr);
    if flooder_is_member {
        // A member by its peer id; the address is never dialled successfully.
        m_config = m_config.with_peer(format!("/ip4/127.0.0.1/tcp/9/p2p/{f_id}").parse().expect("addr"));
    }
    let mut m = H2V4Transport::new(m_config).expect("M");
    assert!(m.member_gate_active());
    m.set_guard_validators(4);
    let m_addr = tokio::time::timeout(Duration::from_secs(20), listening(&mut m)).await.expect("M listens");
    let m_id: PeerId = *m.local_peer_id();

    let topic = fork_scoped_topic(ID.genesis_hash, "hotstuff_consensus");
    let mut f = SwarmBuilder::with_existing_identity(f_key)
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
        .build();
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
                event = p.next_event() => {
                    if event.as_ref().and_then(voter_of) == Some(OWN_VOTER) {
                        p_heard = true;
                    }
                }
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
                    match voter_of(&event) {
                        Some(FLOOD_VOTER) => out.p_flood += 1,
                        Some(OWN_VOTER) => {
                            if let TransportEvent::Native { message, .. } = &event
                                && let H2Message::Vote(v) = message.as_ref() {
                                    out.p_own.insert(v.view);
                                }
                        }
                        _ => {}
                    }
                }
            }
            event = m.next_event() => {
                if event.as_ref().and_then(voter_of) == Some(FLOOD_VOTER) {
                    out.m_flood += 1;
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
                let view = 100 + 2_000_000 + u64::from(own_sent);
                let _ = m.publish_native(&vote(OWN_VOTER, view - 100));
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    // Only the votes sent during the flood count as own here.
    out.p_own.retain(|view| *view > 100 + 2_000_000);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flooding_non_member_is_ignored_and_disconnected_and_own_votes_get_through() {
    let out = run(false).await;
    assert_eq!(out.m_flood, 0, "no non-member message reached M's engine");
    assert_eq!(out.p_flood, 0, "M forwarded none of the flood");
    assert_eq!(out.p_own.len(), OWN_VOTES as usize, "every own vote reached P: {out:?}");
    let took = out.f_disconnected.expect("F was disconnected");
    assert!(took < Duration::from_secs(5), "F disconnected within 5 s: {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_relaying_a_flood_is_bounded_never_disconnected_and_own_votes_get_through() {
    let out = run(true).await;
    // At most the bucket: its burst and its rate over the flood (+ slack).
    let bound = bucket_rate_per_sec(4) * (BUCKET_BURST_SECS + FLOOD_SECS as u32 + 2);
    assert!(out.m_flood > 0, "a member's messages are handed up: {out:?}");
    assert!(out.m_flood <= bound, "M took at most the member's bucket: {} > {bound}", out.m_flood);
    assert!(out.p_flood <= out.m_flood, "M forwarded no more than it took: {out:?}");
    assert!(out.f_disconnected.is_none(), "a member is never disconnected for its rate");
    assert_eq!(out.p_own.len(), OWN_VOTES as usize, "every own vote reached P: {out:?}");
}
