// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The gossip flood guard (PROTOTYPE, G1 Option A) on the wire, ported from
//! n42-26's `tests/gossip_backpressure_flood.rs` (`119f4a43`) onto rs's
//! transport. Four members on a profile-1 chain over loopback TCP:
//!
//! - A (raw gossipsub, member 0) floods junk on gov5's `hotstuff_consensus`
//!   topic, publishes one own vote (voter 0) per tick, and sends a copy of
//!   C's next vote ahead of C (the over-budget-copy-first case, review B1);
//! - C (raw gossipsub, member 2) publishes one honest vote per tick;
//! - B (`H2V4Transport`, the guard on: message budget, own lane with the map
//!   {A: 0, C: 2}, and layer-1 backpressure) is the receiver under test;
//! - D (`H2V4Transport`, guard off) is linked to B only, so it hears what B
//!   forwards.
//!
//! Links: A-B, C-B, D-B. The gate asserts: B's node sees each of C's and A's
//! own votes exactly once (no duplicate from the local path), D hears every
//! one of them (C's through the settled router copy, A's through the own
//! lane), D hears none of the junk, and the guard engaged (over budget, local
//! deliveries, a settled router copy, own-lane charges).
//!
//! The `#[ignore]`d tool runs the same shape longer and prints the numbers:
//! `FLOOD_RATE` (junk/s, default 3500), `FLOOD_SECONDS` (default 20),
//! `FLOOD_MSG_BUDGET` (`512:256`), `FLOOD_OWN_BUDGET` (`50:50`, empty = off),
//! `FLOOD_BACKPRESSURE` (`67108864:134217728`, empty = off).
//!
//! cargo test -p n42-h2-net --test gossip_budget_flood -- --ignored --nocapture

use std::collections::HashMap;
use std::time::Duration;

use alloy_primitives::B256;
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity};
use libp2p::{Multiaddr, Swarm, SwarmBuilder};
use n42_h2_net::topic::fork_scoped_topic;
use n42_h2_net::{
    GossipBudgetConfig, GossipRate, H2V4Transport, HeaderProfile, Profile1Gossip, TransportConfig, TransportEvent,
};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_wire::h2_wire::{encode_gov5_gossip_message, H2Message, H2Vote};

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 4243, genesis_hash: B256::repeat_byte(0x6b) };
const VALIDATORS: usize = 4;
const A_INDEX: u32 = 0;
const C_INDEX: u32 = 2;
const BASE_VIEW: u64 = 1_000;

fn vote(voter: u32, view: u64, nonce: u64) -> Vec<u8> {
    let key = BlsSecretKey::from_bytes(&[9; 32]).unwrap();
    let message = H2Message::Vote(H2Vote {
        view,
        block_hash: B256::left_padding_from(&nonce.to_be_bytes()),
        voter,
        signature: key.sign(&nonce.to_be_bytes()),
        high_tc: None,
    });
    encode_gov5_gossip_message(&message).unwrap()
}

/// `(voter, nonce)` of a vote event.
fn vote_of(event: &TransportEvent) -> Option<(u32, u64)> {
    match event {
        TransportEvent::Native { message, .. } => match message.as_ref() {
            H2Message::Vote(v) => Some((v.voter, u64::from_be_bytes(v.block_hash[24..].try_into().unwrap()))),
            _ => None,
        },
        _ => None,
    }
}

#[derive(libp2p::swarm::NetworkBehaviour)]
struct RawBehaviour {
    gossipsub: gossipsub::Behaviour,
}

fn raw_member() -> Swarm<RawBehaviour> {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|_| RawBehaviour {
            gossipsub: gossipsub::Behaviour::new(
                MessageAuthenticity::Anonymous,
                n42_h2_net::config::gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap(),
            )
            .unwrap(),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
        .build()
}

async fn listening(transport: &mut H2V4Transport) -> Multiaddr {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = transport.next_event().await {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
            }
        }
    })
    .await
    .expect("listens")
}

#[derive(Debug)]
struct Shape {
    junk_per_sec: u64,
    seconds: u64,
    budget: GossipBudgetConfig,
}

#[derive(Debug, Default)]
struct Outcome {
    /// Times B's node saw each (voter, nonce).
    b_votes: HashMap<(u32, u64), u32>,
    /// Times D saw each (voter, nonce).
    d_votes: HashMap<(u32, u64), u32>,
    b_rejected: u64,
    d_rejected: u64,
    c_sent: u64,
    a_own_sent: u64,
    stats: Vec<(&'static str, u64)>,
}

fn on_b(event: Option<TransportEvent>, out: &mut Outcome) {
    match event {
        Some(TransportEvent::Rejected { .. }) => out.b_rejected += 1,
        Some(event) => {
            if let Some(key) = vote_of(&event) {
                *out.b_votes.entry(key).or_default() += 1;
            }
        }
        None => {}
    }
}

fn on_d(event: Option<TransportEvent>, out: &mut Outcome) {
    match event {
        Some(TransportEvent::Rejected { .. }) => out.d_rejected += 1,
        Some(event) => {
            if let Some(key) = vote_of(&event) {
                *out.d_votes.entry(key).or_default() += 1;
            }
        }
        None => {}
    }
}

async fn run(shape: Shape) -> Outcome {
    let topic: IdentTopic = fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus");
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let profile1 = || Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2);
    let mut a = raw_member();
    let mut c = raw_member();
    let mut b = H2V4Transport::new(
        TransportConfig::new(IDENTITY)
            .with_listen_addr(loopback)
            .with_profile1(profile1())
            .with_gossip_budget(shape.budget)
            .with_member_index(*a.local_peer_id(), A_INDEX)
            .with_member_index(*c.local_peer_id(), C_INDEX),
    )
    .unwrap();
    let b_addr = listening(&mut b).await;
    let mut d = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1()))
        .unwrap();
    for raw in [&mut a, &mut c] {
        raw.behaviour_mut().gossipsub.subscribe(&topic).unwrap();
        raw.dial(b_addr.clone()).unwrap();
    }
    let b_id = *b.local_peer_id();
    let mut out = Outcome::default();

    // Warm-up: A and C see B on the topic, and B's mesh holds D.
    let sees_b = |s: &Swarm<RawBehaviour>| s.behaviour().gossipsub.all_peers().any(|(p, t)| *p == b_id && !t.is_empty());
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                event = b.next_event() => on_b(event, &mut out),
                event = d.next_event() => on_d(event, &mut out),
                _ = a.select_next_some() => {}
                _ = c.select_next_some() => {}
            }
            if sees_b(&a) && sees_b(&c) && d.native_mesh_size() > 0 && b.native_mesh_size() >= 3 {
                return;
            }
        }
    })
    .await
    .expect("the four members mesh within 30 s");

    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let junk_per_tick = shape.junk_per_sec / 100;
    let ticks = shape.seconds * 100;
    let mut ticks_done = 0u64;
    let mut junk = 0u64;
    let mut drain_until: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            event = b.next_event() => on_b(event, &mut out),
            event = d.next_event() => on_d(event, &mut out),
            _ = a.select_next_some() => {}
            _ = c.select_next_some() => {}
            _ = tick.tick() => {
                if let Some(until) = drain_until {
                    if tokio::time::Instant::now() >= until {
                        break;
                    }
                    continue;
                }
                ticks_done += 1;
                if ticks_done > ticks {
                    drain_until = Some(tokio::time::Instant::now() + Duration::from_secs(4));
                    continue;
                }
                let ga = &mut a.behaviour_mut().gossipsub;
                for _ in 0..junk_per_tick {
                    junk += 1;
                    let _ = ga.publish(topic.clone(), format!("junk-{junk}").into_bytes());
                }
                if ticks_done.is_multiple_of(10) {
                    let k = ticks_done / 10;
                    // A's own vote: a fresh view each, so the own lane takes it.
                    if ga.publish(topic.clone(), vote(A_INDEX, BASE_VIEW + k, 1_000_000 + k)).is_ok() {
                        out.a_own_sent += 1;
                    }
                    // A copy of C's next vote, ahead of C (review B1).
                    let _ = ga.publish(topic.clone(), vote(C_INDEX, BASE_VIEW + k + 1, k + 1));
                }
                if ticks_done % 10 == 5 {
                    let k = ticks_done / 10 + 1;
                    if c.behaviour_mut().gossipsub.publish(topic.clone(), vote(C_INDEX, BASE_VIEW + k, k)).is_ok() {
                        out.c_sent += 1;
                    }
                }
            }
        }
    }
    let stats = b.gossip_budget_stats();
    let load = |a: &std::sync::atomic::AtomicU64| a.load(std::sync::atomic::Ordering::Relaxed);
    out.stats = vec![
        ("over_budget", load(&stats.over_budget)),
        ("local_delivered", load(&stats.local_delivered)),
        ("local_known", load(&stats.local_known)),
        ("local_full", load(&stats.local_full)),
        ("router_copy_settled", load(&stats.router_copy_settled)),
        ("parked", load(&stats.parked)),
        ("parked_expired", load(&stats.parked_expired)),
        ("own_lane", load(&stats.own_lane)),
    ];
    out
}

fn stat(out: &Outcome, name: &str) -> u64 {
    out.stats.iter().find(|(n, _)| *n == name).map_or(0, |(_, v)| *v)
}

fn report(label: &str, out: &Outcome) {
    let count = |votes: &HashMap<(u32, u64), u32>, voter: u32| votes.keys().filter(|(v, _)| *v == voter).count();
    let dup = |votes: &HashMap<(u32, u64), u32>| votes.values().filter(|n| **n > 1).count();
    println!(
        "{label}: C sent {} | B C-votes {} A-own {} dup {} rejected {} | D C-votes {} A-own {} dup {} rejected {} | {:?}",
        out.c_sent,
        count(&out.b_votes, C_INDEX),
        count(&out.b_votes, A_INDEX),
        dup(&out.b_votes),
        out.b_rejected,
        count(&out.d_votes, C_INDEX),
        count(&out.d_votes, A_INDEX),
        dup(&out.d_votes),
        out.d_rejected,
        out.stats
    );
}

fn check(out: &Outcome) {
    // Every honest vote C sent and every own vote A sent reached B's node
    // exactly once, and B forwarded each to D.
    for k in 1..=out.c_sent {
        assert_eq!(out.b_votes.get(&(C_INDEX, k)), Some(&1), "B saw C's vote {k} once");
        assert_eq!(out.d_votes.get(&(C_INDEX, k)), Some(&1), "D heard C's vote {k} through B");
    }
    for k in 1..=out.a_own_sent {
        assert_eq!(out.b_votes.get(&(A_INDEX, 1_000_000 + k)), Some(&1), "B saw A's own vote {k} once");
        assert_eq!(out.d_votes.get(&(A_INDEX, 1_000_000 + k)), Some(&1), "the own lane forwarded A's vote {k}");
    }
    assert!(out.b_votes.values().all(|n| *n == 1), "no vote reached B's node twice");
    assert_eq!(out.d_rejected, 0, "D was forwarded no junk");
    assert!(out.b_rejected > 0, "B's node judged the junk (local delivery, not lost)");
    for name in ["over_budget", "local_delivered", "router_copy_settled", "own_lane"] {
        assert!(stat(out, name) > 0, "{name} engaged: {:?}", out.stats);
    }
    assert_eq!(stat(out, "parked_expired"), 0, "every local copy got a verdict");
}

fn budget(messages: &str, own: Option<&str>, backpressure: Option<&str>) -> GossipBudgetConfig {
    GossipBudgetConfig {
        backpressure: backpressure.map(|r| r.parse::<GossipRate>().unwrap()),
        messages: Some(messages.parse().unwrap()),
        own: own.map(|r| r.parse().unwrap()),
    }
}

/// The gate: 1,000 junk/s for 3 s against a 50/s relay budget, an own lane
/// of 20/s, and a block-sized layer-1 budget that never engages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flooding_member_cannot_crowd_out_honest_votes_or_its_own() {
    let out = run(Shape {
        junk_per_sec: 1_000,
        seconds: 3,
        budget: budget("50:50", Some("20:20"), Some("67108864:134217728")),
    })
    .await;
    report("gate", &out);
    assert!(out.c_sent >= 25 && out.a_own_sent >= 25, "the run published: {out:?}");
    check(&out);
}

/// The measurement tool (n42-26's flood tool on rs's transport).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "manual: flood measurement, prints numbers"]
async fn gossip_budget_flood_tool() {
    let env = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
    let own = env("FLOOD_OWN_BUDGET", "50:50");
    let backpressure = env("FLOOD_BACKPRESSURE", "67108864:134217728");
    let shape = Shape {
        junk_per_sec: env("FLOOD_RATE", "3500").parse().unwrap(),
        seconds: env("FLOOD_SECONDS", "20").parse().unwrap(),
        budget: budget(
            &env("FLOOD_MSG_BUDGET", "512:256"),
            (!own.is_empty()).then_some(own.as_str()),
            (!backpressure.is_empty()).then_some(backpressure.as_str()),
        ),
    };
    println!("FLOOD {shape:?}");
    let out = run(shape).await;
    report("tool", &out);
    check(&out);
}
