// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM36 on the wire: three members in a line, A - B - C, on a profile-1
//! chain. A publishes on the HotStuff topic, each tick, junk bytes, a vote
//! with an out-of-range view, a vote for a view below B's latest commit QC,
//! and a current vote. B rejects the first two and ignores the stale one,
//! yet still hands the stale vote to its engine (AM34 item 6); C hears only
//! the current votes.

use std::time::Duration;

use alloy_primitives::{Address, Bytes, B256};
use futures::StreamExt;
use libp2p::gossipsub::{self, MessageAuthenticity};
use libp2p::{Multiaddr, SwarmBuilder};
use n42_h2_net::config::gov5_gossipsub_config;
use n42_h2_net::topic::fork_scoped_topic;
use n42_h2_net::{GossipCheck, H2V4Transport, HeaderProfile, Profile1Gossip, TransportConfig, TransportEvent};
use n42_h2_consensus::{HeaderExtra, HeaderRules, N42Header, ProposerSchedule, ValidatorInfo};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_wire::h2_wire::{encode_gov5_gossip_message, H2Message, H2QuorumCertificate, H2Timeout, H2Vote};

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 4242, genesis_hash: B256::repeat_byte(0x5a) };
const VALIDATORS: usize = 4;
const COMMIT_VIEW: u64 = 10;
const STALE_VIEW: u64 = 5;
const CURRENT_VIEW: u64 = 20;

#[derive(libp2p::swarm::NetworkBehaviour)]
struct PublisherBehaviour {
    gossipsub: gossipsub::Behaviour,
}

fn vote(view: u64, nonce: u32) -> Vec<u8> {
    let key = BlsSecretKey::from_bytes(&[9; 32]).unwrap();
    let message = H2Message::Vote(H2Vote {
        view,
        block_hash: B256::left_padding_from(&nonce.to_be_bytes()),
        voter: 1,
        signature: key.sign(&nonce.to_be_bytes()),
        high_tc: None,
    });
    encode_gov5_gossip_message(&message).unwrap()
}

fn view_of(event: &TransportEvent) -> Option<u64> {
    match event {
        TransportEvent::Native { message, .. } => match message.as_ref() {
            H2Message::Vote(v) => Some(v.view),
            _ => None,
        },
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junk_is_not_relayed_and_a_stale_vote_reaches_the_engine_only() {
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let profile1 = || Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2);
    let mut b =
        H2V4Transport::new(TransportConfig::new(IDENTITY).with_listen_addr(loopback).with_profile1(profile1())).unwrap();
    b.commit_view_hint().expect("a profile-1 transport has a hint").raise(COMMIT_VIEW);
    let b_addr = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = b.next_event().await {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*b.local_peer_id()));
            }
        }
    })
    .await
    .expect("B listens");
    // C knows no commit yet: anything stale that reached it would be accepted.
    let mut c =
        H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1())).unwrap();

    let topic = fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus");
    let mut a = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|_key| PublisherBehaviour {
            gossipsub: gossipsub::Behaviour::new(
                MessageAuthenticity::Anonymous,
                gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap(),
            )
            .expect("gossipsub behaviour"),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    a.behaviour_mut().gossipsub.subscribe(&topic).unwrap();
    a.dial(b_addr).expect("A dials B");

    let (mut b_rejected, mut b_stale, mut c_current) = (0u32, 0u32, 0u32);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let mut nonce = 0u32;
    let mut after = 0u32;
    let outcome = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            tokio::select! {
                event = b.next_event() => match event {
                    Some(TransportEvent::Rejected { .. }) => b_rejected += 1,
                    Some(event) if view_of(&event) == Some(STALE_VIEW) => b_stale += 1,
                    _ => {}
                },
                event = c.next_event() => match event {
                    Some(TransportEvent::Rejected { reason, .. }) => {
                        panic!("C was forwarded a message B rejected: {reason}");
                    }
                    Some(event) => match view_of(&event) {
                        Some(CURRENT_VIEW) => c_current += 1,
                        Some(view) => panic!("C was forwarded a vote for view {view}"),
                        None => {}
                    },
                    None => {}
                },
                _ = a.select_next_some() => {}
                _ = tick.tick() => {
                    nonce += 1;
                    let gossip = &mut a.behaviour_mut().gossipsub;
                    let _ = gossip.publish(topic.clone(), format!("junk-{nonce}").into_bytes());
                    let _ = gossip.publish(topic.clone(), vote(u64::MAX, nonce));
                    let _ = gossip.publish(topic.clone(), vote(STALE_VIEW, nonce));
                    let _ = gossip.publish(topic.clone(), vote(CURRENT_VIEW, nonce));
                    if c_current > 0 && b_stale > 0 && b_rejected > 0 {
                        after += 1;
                        // A few more rounds once the path is proven to carry
                        // what B accepts.
                        if after > 5 {
                            return;
                        }
                    }
                }
            }
        }
    })
    .await;
    outcome.expect("C heard a current vote through B within 45 s");
    assert!(b_rejected >= 2, "B rejected the junk and the 2^64-1 vote");
    assert!(b_stale > 0, "B's engine got the stale vote");
}

/// With held verdicts B forwards a consensus message only after its receiver
/// said the signature holds: C never hears one B called forged, or one B
/// never answered, and hears the signed ones. A stale message still reaches
/// B's receiver, and answering it "signed" does not send it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_message_is_forwarded_only_once_its_signature_was_checked() {
    const FORGED_VIEW: u64 = 21;
    const UNANSWERED_VIEW: u64 = 22;
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let profile1 = || Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2);
    let mut b = H2V4Transport::new(
        TransportConfig::new(IDENTITY)
            .with_listen_addr(loopback)
            .with_profile1(profile1())
            .with_held_consensus_gossip(),
    )
    .unwrap();
    b.commit_view_hint().expect("a profile-1 transport has a hint").raise(COMMIT_VIEW);
    let b_addr = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = b.next_event().await {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*b.local_peer_id()));
            }
        }
    })
    .await
    .expect("B listens");
    let mut c =
        H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1())).unwrap();

    let topic = fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus");
    let mut a = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|_key| PublisherBehaviour {
            gossipsub: gossipsub::Behaviour::new(
                MessageAuthenticity::Anonymous,
                gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap(),
            )
            .expect("gossipsub behaviour"),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    let a_id = *a.local_peer_id();
    a.behaviour_mut().gossipsub.subscribe(&topic).unwrap();
    a.dial(b_addr).expect("A dials B");

    let (mut forged, mut unanswered, mut stale, mut c_current) = (0u32, 0u32, 0u32, 0u32);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let (mut nonce, mut after) = (0u32, 0u32);
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            tokio::select! {
                event = b.next_event() => match event {
                    Some(TransportEvent::Held { delivery, event }) => {
                        assert_eq!(delivery.peer(), a_id, "the delivering peer is named");
                        match view_of(&event) {
                            Some(CURRENT_VIEW) => b.report_gossip(delivery, GossipCheck::Signed),
                            Some(STALE_VIEW) => {
                                stale += 1;
                                b.report_gossip(delivery, GossipCheck::Signed);
                            }
                            Some(FORGED_VIEW) => {
                                forged += 1;
                                b.report_gossip(delivery, GossipCheck::Forged);
                            }
                            Some(UNANSWERED_VIEW) => unanswered += 1,
                            other => panic!("unexpected held message: {other:?}"),
                        }
                    }
                    Some(event) => assert!(view_of(&event).is_none(), "a consensus message came past the hold"),
                    None => {}
                },
                event = c.next_event() => if let Some(event) = event {
                    match view_of(&event) {
                        Some(CURRENT_VIEW) => c_current += 1,
                        Some(view) => panic!("C was forwarded a vote for view {view}"),
                        None => {}
                    }
                },
                _ = a.select_next_some() => {}
                _ = tick.tick() => {
                    nonce += 1;
                    let gossip = &mut a.behaviour_mut().gossipsub;
                    for view in [STALE_VIEW, FORGED_VIEW, UNANSWERED_VIEW, CURRENT_VIEW] {
                        let _ = gossip.publish(topic.clone(), vote(view, nonce));
                    }
                    if c_current > 0 && forged > 0 && unanswered > 0 && stale > 0 {
                        after += 1;
                        if after > 5 {
                            return;
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("C heard a signed vote through B within 45 s");
}

fn chain_rules(proposers: bool) -> HeaderRules {
    let validators = (1..=4u8)
        .map(|n| ValidatorInfo {
            address: Address::with_last_byte(n),
            bls_public_key: BlsSecretKey::from_bytes(&[n; 32]).unwrap().public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let schedule = proposers.then_some(ProposerSchedule { validators, leader_tenure: 1 });
    HeaderRules::profile1(30_000_000, n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES, schedule)
}

/// A block of view 5 with number `nonce`, sealed with key `signer`, and its
/// body over `txs` whatever the header says.
fn gossiped_block(nonce: u64, signer: u8, named: &[Bytes], txs: &[Bytes]) -> Vec<u8> {
    gossiped_block_at(5, nonce, signer, named, txs)
}

fn gossiped_block_at(view: u64, nonce: u64, signer: u8, named: &[Bytes], txs: &[Bytes]) -> Vec<u8> {
    n42_h2_net::compress_block_rlp(&block_rlp_at(view, nonce, signer, named, txs)).unwrap()
}

fn block_rlp(nonce: u64, signer: u8, named: &[Bytes], txs: &[Bytes]) -> Vec<u8> {
    block_rlp_at(5, nonce, signer, named, txs)
}

/// A good block of `view`, sealed by its leader.
fn good_block(view: u64, nonce: u64) -> Bytes {
    let one = [Bytes::from_static(&[1])];
    block_rlp_at(view, nonce, (view % VALIDATORS as u64) as u8 + 1, &one, &one).into()
}

fn block_rlp_at(view: u64, nonce: u64, signer: u8, named: &[Bytes], txs: &[Bytes]) -> Vec<u8> {
    let mut header = N42Header::from(alloy_consensus::Header {
        parent_hash: B256::repeat_byte(1),
        number: nonce,
        beneficiary: Address::with_last_byte((view % VALIDATORS as u64) as u8 + 1),
        gas_limit: 30_000_000,
        timestamp: 1_700_000_000,
        base_fee_per_gas: Some(7),
        ommers_hash: B256::ZERO,
        transactions_root: alloy_consensus::proofs::ordered_trie_root_encoded(named),
        withdrawals_root: Some(n42_h2_consensus::GOV5_NIL_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::repeat_byte(2)),
        requests_hash: Some(n42_h2_consensus::PROFILE1_REQUESTS_HASH),
        extra_data: HeaderExtra::for_view(view).encode(),
        ..Default::default()
    });
    header.slot_number = Some(nonce);
    header.mobile_registry_root = Some(B256::ZERO);
    n42_h2_consensus::seal_header(&mut header, &BlsSecretKey::from_bytes(&[signer; 32]).unwrap()).unwrap();
    n42_h2_net::encode_block_rlp_raw(&header, txs, &[], None)
}

/// What B and C were handed of A's blocks, A - B - C: per round a block with
/// another member's seal, one with another body, and a good one. Last, how many
/// B was handed unjudged.
async fn relayed_blocks(b_knows_proposers: bool) -> (Vec<u64>, u32, Vec<u64>, u32) {
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let profile1 =
        |known| Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(known));
    let config = TransportConfig::new(IDENTITY).with_listen_addr(loopback).with_profile1(profile1(b_knows_proposers));
    let mut b = H2V4Transport::new(config).unwrap();
    let b_addr = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = b.next_event().await {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*b.local_peer_id()));
            }
        }
    })
    .await
    .expect("B listens");
    let mut c =
        H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1(true))).unwrap();
    let topic = fork_scoped_topic(IDENTITY.genesis_hash, "block");
    let votes = fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus");
    let mut a = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|_key| PublisherBehaviour {
            gossipsub: gossipsub::Behaviour::new(
                MessageAuthenticity::Anonymous,
                gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap(),
            )
            .expect("gossipsub behaviour"),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    a.behaviour_mut().gossipsub.subscribe(&topic).unwrap();
    a.behaviour_mut().gossipsub.subscribe(&votes).unwrap();
    a.dial(b_addr).expect("A dials B");

    let one = vec![Bytes::from_static(&[1])];
    let (mut b_good, mut b_refused, mut c_good) = (Vec::new(), 0u32, Vec::new());
    let (mut round, mut votes_at_c, mut b_unjudged) = (0u64, 0u32, 0u32);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(Duration::from_secs(45), async {
        // Votes reach C through B all along: the road is open, whatever B
        // does with blocks.
        while votes_at_c < 10 || if b_knows_proposers { c_good.len() < 5 } else { b_unjudged < 5 } {
            tokio::select! {
                event = b.next_event() => match event {
                    Some(TransportEvent::BodyChecked { body, .. }) => b_good.push(body.block.header.number),
                    Some(TransportEvent::BodyRefused { .. }) => b_refused += 1,
                    Some(TransportEvent::Block { .. }) => b_unjudged += 1,
                    _ => {}
                },
                event = c.next_event() => match event {
                    Some(TransportEvent::BodyChecked { body, .. }) => c_good.push(body.block.header.number),
                    Some(TransportEvent::BodyRefused { reason, .. }) => panic!("C was sent a refused block: {reason}"),
                    Some(event) if view_of(&event) == Some(CURRENT_VIEW) => votes_at_c += 1,
                    _ => {}
                },
                _ = a.select_next_some() => {}
                _ = tick.tick() => {
                    round += 1;
                    let gossip = &mut a.behaviour_mut().gossipsub;
                    // Member 1's views, whose key is the second.
                    let view = 4 * round + 1;
                    for node in [&b, &c] {
                        node.current_view_hint().expect("a hint").raise(view);
                    }
                    let _ = gossip.publish(topic.clone(), gossiped_block_at(view, 3 * round, 3, &one, &one));
                    let _ = gossip.publish(topic.clone(), gossiped_block_at(view, 3 * round + 1, 2, &one, &[]));
                    let _ = gossip.publish(topic.clone(), gossiped_block_at(view, 3 * round + 2, 2, &one, &one));
                    let _ = gossip.publish(votes.clone(), vote(CURRENT_VIEW, round as u32));
                }
            }
        }
    })
    .await
    .expect("within 45 s");
    (b_good, b_refused, c_good, b_unjudged)
}

/// A block goes on once its seal and its body were checked, and only then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_block_with_its_leaders_seal_and_its_own_body_is_passed_on() {
    let (b_good, b_refused, c_good, b_unjudged) = relayed_blocks(true).await;
    assert!(b_refused >= 2 && b_unjudged == 0);
    assert!(b_good.iter().chain(&c_good).all(|number| number % 3 == 2), "{b_good:?} {c_good:?}");
}

/// Without the validator set a block is taken unjudged, and neither passed on
/// nor refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_the_validator_set_does_not_pass_blocks_on() {
    let (b_good, b_refused, c_good, b_unjudged) = relayed_blocks(false).await;
    assert_eq!((b_good.len(), b_refused, c_good.len()), (0, 0, 0));
    assert!(b_unjudged >= 5);
}

/// `rlp` as raw snappy in literals of `piece` bytes: another encoding, so
/// another message id.
fn in_literals(rlp: &[u8], piece: usize) -> Vec<u8> {
    assert!((1..=60).contains(&piece));
    let mut out = Vec::new();
    let mut len = rlp.len();
    while len >= 0x80 {
        out.push(len as u8 | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    for part in rlp.chunks(piece) {
        out.push(((part.len() - 1) << 2) as u8);
        out.extend_from_slice(part);
    }
    out
}

/// A - B - C, B at view 100 with view 100 committed. A sends genuine blocks: of
/// view 5, of view 1000, one of view 100 again and again in other encodings,
/// and each time another one of the window's views, from its upper end to its
/// lower one, where a block proposed again at the end of its two tenures is. C
/// is sent the last kind, the repeated one once, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_is_passed_on_once_and_only_inside_the_window() {
    const VIEW: u64 = 100;
    const OLDEST: u64 = VIEW - n42_h2_net::VIEWS_BELOW_COMMIT;
    const NEWEST: u64 = VIEW + n42_h2_net::VIEWS_AHEAD;
    const REPEATED: u64 = 7;
    let profile1 =
        |known| Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(known));
    let (mut b, b_addr) = listening(TransportConfig::new(IDENTITY).with_profile1(profile1(true))).await;
    b.commit_view_hint().expect("a hint").raise(VIEW);
    b.current_view_hint().expect("a hint").raise(VIEW);
    // Without the validator set C is handed all it is sent.
    let mut c = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1(false))).unwrap();
    // Whatever B sends is inside C's window.
    c.current_view_hint().expect("a hint").raise(1_000);
    let mut a = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr).with_profile1(profile1(true))).unwrap();

    let repeated = good_block(VIEW, REPEATED);
    let (mut c_oldest, mut c_inside, mut c_repeated, mut b_repeated, mut ahead_left) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let (mut round, mut encodings) = (0u64, 0usize);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(Duration::from_secs(45), async {
        while encodings < 30 || c_repeated == 0 || c_oldest == 0 {
            tokio::select! {
                event = b.next_event() => match event {
                    Some(TransportEvent::BodyChecked { body, .. }) => {
                        let number = body.block.header.number;
                        assert!(number == REPEATED || number >= 3_000_000, "B took {number}");
                        b_repeated += u32::from(number == REPEATED);
                    }
                    Some(TransportEvent::BodyDropped { .. }) => ahead_left += 1,
                    Some(TransportEvent::BodyRefused { reason, .. }) => panic!("a genuine block: {reason}"),
                    _ => {}
                },
                event = c.next_event() => if let Some(TransportEvent::Block { data, .. }) = event {
                    let rlp = n42_h2_net::decompress_block_gossip(&data).expect("snappy");
                    let (_, header) = n42_h2_consensus::decode_block_body_header(&rlp, HeaderProfile::Gov5H2).expect("a header");
                    match header.number {
                        REPEATED => c_repeated += 1,
                        3_000_000.. => {
                            c_inside += 1;
                            c_oldest += u32::from(header.number % 1_000 == OLDEST);
                        }
                        number => panic!("C was sent block {number}"),
                    }
                },
                _ = a.next_event() => {}
                _ = tick.tick() => {
                    round += 1;
                    let _ = a.publish_block(in_literals(&good_block(5, 1_000_000 + round), 60));
                    let _ = a.publish_block(in_literals(&good_block(1_000, 2_000_000 + round), 60));
                    // Two blocks of a view at most go on.
                    let view = NEWEST - round % (NEWEST - OLDEST + 1);
                    if view != VIEW {
                        let _ = a.publish_block(in_literals(&good_block(view, 3_000_000 + 1_000 * round + view), 60));
                    }
                    // Once the road to C is open.
                    if c_inside > 0 && encodings < 30 {
                        encodings += 1;
                        let _ = a.publish_block(in_literals(&repeated, 60 - encodings));
                    }
                }
            }
        }
    })
    .await
    .expect("within 45 s");
    assert_eq!((b_repeated, c_repeated), (1, 1));
    assert!(ahead_left > 0, "a block far ahead leaves its hash");
}

/// A - B - C. B is pushed a block by A and has it before the topic brings it;
/// C gets no push. The topic's first copy still goes on to C, further ones in
/// other encodings do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_pushed_first_still_goes_on_by_the_topic_once() {
    const VIEW: u64 = 100;
    const PUSHED: u64 = 7;
    const COPIES: usize = 10;
    let profile1 =
        |known| Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(known));
    let (mut b, b_addr) = listening(TransportConfig::new(IDENTITY).with_profile1(profile1(true))).await;
    let b_id = *b.local_peer_id();
    b.commit_view_hint().expect("a hint").raise(VIEW);
    b.current_view_hint().expect("a hint").raise(VIEW);
    // Without the validator set C is handed all it is sent.
    let mut c = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1(false))).unwrap();
    // Whatever B sends is inside C's window.
    c.current_view_hint().expect("a hint").raise(1_000);
    let mut a = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr).with_profile1(profile1(true))).unwrap();

    let block = good_block(VIEW, PUSHED);
    let (mut pushed, mut stored, mut copies) = (false, false, 0usize);
    let (mut b_by_topic, mut c_got) = (0u32, 0u32);
    // Other blocks, one a tick and of another view each: they show the road to
    // C open before the push, and that C has heard what was sent before them.
    let (mut round, mut last_copy, mut c_heard) = (0u64, u64::MAX, 0u64);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(Duration::from_secs(45), async {
        while c_got == 0 || copies < COPIES || c_heard <= last_copy.saturating_add(3) {
            tokio::select! {
                event = b.next_event() => match event {
                    Some(TransportEvent::BodyChecked { road, body }) if body.block.header.number == PUSHED => match road {
                        n42_h2_net::BodyRoad::Push { .. } => stored = true,
                        n42_h2_net::BodyRoad::Topic { .. } => {
                            assert!(stored, "the push came first");
                            b_by_topic += 1;
                        }
                        road => panic!("nobody asked: {road:?}"),
                    },
                    Some(TransportEvent::BodyRefused { reason, .. }) => panic!("a genuine block: {reason}"),
                    _ => {}
                },
                event = c.next_event() => match event {
                    Some(TransportEvent::Block { data, .. }) => {
                        let rlp = n42_h2_net::decompress_block_gossip(&data).expect("snappy");
                        let (_, header) = n42_h2_consensus::decode_block_body_header(&rlp, HeaderProfile::Gov5H2).expect("a header");
                        if header.number == PUSHED {
                            assert!(copies > 0, "only by the topic");
                            c_got += 1;
                        } else {
                            c_heard = c_heard.max(header.number - 1_000);
                        }
                    }
                    Some(TransportEvent::BlockPushed { .. }) => panic!("C gets no push"),
                    _ => {}
                },
                _ = a.next_event() => {}
                _ = tick.tick() => {
                    round += 1;
                    let _ = a.publish_block(in_literals(&good_block(VIEW + 1 + round % n42_h2_net::VIEWS_AHEAD, 1_000 + round), 60));
                    if c_heard > 0 && !pushed {
                        pushed = true;
                        a.push_block(b_id, block.clone());
                    }
                    if stored && copies < COPIES && a.publish_block(in_literals(&block, 60 - copies)).is_ok() {
                        copies += 1;
                        if copies == COPIES {
                            last_copy = round;
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("within 45 s");
    assert_eq!((b_by_topic, c_got), (1, 1));
}

/// A member 2,000 views behind takes no current block from the topic, but its
/// hash; the block comes by hash, and once its view has risen the next one
/// comes by the topic again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_far_behind_gets_blocks_by_hash_and_comes_back_into_the_window() {
    let profile1 = || Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(true));
    let (mut holder, addr) = listening(TransportConfig::new(IDENTITY).with_profile1(profile1())).await;
    let holder_id = *holder.local_peer_id();
    let mut behind = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(addr).with_profile1(profile1())).unwrap();
    let current = behind.current_view_hint().expect("a hint");
    current.raise(3);
    let blocks = [good_block(2_003, 1), good_block(2_004, 2)];
    let sent = blocks.each_ref().map(|rlp| n42_h2_net::compress_block_rlp(rlp).unwrap());
    let first = n42_h2_consensus::decode_block_body_header(&blocks[0], HeaderProfile::Gov5H2).unwrap().0;
    let (mut asked, mut by_hash) = (false, false);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            tokio::select! {
                event = holder.next_event() => if let Some(TransportEvent::BlockRequest { hash, channel, .. }) = event {
                    assert_eq!(hash, first);
                    holder.respond_block(channel, Some(blocks[0].clone()));
                },
                event = behind.next_event() => match event {
                    Some(TransportEvent::BodyDropped { peer, block_hash }) => {
                        assert_eq!((peer, block_hash), (holder_id, first));
                        if !asked {
                            asked = true;
                            behind.request_block(holder_id, block_hash);
                        }
                    }
                    Some(TransportEvent::BodyChecked { road: n42_h2_net::BodyRoad::Fetched { hash, .. }, .. }) => {
                        assert_eq!(hash, first);
                        by_hash = true;
                        current.raise(2_004);
                    }
                    Some(TransportEvent::BodyChecked { road: n42_h2_net::BodyRoad::Topic { peer, .. }, body }) => {
                        assert!(by_hash && peer == holder_id);
                        assert_eq!(body.block.header.number, 2);
                        return;
                    }
                    _ => {}
                },
                _ = tick.tick() => {
                    let _ = holder.publish_block(sent[usize::from(by_hash)].clone());
                }
            }
        }
    })
    .await
    .expect("within 45 s");
}

async fn listening(config: TransportConfig) -> (H2V4Transport, Multiaddr) {
    let mut node = H2V4Transport::new(config.with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap())).unwrap();
    let addr = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = node.next_event().await {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*node.local_peer_id()));
            }
        }
    })
    .await
    .expect("listens");
    (node, addr)
}

fn timeout(view: u64, nonce: u32) -> Vec<u8> {
    let key = BlsSecretKey::from_bytes(&[9; 32]).unwrap();
    let signature = key.sign(&nonce.to_be_bytes());
    let high_qc = H2QuorumCertificate {
        view: view - 1,
        block_hash: B256::left_padding_from(&nonce.to_be_bytes()),
        aggregate_signature: signature.to_bytes().to_vec(),
        signers_bitmap: vec![4, 0, 0b0111],
    };
    let message = H2Message::Timeout(H2Timeout { view, high_qc, sender: 1, signature, high_tc: None });
    encode_gov5_gossip_message(&message).unwrap()
}

/// A peer whose share of blocks is used up is heard on: every vote and timeout
/// it sends beside them comes through and in time, each good block is taken or
/// named as dropped, and once its share is free again they are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn votes_and_timeouts_come_past_a_full_share_of_blocks() {
    const TICKS: u32 = 25;
    const WRONG_PER_TICK: usize = 40;
    let rules = Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(true));
    let (mut b, b_addr) = listening(TransportConfig::new(IDENTITY).with_profile1(rules)).await;
    let blocks = fork_scoped_topic(IDENTITY.genesis_hash, "block");
    let consensus = fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus");
    let mut a = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|_key| PublisherBehaviour {
            gossipsub: gossipsub::Behaviour::new(
                MessageAuthenticity::Anonymous,
                gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap(),
            )
            .expect("gossipsub behaviour"),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    a.behaviour_mut().gossipsub.subscribe(&blocks).unwrap();
    a.behaviour_mut().gossipsub.subscribe(&consensus).unwrap();
    a.dial(b_addr).expect("A dials B");

    let one = vec![Bytes::from_static(&[1])];
    // Made before, so that the publisher keeps its time too.
    let wrong_blocks = u64::from(TICKS) * WRONG_PER_TICK as u64;
    let mut wrong: Vec<_> = (1..=wrong_blocks).map(|n| gossiped_block(n, 3, &one, &one)).collect();
    // One a tick, each of another view of member 1's, and some after the last
    // of the wrong ones.
    let goods: Vec<_> = (wrong_blocks + 1..)
        .take(TICKS as usize + 5)
        .map(|n| {
            let rlp = block_rlp_at(4 * n + 1, n, 2, &one, &one);
            let hash = n42_h2_consensus::decode_block_body_header(&rlp, HeaderProfile::Gov5H2).unwrap().0;
            (hash, n42_h2_net::compress_block_rlp(&rlp).unwrap())
        })
        .collect();
    b.current_view_hint().expect("a hint").raise(4 * (wrong_blocks + goods.len() as u64) + 1);
    let (mut taken, mut dropped, mut slowest) = (0u32, 0u32, Duration::ZERO);
    let mut good = std::collections::HashSet::new();
    let mut sent = std::collections::HashMap::new();
    let (mut nonce, mut ticks) = (0u32, 0u32);
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tokio::time::timeout(Duration::from_secs(60), async {
        while (ticks as usize) < goods.len() || !sent.is_empty() || !good.is_empty() {
            tokio::select! {
                event = b.next_event() => match event {
                    Some(TransportEvent::BodyDropped { block_hash, .. }) => {
                        dropped += 1;
                        good.remove(&block_hash);
                    }
                    Some(TransportEvent::BodyChecked { body, .. }) => {
                        assert!(good.remove(&body.block.block_hash), "only the good ones are taken");
                        taken += 1;
                    }
                    Some(TransportEvent::Native { message, .. }) => {
                        let key = match message.as_ref() {
                            H2Message::Vote(vote) => (false, vote.block_hash),
                            H2Message::Timeout(timeout) => (true, timeout.high_qc.block_hash),
                            _ => continue,
                        };
                        if let Some(at) = sent.remove(&key) {
                            slowest = slowest.max(std::time::Instant::elapsed(&at));
                        }
                    }
                    _ => {}
                },
                _ = a.select_next_some() => {}
                _ = tick.tick(), if (ticks as usize) < goods.len() => {
                    let gossip = &mut a.behaviour_mut().gossipsub;
                    nonce += 1;
                    if gossip.publish(consensus.clone(), vote(CURRENT_VIEW, nonce)).is_err() {
                        // Not in the mesh yet.
                        continue;
                    }
                    let (hash, block) = goods[ticks as usize].clone();
                    ticks += 1;
                    let name = B256::left_padding_from(&nonce.to_be_bytes());
                    sent.insert((false, name), std::time::Instant::now());
                    let from = wrong.len().saturating_sub(WRONG_PER_TICK);
                    for block in wrong.split_off(from) {
                        let _ = gossip.publish(blocks.clone(), block);
                    }
                    if gossip.publish(blocks.clone(), block).is_ok() {
                        good.insert(hash);
                    }
                    gossip.publish(consensus.clone(), timeout(CURRENT_VIEW, nonce)).expect("published");
                    sent.insert((true, name), std::time::Instant::now());
                }
            }
        }
    })
    .await
    .expect("every vote and timeout came within 60 s");
    assert!(dropped > 0, "the peer went past its share");
    assert!(taken > 0, "its blocks are taken again");
    assert!(slowest < Duration::from_secs(1), "one took {slowest:?}");
}

/// A node without the validator set hands an answer by hash up unjudged: the
/// block it ignored on the topic has that road.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_ignored_on_the_topic_comes_by_hash() {
    let profile1 =
        |known| Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(known));
    let one = vec![Bytes::from_static(&[1])];
    let rlp = Bytes::from(block_rlp(2, 2, &one, &one));
    let (hash, _) = n42_h2_consensus::decode_block_body_header(&rlp, HeaderProfile::Gov5H2).unwrap();
    let (mut server, addr) = listening(TransportConfig::new(IDENTITY).with_profile1(profile1(true))).await;
    let server_id = *server.local_peer_id();
    let config = TransportConfig::new(IDENTITY).with_peer(addr).with_profile1(profile1(false));
    let mut node = H2V4Transport::new(config).unwrap();
    let mut asked = false;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                event = server.next_event() => {
                    if let Some(TransportEvent::BlockRequest { channel, .. }) = event {
                        server.respond_block(channel, Some(rlp.clone()));
                    }
                }
                event = node.next_event() => {
                    if let Some(TransportEvent::BlockFetched { hash: got, reply, .. }) = event {
                        assert_eq!((got, reply.expect("served").rlp), (hash, rlp.clone()));
                        return;
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            if !asked && node.connected_peer_ids().contains(&server_id) {
                node.request_block(server_id, hash);
                asked = true;
            }
        }
    })
    .await
    .expect("the answer came");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn judged_pushes_at_the_bound_do_not_stop_votes_and_timeouts() {
    let one = vec![Bytes::from_static(&[1])];
    let rlp = Bytes::from(block_rlp(2, 2, &one, &one));
    let pusher = libp2p::PeerId::random();
    // Counted by its bytes; every copy shares one buffer.
    let large = Bytes::from(vec![0u8; 64 << 20]);
    let push = || {
        let block =
            n42_h2_consensus::decode_raw_block_body_with(&rlp, Some(&rlp), HeaderProfile::Gov5H2, true).expect("reads");
        TransportEvent::BodyChecked {
            road: n42_h2_net::BodyRoad::Push { peer: pusher },
            body: Box::new(n42_h2_net::CheckedBody { block, rlp: large.clone() }),
        }
    };
    votes_and_timeouts_are_heard_past(|_| push()).await;
}

/// A body of 64 MiB; every copy shares one buffer.
fn large_chunk() -> n42_h2_net::BlockChunk {
    n42_h2_net::BlockChunk { fork_digest: [0; 4], rlp: Bytes::from(vec![0u8; 64 << 20]) }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pushes_not_judged_at_the_bound_do_not_stop_votes_and_timeouts() {
    let (peer, chunk) = (libp2p::PeerId::random(), large_chunk());
    votes_and_timeouts_are_heard_past(|_| TransportEvent::BlockPushed { peer, chunk: chunk.clone() }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn range_answers_at_the_bound_do_not_stop_votes_and_timeouts() {
    let (peer, chunk) = (libp2p::PeerId::random(), large_chunk());
    votes_and_timeouts_are_heard_past(|n| TransportEvent::RangeFetched {
        peer,
        request: n42_h2_net::RangeRequest { start: n, count: 2, step: 1 },
        reply: Ok(vec![chunk.clone(), chunk.clone()]),
    })
    .await;
}

/// Every answer for another hash, so more than have their first one taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_by_hash_at_the_bound_do_not_stop_votes_and_timeouts() {
    let (peer, chunk) = (libp2p::PeerId::random(), large_chunk());
    votes_and_timeouts_are_heard_past(|n| TransportEvent::BlockFetched {
        peer,
        hash: B256::from(alloy_primitives::U256::from(n)),
        reply: Ok(chunk.clone()),
    })
    .await;
}

/// The node's event queue is kept at its bound with what `fill` makes; votes
/// and timeouts of another peer are taken all the same, with the swarm on the
/// caller's loop and on a task of its own.
async fn votes_and_timeouts_are_heard_past(fill: impl Fn(u64) -> TransportEvent) {
    for off_loop in [false, true] {
        let rules = Profile1Gossip::new(VALIDATORS, HeaderProfile::Gov5H2).with_header_rules(chain_rules(true));
        let config = TransportConfig::new(IDENTITY)
            .with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .with_profile1(rules);
        let keypair = libp2p::identity::Keypair::generate_ed25519();
        let mut b = if off_loop {
            H2V4Transport::with_keypair_off_loop(config, keypair).unwrap()
        } else {
            H2V4Transport::with_keypair(config, keypair).unwrap()
        };
        let b_addr = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(TransportEvent::Listening(addr)) = b.next_event().await {
                    return addr.with(libp2p::multiaddr::Protocol::P2p(*b.local_peer_id()));
                }
            }
        })
        .await
        .expect("B listens");
        let topic = fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus");
        let mut a = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
            .unwrap()
            .with_behaviour(|_key| PublisherBehaviour {
                gossipsub: gossipsub::Behaviour::new(
                    MessageAuthenticity::Anonymous,
                    gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap(),
                )
                .expect("gossipsub behaviour"),
            })
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        a.behaviour_mut().gossipsub.subscribe(&topic).unwrap();
        a.dial(b_addr).expect("A dials B");
        // Far more than the bound in bytes, before A is connected; what is
        // taken out is put back below.
        let mut filled = 0u64;
        for _ in 0..1_000 {
            filled += 1;
            b.queue_event_for_tests(fill(filled));
        }
        let (mut votes, mut timeouts, mut others, mut nonce) = (0u32, 0u32, 0u32, 0u32);
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tokio::time::timeout(Duration::from_secs(30), async {
            while votes < 3 || timeouts < 3 {
                tokio::select! {
                    event = b.next_event() => match event {
                        Some(TransportEvent::Native { message, .. }) => match message.as_ref() {
                            H2Message::Vote(_) => votes += 1,
                            H2Message::Timeout(_) => timeouts += 1,
                            _ => {}
                        },
                        Some(
                            TransportEvent::BodyChecked { .. }
                            | TransportEvent::BodyDropped { .. }
                            | TransportEvent::BlockPushed { .. }
                            | TransportEvent::BlockFetched { .. }
                            | TransportEvent::RangeFetched { .. }
                            | TransportEvent::RangeNoRoom { .. },
                        ) => {
                            others += 1;
                            // One for one: a range without room stays an event.
                            filled += 1;
                            b.queue_event_for_tests(fill(filled));
                            // The queue is never empty here: let the others run.
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        _ => {}
                    },
                    _ = a.select_next_some() => {}
                    _ = tick.tick() => {
                        nonce += 1;
                        let gossip = &mut a.behaviour_mut().gossipsub;
                        let _ = gossip.publish(topic.clone(), vote(CURRENT_VIEW, nonce));
                        let _ = gossip.publish(topic.clone(), timeout(CURRENT_VIEW, nonce));
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("off the loop {off_loop}: {votes} votes, {timeouts} timeouts, {others} others"));
    }
}
