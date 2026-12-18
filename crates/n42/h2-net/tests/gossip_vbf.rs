// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify-before-forward on the wire (flood fix phase 2, release 1). Three
//! members in a line, A - B - C, on a profile-1 chain: A is a raw gossipsub
//! publisher (it can send anything), B runs the guard, C runs the plain
//! profile-1 transport and shows what B forwarded. Also amendment 3: what
//! the guard costs a peer's score, and the start refusal.

use std::time::Duration;

use alloy_primitives::{Address, B256};
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};
use n42_h2_consensus::protocol::quorum::ConsensusSigningProfile;
use n42_h2_consensus::{ValidatorInfo, ValidatorSet};
use n42_h2_net::config::gov5_gossipsub_config;
use n42_h2_net::topic::fork_scoped_topic;
use n42_h2_net::vbf::{GossipScoring, Reason, VbfConfig, FLAG_SCORE_BEHAVIOUR, FLAG_SCORE_INVALID, FLAG_VBF};
use n42_h2_net::{
    GossipBudgetConfig, GossipRate, H2V4Transport, HeaderProfile, Profile1Gossip, TransportConfig, TransportError,
    TransportEvent,
};
use n42_h2_primitives::bls::{AggregateSignature, BlsSecretKey, BlsSignature};
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_wire::h2_wire::{
    encode_gov5_gossip_message, H2Decide, H2Message, H2QuorumCertificate, H2TimeoutCertificate, H2Vote,
};
use std::sync::Arc;

const IDENTITY: H2V4ChainIdentity = H2V4ChainIdentity { chain_id: 4243, genesis_hash: B256::repeat_byte(0x5b) };
const N: usize = 4;
const PROFILE: ConsensusSigningProfile = ConsensusSigningProfile::Gov5Legacy;

struct Keys(Vec<BlsSecretKey>);

impl Keys {
    fn new() -> Self {
        Self((0..N).map(|i| BlsSecretKey::key_gen(&[i as u8 + 31; 32]).unwrap()).collect())
    }

    fn set(&self) -> Arc<ValidatorSet> {
        let infos: Vec<ValidatorInfo> = self
            .0
            .iter()
            .enumerate()
            .map(|(i, k)| ValidatorInfo {
                address: Address::repeat_byte(i as u8 + 1),
                bls_public_key: k.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        Arc::new(ValidatorSet::try_new(&infos, 1).unwrap())
    }

    fn bitmap(signers: &[usize]) -> Vec<u8> {
        let mut out = (N as u16).to_le_bytes().to_vec();
        out.resize(2 + N.div_ceil(8), 0);
        for i in signers {
            out[2 + i / 8] |= 1 << (i % 8);
        }
        out
    }

    fn aggregate(&self, message: &[u8], signers: &[usize]) -> Vec<u8> {
        let sigs: Vec<BlsSignature> = signers.iter().map(|&i| PROFILE.sign(&self.0[i], message)).collect();
        let refs: Vec<&BlsSignature> = sigs.iter().collect();
        AggregateSignature::aggregate(&refs).unwrap().to_bytes().to_vec()
    }

    fn tc(&self, view: u64) -> H2TimeoutCertificate {
        let high = H2QuorumCertificate {
            view: view - 1,
            block_hash: B256::repeat_byte(view as u8),
            aggregate_signature: self.aggregate(&PROFILE.vote_message(view - 1, B256::repeat_byte(view as u8)), &[0, 1, 2]),
            signers_bitmap: Self::bitmap(&[0, 1, 2]),
        };
        H2TimeoutCertificate {
            view,
            aggregate_signature: self.aggregate(&PROFILE.timeout_message(view), &[1, 2, 3]),
            signers_bitmap: Self::bitmap(&[1, 2, 3]),
            high_qc: high,
        }
    }

    fn vote(&self, view: u64, hash: u8, voter: u32, tc: Option<u64>) -> H2Message {
        let block_hash = B256::repeat_byte(hash);
        let signature = PROFILE.sign(&self.0[voter as usize], &PROFILE.vote_message(view, block_hash));
        H2Message::Vote(H2Vote { view, block_hash, voter, signature, high_tc: tc.map(|v| self.tc(v)) })
    }

    fn forged(&self, view: u64, hash: u8, voter: u32) -> H2Message {
        let block_hash = B256::repeat_byte(hash);
        let other = (voter as usize + 1) % N;
        let signature = PROFILE.sign(&self.0[other], &PROFILE.vote_message(view, block_hash));
        H2Message::Vote(H2Vote { view, block_hash, voter, signature, high_tc: None })
    }

    fn decide(&self, view: u64, hash: u8, claimed: u8) -> H2Message {
        let block_hash = B256::repeat_byte(hash);
        H2Message::Decide(H2Decide {
            view,
            block_hash: B256::repeat_byte(claimed),
            commit_qc: H2QuorumCertificate {
                view,
                block_hash,
                aggregate_signature: self.aggregate(&PROFILE.commit_message(view, block_hash, B256::ZERO), &[0, 1, 2]),
                signers_bitmap: Self::bitmap(&[0, 1, 2]),
            },
        })
    }
}

#[derive(libp2p::swarm::NetworkBehaviour)]
struct PublisherBehaviour {
    gossipsub: gossipsub::Behaviour,
}

fn topic() -> IdentTopic {
    fork_scoped_topic(IDENTITY.genesis_hash, "hotstuff_consensus")
}

fn profile1() -> Profile1Gossip {
    Profile1Gossip::new(N, HeaderProfile::Gov5H2)
}

fn publisher() -> Swarm<PublisherBehaviour> {
    let mut a = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|_key| PublisherBehaviour {
            gossipsub: gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, gov5_gossipsub_config(IDENTITY.genesis_hash).unwrap())
                .unwrap(),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    a.behaviour_mut().gossipsub.subscribe(&topic()).unwrap();
    a
}

async fn listen(t: &mut H2V4Transport) -> Multiaddr {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(TransportEvent::Listening(addr)) = t.next_event().await {
                return addr.with(libp2p::multiaddr::Protocol::P2p(*t.local_peer_id()));
            }
        }
    })
    .await
    .expect("listens")
}

/// What one side saw: (message, signature_verified).
type Seen = Vec<(H2Message, bool)>;

struct Line {
    a: Swarm<PublisherBehaviour>,
    /// A second raw publisher on B, when a test adds one.
    h: Option<Swarm<PublisherBehaviour>>,
    b: H2V4Transport,
    b_addr: Multiaddr,
    c: H2V4Transport,
    at_b: Seen,
    at_c: Seen,
}

impl Line {
    /// A - B - C, with B built from `b_config` (A's peer id is passed so
    /// the caller can map it).
    async fn new(b_config: impl FnOnce(TransportConfig, PeerId) -> TransportConfig) -> Self {
        Self::build(b_config, true).await
    }

    /// [`Self::new`]; `through`: wait until a probe passes B to C (false
    /// when B's budget will not forward it: then until B has it).
    async fn build(b_config: impl FnOnce(TransportConfig, PeerId) -> TransportConfig, through: bool) -> Self {
        let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let a = publisher();
        let config = b_config(TransportConfig::new(IDENTITY).with_listen_addr(loopback).with_profile1(profile1()), *a.local_peer_id());
        let mut b = H2V4Transport::new(config).unwrap();
        let b_addr = listen(&mut b).await;
        let c = H2V4Transport::new(TransportConfig::new(IDENTITY).with_peer(b_addr.clone()).with_profile1(profile1())).unwrap();
        let mut line = Self { a, h: None, b, b_addr: b_addr.clone(), c, at_b: Vec::new(), at_c: Vec::new() };
        line.a.dial(b_addr).unwrap();
        // Until both A and C are in B's mesh for the topic: a probe from A
        // reaches C.
        line.publish(&Keys::new().vote(1, 0xa0, 0, None));
        let probe = Some(Keys::new().vote(1, 0xa0, 0, None));
        let ok = if through {
            line.run_until(Duration::from_secs(40), |l| !l.at_c.is_empty(), probe).await
        } else {
            line.run_until(Duration::from_secs(40), |l| !l.at_b.is_empty() && l.c.mesh_size() > 0, probe).await
        };
        assert!(ok, "the line forms and carries a genuine vote within 40 s");
        line.at_b.clear();
        line.at_c.clear();
        line
    }

    fn publish(&mut self, message: &H2Message) {
        let _ = self.a.behaviour_mut().gossipsub.publish(topic(), encode_gov5_gossip_message(message).unwrap());
    }

    /// Drives all three until `done` or `span`; `probe` is re-published
    /// every 500 ms (with a fresh nonce view, so not a duplicate).
    async fn run_until(&mut self, span: Duration, done: impl Fn(&Self) -> bool, probe: Option<H2Message>) -> bool {
        let until = tokio::time::Instant::now() + span;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let mut n = 0u64;
        loop {
            if done(self) {
                return true;
            }
            tokio::select! {
                () = tokio::time::sleep_until(until) => return false,
                _ = tick.tick() => {
                    if let Some(H2Message::Vote(probe)) = &probe {
                        n += 1;
                        let keys = Keys::new();
                        self.publish(&keys.vote(probe.view + n, 0xa0, 0, None));
                    }
                }
                event = self.b.next_event() => record(&mut self.at_b, event),
                event = self.c.next_event() => record(&mut self.at_c, event),
                _ = self.a.select_next_some() => {}
                () = drive(&mut self.h) => {}
            }
        }
    }

    /// Runs for `span` regardless.
    async fn settle(&mut self, span: Duration) {
        let _ = self.run_until(span, |_| false, None).await;
    }

    fn count(seen: &Seen, f: impl Fn(&H2Message) -> bool) -> usize {
        seen.iter().filter(|(m, _)| f(m)).count()
    }
}

/// Polls the optional second publisher; pending forever without one.
async fn drive(h: &mut Option<Swarm<PublisherBehaviour>>) {
    match h {
        Some(h) => {
            let _ = h.select_next_some().await;
        }
        None => std::future::pending().await,
    }
}

fn record(seen: &mut Seen, event: Option<TransportEvent>) {
    if let Some(TransportEvent::Native { message, signature_verified, .. }) = event {
        seen.push((*message, signature_verified));
    }
}

fn is_vote(m: &H2Message, view: u64, voter: u32, hash: u8) -> bool {
    matches!(m, H2Message::Vote(v) if v.view == view && v.voter == voter && v.block_hash == B256::repeat_byte(hash))
}

fn guard(set: Arc<ValidatorSet>) -> VbfConfig {
    VbfConfig::new(set, PROFILE)
}

/// Layer 1 at the block-sized rate of GOSSIP-BP-RS-PORT: the guard needs it.
fn layer1() -> Option<GossipRate> {
    Some("67108864:134217728".parse::<GossipRate>().unwrap())
}

/// Layer 2 generous enough that no test copy is over budget unless a test
/// sets its own.
fn layer2() -> Option<GossipRate> {
    Some("100000:100000".parse::<GossipRate>().unwrap())
}

/// The guard with both layers on, as it must run (a budget the caller set
/// is kept).
fn guarded(c: TransportConfig, vbf: VbfConfig) -> TransportConfig {
    let messages = c.gossip_budget.messages.or_else(layer2);
    let budget = GossipBudgetConfig { backpressure: layer1(), messages, ..c.gossip_budget };
    c.with_gossip_budget(budget).with_gossip_vbf(vbf)
}

/// Review B1 and R2: a flooding relay F, over its budget, sends 1,500
/// forged votes and then relays an honest vote M first. F's copies wait in
/// F's own queue on the blocking pool (none reaches B's engine unchecked,
/// and the forgeries never do); the honest copy of M from H, within budget,
/// is checked in H's queue and forwarded to C at once. B's engine gets M
/// once, verified, and F's later copy of M is not delivered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flooding_relay_cannot_hold_an_honest_copy_behind_its_queue() {
    let keys = Keys::new();
    let set = keys.set();
    let budget = GossipBudgetConfig { messages: Some("5:10".parse::<GossipRate>().unwrap()), ..Default::default() };
    let mut line = Line::new(|c, _| guarded(c.with_gossip_budget(budget), guard(set))).await;
    // H joins B and carries a vote through B to C.
    let mut h = publisher();
    h.dial(line.b_addr.clone()).unwrap();
    line.h = Some(h);
    let mut n = 0u64;
    let mut through = false;
    for _ in 0..40 {
        n += 1;
        let probe = keys.vote(200 + n, 0xb0, 3, None);
        if let Some(h) = line.h.as_mut() {
            let _ = h.behaviour_mut().gossipsub.publish(topic(), encode_gov5_gossip_message(&probe).unwrap());
        }
        if line.run_until(Duration::from_millis(500), |l| Line::count(&l.at_c, |m| is_vote(m, 200 + n, 3, 0xb0)) == 1, None).await {
            through = true;
            break;
        }
    }
    assert!(through, "H reaches C through B");
    let stats = line.b.gossip_vbf_stats().expect("the guard is on");
    // F floods past its budget, then relays M.
    for i in 0..1500u32 {
        let H2Message::Vote(mut v) = keys.forged(300, 0, 2) else { unreachable!() };
        v.block_hash = B256::left_padding_from(&i.to_be_bytes());
        line.publish(&H2Message::Vote(v));
    }
    let m = keys.vote(301, 0x77, 1, None);
    line.publish(&m);
    line.settle(Duration::from_millis(200)).await;
    // H's copy of M.
    let sent = tokio::time::Instant::now();
    if let Some(h) = line.h.as_mut() {
        let _ = h.behaviour_mut().gossipsub.publish(topic(), encode_gov5_gossip_message(&m).unwrap());
    }
    assert!(line.run_until(Duration::from_secs(10), |l| Line::count(&l.at_c, |x| is_vote(x, 301, 1, 0x77)) == 1, None).await);
    let took = sent.elapsed();
    assert!(took < Duration::from_millis(1000), "the honest copy was forwarded without waiting on F: {took:?}");
    // F's queue drains: every forgery checked (paused and resumed on the
    // way), none delivered. F's copy of M, if B read it before H's, is
    // checked too and not delivered again; if not, the router dropped it
    // as a duplicate.
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    let drained = |l: &Line| l.b.gossip_vbf_stats().is_some_and(|s| s.get(Reason::Unverified) >= 1400);
    assert!(line.run_until(Duration::from_secs(60), drained, None).await, "every forgery was checked");
    line.settle(Duration::from_millis(500)).await;
    assert_eq!(Line::count(&line.at_b, |x| is_vote(x, 301, 1, 0x77)), 1, "B's engine got M once");
    assert!(line.at_b.iter().filter(|(x, _)| is_vote(x, 301, 1, 0x77)).all(|(_, verified)| *verified), "verified");
    let forged_at_b = Line::count(&line.at_b, |x| matches!(x, H2Message::Vote(v) if v.view == 300));
    assert_eq!(forged_at_b, 0, "no over-budget forgery reaches B's engine");
    let parked = line.b.gossip_budget_stats().parked.load(relaxed);
    assert_eq!(parked, 0, "nothing is parked under the guard");
    let f = *line.a.local_peer_id();
    assert_eq!(stats.engine_checks_of(&f), 0, "F's flood cost B's engine task no check");
}

/// Sections 2-4 and amendment 2 A end to end: forgeries are neither
/// forwarded nor handed to B's engine; exactly two roots of an equivocating
/// signer are forwarded and all three reach B's engine, verified; a vote
/// with an invalid carried certificate reaches B's engine only; of three
/// Decides only the bound, verifying one is forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_verified_copies_are_forwarded_two_roots_at_most_and_local_delivery_is_kept() {
    let keys = Keys::new();
    let set = keys.set();
    let mut line = Line::new(|c, _| guarded(c, guard(set))).await;
    let stats = line.b.gossip_vbf_stats().expect("the guard is on");

    // Forgeries, then the first genuine root.
    for i in 0..10 {
        line.publish(&keys.forged(20, 0x10 + i, 2));
    }
    line.publish(&keys.vote(20, 1, 2, None));
    assert!(line.run_until(Duration::from_secs(10), |l| Line::count(&l.at_c, |m| is_vote(m, 20, 2, 1)) == 1, None).await);
    // The equivocating second root, then a third.
    line.publish(&keys.vote(20, 2, 2, None));
    assert!(line.run_until(Duration::from_secs(10), |l| Line::count(&l.at_c, |m| is_vote(m, 20, 2, 2)) == 1, None).await);
    line.publish(&keys.vote(20, 3, 2, None));
    assert!(line.run_until(Duration::from_secs(10), |l| Line::count(&l.at_b, |m| is_vote(m, 20, 2, 3)) == 1, None).await);
    // A valid signature with a forged carried TC.
    let H2Message::Vote(mut bad_tc) = keys.vote(21, 1, 3, Some(19)) else { unreachable!() };
    if let Some(tc) = bad_tc.high_tc.as_mut() {
        tc.view = 18;
    }
    line.publish(&H2Message::Vote(bad_tc));
    // Two unbound or unverified Decides, then the genuine one.
    line.publish(&keys.decide(22, 7, 8));
    let H2Message::Decide(mut forged) = keys.decide(22, 9, 9) else { unreachable!() };
    forged.commit_qc.aggregate_signature = keys.aggregate(&PROFILE.vote_message(22, B256::repeat_byte(9)), &[0, 1, 2]);
    line.publish(&H2Message::Decide(forged));
    line.publish(&keys.decide(22, 7, 7));
    line.settle(Duration::from_secs(3)).await;

    let forged_at = |seen: &Seen| Line::count(seen, |m| matches!(m, H2Message::Vote(v) if v.view == 20 && v.block_hash.0[0] >= 0x10));
    assert_eq!(forged_at(&line.at_b), 0, "a forgery never reaches B's engine");
    assert_eq!(forged_at(&line.at_c), 0, "nor C");
    assert_eq!(Line::count(&line.at_c, |m| is_vote(m, 20, 2, 3)), 0, "the third root is not forwarded");
    for hash in 1..=3 {
        assert_eq!(Line::count(&line.at_b, |m| is_vote(m, 20, 2, hash)), 1, "root {hash} reaches B's engine once");
    }
    assert!(line.at_b.iter().filter(|(m, _)| is_vote(m, 20, 2, 1)).all(|(_, verified)| *verified), "flagged verified");
    assert_eq!(Line::count(&line.at_b, |m| matches!(m, H2Message::Vote(v) if v.view == 21)), 1, "invalid cert: delivered");
    assert_eq!(Line::count(&line.at_c, |m| matches!(m, H2Message::Vote(v) if v.view == 21)), 0, "...not forwarded");
    let decides = |seen: &Seen| Line::count(seen, |m| matches!(m, H2Message::Decide(_)));
    assert_eq!(decides(&line.at_c), 1, "only the genuine Decide is forwarded");
    assert_eq!(decides(&line.at_b), 1, "and only it reaches B's engine");
    assert!(stats.get(Reason::Unverified) >= 12, "10 forged votes + 2 bad Decides");
    assert_eq!(stats.get(Reason::ThirdRoot), 1);
    assert_eq!(stats.get(Reason::CertInvalid), 1);
}

/// Amendment 2 B, the burned re-forward attack: one root, ever-higher
/// carried TCs from A. Without a map B forwards the first copy and two
/// re-forwards; with A mapped to the signer's index, A's later strictly
/// higher copies are still forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_signers_mapped_peer_alone_passes_the_two_reforwards() {
    let keys = Keys::new();
    for mapped in [false, true] {
        let set = keys.set();
        let mut line = Line::new(|c, a| {
            let c = guarded(c, guard(set));
            if mapped { c.with_member_index(a, 1) } else { c }
        })
        .await;
        for tc in 21..=25 {
            line.publish(&keys.vote(30, 1, 1, Some(tc)));
            let got = line
                .run_until(Duration::from_secs(10), |l| Line::count(&l.at_b, |m| is_vote(m, 30, 1, 1)) == (tc - 20) as usize, None)
                .await;
            assert!(got, "B's engine gets every strictly higher copy (section 4 b), tc {tc}");
        }
        line.settle(Duration::from_secs(2)).await;
        let forwarded = Line::count(&line.at_c, |m| is_vote(m, 30, 1, 1));
        let stats = line.b.gossip_vbf_stats().unwrap();
        if mapped {
            assert_eq!(forwarded, 5, "first + 2 re-forwards + 2 exempt");
            assert_eq!(stats.get(Reason::SignerExempt), 2);
        } else {
            assert_eq!(forwarded, 3, "first + 2 re-forwards");
            assert_eq!(stats.get(Reason::ReforwardsSpent), 2);
        }
    }
}

fn zero_weights() -> GossipScoring {
    GossipScoring {
        consensus_invalid_delivery_weight: 0.0,
        behaviour_penalty_weight: 0.0,
        slow_peer_weight: 0.0,
        ip_colocation_weight: 0.0,
    }
}

fn tight_budget() -> GossipBudgetConfig {
    GossipBudgetConfig { messages: Some("0.001:1".parse::<GossipRate>().unwrap()), ..Default::default() }
}

/// Amendment 3, test 1: with the consensus invalid-delivery weight at 0,
/// over-budget copies (an inbound-transform Err) and failed guard checks
/// leave A's score where it was. The same flood without the guard and a
/// weight of -1 lowers it, so the setting is what holds the score.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_over_budget_or_failed_copy_leaves_the_score_unchanged_at_weight_0() {
    let keys = Keys::new();
    for (guard_on, weight) in [(true, 0.0), (false, -1.0)] {
        let set = keys.set();
        let mut line = Line::build(|c, _| {
            let scoring = GossipScoring { consensus_invalid_delivery_weight: weight, ..zero_weights() };
            let c = c.with_gossip_budget(tight_budget()).with_gossip_scoring(scoring);
            if guard_on { guarded(c, guard(set)) } else { c }
        }, false)
        .await;
        let a = *line.a.local_peer_id();
        for i in 0..40u8 {
            line.publish(&keys.forged(40, i, 2));
            line.publish(&keys.vote(41, i, 3, None));
        }
        line.settle(Duration::from_secs(4)).await;
        let over = line.b.gossip_budget_stats().over_budget.load(std::sync::atomic::Ordering::Relaxed);
        assert!(over > 0, "the budget engaged");
        let score = line.b.gossip_peer_score(&a).expect("scoring is on");
        if guard_on {
            assert_eq!(score, 0.0, "weight 0: no penalty for over budget or failed checks");
        } else {
            assert!(score < 0.0, "weight -1 does penalise: {score}");
        }
    }
}

/// Amendment 3, test 2 (and amendment 2 C, review M2): the guard with any
/// non-zero penalising weight does not start, and the error names the
/// setting.
#[test]
fn the_guard_with_a_non_zero_weight_refuses_to_start() {
    let set = Keys::new().set();
    for (scoring, flag) in [
        (GossipScoring { consensus_invalid_delivery_weight: -1.0, ..zero_weights() }, FLAG_SCORE_INVALID),
        (GossipScoring { behaviour_penalty_weight: -10.0, ..zero_weights() }, FLAG_SCORE_BEHAVIOUR),
        (GossipScoring { slow_peer_weight: -0.2, ..zero_weights() }, n42_h2_net::vbf::FLAG_SCORE_SLOW_PEER),
        (GossipScoring { ip_colocation_weight: -5.0, ..zero_weights() }, n42_h2_net::vbf::FLAG_SCORE_IP_COLOCATION),
    ] {
        let config =
            guarded(TransportConfig::new(IDENTITY).with_profile1(profile1()), guard(set.clone())).with_gossip_scoring(scoring);
        match H2V4Transport::new(config) {
            Err(TransportError::Guard(why)) => assert!(why.contains(FLAG_VBF) && why.contains(flag), "{why}"),
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
    }
    // Without profile 1 the guard has nothing to run on.
    let config = guarded(TransportConfig::new(IDENTITY), guard(set));
    assert!(matches!(H2V4Transport::new(config), Err(TransportError::Guard(_))));
}

/// Coordinator ruling (P5) and review B2: the guard with layer 1 or layer
/// 2 off does not start, and the error names the flags.
#[test]
fn the_guard_without_either_layer_refuses_to_start() {
    use n42_h2_net::vbf::{FLAG_BACKPRESSURE, FLAG_MSG_BUDGET};
    let set = Keys::new().set();
    let base = || TransportConfig::new(IDENTITY).with_profile1(profile1());
    for (budget, flag) in [
        (GossipBudgetConfig { messages: layer2(), ..Default::default() }, FLAG_BACKPRESSURE),
        (GossipBudgetConfig { backpressure: layer1(), ..Default::default() }, FLAG_MSG_BUDGET),
        (GossipBudgetConfig::default(), FLAG_MSG_BUDGET),
    ] {
        let config = base().with_gossip_budget(budget).with_gossip_vbf(guard(set.clone()));
        match H2V4Transport::new(config) {
            Err(TransportError::Guard(why)) => assert!(why.contains(FLAG_VBF) && why.contains(flag), "{why}"),
            other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
        }
    }
    assert!(H2V4Transport::new(guarded(base(), guard(set))).is_ok());
}

/// Signature case 2 on the wire: B does not know the set of views >= 50.
/// A copy there, genuine or forged, reaches B's engine unverified and is
/// not forwarded; a known view is judged as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_the_guard_cannot_decide_reaches_the_engine_and_is_not_forwarded() {
    let keys = Keys::new();
    let set = keys.set();
    let mut line = Line::new(|c, _| {
        let mut vbf = guard(set);
        vbf.known_views = Some(n42_h2_net::vbf::KnownViews(Arc::new(|view| view < 50)));
        guarded(c, vbf)
    })
    .await;
    line.publish(&keys.vote(60, 1, 2, None));
    line.publish(&keys.forged(60, 2, 2));
    assert!(line.run_until(Duration::from_secs(10), |l| Line::count(&l.at_b, |m| matches!(m, H2Message::Vote(v) if v.view == 60)) == 2, None).await);
    line.publish(&keys.vote(40, 1, 2, None));
    assert!(line.run_until(Duration::from_secs(10), |l| Line::count(&l.at_c, |m| is_vote(m, 40, 2, 1)) == 1, None).await);
    line.settle(Duration::from_secs(1)).await;
    assert!(line.at_b.iter().filter(|(m, _)| matches!(m, H2Message::Vote(v) if v.view == 60)).all(|(_, verified)| !verified));
    assert_eq!(Line::count(&line.at_c, |m| matches!(m, H2Message::Vote(v) if v.view == 60)), 0, "undecided: not forwarded");
    assert_eq!(line.b.gossip_vbf_stats().unwrap().get(Reason::Undecided), 2);
}

/// Amendment 3, test 3: scores on non-consensus topics behave as on main.
/// rs's main runs without scoring: by default there is no score at all, and
/// with scoring on only the two consensus topics get parameters.
#[test]
fn non_consensus_topics_are_scored_as_on_main() {
    let t = H2V4Transport::new(TransportConfig::new(IDENTITY).with_profile1(profile1())).unwrap();
    assert_eq!(t.gossip_peer_score(&PeerId::random()), None, "main: no scoring");
    let consensus = [topic().hash(), n42_h2_net::h2_v4_topic().hash()];
    let (params, _) = n42_h2_net::vbf::score_params(&zero_weights(), consensus.clone());
    let mut scored: Vec<_> = params.topics.keys().cloned().collect();
    scored.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let mut want = consensus.to_vec();
    want.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(scored, want, "blocks, transactions and mobile topics carry no parameters");
}
