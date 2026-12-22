// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! n42-ra's header-rule review (2026-12-22), item 1: a profile-1 block whose
//! `parentBeaconRoot` is empty (absent, `None`; RLP `0x80` in its slot) is
//! refused before this node votes, on the body road and at the vote gate.

use super::*;
use n42_h2_primitives::consensus::{ConsensusMessage, Proposal, h2_v4_proposal_signing_message};

const P1_GAS_LIMIT: u64 = 480_000_000;

fn schedule_of(rig: &Rig) -> n42_h2_consensus::ProposerSchedule {
    n42_h2_consensus::ProposerSchedule {
        validators: rig
            .keys
            .iter()
            .enumerate()
            .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
                address: Address::with_last_byte(0x10 + i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect(),
        leader_tenure: 1,
    }
}

/// A sealed profile-1 block 1 on genesis for `view`, with `beacon_root`.
fn p1_block(
    rig: &Rig,
    schedule: &n42_h2_consensus::ProposerSchedule,
    view: u64,
    beacon_root: Option<B256>,
) -> (B256, Header, alloy_primitives::Bytes) {
    let proposer = schedule.proposer(view).expect("a proposer").clone();
    let key = rig.keys.iter().find(|k| k.public_key() == proposer.bls_public_key).expect("the proposer's key");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    let mut header = n42_h2_consensus::N42Header::from(alloy_consensus::Header {
        parent_hash: ID.genesis_hash,
        number: 1,
        beneficiary: proposer.address,
        gas_limit: P1_GAS_LIMIT,
        timestamp: now,
        base_fee_per_gas: Some(1_000_000_000),
        ommers_hash: B256::ZERO,
        withdrawals_root: Some(n42_h2_consensus::GOV5_NIL_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: beacon_root,
        requests_hash: Some(n42_h2_consensus::PROFILE1_REQUESTS_HASH),
        extra_data: n42_h2_consensus::HeaderExtra::for_view(view).encode(),
        ..Default::default()
    });
    header.slot_number = Some(1);
    header.mobile_registry_root = Some(B256::ZERO);
    n42_h2_consensus::seal_header(&mut header, key).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, alloy_primitives::Bytes::from(rlp))
}

async fn p1_follower() -> (Rig, n42_h2_consensus::ProposerSchedule, usize) {
    let (keys, set) = keys(4);
    let probe = node_in(&keys, &set, 0, None).await;
    let leader = probe.svc.engine.current_leader_index() as usize;
    drop(probe);
    let me = (0..4).find(|i| *i != leader).expect("a follower");
    let mut rig = node_in(&keys, &set, me, None).await;
    let schedule = schedule_of(&rig);
    let rules = n42_h2_consensus::HeaderRules::profile1(
        P1_GAS_LIMIT,
        n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES,
        Some(schedule.clone()),
    );
    let svc = rig.svc;
    rig.svc = svc
        .with_header_profile(HeaderProfile::Gov5H2)
        .with_header_rules(rules)
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    (rig, schedule, leader)
}

fn propose(rig: &mut Rig, leader: usize, block: B256) {
    let signature = rig.keys[leader].sign_h2_v4(&h2_v4_proposal_signing_message(ID, 1, block, B256::ZERO));
    let proposal = Proposal {
        view: 1,
        block_hash: block,
        justify_qc: n42_h2_primitives::consensus::QuorumCertificate::genesis(),
        proposer: leader as u32,
        signature,
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    };
    rig.svc.engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal))).expect("the proposal");
}

async fn drain(rig: &mut Rig) {
    let mut events = Vec::new();
    for _ in 0..6 {
        within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    }
}

#[tokio::test]
async fn hdr_rules_a_profile1_block_without_parent_beacon_root_is_refused_before_the_vote() {
    let (mut rig, schedule, leader) = p1_follower().await;
    let (hash, header, rlp) = p1_block(&rig, &schedule, 1, None);
    assert_eq!(header.parent_beacon_block_root, None);
    // The empty root survives the header's RLP (0x80 in element 20).
    let decoded = n42_h2_consensus::decode_block_body_header(&rlp, HeaderProfile::Gov5H2).expect("decodes");
    assert_eq!(decoded.0, hash);
    assert_eq!(decoded.1.parent_beacon_block_root, None);

    // The rules alone: B5.
    let err = n42_h2_consensus::validate_profile1_header(&header, &rig.svc.header_rules).expect_err("B5");
    assert!(err.to_string().contains("parentBeaconRoot"), "{err}");

    // The body road: refused, not kept, not imported.
    let refused = rig.svc.accept_body_once(rlp.clone()).expect_err("refused on the body road");
    assert!(refused.to_string().contains("parentBeaconRoot"), "{refused}");
    assert!(!rig.svc.body_store.contains_key(&hash));

    // The proposal for it: no vote, whatever is drained.
    propose(&mut rig, leader, hash);
    drain(&mut rig).await;
    assert_eq!(rig.svc.engine.last_voted_view(), 0, "no vote for the block");
    assert!(!rig.el.calls().iter().any(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == hash)));

    // The vote gate, with the header held as if learned on another road:
    // refused for B5 on every vote road (vote_refusal).
    rig.svc.remember_block(hash, &header);
    let reason = rig.svc.vote_refusal(&hash).expect("the vote gate refuses");
    assert!(reason.contains("parentBeaconRoot"), "{reason}");
    // And the engine's import events for it, through the driver's road.
    let mut events = Vec::new();
    for event in [ConsensusEvent::BlockChecked(hash), ConsensusEvent::BlockImported(hash)] {
        rig.svc
            .apply_driver_action(n42_h2_execution::DriverAction::Consensus(Box::new(event)), &mut events)
            .expect("applied");
    }
    drain(&mut rig).await;
    assert_eq!(rig.svc.engine.last_voted_view(), 0, "still no vote");
}

/// The control: the same block with a parentBeaconRoot passes the rules,
/// the body road and the vote gate.
#[tokio::test]
async fn hdr_rules_the_same_profile1_block_with_parent_beacon_root_passes_the_gate() {
    let (mut rig, schedule, _) = p1_follower().await;
    let (hash, header, rlp) = p1_block(&rig, &schedule, 1, Some(B256::ZERO));
    n42_h2_consensus::validate_profile1_header(&header, &rig.svc.header_rules).expect("the rules hold");
    rig.svc.accept_body_once(rlp).expect("taken on the body road");
    assert_eq!(rig.svc.vote_refusal(&hash), None);
}
