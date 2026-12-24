// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The own clock on a Profile-1 node: the slot a proposal is stamped with
//! after a standstill, and what is said of a proposal ahead of this clock.

use super::checks_tests::tc;
use super::entry_lock_tests::Recording;
use super::unnamed_tests::Stage;
use super::*;
use alloy_rpc_types_engine::PayloadAttributes;
use n42_h2_consensus::SlotGrid;
use n42_h2_primitives::consensus::ConsensusMessage;

const HOURS: u64 = 2 * 3_600 * 1000;
const TENURE: u64 = 8;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("now").as_millis() as u64
}

/// Attributes stamped with the slot of the context, as a node's builder does.
fn slot_attributes(timestamp: u64) -> PayloadAttributes {
    PayloadAttributes {
        timestamp,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Address::ZERO,
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        target_gas_limit: None,
        slot_number: None,
        mobile_registry_root: None,
    }
}

/// On a grid of 1 s, the genesis block (stamped hours ago) at hand; the
/// builder stamps the slot it is told.
fn on_a_grid(rig: &mut Rig) {
    rig.el.set_behaviour(MockBehaviour { stamp_attributes: true, ..Default::default() });
    let genesis_time = now_ms() / 1000 - 3 * 3_600;
    let svc = &mut rig.svc;
    svc.engine.set_leader_tenure(TENURE);
    svc.header_rules = svc.header_rules.clone().with_slot_grid(SlotGrid::from_interval_ms(genesis_time, 1_000));
    svc.payload_attributes = Some(Arc::new(|context: ProposalContext| {
        Some(slot_attributes(context.slot_time.expect("a slot")))
    }));
    let (_, mut header, _) = block(1, B256::ZERO);
    header.number = 0;
    header.timestamp = genesis_time;
    svc.remember_block(ID.genesis_hash, &header);
}

/// The leader of the views 1 and 2 of four members, in view 1.
async fn leader() -> Rig {
    let (keys, set) = keys(4);
    for index in 0..4 {
        let mut rig = Box::pin(node_in(&keys, &set, index, None)).await;
        on_a_grid(&mut rig);
        if rig.svc.engine.is_leader_for_view(1) && rig.svc.engine.is_leader_for_view(2) {
            return rig;
        }
    }
    panic!("a tenure of {TENURE} has one leader for the views 1 and 2");
}

/// The slot of (genesis, `view`) was chosen this long ago.
fn age(rig: &Rig, view: u64, by_ms: u64) -> u64 {
    let start = now_ms() / 1000 * 1000 - by_ms;
    rig.svc.proposal_slots.0.lock().expect("slots").insert((ID.genesis_hash, view), start);
    start
}

/// The fleet timed out of view 1 on the genesis QC.
async fn enter_view_2(rig: &mut Rig) {
    let tc = wire_bridge::tc_to_engine(&tc(rig, 1), 4).expect("a TC");
    rig.svc.engine.adopt_embedded_tc(&tc).expect("adopted");
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    assert_eq!(rig.svc.engine.current_view(), 2);
}

async fn propose(rig: &mut Rig) {
    within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
}

/// The blocks proposed in view 2, with their times in ms.
fn proposed(rig: &Rig) -> Vec<(B256, u64)> {
    let hashes = rig.svc.outbox.iter().filter_map(|m| match m {
        ConsensusMessage::Proposal(p) if p.view == 2 => Some(p.block_hash),
        _ => None,
    });
    hashes.map(|hash| (hash, rig.svc.block_headers[&hash].timestamp * 1000)).collect()
}

fn builds(rig: &Rig) -> usize {
    rig.el.calls().iter().filter(|call| matches!(call, ElCall::ResolvePayload(_))).count()
}

fn is_now(at_ms: u64) -> bool {
    at_ms.abs_diff(now_ms()) <= 10_000
}

/// The slot of view 2 was chosen for a build ahead in view 1, and a block was
/// built with it. The fleet stood still for hours, then the TC of view 1
/// arrives: the proposal of view 2 carries a slot of now, and the block built
/// ahead is not used.
#[tokio::test]
async fn after_a_standstill_the_proposal_carries_a_slot_of_now() {
    let mut rig = leader().await;
    let old = age(&rig, 2, HOURS);
    rig.svc.driver.prepare_build_on(ID.genesis_hash, slot_attributes(old / 1000)).await.expect("prepared");
    enter_view_2(&mut rig).await;
    propose(&mut rig).await;

    let proposals = proposed(&rig);
    assert_eq!(proposals.len(), 1, "one proposal in the view");
    assert!(is_now(proposals[0].1), "stamped {} ms ago", now_ms().saturating_sub(proposals[0].1));

    // Asked again, also with its guard cleared: no second block in the view.
    let built = builds(&rig);
    age(&rig, 2, HOURS);
    rig.svc.proposed_view = None;
    propose(&mut rig).await;
    assert_eq!((proposed(&rig), builds(&rig)), (proposals, built));
}

/// A build ahead asked for after the standstill is for a slot of now too.
#[tokio::test]
async fn a_build_ahead_after_a_standstill_is_for_a_slot_of_now() {
    let mut rig = leader().await;
    age(&rig, 2, HOURS);
    within(rig.svc.prepare_next_build(ID.genesis_hash, false)).await;
    assert!(is_now(rig.svc.proposal_slots.remembered(&ID.genesis_hash, 2).expect("a slot")));
}

/// A slot up to 60 s old stays: the block built ahead for it is still the one.
#[tokio::test]
async fn a_slot_of_the_last_minute_is_kept() {
    let mut rig = leader().await;
    let old = age(&rig, 2, 50_000);
    enter_view_2(&mut rig).await;
    propose(&mut rig).await;
    assert_eq!(proposed(&rig).iter().map(|p| p.1).collect::<Vec<_>>(), [old]);
}

/// Once the self-vote of the view is on record the slot stays, whatever its
/// age: the block of the view is the one of that slot.
#[tokio::test]
async fn a_reserved_slot_is_kept_whatever_its_age() {
    let mut rig = leader().await;
    enter_view_2(&mut rig).await;
    assert!(rig.svc.engine.reserve_proposal().expect("recorded"));
    let old = age(&rig, 2, HOURS);
    propose(&mut rig).await;
    assert_eq!(proposed(&rig).iter().map(|p| p.1).collect::<Vec<_>>(), [old]);
    assert_eq!(rig.svc.proposal_slots.remembered(&ID.genesis_hash, 2), Some(old));
}

/// A restart after the self-vote was recorded: the slot is gone with the
/// process, the vote is not. No slot is chosen and nothing is built or
/// proposed in the view, whether or not a block of it had left.
#[tokio::test]
async fn after_a_restart_a_reserved_view_gets_no_second_block() {
    let mut before = leader().await;
    enter_view_2(&mut before).await;
    assert!(before.svc.engine.reserve_proposal().expect("recorded"));
    let voted = before.svc.engine.last_voted_view();
    assert_eq!(voted, 2);

    let (keys, set) = keys(4);
    let index = {
        let mut found = None;
        for index in 0..4 {
            let mut rig = Box::pin(node_in(&keys, &set, index, None)).await;
            on_a_grid(&mut rig);
            if rig.svc.engine.is_leader_for_view(2) {
                found = Some(index);
            }
        }
        found.expect("a leader")
    };
    for (last_voted, proposals) in [(voted, 0), (1, 1)] {
        let mut rig = Box::pin(node_in(&keys, &set, index, None)).await;
        let (tx, rx) = mpsc::channel::<EngineOutput>(256);
        let genesis = QuorumCertificate::genesis;
        let epochs = n42_h2_consensus::EpochManager::new(set.clone());
        let mut engine = ConsensusEngine::with_recovered_state(
            index as u32, keys[index].clone(), epochs, 1_000, 4_000, tx, 2, genesis(), genesis(), 0, last_voted,
        );
        engine.enable_h2_v4_signing(ID);
        engine.set_genesis_block(ID.genesis_hash);
        rig.svc.engine = engine;
        rig.svc.outputs = rx;
        on_a_grid(&mut rig);
        propose(&mut rig).await;
        assert_eq!(proposed(&rig).len(), proposals, "last voted in {last_voted}");
        assert_eq!(builds(&rig), proposals);
        assert_eq!(rig.svc.proposal_slots.remembered(&ID.genesis_hash, 2).is_some(), proposals == 1);
    }
}

const AHEAD: &str = "the proposal is ahead of this node's clock";

/// A block of `view` on the base, stamped `ahead_s` ahead of this clock.
fn block_ahead(stage: &Stage, view: u64, ahead_s: u64) -> (B256, Header, alloy_primitives::Bytes) {
    let mut header = super::unnamed_tests::unsealed(&stage.schedule, stage.base.0, Some(&stage.base.1), view, 0);
    header.timestamp = now_ms() / 1000 + ahead_s;
    let leader = super::unnamed_tests::schedule_index(&stage.schedule, view);
    n42_h2_consensus::seal_header(&mut header, &stage.rig.keys[leader]).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, rlp.into())
}

/// The lines of `text` that hold `what`.
fn said(text: &str, what: &str) -> Vec<String> {
    text.lines().filter(|line| line.contains(what)).map(str::to_owned).collect()
}

/// The block's import ends again and again, as at each retry.
fn retried(stage: &mut Stage, block: B256) {
    for _ in 0..3 {
        let action = DriverAction::Consensus(Box::new(ConsensusEvent::BlockImported(block)));
        stage.rig.svc.apply_driver_action(action, &mut Vec::new()).expect("applied");
    }
}

/// A proposal an hour ahead of this clock is named once in its view, in ms and
/// with what to look at, however often its block is tried; a block nobody
/// proposed is not; the next view's proposal is named again.
#[tokio::test]
async fn a_proposal_ahead_of_the_clock_is_named_once_a_view() {
    let mut stage = Box::pin(Stage::at_view_2(TENURE)).await;
    let block = block_ahead(&stage, 2, 3_600);
    let log = Recording::start();
    stage.deliver(&block).await;
    retried(&mut stage, block.0);
    assert!(said(&log.take(), AHEAD).is_empty(), "no proposal names it");

    let base = (1, stage.base.0);
    stage.propose(2, block.0, base).await;
    retried(&mut stage, block.0);
    let text = log.take();
    let lines = said(&text, AHEAD);
    assert_eq!(lines.len(), 1, "{text}");
    let line = &lines[0];
    assert!(line.contains(" WARN ") && line.contains("check this host's clock"), "{line}");
    assert!(line.contains("view=2") && line.contains("bound_ms=2000"), "{line}");
    let ahead: u64 = line.split("ahead_ms=").nth(1).expect("ms").split(' ').next().expect("ms").parse().expect("ms");
    assert!((3_570_000..=3_600_000).contains(&ahead), "{ahead}");
    assert!(said(&text, "block's header refused").is_empty(), "{text}");
    assert!(stage.rig.svc.engine.last_voted_view() < 2, "no vote");

    stage.time_out(2, base).await;
    let next = block_ahead(&stage, 3, 3_600);
    stage.deliver(&next).await;
    stage.propose(3, next.0, base).await;
    retried(&mut stage, next.0);
    assert_eq!(said(&log.take(), AHEAD).len(), 1, "the next view");
}

/// Within the bound nothing is said, and the vote leaves.
#[tokio::test]
async fn a_proposal_within_the_bound_is_not_named() {
    let mut stage = Box::pin(Stage::at_view_2(TENURE)).await;
    let block = block_ahead(&stage, 2, 1);
    let base = (1, stage.base.0);
    let log = Recording::start();
    stage.deliver(&block).await;
    stage.propose(2, block.0, base).await;
    stage.drain().await;
    assert!(said(&log.take(), AHEAD).is_empty());
    assert_eq!(stage.rig.svc.engine.last_voted_view(), 2);
}

/// A refusal of another kind is said as before.
#[tokio::test]
async fn another_refusal_keeps_its_line() {
    let mut stage = Box::pin(Stage::at_view_2(TENURE)).await;
    let log = Recording::start();
    let unknown = B256::repeat_byte(0x44);
    let refusal = stage.rig.svc.vote_refusal(&unknown).expect("no header held");
    stage.rig.svc.note_vote_refused(unknown, &refusal, "no vote");
    let text = log.take();
    let lines = said(&text, "block's header refused; no vote");
    assert!(lines.len() == 1 && lines[0].contains(" WARN "), "{text}");
}
