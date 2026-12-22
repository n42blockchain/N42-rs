// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The own execution layer's verdict on a proposed block, from the import's
//! channels to the leader's commit vote and its next proposal (profile 1).

use super::net_tests::header_qc;
use super::*;
use alloy_rpc_types_engine::PayloadStatusEnum;
use n42_h2_consensus::VoteRules;
use n42_h2_primitives::consensus::{ConsensusMessage as Msg, Decide, Vote, h2_v4_vote_signing_message};

fn attributes(context: &ProposalContext) -> PayloadAttributes {
    PayloadAttributes {
        timestamp: 1_700_000_000 + context.view,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Address::ZERO,
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        target_gas_limit: None,
        slot_number: None,
        mobile_registry_root: None,
    }
}

fn invalid() -> MockBehaviour {
    MockBehaviour { new_payload_status: PayloadStatusEnum::Invalid { validation_error: "bad".into() }, ..Default::default() }
}

fn syncing() -> MockBehaviour {
    MockBehaviour { new_payload_status: PayloadStatusEnum::Syncing, ..Default::default() }
}

/// The leader of view 1 among four, its execution layer answering
/// `behaviour`, after it proposed; and the block. The rules are set on the
/// engine alone: the mock cannot build a header the rest of profile 1 takes.
async fn proposed(rules: VoteRules, behaviour: MockBehaviour, retries: usize) -> (Rig, B256) {
    let (keys, set) = keys(4);
    let probe = node_in(&keys, &set, 0, None).await;
    let leader = probe.svc.engine.current_leader_index() as usize;
    drop(probe);
    let mut rig = node_in(&keys, &set, leader, None).await;
    rig.el.set_behaviour(behaviour);
    rig.svc = rig.svc.with_payload_attributes(|context| Some(attributes(&context)));
    rig.svc.engine.set_vote_rules(rules);
    rig.svc.driver.set_own_import_backoff(vec![Duration::from_millis(20); retries]);
    let mut events = Vec::new();
    within(rig.svc.propose_if_leader(&mut events)).await.expect("proposed");
    let block = rig
        .svc
        .outbox
        .iter()
        .find_map(|m| match m {
            Msg::Proposal(p) => Some(p.block_hash),
            _ => None,
        })
        .expect("the proposal does not wait for the verdict");
    assert_eq!(rig.svc.engine.last_voted_view(), 1, "nor does the Round-1 vote");
    (rig, block)
}

/// The followers' votes for `block`, and the outputs they cause (the
/// durable write among them).
async fn quorum(rig: &mut Rig, block: B256) {
    let message = h2_v4_vote_signing_message(ID, 1, block);
    let me = rig.svc.engine.my_index();
    for voter in (0..4u32).filter(|i| *i != me) {
        let vote = Vote { view: 1, block_hash: block, voter, signature: rig.keys[voter as usize].sign_h2_v4(&message) };
        rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Vote(vote))).expect("a vote");
    }
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    assert_eq!(rig.svc.engine.locked_qc().block_hash, block, "the PrepareQC formed");
}

/// The next own import's end, handled as the loop does.
async fn own_import_ends(rig: &mut Rig) {
    let mut events = Vec::new();
    let mut imports = rig.svc.own_imports.take().expect("channel");
    let mut ends = rig.svc.own_import_ends.take().expect("channel");
    within(async {
        tokio::select! {
            hash = imports.recv() => rig.svc.on_own_import(hash.expect("open"), &mut events).await,
            end = ends.recv() => rig.svc.on_own_import_end(end.expect("open"), &mut events).await,
        }
    })
    .await
    .expect("handled");
    rig.svc.own_imports = Some(imports);
    rig.svc.own_import_ends = Some(ends);
}

/// Run A of R18, member 3: the import is refused, then the PrepareQC forms
/// and the block is durable. No commit vote, no build ahead on the block, and
/// in its next view the leader proposes nothing, on it or on another parent.
#[tokio::test]
async fn an_invalid_own_import_withholds_the_commit_vote_and_the_next_proposal() {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
    assert!(rig.svc.imported.contains(&block), "counted as imported from the proposal on");
    own_import_ends(&mut rig).await;
    assert!(rig.svc.engine.own_block_refused(&block));
    assert!(!rig.svc.imported.contains(&block), "and no longer once it is refused");
    quorum(&mut rig, block).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "no commit vote after INVALID");

    let me = rig.svc.engine.my_index();
    let view = (2..10).find(|v| rig.svc.engine.leader_of_view(*v) == me).expect("a view it leads");
    // The others commit the block without this node: its view moves on.
    let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view - 1, block, block);
    let commit_qc = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("an engine QC");
    let decide = Decide { view: view - 1, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
    rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Decide(decide))).expect("the Decide");
    assert_eq!(rig.svc.engine.current_view(), view);
    assert_eq!(rig.svc.engine.last_committed_qc().block_hash, block, "an INVALID here does not stop a commit");
    rig.svc.outbox.clear();
    let calls = rig.el.calls().len();
    within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
    within(rig.svc.prepare_next_build(block, false)).await;
    assert_eq!(rig.svc.proposed_view, Some(view), "not tried again in the view");
    assert!(!rig.svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(_))), "silent");
    assert_eq!(rig.el.calls().len(), calls, "no build asked for: {:?}", rig.el.calls());
    assert_eq!(rig.svc.proposal_parent(), block, "the lock is still the parent");
}

/// SYNCING is no verdict: the vote is held through the retries, and the
/// VALID that ends them casts it.
#[tokio::test]
async fn a_late_valid_own_import_releases_the_commit_vote() {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, syncing(), 200).await;
    quorum(&mut rig, block).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    within(rig.svc.drain_own_import_reports(&mut Vec::new())).await.expect("ok");
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "durable, no verdict: held");
    rig.el.set_behaviour(MockBehaviour::default());
    own_import_ends(&mut rig).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1, "VALID: cast");
}

/// The retries run out without a verdict: still held, and not refused.
#[tokio::test]
async fn an_own_import_that_never_gets_a_verdict_neither_votes_nor_refuses() {
    for behaviour in [syncing(), MockBehaviour { new_payload_error: Some("down".into()), ..Default::default() }] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, behaviour, 2).await;
        own_import_ends(&mut rig).await;
        quorum(&mut rig, block).await;
        assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "held");
        assert!(!rig.svc.engine.own_block_refused(&block), "not taken for an INVALID");
        // Asked for again, the block is really executed, not taken as
        // imported because this node proposed it.
        assert!(!rig.svc.imported.contains(&block));
    }
}

/// Good path: VALID and the durable write there, the vote is cast inside the
/// drain that handles the PrepareQC's outputs; no further step is needed.
#[tokio::test]
async fn a_valid_own_import_first_casts_the_vote_in_the_same_drain() {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, MockBehaviour::default(), 0).await;
    own_import_ends(&mut rig).await;
    quorum(&mut rig, block).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1);
}

/// While the own import runs, `imported` is not evidence: another leader's
/// proposal of the block asks for its execution and gets the answer when the
/// import has one, never before.
#[tokio::test]
async fn an_unanswered_own_block_is_not_imported_for_another_leaders_proposal() {
    for (last, evidence) in [(MockBehaviour::default(), true), (invalid(), false)] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, syncing(), 200).await;
        let mut events = Vec::new();
        within(rig.svc.handle_output(EngineOutput::ExecuteBlock(block), &mut events)).await.expect("asked");
        assert!(!rig.svc.engine.has_imported_block(&block), "no evidence before the verdict");
        rig.el.set_behaviour(last);
        own_import_ends(&mut rig).await;
        within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
        assert_eq!(rig.svc.engine.has_imported_block(&block), evidence);
    }
}

/// An ExecuteBlock for the own block that the loop handles between the
/// engine taking it and its import starting (`send_own_proposal`) is not
/// answered from `imported` either.
#[tokio::test]
async fn an_ask_handled_before_the_own_import_starts_waits_for_its_verdict() {
    let (keys, set) = keys(4);
    let mut own = None;
    // The mock builds the same block twice: the first run names it.
    for ask in [false, true] {
        let probe = node_in(&keys, &set, 0, None).await;
        let leader = probe.svc.engine.current_leader_index() as usize;
        drop(probe);
        let mut rig = node_in(&keys, &set, leader, None).await;
        rig.el.set_behaviour(syncing());
        rig.svc = rig.svc.with_payload_attributes(|context| Some(attributes(&context)));
        rig.svc.engine.set_vote_rules(VoteRules::PROFILE1);
        // The ask is the next output; the engine's own go to the old channel.
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let engine_outputs = std::mem::replace(&mut rig.svc.outputs, rx);
        if let (true, Some(block)) = (ask, own) {
            tx.try_send(EngineOutput::ExecuteBlock(block)).expect("room");
        }
        within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("proposed");
        let block = *rig.svc.own_unanswered.keys().next().expect("an own block, unanswered");
        assert_eq!(*own.get_or_insert(block), block, "the same block");
        assert_eq!(rig.svc.own_unanswered[&block], ask, "the ask is kept for the verdict");
        assert!(!rig.svc.engine.has_imported_block(&block), "no evidence before the verdict");
        drop(engine_outputs);
    }
}

/// The others commit an own block this node's layer calls INVALID: voting
/// halts whichever came first, whatever the layer answers to the commit's
/// forkchoice, and after a SYNCING the block is executed again. Off profile 1
/// (`VoteRules::TODAY`), as before, only an INVALID forkchoice halts.
#[tokio::test]
async fn a_refused_own_block_the_others_commit_halts_voting_in_both_orders() {
    let refused = PayloadStatusEnum::Invalid { validation_error: "links to previously rejected block".into() };
    for rules in [VoteRules::TODAY, VoteRules::PROFILE1] {
        for verdict_first in [true, false] {
            for (forkchoice, halt) in [(refused.clone(), Some("commit_invalid")), (PayloadStatusEnum::Syncing, rules.leader_commit_needs_own_verdict().then_some("commit_invalid"))] {
                let again = forkchoice == PayloadStatusEnum::Syncing;
                let behaviour = MockBehaviour { forkchoice_status: forkchoice, ..invalid() };
                let (mut rig, block) = proposed(rules, behaviour, 0).await;
                rig.svc.remember_imported(ID.genesis_hash);
                let mut events = Vec::new();
                if verdict_first {
                    own_import_ends(&mut rig).await;
                }
                let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], 1, block, block);
                let commit_qc = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("an engine QC");
                let decide = Decide { view: 1, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
                rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Decide(decide))).expect("the Decide");
                within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
                if !verdict_first {
                    own_import_ends(&mut rig).await;
                }
                within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
                rig.svc.check_local_faults().expect("a halt is not fatal");
                let case = format!("{rules:?}, verdict first {verdict_first}");
                assert_eq!(rig.svc.voting_halted(), halt, "{case}");
                assert_eq!(rig.svc.engine.last_committed_qc().block_hash, block, "{case}: the commit stands");
                if again && verdict_first && rules.leader_commit_needs_own_verdict() {
                    let sent = rig.el.calls().iter().filter(|c| matches!(c, ElCall::NewPayload(h) if *h == block)).count();
                    assert_eq!(sent, 2, "{case}: executed again");
                }
                if halt.is_some() {
                    rig.svc.outbox.clear();
                    rig.svc.engine.on_timeout().expect("ok");
                    within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
                    assert!(!rig.svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_))), "{case}: no Timeout signed");
                }
            }
        }
    }
}

/// A commit vote held for the verdict does not go out after a voting halt.
#[tokio::test]
async fn a_held_commit_vote_does_not_outlive_a_voting_halt() {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, syncing(), 200).await;
    quorum(&mut rig, block).await;
    rig.svc.engine.halt_voting("commit_invalid");
    rig.el.set_behaviour(MockBehaviour::default());
    own_import_ends(&mut rig).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0);
}

/// Off profile 1 nothing changes: the vote goes with the PrepareQC and the
/// refused block still counts as imported.
#[tokio::test]
async fn other_chains_keep_the_optimistic_commit_vote() {
    let (mut rig, block) = proposed(VoteRules::TODAY, invalid(), 0).await;
    own_import_ends(&mut rig).await;
    quorum(&mut rig, block).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1);
    assert!(rig.svc.imported.contains(&block));
    assert!(!rig.svc.engine.own_block_refused(&block));
}
