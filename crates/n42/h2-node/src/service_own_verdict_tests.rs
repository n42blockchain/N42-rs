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

async fn decided(rig: &mut Rig, view: u64, block: B256) {
    let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, block, block);
    let commit_qc = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("an engine QC");
    let decide = Decide { view, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
    rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Decide(decide))).expect("the Decide");
}

async fn drained(rig: &mut Rig) {
    for _ in 0..4 {
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    rig.svc.check_local_faults().expect("a halt is not fatal");
}

/// The own import INVALID, then the block asked for again and answered as
/// `again` says.
async fn refused_then(again: MockBehaviour) -> (Rig, B256) {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
    rig.svc.remember_imported(ID.genesis_hash);
    own_import_ends(&mut rig).await;
    rig.el.set_behaviour(again);
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(block), &mut Vec::new())).await.expect("asked");
    drained(&mut rig).await;
    assert!(rig.svc.imported.contains(&block), "VALID");
    (rig, block)
}

/// INVALID, VALID, commit. A new execution lifts the INVALID: the commit does
/// not halt and the node builds on the block, but casts no vote on it. A
/// VALID for a block the layer merely holds lifts nothing.
#[tokio::test]
async fn only_a_new_execution_lifts_an_invalid_and_never_for_a_vote() {
    for executed in [true, false] {
        let (mut rig, block) = refused_then(MockBehaviour { valid_without_execution: !executed, ..Default::default() }).await;
        assert_eq!(rig.svc.refused_own[0].reason, "bad", "the layer's own reason is kept");
        assert_eq!(rig.svc.engine.own_block_refused(&block), !executed);
        assert!(rig.svc.engine.own_block_barred(&block));
        quorum(&mut rig, block).await;
        drained(&mut rig).await;
        assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "no commit vote, whatever VALID it was");

        let me = rig.svc.engine.my_index();
        let view = (2..10).find(|v| rig.svc.engine.leader_of_view(*v) == me).expect("a view it leads");
        decided(&mut rig, view - 1, block).await;
        drained(&mut rig).await;
        assert_eq!(rig.svc.voting_halted(), (!executed).then_some("commit_invalid"), "executed {executed}");
        rig.svc.outbox.clear();
        within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
        assert_eq!(rig.svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(_))), executed, "a proposal on the block");
    }
}

/// INVALID, commit, VALID: the halt stays, also when the VALID is heard
/// before the loop has judged the commit.
#[tokio::test]
async fn a_valid_after_the_commit_does_not_lift_the_halt() {
    for same_step in [false, true] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
        rig.svc.remember_imported(ID.genesis_hash);
        own_import_ends(&mut rig).await;
        // The layer lacks the block, so its commit is SYNCING.
        rig.el.set_behaviour(MockBehaviour { forkchoice_status: PayloadStatusEnum::Syncing, ..Default::default() });
        decided(&mut rig, 1, block).await;
        if same_step {
            // Executed and accepted, all before the commit is handled.
            rig.el.note_executed(block);
            rig.svc.remember_imported(block);
        }
        drained(&mut rig).await;
        assert!(rig.svc.imported.contains(&block), "followed");
        assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "same step {same_step}");
        assert!(rig.svc.engine.own_block_refused(&block), "not lifted");
        assert!(rig.svc.refused_own.iter().all(|refused| refused.now == OwnRefusal::Stands), "the VALID was judged");
    }
}

/// A second INVALID after a lifted one stands again.
#[tokio::test]
async fn an_invalid_after_a_lifted_one_halts_at_the_commit() {
    let (mut rig, block) = refused_then(MockBehaviour::default()).await;
    assert!(!rig.svc.engine.own_block_refused(&block));
    rig.svc.note_own_refusal(block, "again", false);
    assert!(rig.svc.engine.own_block_refused(&block));
    assert_eq!(rig.svc.refused_own[0].reason, "bad", "the first reason stays");
    decided(&mut rig, 1, block).await;
    drained(&mut rig).await;
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"));
}

fn commit_qc_of(rig: &Rig, view: u64, block: B256) -> n42_h2_primitives::consensus::QuorumCertificate {
    let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, block, block);
    wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("an engine QC")
}

/// The commit becomes known without an output of this engine, while a
/// VALID that lifts nothing is still unjudged: the same drain judges it and
/// halts, and no further Timeout is signed.
#[tokio::test]
async fn a_commit_without_an_output_halts_in_the_drain_that_judges_the_valid() {
    for by_qc in [true, false] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
        own_import_ends(&mut rig).await;
        drained(&mut rig).await;
        rig.svc.remember_imported(block);
        assert_eq!(rig.svc.refused_own[0].now, OwnRefusal::ValidHeard { committed: false, failed: None });
        if by_qc {
            let commit_qc = commit_qc_of(&rig, 1, block);
            rig.svc.sync_note_commit(Some(1), &commit_qc, &mut Vec::new());
        } else {
            rig.svc.refused_own[0].certified = true;
        }
        assert_eq!(rig.svc.voting_halted(), None);
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
        assert_eq!(rig.svc.refused_own[0].now, OwnRefusal::Stands, "no new execution on record");
        assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "by a QC {by_qc}");
        rig.svc.outbox.clear();
        rig.svc.engine.on_timeout().expect("ok");
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
        assert!(!rig.svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_))), "no Timeout signed");
    }
}

/// The commit of a child that is not imported here ends early in
/// `handle_output`; it commits the refused own block below it all the same.
#[tokio::test]
async fn the_commit_of_an_unimported_child_halts_at_once() {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
    own_import_ends(&mut rig).await;
    drained(&mut rig).await;
    let (child, header, _) = super::block(2, block);
    rig.svc.remember_block(child, &header);
    decided(&mut rig, 2, child).await;
    let commit = std::iter::from_fn(|| rig.svc.next_output())
        .find(|output| matches!(output, EngineOutput::BlockCommitted { .. }))
        .expect("the commit");
    assert_eq!(rig.svc.voting_halted(), None);
    within(rig.svc.handle_output(commit, &mut Vec::new())).await.expect("handled");
    assert!(!rig.svc.imported.contains(&child));
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"));
}

/// An execution that ended before the INVALID was heard lifts nothing.
#[tokio::test]
async fn an_execution_before_the_invalid_lifts_nothing() {
    for later in [false, true] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
        if !later {
            rig.el.note_executed(block);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        own_import_ends(&mut rig).await;
        assert_eq!(rig.svc.refused_own[0].now, OwnRefusal::Stands);
        if later {
            tokio::time::sleep(Duration::from_millis(5)).await;
            rig.el.note_executed(block);
        }
        rig.svc.remember_imported(block);
        drained(&mut rig).await;
        assert_eq!(rig.svc.engine.own_block_refused(&block), !later, "executed after the INVALID: {later}");
    }
}

/// A question about the execution that fails is asked again, a bounded number
/// of times, and at once when a commit needs the answer.
#[tokio::test]
async fn a_failed_execution_question_is_repeated_and_bounded() {
    for (recovers, committed) in [(true, false), (true, true), (false, true)] {
        let case = format!("recovers {recovers}, committed {committed}");
        let failing = MockBehaviour { executed_ago_error: Some("busy".into()), ..Default::default() };
        let (mut rig, block) = refused_then(failing).await;
        match rig.svc.refused_own[0].now {
            OwnRefusal::ValidHeard { failed: Some((failures, _)), .. } => assert_eq!(failures, 1, "{case}: a drain alone does not spend the tries"),
            other => panic!("{case}: {other:?}"),
        }
        assert!(rig.svc.engine.own_block_refused(&block), "{case}: it stands meanwhile");
        if recovers {
            rig.el.set_behaviour(MockBehaviour::default());
        }
        if committed {
            decided(&mut rig, 1, block).await;
        } else {
            tokio::time::sleep(EXECUTED_AGO_PAUSE).await;
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.refused_own[0].now, if recovers { OwnRefusal::Lifted } else { OwnRefusal::Stands }, "{case}");
        assert_eq!(rig.svc.voting_halted(), (!recovers).then_some("commit_invalid"), "{case}");
    }
}

/// The lock is on an uncommitted child of an own block that stands INVALID:
/// this leader neither builds ahead on the child nor proposes on it, and does
/// once the INVALID is lifted.
#[tokio::test]
async fn a_leader_builds_nothing_on_a_child_of_a_standing_invalid() {
    for lifted in [false, true] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
        own_import_ends(&mut rig).await;
        let me = rig.svc.engine.my_index();
        let view = (2..10).find(|v| rig.svc.engine.leader_of_view(*v) == me).expect("a view it leads");
        let (child, header, _) = super::block(2, block);
        rig.svc.remember_block(child, &header);
        rig.svc.engine.remember_parent(child, block);
        // The view before its own: the others certify the child, no quorum
        // commits it or the block.
        decided(&mut rig, view - 2, ID.genesis_hash).await;
        drained(&mut rig).await;
        let wire = super::net_tests::prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], view - 1, child);
        let qc = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("an engine QC");
        let certificate = n42_h2_primitives::consensus::PrepareQC { view: view - 1, block_hash: child, qc };
        rig.svc.engine.process_event(ConsensusEvent::Message(Msg::PrepareQC(certificate))).expect("the PrepareQC");
        assert_eq!(rig.svc.engine.locked_qc().block_hash, child);
        if lifted {
            rig.svc.engine.own_block_revalidated(&block).expect("lifted");
        }
        // The builder's attributes are asked for only by a build that may be.
        let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ask = Arc::clone(&asked);
        rig.svc = rig.svc.with_payload_attributes(move |context| {
            ask.store(true, std::sync::atomic::Ordering::Relaxed);
            Some(attributes(&context))
        });
        within(rig.svc.prepare_next_build(child, false)).await;
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), lifted, "a build ahead");
        // Its own view, by the others' Timeouts and the child still uncommitted.
        let message = rig.svc.engine.signing_profile().timeout_message(view - 1);
        for sender in (0..4u32).filter(|i| *i != me) {
            let timeout = n42_h2_primitives::consensus::TimeoutMessage {
                view: view - 1,
                high_qc: rig.svc.engine.locked_qc().clone(),
                sender,
                signature: rig.keys[sender as usize].sign_h2_v4(&message),
            };
            rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Timeout(timeout))).expect("a Timeout");
        }
        assert_eq!(rig.svc.engine.current_view(), view);
        rig.svc.outbox.clear();
        within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
        assert_eq!(rig.svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(_))), lifted, "a proposal on the child");
        assert_eq!(rig.svc.proposed_view, Some(view));
        let timed_out = rig.svc.engine.current_phase() == n42_h2_consensus::Phase::TimedOut;
        assert_eq!(timed_out, !lifted, "a leader that proposes nothing gives its view up at once");
    }
}

/// The block the leader's highest QC certifies is not here yet. Its body comes:
/// the leader proposes on it. It never comes: one Timeout while the view still
/// has time, and no proposal after it. Its import fails: a Timeout at once.
#[tokio::test]
async fn a_leader_waits_for_the_body_of_its_parent() {
    for case in ["comes", "never", "fails"] {
        let (keys, set) = keys(4);
        let probe = node_in(&keys, &set, 0, None).await;
        let leader = probe.svc.engine.leader_of_view(2) as usize;
        drop(probe);
        let mut rig = node_in(&keys, &set, leader, None).await;
        let behaviour = if case == "fails" { invalid() } else { MockBehaviour::default() };
        rig.el.set_behaviour(MockBehaviour { syncing_above: Some(ID.genesis_hash), ..behaviour });
        rig.svc = rig.svc.with_payload_attributes(|context| Some(attributes(&context)));
        rig.svc.meshed = true;
        let (parent, _, rlp) = super::block(1, ID.genesis_hash);
        let wire = super::net_tests::prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 1, parent);
        let qc = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("an engine QC");
        assert!(rig.svc.engine.adopt_qc(&qc), "{case}: the lock names a block this node does not have");
        let message = rig.svc.engine.signing_profile().timeout_message(1);
        for sender in (0..4u32).filter(|i| *i as usize != leader) {
            let signature = rig.keys[sender as usize].sign_h2_v4(&message);
            let timeout = n42_h2_primitives::consensus::TimeoutMessage { view: 1, high_qc: qc.clone(), sender, signature };
            rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Timeout(timeout))).expect("a Timeout");
        }
        assert_eq!(rig.svc.engine.current_view(), 2, "{case}");
        let since = std::time::Instant::now();
        within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
        assert!(rig.svc.proposal_deferred && rig.svc.awaiting_bodies.contains(&parent), "{case}: waits and asks");
        rig.svc.outbox.clear();
        if case != "never" {
            let data = n42_h2_net::compress_block_rlp(&rlp).expect("snappy");
            rig.svc.handle_transport_event(TransportEvent::Block { from: None, data }).expect("ok");
        }
        // Of this view: the one it joined the others with in view 1 may still be queued.
        let own_timeout: fn(&Msg) -> bool = |m| matches!(m, Msg::Timeout(t) if t.view == 2);
        let count = |rig: &Rig, of: fn(&Msg) -> bool| rig.svc.outbox.iter().filter(|m| of(m)).count();
        within(async {
            while count(&rig, |m| matches!(m, Msg::Proposal(_))) + count(&rig, own_timeout) == 0 {
                // Without a step no timer fires: the Timeout is the leader's giving up.
                if case == "never" {
                    rig.svc.propose_if_leader(&mut Vec::new()).await.expect("ok");
                    rig.svc.drain_outputs(&mut Vec::new()).await.expect("drained");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                } else {
                    rig.svc.step().await.expect("a step");
                }
            }
        })
        .await;
        assert!(case != "never" || since.elapsed() < rig.svc.engine.pacemaker().timeout_duration(0), "with time left in the view");
        // A step that times out waits on, and the timer sends the same Timeout again.
        let timeouts = count(&rig, own_timeout);
        assert!(if case == "never" { timeouts == 1 } else { (timeouts > 0) == (case == "fails") }, "{case}: {timeouts}");
        for _ in 0..3 {
            within(rig.svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
            within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
        }
        let proposals = count(&rig, |m| matches!(m, Msg::Proposal(_)));
        assert_eq!((proposals, count(&rig, own_timeout)), (usize::from(case == "comes"), timeouts), "{case}");
        assert_eq!(rig.svc.engine.current_view(), 2, "{case}");
    }
}

/// How a commit is learnt.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Road {
    Decide,
    /// A pulled block authenticated below a verified anchor.
    Pull,
    /// The commit QC in a pulled header, for a block outside the pull.
    RangeQc,
    /// A `commit_qc/1` answer.
    CommitQcAnswer,
    /// The QC in the header of a live block, checked before any vote on it.
    LiveHeader,
    /// The same for a block asked for by hash, which also raises the lock.
    HeaderByHash,
    /// The committed-head sources of the start (marker, anchor, head header).
    Start,
    /// The entry certificate restored from the consensus journal.
    EntryJournal,
}

/// The commit of `named`, whose header is `header`, in `view`, learnt by `road`.
async fn learnt(rig: &mut Rig, road: Road, view: u64, named: B256, header: &Header) {
    let qc = commit_qc_of(rig, view, named);
    let peer = PeerId::random();
    match road {
        Road::Decide => decided(rig, view, named).await,
        Road::Pull => rig.svc.note_committed_head_sync(named, header, qc),
        Road::RangeQc => {
            let number = header.number + 1;
            let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, named, named);
            let next = super::net_tests::block_with_extra(number, named, view + 1, wire);
            rig.svc.sync_anchor_mode = SyncAnchorMode::Enforce;
            rig.svc.catch_up = Some(CatchUp::new(peer, number - 1, number));
            let request = n42_h2_net::RangeRequest { start: number, count: 1, step: 1 };
            rig.svc.pending_imports.push((peer, request, super::net_tests::chunks(&[next])));
        }
        Road::CommitQcAnswer => {
            let mut catch_up = CatchUp::new(peer, header.number, header.number);
            catch_up.commit_qc = CommitQcAsk::Verified { hash: named, number: header.number, qc };
            rig.svc.catch_up = Some(catch_up);
        }
        Road::LiveHeader | Road::HeaderByHash => {
            let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, named, named);
            let (hash, next, _) = super::net_tests::block_with_extra(header.number + 1, named, view + 1, wire);
            if road == Road::HeaderByHash {
                rig.svc.awaiting_bodies.insert(hash);
            }
            rig.svc.remember_block(hash, &next);
            assert_eq!(rig.svc.header_qc_refusal(&hash), None);
        }
        Road::Start => {
            rig.svc.start_anchor = Some((qc, vec![(named, header.clone())]));
            within(rig.svc.start_committed_head()).await;
        }
        Road::EntryJournal => rig.svc.engine.restore_entry_certificates_with_domains([(
            n42_h2_primitives::consensus::EntryCertificate::Qc(qc),
            QcDomain::Commit(B256::ZERO),
        )]),
    }
}

/// A commit of a refused own block, or of its child, halts whatever road it is
/// learnt by and whichever comes first, also when a real VALID follows; only a
/// new execution before the commit prevents it. Nothing is signed afterwards.
#[tokio::test]
async fn a_commit_learnt_by_any_road_halts_in_every_order() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Order {
        InvalidCommit,
        InvalidCommitValid,
        CommitInvalid,
        CommitInvalidValid,
        InvalidValidCommit,
    }
    use Order::*;
    async fn executed_again(rig: &mut Rig, block: B256) {
        tokio::time::sleep(Duration::from_millis(5)).await;
        rig.el.note_executed(block);
        rig.svc.remember_imported(block);
    }
    for road in [
        Road::Decide,
        Road::Pull,
        Road::RangeQc,
        Road::CommitQcAnswer,
        Road::LiveHeader,
        Road::HeaderByHash,
        Road::Start,
        Road::EntryJournal,
    ] {
        for by_child in [false, true] {
            for order in [InvalidCommit, InvalidCommitValid, CommitInvalid, CommitInvalidValid, InvalidValidCommit] {
                let case = format!("{road:?}, by child {by_child}, {order:?}");
                let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
                rig.svc = rig.svc.with_committed_head_rule_for_tests().with_header_profile(HeaderProfile::Gov5H2);
                rig.svc.engine.set_committed_head_genesis().expect("genesis");
                let own = rig.svc.block_headers.get(&block).cloned().expect("own header");
                rig.svc.note_committed_head_link(block, &own);
                let (child, child_header, _) = super::block(2, block);
                let (view, named, header) = if by_child { (2, child, child_header) } else { (1, block, own) };
                if road != Road::Pull {
                    // A pulled header is held only once its block is imported.
                    rig.svc.remember_block(named, &header);
                }

                let commit_first = matches!(order, CommitInvalid | CommitInvalidValid);
                if !commit_first {
                    own_import_ends(&mut rig).await;
                    drained(&mut rig).await;
                    assert_eq!(rig.svc.voting_halted(), None, "{case}: an INVALID alone");
                }
                if order == InvalidValidCommit {
                    executed_again(&mut rig, block).await;
                    drained(&mut rig).await;
                    assert_eq!(rig.svc.refused_own[0].now, OwnRefusal::Lifted, "{case}");
                }
                learnt(&mut rig, road, view, named, &header).await;
                if order == InvalidCommitValid {
                    // Heard before the loop has judged the commit.
                    if matches!(road, Road::RangeQc | Road::CommitQcAnswer) {
                        within(rig.svc.import_ranges(&mut Vec::new())).await;
                    }
                    executed_again(&mut rig, block).await;
                }
                drained(&mut rig).await;
                if commit_first {
                    assert_eq!(rig.svc.voting_halted(), None, "{case}: a commit alone");
                    own_import_ends(&mut rig).await;
                    if order == CommitInvalidValid {
                        executed_again(&mut rig, block).await;
                    }
                    drained(&mut rig).await;
                }
                let halt = (order != InvalidValidCommit).then_some("commit_invalid");
                assert_eq!(rig.svc.voting_halted(), halt, "{case}");
                rig.svc.outbox.clear();
                rig.svc.engine.on_timeout().expect("ok");
                within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
                let signed = rig.svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_)));
                assert_eq!(signed, halt.is_none(), "{case}: a Timeout signed");
            }
        }
    }
}

/// A pull's commit halts at once, before the engine hears of it, so that no
/// vote held on a descendant is released by it.
#[tokio::test]
async fn a_pulled_commit_halts_at_once() {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
    rig.svc = rig.svc.with_committed_head_rule_for_tests();
    own_import_ends(&mut rig).await;
    drained(&mut rig).await;
    let (child, header, _) = super::block(2, block);
    let qc = commit_qc_of(&rig, 2, child);
    rig.svc.note_committed_head_sync(child, &header, qc);
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "no drain needed");
}

/// A refused own block at height 1 and a chain of `top` blocks, on it or
/// beside it; the hash of the block at a height.
async fn refused_below(top: u64, on_it: bool) -> (Rig, B256, impl Fn(u64) -> B256) {
    let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
    rig.svc = rig.svc.with_committed_head_rule_for_tests();
    rig.svc.engine.set_committed_head_genesis().expect("genesis");
    own_import_ends(&mut rig).await;
    drained(&mut rig).await;
    let own = rig.svc.block_headers.get(&block).cloned().expect("own header");
    assert_eq!(rig.svc.refused_own[0].number, Some(1));
    rig.svc.note_committed_head_link(block, &own);
    let at = move |n: u64| if n == 1 && on_it { block } else { B256::from(alloy_primitives::U256::from(0x5_0000 + n)) };
    if !on_it {
        rig.svc.engine.note_header_link(at(1), 1, own.parent_hash).expect("link");
    }
    for n in 2..=top {
        rig.svc.engine.note_header_link(at(n), n, at(n - 1)).expect("link");
    }
    (rig, block, at)
}

/// The commits known here are at any distance above the refused block and in
/// any order: a walk from a higher one does not hide what is below a lower.
#[tokio::test]
async fn a_known_commit_far_above_does_not_hide_the_refused_block() {
    for commits in [&[401u64, 201][..], &[201, 401], &[201], &[401], &[901]] {
        let (mut rig, _, at) = refused_below(901, true).await;
        for (i, n) in commits.iter().enumerate() {
            let qc = commit_qc_of(&rig, *n, at(*n));
            if i == 0 {
                // Read first: it is the committed head.
                rig.svc.engine.note_verified_commit(at(*n), qc).expect("commit");
            } else {
                rig.svc.engine.note_verified_qc_domain(&qc, QcDomain::Commit(B256::ZERO));
            }
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "commits at {commits:?}");
    }
}

/// The committed head passes a refused own block by another branch: the block
/// is forgotten. Not before, not when the headers held do not say, and not
/// when it is on the committed chain (that halts).
#[tokio::test]
async fn a_refused_own_block_the_chain_left_behind_is_forgotten() {
    for case in ["beside", "a header missing", "on the chain"] {
        let top = if case == "a header missing" { 1 } else { 300 };
        let (mut rig, block, at) = refused_below(top, case == "on the chain").await;
        for n in top.max(200)..=300 {
            rig.svc.engine.note_header_link(at(n), n, at(n - 1)).expect("link");
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.refused_own.len(), 1, "nothing is committed yet");
        let qc = commit_qc_of(&rig, 300, at(300));
        rig.svc.engine.note_verified_commit(at(300), qc).expect("commit");
        drained(&mut rig).await;
        assert_eq!(rig.svc.refused_own.len(), usize::from(case != "beside"), "{case}");
        assert_eq!(rig.svc.voting_halted(), (case == "on the chain").then_some("commit_invalid"), "{case}");
        assert!(rig.svc.engine.own_block_barred(&block), "still no vote on it");
    }
}

/// The block's PrepareQC and a TC take this node to view 2, then the Decide
/// of view 1 arrives: a commit certificate, known from then on. Nothing else
/// of it is taken, and one whose certificate does not verify says nothing.
#[tokio::test]
async fn a_stale_decide_makes_its_commit_known_and_nothing_else() {
    for forged in [true, false] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, invalid(), 0).await;
        own_import_ends(&mut rig).await;
        let me = rig.svc.engine.my_index();
        let wire = super::net_tests::prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 1, block);
        let high = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC"), 4, "test").expect("QC");
        let message = rig.svc.engine.signing_profile().timeout_message(1);
        for sender in (0..4u32).filter(|i| *i != me) {
            let signature = rig.keys[sender as usize].sign_h2_v4(&message);
            let t = n42_h2_primitives::consensus::TimeoutMessage { view: 1, high_qc: high.clone(), sender, signature };
            let _ = rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Timeout(t)));
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.engine.current_view(), 2);
        assert_eq!(rig.svc.engine.locked_qc().block_hash, block);
        let (last, head) = (rig.svc.engine.last_committed_qc().clone(), rig.svc.committed_head());
        // Forged: signed for another block, so it does not verify for this one.
        let mut commit_qc = commit_qc_of(&rig, 1, if forged { B256::repeat_byte(9) } else { block });
        commit_qc.block_hash = block;
        let decide = Decide { view: 1, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
        rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Decide(decide))).expect("ignored, not refused");
        assert_eq!(rig.svc.engine.known_commits().contains(&block), !forged);
        assert_eq!(rig.svc.engine.current_view(), 2);
        assert_eq!(*rig.svc.engine.last_committed_qc(), last, "not adopted");
        assert_eq!(rig.svc.committed_head(), head);
        assert_eq!(*rig.svc.engine.locked_qc(), high);
        drained(&mut rig).await;
        assert_eq!(rig.svc.voting_halted(), (!forged).then_some("commit_invalid"));
        rig.svc.outbox.clear();
        rig.svc.engine.on_timeout().expect("ok");
        drained(&mut rig).await;
        assert_eq!(rig.svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_))), forged);
    }
}

/// A last commit restored from disk that was found not to verify is no known
/// commit: an INVALID on its block does not halt.
#[tokio::test]
async fn a_distrusted_restored_commit_is_not_a_known_commit() {
    for distrusted in [true, false] {
        let (mut rig, block) = proposed(VoteRules::PROFILE1, MockBehaviour::default(), 0).await;
        own_import_ends(&mut rig).await;
        decided(&mut rig, 1, block).await;
        let commit = rig.svc.engine.last_committed_qc().clone();
        assert_eq!(commit.block_hash, block);
        // Only what the checkpoint restores: the memo starts empty.
        let set = keys(4).1;
        let mut fresh = node_in(&rig.keys, &set, 0, None).await;
        assert!(fresh.svc.engine.known_commits().is_empty(), "the genesis sentinel names nothing");
        let own_keys = fresh.keys.clone();
        super::net_tests::restore_commit_qc(&mut fresh, &own_keys, &set, commit);
        fresh.svc.engine.set_vote_rules(VoteRules::PROFILE1);
        if distrusted {
            fresh.svc.engine.distrust_restored_commit();
        }
        fresh.svc.note_own_refusal(block, "bad", false);
        assert_eq!(fresh.svc.engine.known_commits().contains(&block), !distrusted);
        assert_eq!(fresh.svc.voting_halted(), (!distrusted).then_some("commit_invalid"));
    }
}

/// AM35 on a silent network: the block's body comes from the execution layer,
/// which has it only after a dozen questions, and nothing else happens. The
/// commit vote leaves on the retry timer, well before the view timer.
#[tokio::test]
async fn a_commit_vote_waiting_for_its_journal_write_goes_without_another_event() {
    let dir = std::env::temp_dir().join(format!("n42-durable-timer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut rig, block) = proposed(VoteRules::PROFILE1, MockBehaviour::default(), 0).await;
    rig.svc = rig.svc.with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    own_import_ends(&mut rig).await;
    rig.svc.body_store.remove(&block);
    rig.el.miss_block_reads(12);
    quorum(&mut rig, block).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "not durable yet");
    assert_eq!(rig.svc.durability_pending, vec![(block, Some(1))]);
    let started = std::time::Instant::now();
    while rig.svc.engine.last_commit_voted_view() == 0 {
        within(rig.svc.step()).await.expect("a step");
        assert!(started.elapsed() < Duration::from_secs(5), "no vote");
    }
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1, "after {:?}", started.elapsed());
    assert_eq!(rig.el.missing_block_reads(), 0);
    assert!(rig.svc.durability_pending.is_empty());
    assert_eq!(rig.svc.durability_wake(std::time::Instant::now()), None, "disarmed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The timer's pause doubles from 20 ms to 500 ms, starts over for a new
/// block, and is not armed for a block no vote waits for.
#[tokio::test]
async fn the_journal_retry_timer_backs_off_and_starts_over_for_a_new_block() {
    let mut rig = node(1, 0, None).await;
    let start = std::time::Instant::now();
    assert_eq!(rig.svc.durability_wake(start), None, "nothing waits");
    let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
    rig.svc.durability_wait(a, "test");
    let mut now = start;
    let mut pauses = Vec::new();
    for _ in 0..7 {
        let at = rig.svc.durability_wake(now).expect("armed");
        assert_eq!(rig.svc.durability_wake(now), Some(at), "another event does not move it");
        pauses.push((at - now).as_millis());
        // Tried again in vain.
        rig.svc.durability_wait(a, "test");
        now = at;
    }
    assert_eq!(pauses, [20, 40, 80, 160, 320, 500, 500]);
    rig.svc.durability_wait(b, "test");
    assert_eq!(rig.svc.durability_wake(now), Some(now + Duration::from_millis(20)));
    rig.svc.block_numbers.insert(a, 4);
    rig.svc.block_numbers.insert(b, 5);
    rig.svc.committed_height = Some(4);
    assert!(rig.svc.durability_wake(now).is_some(), "block 5 is not committed");
    rig.svc.committed_height = Some(5);
    assert_eq!(rig.svc.durability_wake(now), None);
}

/// Nothing waits any more once the height is committed, also when the block
/// has left this node's memory since, nor once this node has stopped voting:
/// the list is empty and the timer off. A height that comes later counts.
#[tokio::test]
async fn blocks_no_vote_waits_for_leave_the_retry_list() {
    let mut rig = node(1, 0, None).await;
    let now = std::time::Instant::now();
    let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
    rig.svc.block_numbers.insert(a, 4);
    rig.svc.durability_wait(a, "test");
    rig.svc.block_numbers.remove(&a);
    rig.svc.durability_wait(b, "test");
    rig.svc.committed_height = Some(4);
    assert!(rig.svc.durability_wake(now).is_some());
    assert_eq!(rig.svc.durability_pending, vec![(b, None)], "a height not known yet waits");
    rig.svc.block_numbers.insert(b, 4);
    assert_eq!(rig.svc.durability_wake(now), None);
    assert!(rig.svc.durability_pending.is_empty());

    rig.svc.durability_wait(a, "test");
    assert!(rig.svc.durability_wake(now).is_some());
    rig.svc.halt_commit_invalid(a, None, "refused".to_owned(), true);
    assert!(rig.svc.voting_halted().is_some());
    assert_eq!(rig.svc.durability_wake(now), None, "no vote follows a halt");
    assert!(rig.svc.durability_pending.is_empty());
}

/// AM35's other half: the block itself is here, its parent is not durable.
/// The commit vote waits while the parent's header is missing, waits while
/// only its body is, and goes once both are journalled.
#[tokio::test]
async fn a_commit_vote_waits_for_a_parent_that_is_not_durable() {
    let dir = std::env::temp_dir().join(format!("n42-durable-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut rig, block) = proposed(VoteRules::PROFILE1, MockBehaviour::default(), 0).await;
    rig.svc = rig.svc.with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    own_import_ends(&mut rig).await;
    let (parent, header, body) = super::net_tests::block_with_extra(1, ID.genesis_hash, 77, Vec::new());
    let mut own = rig.svc.block_headers.get(&block).cloned().expect("own header");
    own.number = 2;
    own.parent_hash = parent;
    rig.svc.block_headers.insert(block, own);
    quorum(&mut rig, block).await;
    for missing in ["header", "body"] {
        if missing == "body" {
            rig.svc.remember_block(parent, &header);
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "the parent's {missing} is missing");
        assert!(!rig.svc.block_journal().expect("journal").contains(&block), "{missing}");
    }
    rig.svc.remember_body(parent, body);
    drained(&mut rig).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1);
    let journal = rig.svc.block_journal().expect("journal");
    assert!(journal.contains(&parent) && journal.contains(&block));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A refused own block whose header is not held takes its height from the
/// committed-head links, at the INVALID or when the link comes later, and can
/// then be forgotten like any other.
#[tokio::test]
async fn a_refused_block_takes_its_height_from_the_header_links() {
    for link_first in [true, false] {
        let (mut rig, _, at) = refused_below(300, false).await;
        rig.svc.refused_own.clear();
        let own = B256::repeat_byte(0x33);
        if link_first {
            rig.svc.engine.note_header_link(own, 7, at(6)).expect("link");
        }
        rig.svc.note_own_refusal(own, "bad", false);
        assert_eq!(rig.svc.refused_own[0].number, link_first.then_some(7));
        rig.svc.engine.note_header_link(own, 7, at(6)).expect("link");
        drained(&mut rig).await;
        assert_eq!(rig.svc.refused_own[0].number, Some(7));
        rig.svc.engine.note_verified_commit(at(300), commit_qc_of(&rig, 300, at(300))).expect("commit");
        drained(&mut rig).await;
        assert!(rig.svc.refused_own.is_empty(), "link first {link_first}");
    }
}

/// A block committed here before it was journalled is certified again in the
/// next view, for members that missed its Decide. Its commit vote waits for
/// the block's copy like any other: the committed height does not drop the
/// request, and the vote goes out once the body is there.
#[tokio::test]
async fn a_committed_block_certified_again_keeps_its_durability_request() {
    let dir = std::env::temp_dir().join(format!("n42-certified-again-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut rig, block) = proposed(VoteRules::PROFILE1, MockBehaviour::default(), 0).await;
    rig.svc = rig.svc.with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    own_import_ends(&mut rig).await;
    rig.svc.body_store.remove(&block);
    decided(&mut rig, 1, block).await;
    drained(&mut rig).await;
    assert_eq!((rig.svc.engine.current_view(), rig.svc.committed_height), (2, Some(1)));
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0);
    assert!(!rig.svc.block_journal().expect("journal").contains(&block));

    rig.svc.body_store.remove(&block);
    rig.el.miss_block_reads(6);
    let wire = super::net_tests::prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 2, block);
    let wire = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
    let qc = wire_bridge::qc_to_engine(&wire, 4, "test").expect("an engine QC");
    let certified = n42_h2_primitives::consensus::PrepareQC { view: 2, block_hash: block, qc };
    rig.svc.engine.process_event(ConsensusEvent::Message(Msg::PrepareQC(certified))).expect("the PrepareQC");
    let _ = within(rig.svc.drain_outputs(&mut Vec::new())).await;
    rig.svc.engine.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
    let _ = within(rig.svc.drain_outputs(&mut Vec::new())).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "the body is not here yet");
    assert_eq!(rig.svc.durability_pending.len(), 1, "a vote waits for it");

    for _ in 0..6 {
        drained(&mut rig).await;
    }
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 2);
    assert!(rig.svc.block_journal().expect("journal").contains(&block));
    assert!(rig.svc.durability_pending.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for the leader's own commit vote, held in the engine apart from
/// a follower's.
#[tokio::test]
async fn a_leaders_held_commit_vote_keeps_the_durability_request() {
    let dir = std::env::temp_dir().join(format!("n42-leader-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut rig, block) = proposed(VoteRules::PROFILE1, MockBehaviour::default(), 0).await;
    rig.svc = rig.svc.with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    own_import_ends(&mut rig).await;
    rig.svc.body_store.remove(&block);
    rig.el.miss_block_reads(6);
    // Committed here already, as far as the service is concerned.
    rig.svc.committed_height = Some(1);
    quorum(&mut rig, block).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "the body is not here yet");
    assert_eq!(rig.svc.durability_pending.len(), 1, "a vote waits for it");
    for _ in 0..6 {
        drained(&mut rig).await;
    }
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
