// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The service loop's decisions: what a commit, an execution verdict or a
//! driver action does to the node, when a leader proposes and when it defers,
//! and what one `step` does with the events it is handed.
//!
//! Same rig as the parent module: one real service, the mock execution layer,
//! every wait bounded.

use super::*;
use alloy_rpc_types_engine::PayloadStatusEnum;
use n42_h2_primitives::consensus::ConsensusMessage as Msg;
use std::sync::atomic::{AtomicUsize, Ordering};

fn committed(view: u64, block_hash: B256) -> EngineOutput {
    EngineOutput::BlockCommitted { view, block_hash, commit_qc: QuorumCertificate::genesis(), validator_changes: None }
}

pub(super) fn attributes_for(context: &ProposalContext) -> PayloadAttributes {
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

// ---------------------------------------------------------------------------
// Engine outputs: commits, executions, durability
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_commit_whose_checkpoint_cannot_be_written_is_not_finalised() {
    let rig = node(1, 0, None).await;
    let writes = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&writes);
    let mut svc = rig.svc.with_checkpoint(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Err("disk full".to_owned())
    });
    let hash = B256::repeat_byte(0x51);
    svc.remember_imported(hash);
    let mut events = Vec::new();
    within(svc.handle_output(committed(3, hash), &mut events)).await.expect("a refused commit is not fatal");
    assert_eq!(writes.load(Ordering::SeqCst), 1, "the checkpoint was attempted");
    // Audit 2026-10 B-7: voting goes on, so the refusal is counted.
    assert_eq!(svc.checkpoint_failures, 1, "the failure is counted");
    assert!(events.is_empty(), "no Committed event for an undurable commit");
    assert!(rig.el.calls().is_empty(), "finality is never announced to the execution layer");
    assert_eq!(svc.driver.finalized(), ID.genesis_hash, "nothing was finalised");
    assert!(svc.loop_spend.since.is_none());
}

#[tokio::test]
async fn a_durable_commit_of_an_imported_block_finalises_it_and_is_announced() {
    let rig = node(1, 0, None).await;
    let writes = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&writes);
    let mut svc = rig.svc.with_checkpoint(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    let built = MockExecutionLayer::built_block(1);
    svc.driver.cache_payload(built.hash, built.execution_data.clone());
    let mut events = Vec::new();
    within(svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("executed");
    assert_eq!(svc.driver.head(), built.hash, "the import landed");
    svc.remember_imported(built.hash);

    within(svc.handle_output(committed(1, built.hash), &mut events)).await.expect("committed");
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    assert_eq!(svc.driver.finalized(), built.hash);
    let calls = rig.el.calls();
    assert!(
        matches!(calls.last(), Some(ElCall::ForkchoiceUpdated(state)) if state.finalized_block_hash == built.hash),
        "the forkchoice finalises the block: {calls:?}"
    );
    let committed_event = events.iter().find_map(|e| match e {
        ServiceEvent::Committed { view, block_hash, .. } => Some((*view, *block_hash)),
        _ => None,
    });
    assert_eq!(committed_event, Some((1, built.hash)));
    assert_eq!(svc.loop_spend.since.map(|(view, _)| view), Some(1), "the leader-loop window opens at the commit");
}

#[tokio::test]
async fn a_commit_for_a_block_not_imported_here_waits_for_its_import() {
    let mut rig = node(1, 0, None).await;
    let built = MockExecutionLayer::built_block(1);
    let mut events = Vec::new();
    within(rig.svc.handle_output(committed(1, built.hash), &mut events)).await.expect("ok");
    assert!(events.is_empty(), "no Committed event until the block is here");
    assert!(rig.el.calls().is_empty(), "no forkchoice to a head the execution layer lacks");
    assert_eq!(rig.svc.driver.finalized(), ID.genesis_hash);

    // The body arrives and the engine asks for it to be executed: the import
    // lands and the commit that waited runs behind it.
    rig.svc.driver.cache_payload(built.hash, built.execution_data.clone());
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("executed");
    let calls = rig.el.calls();
    assert!(matches!(calls.first(), Some(ElCall::NewPayload(h)) if *h == built.hash), "{calls:?}");
    assert!(
        calls.iter().any(|c| matches!(c, ElCall::ForkchoiceUpdated(s) if s.head_block_hash == built.hash)),
        "the waiting commit followed the import: {calls:?}"
    );
    assert_eq!(rig.svc.driver.finalized(), built.hash);
}

#[tokio::test]
async fn an_execution_that_is_not_a_verdict_asks_for_the_body_and_an_invalid_one_withdraws_the_vote() {
    let mut rig = node(1, 0, None).await;
    let built = MockExecutionLayer::built_block(1);
    let mut events = Vec::new();

    // Unknown body, grace running: it is waited for, not asked for.
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("ok");
    assert!(rig.svc.body_wait.contains_key(&built.hash));
    assert!(events.is_empty());
    assert!(rig.svc.awaiting_bodies.is_empty());

    // The grace runs out with no body: peers are asked and the caller told.
    rig.svc.body_wait.insert(built.hash, std::time::Instant::now().checked_sub(Duration::from_secs(5)).expect("clock"));
    rig.svc.request_overdue_bodies(&mut events);
    assert_eq!(events, vec![ServiceEvent::PayloadMissing { block_hash: built.hash }]);
    assert!(rig.svc.awaiting_bodies.contains(&built.hash));
    assert!(rig.svc.body_wait.is_empty());

    // A body that arrived in the meantime cancels the request.
    let other = B256::repeat_byte(0x62);
    rig.svc.body_wait.insert(other, std::time::Instant::now().checked_sub(Duration::from_secs(5)).expect("clock"));
    rig.svc.remember_body(other, alloy_primitives::Bytes::from_static(b"here"));
    let before = events.len();
    rig.svc.request_overdue_bodies(&mut events);
    assert_eq!(events.len(), before, "nothing asked for a body already held");
    assert!(rig.svc.body_wait.is_empty());

    // SYNCING is not a verdict either: the block is executed again from the
    // payload held, not asked of the fleet (audit 2026-10 round 2, R2-R3)...
    rig.svc.driver.cache_payload(built.hash, built.execution_data.clone());
    rig.svc.driver.set_import_retry_backoff(vec![Duration::ZERO]);
    rig.el.set_behaviour(MockBehaviour { new_payload_status: PayloadStatusEnum::Syncing, ..Default::default() });
    rig.svc.body_grace = Duration::ZERO;
    rig.svc.awaiting_bodies.clear();
    rig.svc.body_requested_at.clear();
    events.clear();
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("ok");
    assert!(!rig.svc.imported.contains(&built.hash), "never counted as imported");
    assert!(events.is_empty() && rig.svc.awaiting_bodies.is_empty(), "executed again, not asked for: {events:?}");
    // ...and once the pauses run out, asked for at once with no grace.
    for action in within(rig.svc.driver.retry_failed_imports()).await {
        rig.svc.apply_driver_action(action, &mut events).expect("ok");
    }
    assert!(rig.svc.awaiting_bodies.contains(&built.hash), "with no grace the ask is immediate");
    assert_eq!(events, vec![ServiceEvent::PayloadMissing { block_hash: built.hash }]);
    // Asked again at once: rate limited, no second event.
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("ok");
    assert_eq!(events.len(), 1, "the interval holds");

    // INVALID: the engine is told and votes for nothing.
    rig.el.set_behaviour(MockBehaviour {
        new_payload_status: PayloadStatusEnum::Invalid { validation_error: "bad state root".to_owned() },
        ..Default::default()
    });
    events.clear();
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("ok");
    assert!(events.is_empty());
    assert!(!rig.svc.imported.contains(&built.hash));
    assert!(rig.svc.outputs.try_recv().is_err(), "the engine produced no vote for a rejected block");
}

#[tokio::test]
async fn a_compact_body_that_did_not_assemble_is_asked_for_whole_at_once() {
    let mut rig = node(1, 0, None).await;
    rig.svc.body_grace = Duration::from_secs(10);
    let (hash, _, rlp) = block(4, B256::repeat_byte(2));
    let compact = n42_h2_consensus::encode_compact_body(&rlp, &[], HeaderProfile::Ethereum).expect("compact");
    rig.svc.accept_compact_body(alloy_primitives::Bytes::from(compact), None).expect("compact");
    let mut events = Vec::new();
    rig.svc.apply_driver_action(DriverAction::PayloadMissing { block_hash: hash }, &mut events).expect("ok");
    assert!(!rig.svc.compact_bodies.contains_key(&hash), "a compact body that cannot assemble is forgotten");
    assert!(rig.svc.body_wait.is_empty(), "the grace is for bodies still in flight, not this one");
    assert!(rig.svc.awaiting_bodies.contains(&hash));
    assert_eq!(events, vec![ServiceEvent::PayloadMissing { block_hash: hash }]);
    assert!(!rig.svc.driver.has_payload(&hash));
}

#[tokio::test]
async fn driver_actions_update_the_bookkeeping_the_next_proposal_depends_on() {
    let mut rig = node(1, 0, None).await;
    let (hash, header, _) = block(9, B256::repeat_byte(8));
    rig.svc.remember_block(hash, &header);
    rig.svc.fill_rounds.insert(hash, FillRounds { rounds: 2, wanted_first: 5, wanted_last: 1, ..Default::default() });
    let mut events = Vec::new();

    // A check (deferred execution) converges the fill but imports nothing.
    rig.svc
        .apply_driver_action(DriverAction::Consensus(Box::new(ConsensusEvent::BlockChecked(hash))), &mut events)
        .expect("ok");
    assert!(!rig.svc.fill_rounds.contains_key(&hash), "the block assembled: the fill is over");
    assert!(!rig.svc.imported.contains(&hash));
    assert!(rig.svc.prepare_on.is_none());

    rig.svc
        .apply_driver_action(DriverAction::Consensus(Box::new(ConsensusEvent::BlockImported(hash))), &mut events)
        .expect("ok");
    assert!(rig.svc.imported.contains(&hash));
    assert_eq!(rig.svc.imported_height, Some(9));
    assert_eq!(rig.svc.prepare_on, Some(hash), "the next build ahead starts from this block");

    // Rejected, finalized and ignored actions produce no events of their own.
    rig.svc.apply_driver_action(DriverAction::Rejected { block_hash: hash, reason: "bad".into() }, &mut events).expect("ok");
    rig.svc.apply_driver_action(DriverAction::Finalized { block_hash: hash }, &mut events).expect("ok");
    rig.svc.apply_driver_action(DriverAction::Ignored, &mut events).expect("ok");
    assert!(events.is_empty());
}

#[tokio::test]
async fn a_fill_with_no_one_to_ask_gives_up_on_the_compact_body_and_the_rounds_are_bounded() {
    let mut rig = node(1, 0, None).await;
    let hash = B256::repeat_byte(0x44);
    let mut events = Vec::new();
    // Round one with an empty mesh: no peer, so the whole body is asked for.
    rig.svc
        .apply_driver_action(DriverAction::TransactionsMissing { block_hash: hash, indices: vec![3, 4] }, &mut events)
        .expect("ok");
    assert!(rig.svc.awaiting_bodies.contains(&hash), "no peer to ask: the whole body road");
    assert!(!rig.svc.fill_rounds.contains_key(&hash));
    assert!(rig.svc.fill_asked.is_empty());

    // A block already past the round bound goes straight to the whole body,
    // clearing every trace of the fill.
    let hash = B256::repeat_byte(0x45);
    rig.svc.fill_rounds.insert(hash, FillRounds { rounds: fill_rounds_max(), wanted_first: 9, wanted_last: 9, ..Default::default() });
    rig.svc.fill_asked.insert(hash, std::time::Instant::now());
    rig.svc
        .apply_driver_action(DriverAction::TransactionsMissing { block_hash: hash, indices: vec![1] }, &mut events)
        .expect("ok");
    assert!(!rig.svc.fill_rounds.contains_key(&hash));
    assert!(!rig.svc.fill_asked.contains_key(&hash));
    assert!(rig.svc.awaiting_bodies.contains(&hash));
    assert!(events.is_empty(), "the fill path reports nothing to the caller");

    // A position already supplied being asked for again is the defect-18
    // alternation: also straight to the whole body.
    let hash = B256::repeat_byte(0x46);
    let mut rounds = FillRounds { rounds: 1, ..Default::default() };
    rounds.supplied.insert(7);
    rig.svc.fill_rounds.insert(hash, rounds);
    rig.svc
        .apply_driver_action(DriverAction::TransactionsMissing { block_hash: hash, indices: vec![7, 8] }, &mut events)
        .expect("ok");
    assert!(!rig.svc.fill_rounds.contains_key(&hash));
    assert!(rig.svc.awaiting_bodies.contains(&hash));
}

#[tokio::test]
async fn a_timeout_the_engine_broadcasts_is_queued_while_the_mesh_is_not_ready() {
    // Four validators, and this node is not the view's leader.
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    if rig.svc.engine().is_current_leader() {
        rig = node_in(&keys, &set, 2, None).await;
    }
    assert!(!rig.svc.engine().is_current_leader());
    rig.svc.engine.on_timeout().expect("a timeout vote");
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert!(
        rig.svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_))),
        "the timeout vote waits for a mesh: {:?}",
        rig.svc.outbox.len()
    );
    assert!(!events.iter().any(|e| matches!(e, ServiceEvent::Published { .. })), "nothing was published");

    // No mesh: flushing leaves it queued.
    let queued = rig.svc.outbox.len();
    rig.svc.flush_outbox(&mut events);
    assert_eq!(rig.svc.outbox.len(), queued);
}

// ---------------------------------------------------------------------------
// The leader's proposal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_node_without_a_payload_builder_never_proposes() {
    let mut rig = node(1, 0, None).await;
    let mut events = Vec::new();
    within(rig.svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(rig.svc.proposed_view, None);
    assert!(rig.el.calls().is_empty());
    assert!(!rig.svc.proposal_deferred);
}

#[tokio::test]
async fn a_declining_builder_defers_the_view_without_building() {
    let rig = node(1, 0, None).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let mut svc = rig.svc.with_payload_attributes(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        None
    });
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(svc.proposal_deferred, "the next step asks again");
    assert_eq!(svc.defer_reason, Some("the attribute builder declined"));
    assert_eq!(svc.declined_view, Some(view));
    assert_eq!(svc.proposed_view, None, "a decline is not a proposal");
    assert!(rig.el.calls().is_empty(), "the execution layer was never asked to build");

    // Asked again, and again declined: the count shows each ask.
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_leader_builds_publishes_and_marks_the_view_proposed() {
    let rig = node(1, 0, None).await;
    let contexts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&contexts);
    let mut svc = rig.svc.with_payload_attributes(move |context| {
        let attrs = attributes_for(&context);
        log.lock().expect("log").push(context);
        Some(attrs)
    });
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");

    assert_eq!(svc.proposed_view, Some(view));
    assert!(!svc.proposal_deferred);
    assert_eq!(svc.defer_reason, None);
    {
        let contexts = contexts.lock().expect("log");
        assert_eq!(contexts.len(), 1);
        assert_eq!(contexts[0].view, view);
        assert!(!contexts[0].preparing, "a proposal, not a build ahead");
        assert_eq!(contexts[0].head, ID.genesis_hash, "built on the genesis head");
    }
    let calls = rig.el.calls();
    assert!(calls.iter().any(|c| matches!(c, ElCall::ForkchoiceUpdatedWithAttrs(s) if s.head_block_hash == ID.genesis_hash)), "{calls:?}");
    assert!(calls.iter().any(|c| matches!(c, ElCall::ResolvePayload(_))), "{calls:?}");
    // The proposal is the engine's, queued because the mesh is empty.
    assert!(svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(p) if p.view == view)), "queued: {}", svc.outbox.len());
    // The built block is remembered as imported-by-us and its header kept.
    let (hash, header) = svc.block_headers.iter().next().map(|(h, hd)| (*h, hd.clone())).expect("a header was remembered");
    assert!(svc.imported.contains(&hash));
    assert_eq!(header.number, 1);

    // The same view is not built twice. (A single validator's own proposal
    // may already have moved the engine on, so the guard is set on the
    // current view directly.)
    svc.proposed_view = Some(svc.engine().current_view());
    let builds = |calls: Vec<ElCall>| {
        calls.iter().filter(|c| matches!(c, ElCall::ForkchoiceUpdatedWithAttrs(_) | ElCall::ResolvePayload(_))).count()
    };
    let before = builds(rig.el.calls());
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(builds(rig.el.calls()), before, "no second build for a proposed view");
}

/// The first mixed profile-1 round (p1mixed-2): view 2's block 1 was
/// refused by every voter, yet the leaders' execution layers imported it;
/// after the timeout certificate the next leader -- still on the genesis QC
/// -- built view 3's block on that block 1 because the genesis QC left "the
/// head" in charge, and the fleet refused it ("block justified by the genesis
/// QC does not extend genesis"). Under the genesis QC the parent is the
/// genesis block, whatever the execution layer imported since.
#[tokio::test]
async fn under_the_genesis_qc_a_leader_builds_on_genesis_not_on_an_uncertified_import() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    let uncertified = MockExecutionLayer::built_block_on(1, ID.genesis_hash);
    within(svc.driver.import_own_block(&uncertified)).await.expect("block 1 imported");
    assert_eq!(svc.driver.head(), uncertified.hash, "the execution layer's head is the uncertified block");
    assert_eq!(svc.engine().locked_qc().view, 0, "no QC formed");
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(svc.proposed_view, Some(view));
    let parents: Vec<B256> = rig
        .el
        .calls()
        .iter()
        .filter_map(|c| match c {
            ElCall::ForkchoiceUpdatedWithAttrs(state) => Some(state.head_block_hash),
            _ => None,
        })
        .collect();
    assert_eq!(parents, vec![ID.genesis_hash], "built on genesis, not on block 1");
    assert!(
        svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(p) if p.view == view && p.justify_qc.view == 0)),
        "the proposal carries the genesis QC it extends"
    );
}

#[tokio::test]
async fn a_failed_build_is_not_retried_inside_the_same_view() {
    let rig = node(1, 0, None).await;
    rig.el.set_behaviour(MockBehaviour { start_builds: false, ..Default::default() });
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("a failed build is not fatal");
    assert_eq!(svc.proposed_view, Some(view), "marked before the build so a broken layer is not pinned");
    assert!(svc.outbox.is_empty(), "nothing to propose");
    assert!(!rig.el.calls().is_empty());
    // AM42 item 4: the leader gives the view up at once instead of waiting
    // for its timer; alone in its set, its own Timeout is the TC.
    assert!(svc.engine().current_view() > view, "the view was timed out at once");
    assert_eq!(svc.engine().last_voted_view(), view, "and nothing is signed in it again");
}

/// F6: once the engine signed this view's proposal (its own vote in the view
/// is recorded), a leader whose proposal guard was cleared -- a restart, or a
/// rebuild on the same parent -- builds and signs nothing more in that view.
#[tokio::test]
async fn a_leader_signs_one_proposal_per_view_even_when_its_guard_is_cleared() {
    let (keys, set) = keys(4);
    let mut rig = None;
    for index in 0..4 {
        let candidate = node_in(&keys, &set, index, None).await;
        if candidate.svc.engine().is_current_leader() {
            rig = Some(candidate);
            break;
        }
    }
    let rig = rig.expect("a four-member set has a leader for view 1");
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(svc.engine().current_view(), view, "four members: the view waits for votes");
    assert_eq!(svc.engine().last_voted_view(), view, "the proposal recorded the leader's vote");
    let builds = |calls: Vec<ElCall>| calls.iter().filter(|c| matches!(c, ElCall::ResolvePayload(_))).count();
    let before = builds(rig.el.calls());

    svc.proposed_view = None;
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(builds(rig.el.calls()), before, "no second build for a view already proposed in");
    assert_eq!(svc.proposed_view, Some(view));
    let proposals = svc.outbox.iter().filter(|m| matches!(m, Msg::Proposal(p) if p.view == view)).count();
    assert_eq!(proposals, 1, "one signed proposal per (view, proposer)");
}

/// E15: an equivocation the engine reports is kept in the datadir's log,
/// once per offence, and survives a restart.
#[tokio::test]
async fn an_equivocation_is_persisted_once_with_its_signed_pair() {
    let rig = node(1, 0, None).await;
    let dir = std::env::temp_dir().join(format!("n42-svc-equivocations-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let log = crate::equivocations::EquivocationLog::open(&dir).expect("open");
    let mut svc = rig.svc.with_equivocation_log(log);
    let sk = BlsSecretKey::random().expect("bls keygen");
    let profile = n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::Native;
    let side = |hash: B256| {
        let message = profile.vote_message(4, hash);
        let signature = profile.sign(&sk, &message);
        n42_h2_consensus::SignedValue::new(hash, message, &signature)
    };
    let output = || EngineOutput::EquivocationDetected {
        view: 4,
        validator: 0,
        hash1: B256::repeat_byte(1),
        hash2: B256::repeat_byte(2),
        evidence: Box::new(n42_h2_consensus::EquivocationEvidence {
            kind: n42_h2_consensus::EquivocationKind::Vote,
            view: 4,
            validator: 0,
            public_key: alloy_primitives::Bytes::copy_from_slice(&sk.public_key().to_bytes()),
            first: side(B256::repeat_byte(1)),
            second: side(B256::repeat_byte(2)),
        }),
    };
    let mut events = Vec::new();
    within(svc.handle_output(output(), &mut events)).await.expect("handled");
    within(svc.handle_output(output(), &mut events)).await.expect("handled");
    assert_eq!(svc.equivocation_log().len(), 1, "one record per offence");
    let reopened = crate::equivocations::EquivocationLog::open(&dir).expect("reopen");
    let response = reopened.response();
    assert_eq!(response.total, 1);
    assert_eq!(response.evidence[0].first.block_hash, B256::repeat_byte(1));
    assert_eq!(response.evidence[0].second.block_hash, B256::repeat_byte(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_non_leader_clears_any_deferral_and_builds_nothing() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    if rig.svc.engine().is_current_leader() {
        rig = node_in(&keys, &set, 2, None).await;
    }
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    svc.proposal_deferred = true;
    svc.defer_reason = Some("stale");
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert!(!svc.proposal_deferred);
    assert_eq!(svc.defer_reason, None);
    assert_eq!(svc.proposed_view, None);
    assert!(rig.el.calls().is_empty());
}

// ---------------------------------------------------------------------------
// One step of the loop
// ---------------------------------------------------------------------------

/// Steps until `done` holds or the budget runs out; returns every event.
async fn step_until(
    svc: &mut H2Service<MockExecutionLayer>,
    mut done: impl FnMut(&H2Service<MockExecutionLayer>, &[ServiceEvent]) -> bool,
) -> Vec<ServiceEvent> {
    let mut all = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let events = svc.step().await.expect("a step");
            all.extend(events);
            // A single validator's step never waits (its votes are its own),
            // and on this single-threaded runtime the tasks it spawns -- its
            // own blocks' imports -- run only when the test yields.
            tokio::task::yield_now().await;
            if done(svc, &all) {
                return;
            }
        }
    })
    .await;
    assert!(result.is_ok(), "the condition was not reached in time; events: {all:?}");
    all
}

#[tokio::test]
async fn a_single_validator_leads_commits_and_announces_each_block() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    // A commit to an own block whose import is still in flight runs when the
    // import's report comes back (`ExecutionDriver::commit`), so the
    // execution layer is told a step after the Decide at the earliest.
    let events = step_until(&mut svc, |svc, events| {
        events.iter().filter(|e| matches!(e, ServiceEvent::Committed { .. })).count() >= 2
            && svc.driver.finalized() != ID.genesis_hash
    })
    .await;
    let views: Vec<u64> = events
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::Committed { view, .. } => Some(*view),
            _ => None,
        })
        .collect();
    assert!(views[0] >= 1 && views[1] > views[0], "commits arrive in increasing views: {views:?}");
    assert!(svc.driver.finalized() != ID.genesis_hash, "the execution layer was told");
    assert!(events.iter().any(|e| matches!(e, ServiceEvent::ViewChanged { .. })));
    // The leader's own blocks are remembered as imported.
    assert!(!svc.imported.is_empty());
    assert_ne!(svc.driver.head(), ID.genesis_hash);
}

/// AM36 item 6: the transport judges staleness by the latest commit QC's
/// view, and the block topic by that one and the view this node is in. The loop
/// hands it both every step.
#[tokio::test]
async fn the_step_hands_the_transport_its_latest_commit_view() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    let hint = n42_h2_net::CommitViewHint::new();
    svc.commit_view_hint = Some(hint.clone());
    let current = n42_h2_net::CommitViewHint::new();
    svc.current_view_hint = Some(current.clone());
    step_until(&mut svc, |_, events| events.iter().filter(|e| matches!(e, ServiceEvent::Committed { .. })).count() >= 2)
        .await;
    svc.step().await.expect("a step");
    let committed = svc.engine.last_committed_qc().view;
    assert!(committed >= 2, "two commits: {committed}");
    assert!(hint.get() >= 2 && hint.get() <= committed, "hint {} vs commit view {committed}", hint.get());
    let view = svc.engine.current_view();
    assert!(current.get() > hint.get() && current.get() <= view, "hint {} vs view {view}", current.get());
}

/// Section 6.9 of `docs/MATURITY_HARDENING_2026_10.md`: a leader under
/// gov5's profile embeds its last committed QC in every header it seals, as
/// gov5's `buildHeaderExtra(view, committedQC)`; the first block, sealed
/// before any commit, carries none. Each embedded QC decodes and passes the
/// range-pull check a cold node runs on it.
#[tokio::test]
async fn a_leaders_headers_carry_its_last_committed_qc_once_it_has_one() {
    let (keys, set) = keys(1);
    let rig = node_in(&keys, &set, 0, None).await;
    let mut svc =
        rig.svc.with_gov5_h2_profile(keys[0].clone()).with_payload_attributes(|context| Some(attributes_for(&context)));
    assert!(svc.header_qc.lock().unwrap().current.is_empty(), "nothing committed yet");
    let events = step_until(&mut svc, |_, events| {
        events.iter().filter(|e| matches!(e, ServiceEvent::Committed { .. })).count() >= 3
    })
    .await;
    let commits: Vec<(u64, B256)> = events
        .iter()
        .filter_map(|e| match e {
            ServiceEvent::Committed { view, block_hash, .. } => Some((*view, *block_hash)),
            _ => None,
        })
        .collect();

    let first = svc.block_headers.get(&commits[0].1).expect("the leader remembers its own header");
    let extra = n42_h2_consensus::validate_gov5_h2_header(first).expect("a gov5 header");
    assert!(extra.qc.is_empty(), "before the first commit a header carries no QC, gov5's shape");
    assert_eq!(first.extra_data.len(), 12 + n42_h2_consensus::EXTRA_SEAL_LEN);

    for pair in commits.windows(2) {
        let (before, (_, hash)) = (pair[0], pair[1]);
        let header = svc.block_headers.get(&hash).expect("own header").clone();
        let extra = n42_h2_consensus::validate_gov5_h2_header(&header).expect("a gov5 header");
        n42_h2_consensus::verify_seal(&header, &keys[0].public_key()).expect("the seal covers the QC");
        let wire = n42_h2_wire::h2_wire::decode_h2_qc(&extra.qc).expect("the embedded QC decodes");
        assert_eq!((wire.view, wire.block_hash), before, "the commit before this block");
        assert!(wire.view < extra.view);
        svc.check_pulled_block(&header, 0).expect("a cold node's range-pull check accepts it");
    }
    let held = svc.header_qc.lock().unwrap();
    assert_eq!(held.view, svc.engine().last_committed_qc().view);
}

/// The certificate is looked up again for every own block, not only after a commit decided here.
#[tokio::test]
async fn a_leader_looks_up_the_commit_for_each_own_block() {
    let (keys, set) = keys(1);
    let svc = node_in(&keys, &set, 0, None).await.svc.with_gov5_h2_profile(keys[0].clone());
    let held = Arc::clone(&svc.header_qc);
    // Asked right before the build. As a commit learnt by a pull leaves it: what is held is old.
    let mut svc = svc.with_payload_attributes(move |context| {
        let mut held = held.lock().unwrap();
        (held.view, held.current) = (0, Vec::new());
        Some(attributes_for(&context))
    });
    step_until(&mut svc, |svc, _| svc.block_headers.values().any(|header| header.number >= 3)).await;
    for header in svc.block_headers.values() {
        let extra = n42_h2_consensus::validate_gov5_h2_header(header).expect("a gov5 header");
        assert_eq!(extra.qc.is_empty(), header.number == 1, "block {}", header.number);
    }
}

/// A block sealed twice -- by the chain sealer, then by the normalizer --
/// embeds the same QC even when a commit lands between the two seals.
#[test]
fn a_blocks_second_seal_embeds_the_qc_its_first_seal_did() {
    let shared = std::sync::Mutex::new(HeaderQc { view: 3, current: vec![3], pinned: Default::default() });
    assert_eq!(HeaderQc::for_block(&shared, 10, 11), vec![3]);
    {
        let mut held = shared.lock().unwrap();
        held.view = 4;
        held.current = vec![4];
    }
    assert_eq!(HeaderQc::for_block(&shared, 10, 11), vec![3], "pinned to the block's first seal");
    assert_eq!(HeaderQc::for_block(&shared, 10, 12), vec![4], "another view seals afresh");
    assert_eq!(HeaderQc::for_block(&shared, 11, 12), vec![4]);
    for number in 0..HeaderQc::PINNED as u64 {
        let _ = HeaderQc::for_block(&shared, 100 + number, 1);
    }
    assert_eq!(HeaderQc::for_block(&shared, 10, 11), vec![4], "old blocks are forgotten");
    assert!(shared.lock().unwrap().pinned.len() <= HeaderQc::PINNED);
}

#[tokio::test]
async fn a_followers_view_clock_runs_out_and_it_votes_to_leave_the_view() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    if rig.svc.engine().is_current_leader() {
        rig = node_in(&keys, &set, 2, None).await;
    }
    let mut svc = rig.svc;
    // The clock is held while there is no mesh; this test is about it running.
    svc.meshed = true;
    let started = std::time::Instant::now();
    step_until(&mut svc, |svc, _| svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_)))).await;
    assert!(started.elapsed() >= Duration::from_millis(900), "not before the pacemaker's 1 s: {:?}", started.elapsed());
}

#[tokio::test]
async fn the_view_clock_is_held_while_no_peer_has_connected() {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 1, None).await;
    assert!(!rig.svc.meshed);
    let before = rig.svc.time_to_timeout();
    rig.svc.hold_view_clock_until_meshed();
    assert!(!rig.svc.meshed, "still alone");
    assert!(rig.svc.time_to_timeout() > before, "the deadline moved out by a mesh-wait step");

    // A single-validator chain has nobody to wait for.
    let mut solo = node(1, 0, None).await;
    solo.svc.hold_view_clock_until_meshed();
    assert!(solo.svc.meshed);
}

#[tokio::test]
async fn a_body_from_the_direct_channel_is_taken_by_the_step_and_reported() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc;
    let (hash, _, rlp) = block(1, ID.genesis_hash);
    let (tx, rx) = mpsc::channel(4);
    svc.body_rx = Some(rx);
    tx.send(rlp.into()).await.expect("channel open");
    let events = step_until(&mut svc, |_, events| events.iter().any(|e| matches!(e, ServiceEvent::BodyReceived { .. }))).await;
    assert!(events.contains(&ServiceEvent::BodyReceived { block_hash: hash }));
    assert!(rig.el.calls().iter().any(|c| matches!(c, ElCall::NewPayload(h) if *h == hash)), "and executed: {:?}", rig.el.calls());
}

#[tokio::test]
async fn an_import_the_driver_ran_beside_the_loop_reaches_the_engine_through_the_step() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc;
    svc.driver.set_spawn_imports(true);
    let built = MockExecutionLayer::built_block(1);
    svc.driver.cache_payload(built.hash, built.execution_data.clone());
    let mut events = Vec::new();
    within(svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("started");
    assert!(!svc.imported.contains(&built.hash), "the verdict has not been applied yet");
    assert!(svc.driver.is_importing(&built.hash));
    step_until(&mut svc, |svc, _| svc.imported.contains(&built.hash)).await;
    assert!(!svc.driver.is_importing(&built.hash));
    assert_eq!(svc.driver.head(), built.hash);
}

#[tokio::test]
async fn a_commit_forkchoice_run_beside_the_loop_is_applied_by_the_step() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc;
    svc.driver.set_commit_fcu_async(true);
    let built = MockExecutionLayer::built_block(1);
    svc.driver.cache_payload(built.hash, built.execution_data.clone());
    let mut events = Vec::new();
    within(svc.handle_output(EngineOutput::ExecuteBlock(built.hash), &mut events)).await.expect("executed");
    within(svc.handle_output(committed(1, built.hash), &mut events)).await.expect("committed");
    assert!(events.iter().any(|e| matches!(e, ServiceEvent::Committed { .. })), "announced at once");
    step_until(&mut svc, |svc, _| !svc.driver.is_committing() && svc.driver.finalized() == built.hash).await;
    assert_eq!(svc.driver.head(), built.hash, "the forkchoice's answer made it the head");
    assert!(rig.el.calls().iter().any(|c| matches!(c, ElCall::ForkchoiceUpdated(s) if s.head_block_hash == built.hash)));
}

#[tokio::test]
async fn a_declined_proposal_goes_out_at_the_pacing_tick() {
    let rig = node(1, 0, None).await;
    let pacing = Duration::from_millis(300);
    let mut svc = rig
        .svc
        .with_block_pacing(pacing)
        .with_payload_attributes(move |context| {
            // The head's age against the pacing, as a chain's builder does.
            context.head_seen.is_some_and(|seen| seen.elapsed() >= pacing).then(|| attributes_for(&context))
        });
    // A re-ask interval far longer than the pacing: only the tick can wake it.
    svc.propose_retry = Duration::from_secs(5);
    let started = std::time::Instant::now();
    svc.block_seen.insert(ID.genesis_hash, started);
    let view = svc.engine().current_view();
    step_until(&mut svc, |svc, _| svc.proposed_view == Some(view)).await;
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(290), "not before the pacing: {waited:?}");
    assert!(waited < Duration::from_secs(4), "woken by the tick, not the re-ask or the timeout: {waited:?}");
    assert_eq!(svc.declined_view, Some(view), "the decline is on record");
}


// ---------------------------------------------------------------------------
// The build throttle
// ---------------------------------------------------------------------------

/// A throttle on SOFT 40 / HARD 80 whose count is whatever `count` holds
/// (`u64::MAX`: unknown).
fn throttle_reading(count: &Arc<std::sync::atomic::AtomicU64>, max_hold: Duration) -> crate::build_throttle::BuildThrottle {
    let count = Arc::clone(count);
    crate::build_throttle::BuildThrottle::new(
        crate::build_throttle::ThrottleConfig { soft: 40, hard: 80, max_hold },
        Arc::new(move || {
            let n = count.load(Ordering::SeqCst);
            (n != u64::MAX).then_some(n)
        }),
    )
}

/// The execution layer's calls a proposal made, in order.
async fn proposal_calls(throttle: Option<crate::build_throttle::BuildThrottle>) -> (Vec<ElCall>, bool) {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    if let Some(throttle) = throttle {
        svc = svc.with_build_throttle(throttle);
    }
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    (rig.el.calls(), svc.proposed_view == Some(view) && !svc.proposal_deferred)
}

#[tokio::test]
async fn a_throttle_below_soft_or_without_a_count_proposes_exactly_as_none() {
    let (none, proposed) = proposal_calls(None).await;
    assert!(proposed);
    assert!(!none.is_empty());
    for reading in [u64::MAX, 0, 39] {
        let count = Arc::new(std::sync::atomic::AtomicU64::new(reading));
        let (calls, proposed) = proposal_calls(Some(throttle_reading(&count, Duration::from_secs(2)))).await;
        assert!(proposed, "count {reading}: proposed at once");
        assert_eq!(calls, none, "count {reading}: the same calls as no throttle");
    }
}

#[tokio::test]
async fn a_throttled_leader_defers_without_building_and_proposes_once_the_count_drops() {
    let rig = node(1, 0, None).await;
    let count = Arc::new(std::sync::atomic::AtomicU64::new(80));
    let mut svc = rig
        .svc
        .with_payload_attributes(|context| Some(attributes_for(&context)))
        .with_build_throttle(throttle_reading(&count, Duration::from_secs(2)));
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert!(svc.proposal_deferred, "held, not refused: the next step asks again");
    assert_eq!(svc.defer_reason, Some(crate::build_throttle::THROTTLE_REASON));
    assert_eq!(svc.proposed_view, None, "a hold is not a proposal");
    assert!(rig.el.calls().is_empty(), "nothing was built while held");
    assert!(svc.deferred_pacing_tick().is_some(), "the loop wakes at the hold's end");

    count.store(10, Ordering::SeqCst);
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(svc.proposed_view, Some(view));
    assert!(!svc.proposal_deferred);
    let throttle = svc.build_throttle.as_ref().expect("installed");
    assert_eq!(throttle.hard_holds(), 1);
    assert_eq!(throttle.last_applied().in_mem, Some(10));
}


#[tokio::test]
async fn a_hold_that_never_clears_proposes_at_the_max_hold_woken_by_its_end() {
    let rig = node(1, 0, None).await;
    let count = Arc::new(std::sync::atomic::AtomicU64::new(500));
    let max_hold = Duration::from_millis(150);
    let mut svc = rig
        .svc
        .with_payload_attributes(|context| Some(attributes_for(&context)))
        .with_build_throttle(throttle_reading(&count, max_hold));
    // A re-ask far longer than the hold: only the hold's end can wake it.
    svc.propose_retry = Duration::from_secs(5);
    let started = std::time::Instant::now();
    let view = svc.engine().current_view();
    step_until(&mut svc, |svc, _| svc.proposed_view == Some(view)).await;
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(140), "held: {waited:?}");
    assert!(waited < Duration::from_secs(4), "woken by the hold's end, not the re-ask or the view timeout: {waited:?}");
    let throttle = svc.build_throttle.as_ref().expect("installed");
    assert_eq!(throttle.hard_holds(), 1);
    assert_eq!(throttle.last_applied().in_mem, Some(500));
}


#[tokio::test]
async fn the_throttle_wait_is_cancel_safe_and_never_waits_inside_the_ask() {
    let rig = node(1, 0, None).await;
    // Mid-band at 200 ms pacing: 100 ms after the first ask.
    let count = Arc::new(std::sync::atomic::AtomicU64::new(60));
    let mut svc = rig
        .svc
        .with_block_pacing(Duration::from_millis(200))
        .with_payload_attributes(|context| Some(attributes_for(&context)))
        .with_build_throttle(throttle_reading(&count, Duration::from_secs(2)));
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    let asked = std::time::Instant::now();
    // The ask returns at once: the wait is the loop's, not this call's.
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert!(asked.elapsed() < Duration::from_millis(50), "the ask did not wait: {:?}", asked.elapsed());
    assert!(svc.proposal_deferred);
    let target = svc.deferred_pacing_tick().expect("the loop sleeps to the throttle's target");
    // The loop's sleep towards it loses to another event and is dropped.
    tokio::select! {
        () = tokio::time::sleep_until(target) => panic!("the shorter branch wins"),
        () = tokio::time::sleep(Duration::from_millis(20)) => {}
    }
    // Asked again early, as a step would after that event: still held, the
    // same target, nothing built.
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert!(svc.proposal_deferred);
    assert_eq!(svc.deferred_pacing_tick(), Some(target), "the target did not move");
    assert!(rig.el.calls().is_empty());
    // At the target the proposal goes.
    tokio::time::sleep_until(target).await;
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(svc.proposed_view, Some(view));
    let delay = svc.build_throttle.as_ref().expect("installed").last_applied().delay_ms;
    assert!((95..1_000).contains(&delay), "about one half of the pacing: {delay} ms");
}


// ---------------------------------------------------------------------------
// Building ahead of leading
// ---------------------------------------------------------------------------

/// The build ahead's forkchoice is sent from a task: waits for it, bounded.
async fn wait_for_build_on(el: &MockExecutionLayer, parent: B256) {
    let seen = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if el.calls().iter().any(|c| matches!(c, ElCall::ForkchoiceUpdatedWithAttrs(s) if s.head_block_hash == parent)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(seen.is_ok(), "no build was started on {parent}: {:?}", el.calls());
}

type Contexts = Arc<std::sync::Mutex<Vec<ProposalContext>>>;

fn recording_builder(rig: Rig, answer: bool) -> (H2Service<MockExecutionLayer>, MockExecutionLayer, Contexts) {
    let contexts: Contexts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&contexts);
    let svc = rig.svc.with_payload_attributes(move |context| {
        let attrs = attributes_for(&context);
        log.lock().expect("log").push(context);
        answer.then_some(attrs)
    });
    (svc, rig.el, contexts)
}

#[tokio::test]
async fn a_build_ahead_asks_the_builder_to_prepare_and_starts_the_execution_layer_on_the_parent() {
    let rig = node(1, 0, None).await;
    let (mut svc, el, contexts) = recording_builder(rig, true);
    let (parent, header, _) = block(4, B256::repeat_byte(3));
    svc.remember_block(parent, &header);
    within(svc.prepare_next_build(parent, false)).await;

    {
        let contexts = contexts.lock().expect("log");
        assert_eq!(contexts.len(), 1);
        assert!(contexts[0].preparing, "the builder is told this is a build, not a proposal");
        assert_eq!(contexts[0].head, parent);
        assert_eq!(contexts[0].view, svc.engine().current_view() + 1);
        assert_eq!(contexts[0].head_header.as_ref(), Some(&header));
        assert_eq!(contexts[0].head_timestamp, Some(header.timestamp));
        assert!(contexts[0].head_seen.is_some());
    }
    // The parent is not committed yet: its build waits, so the execution
    // layer is never told it is the head (`latest` is the committed head).
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(
        !el.calls().iter().any(|c| matches!(c, ElCall::ForkchoiceUpdatedWithAttrs(s) if s.head_block_hash == parent)),
        "no build on an uncommitted parent: {:?}",
        el.calls()
    );
    // Its import, then its commit, start it; the forkchoice that starts the
    // build runs on a task.
    svc.driver.cache_payload(parent, MockExecutionLayer::payload_for(parent, 4));
    within(svc.driver.handle_output(&EngineOutput::ExecuteBlock(parent))).await;
    within(svc.driver.handle_output(&committed(4, parent))).await;
    wait_for_build_on(&el, parent).await;
}

#[tokio::test]
async fn a_build_ahead_is_skipped_without_a_builder_a_header_an_answer_or_the_next_view() {
    // No builder.
    let mut rig = node(1, 0, None).await;
    let (parent, header, _) = block(4, B256::repeat_byte(3));
    rig.svc.remember_block(parent, &header);
    within(rig.svc.prepare_next_build(parent, false)).await;
    assert!(rig.el.calls().is_empty());

    // The parent's header is not remembered.
    let rig = node(1, 0, None).await;
    let (mut svc, el, contexts) = recording_builder(rig, true);
    within(svc.prepare_next_build(parent, false)).await;
    assert!(contexts.lock().expect("log").is_empty(), "the builder is not even asked");
    assert!(el.calls().is_empty());

    // The builder declines.
    let rig = node(1, 0, None).await;
    let (mut svc, el, contexts) = recording_builder(rig, false);
    svc.remember_block(parent, &header);
    within(svc.prepare_next_build(parent, false)).await;
    assert_eq!(contexts.lock().expect("log").len(), 1, "asked once");
    assert!(el.calls().is_empty(), "a decline starts nothing");

    // The next view is somebody else's.
    let (keys, set) = keys(4);
    let mut other = node_in(&keys, &set, 0, None).await;
    let next = other.svc.engine().current_view() + 1;
    if other.svc.engine().is_leader_for_view(next) {
        other = node_in(&keys, &set, 2, None).await;
    }
    assert!(!other.svc.engine().is_leader_for_view(next));
    let (mut svc, el, contexts) = recording_builder(other, true);
    svc.remember_block(parent, &header);
    within(svc.prepare_next_build(parent, false)).await;
    assert!(contexts.lock().expect("log").is_empty(), "a node not leading next builds nothing ahead");
    assert!(el.calls().is_empty());
}

#[tokio::test]
async fn the_import_flush_builds_ahead_only_when_enabled_and_always_consumes_the_parent() {
    let rig = node(1, 0, None).await;
    let (mut svc, el, _) = recording_builder(rig, true);
    let (parent, header, _) = block(4, B256::repeat_byte(3));
    svc.remember_block(parent, &header);

    svc.prepare_on = Some(parent);
    within(svc.flush_prepare()).await;
    assert_eq!(svc.prepare_on, None, "taken whether or not it is used");
    assert!(el.calls().is_empty(), "build-ahead is off by default");

    svc.prepare_ahead = true;
    svc.prepare_on = Some(parent);
    // A committed parent: the build starts at once.
    svc.driver.commit_when_imported(parent);
    within(svc.flush_prepare()).await;
    wait_for_build_on(&el, parent).await;

    // Nothing pending: nothing to do.
    let before = el.calls().len();
    within(svc.flush_prepare()).await;
    assert_eq!(el.calls().len(), before);
}

#[tokio::test]
async fn the_chain_sealer_is_installed_once_and_only_where_the_sealing_rule_is_known() {
    // No key and no builder: no chain.
    let mut rig = node(1, 0, None).await;
    assert!(!rig.svc.install_chain_sealer());
    assert!(!rig.svc.chain_sealer_installed);

    // A key and a builder but not gov5's profile: still no chain.
    let key = BlsSecretKey::random().expect("key");
    let mut svc = rig.svc.with_payload_attributes(|context| Some(attributes_for(&context)));
    svc.chain_seal_key = Some(key.clone());
    assert!(!svc.install_chain_sealer(), "an unknown sealing rule is never guessed");

    // Under gov5's profile it installs, and a second call is a no-op that agrees.
    rig = node(1, 0, None).await;
    let mut svc = rig.svc.with_gov5_h2_profile(key).with_payload_attributes(|context| Some(attributes_for(&context)));
    assert!(svc.install_chain_sealer());
    assert!(svc.chain_sealer_installed);
    assert!(svc.install_chain_sealer());
}

// ---------------------------------------------------------------------------
// Local faults: a failing vote log, a commit the execution layer refuses
// ---------------------------------------------------------------------------

/// Captures every counter and gauge as `name{label=value,...}` -> value.
#[derive(Debug, Default)]
struct Captured(Arc<std::sync::Mutex<std::collections::HashMap<String, f64>>>);

#[derive(Debug)]
struct CapturedSlot {
    key: String,
    values: Arc<std::sync::Mutex<std::collections::HashMap<String, f64>>>,
}

impl CapturedSlot {
    fn update(&self, f: impl FnOnce(f64) -> f64) {
        let mut values = self.values.lock().expect("captured metrics");
        let value = values.entry(self.key.clone()).or_insert(0.0);
        *value = f(*value);
    }
}

impl metrics::CounterFn for CapturedSlot {
    fn increment(&self, value: u64) {
        self.update(|v| v + value as f64);
    }
    fn absolute(&self, value: u64) {
        self.update(|_| value as f64);
    }
}

impl metrics::GaugeFn for CapturedSlot {
    fn increment(&self, value: f64) {
        self.update(|v| v + value);
    }
    fn decrement(&self, value: f64) {
        self.update(|v| v - value);
    }
    fn set(&self, value: f64) {
        self.update(|_| value);
    }
}

impl metrics::HistogramFn for CapturedSlot {
    fn record(&self, _value: f64) {}
}

impl Captured {
    fn slot(&self, key: &metrics::Key) -> Arc<CapturedSlot> {
        let labels: Vec<String> = key.labels().map(|l| format!("{}={}", l.key(), l.value())).collect();
        Arc::new(CapturedSlot { key: format!("{}{{{}}}", key.name(), labels.join(",")), values: Arc::clone(&self.0) })
    }

    fn value(&self, key: &str) -> Option<f64> {
        self.0.lock().expect("captured metrics").get(key).copied()
    }
}

impl metrics::Recorder for Captured {
    fn describe_counter(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_gauge(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_histogram(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::from_arc(self.slot(key))
    }
    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::from_arc(self.slot(key))
    }
    fn register_histogram(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Histogram {
        metrics::Histogram::from_arc(self.slot(key))
    }
}

#[derive(Debug)]
struct VoteLogDown;

impl n42_h2_consensus::VoteLogWriter for VoteLogDown {
    fn record_vote(&self, _view: u64, _lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("injected: disk gone".into()))
    }
    fn record_commit_vote(&self, view: u64, lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        self.record_vote(view, lock)
    }
}

/// A vote log whose view-entry write fails (the V14-1 entry of a QC jump).
#[derive(Debug)]
struct EntryLogDown;

impl n42_h2_consensus::VoteLogWriter for EntryLogDown {
    fn record_vote(&self, _view: u64, _lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Ok(())
    }
    fn record_commit_vote(&self, _view: u64, _lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Ok(())
    }
    fn record_view(&self, _view: u64) -> n42_h2_consensus::ConsensusResult<()> {
        Err(n42_h2_consensus::ConsensusError::VoteLogFsync("injected: disk gone".into()))
    }
    fn record_view_entry_with_domain(
        &self,
        view: u64,
        _entry: &n42_h2_primitives::consensus::EntryCertificate,
        _domain: n42_h2_primitives::consensus::QcDomain,
    ) -> n42_h2_consensus::ConsensusResult<()> {
        self.record_view(view)
    }
}

/// The QC jump of catch-up (a fetched QC, the end of a pull) writes the
/// entry journal; a Fatal from it (the vote log kept failing) is the
/// engine's own fatal fault, carried to the step's end with its detail, not
/// a warning (review of e0e426bd0).
#[tokio::test]
async fn a_fatal_entry_write_on_a_catch_up_qc_jump_stops_the_validator() {
    for road in ["fetched", "pull"] {
        let rig = node_with_vote_log(4, 0, Arc::new(EntryLogDown)).await;
        let qc = super::halt_tests::commit_qc_for(&rig, &[0, 1, 2], 5, B256::repeat_byte(0x71));
        let mut svc = rig.svc;
        svc.engine.set_vote_log_fatal_after(1);
        if road == "fetched" {
            svc.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
        } else {
            assert!(svc.engine.adopt_verified_qc(&qc));
            svc.enter_after_pull();
        }
        assert_eq!(svc.engine.current_view(), 1, "{road}: the view does not move without its entry");
        let err = svc.check_local_faults().expect_err("the step ends on the fatal fault");
        let ServiceError::Fatal { reason, detail } = err else { panic!("{road}: {err:?}") };
        assert_eq!(reason, "vote_log", "{road}");
        assert!(detail.contains("in a row"), "{road}: the engine's own fault is carried, not the halt summary: {detail}");
    }
}

/// Whether the engine has queued a proposal or a vote of this node's.
fn drained_votes_or_proposals(svc: &mut H2Service<MockExecutionLayer>) -> usize {
    let mut n = 0;
    while let Ok(output) = svc.outputs.try_recv() {
        match output {
            EngineOutput::BroadcastMessage(Msg::Proposal(_))
            | EngineOutput::SendToValidator(_, Msg::Vote(_) | Msg::CommitVote(_)) => n += 1,
            _ => {}
        }
    }
    n
}

#[test]
fn the_fault_knobs_parse_with_their_defaults() {
    assert_eq!(parse_vote_log_fatal_after(None), n42_h2_consensus::DEFAULT_VOTE_LOG_FATAL_AFTER);
    assert_eq!(parse_vote_log_fatal_after(Some("0")), 0, "0 disables");
    assert_eq!(parse_vote_log_fatal_after(Some(" 5 ")), 5);
    assert_eq!(parse_vote_log_fatal_after(Some("x")), n42_h2_consensus::DEFAULT_VOTE_LOG_FATAL_AFTER);
    assert_eq!(METRIC_VOTE_LOG_FAILURES_TOTAL, "n42_h2_vote_log_failures_total");
    assert_eq!(METRIC_FATAL, "n42_h2_fatal");
    assert_eq!(METRIC_VOTING_HALTED, "n42_h2_voting_halted");
}

#[tokio::test]
async fn a_vote_log_that_keeps_failing_stops_the_validator_with_a_fatal_error() {
    let recorder = Captured::default();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let rig = node_with_vote_log(1, 0, Arc::new(VoteLogDown)).await;
    let mut svc = rig.svc;
    // One validator leads every view and records its self-vote once per
    // view, so the run of failures is made one long here; the engine's own
    // tests count a run of three.
    svc.engine.set_vote_log_fatal_after(1);
    let mut events = Vec::new();
    svc.apply_driver_action(
        DriverAction::Consensus(Box::new(ConsensusEvent::BlockReady(B256::repeat_byte(0x61), None))),
        &mut events,
    )
    .expect("an engine error does not end the action itself");
    assert_eq!(drained_votes_or_proposals(&mut svc), 0, "nothing signed without a record");
    let err = svc.check_local_faults().expect_err("the step ends on the fatal fault");
    assert!(matches!(err, ServiceError::Fatal { reason: "vote_log", .. }), "{err:?}");
    assert_eq!(svc.voting_halted(), Some("vote_log"));
    assert_eq!(recorder.value("n42_h2_vote_log_failures_total{}"), Some(1.0));
    assert_eq!(recorder.value("n42_h2_fatal{reason=vote_log}"), Some(1.0));
    // Reported once: the fault was taken.
    svc.check_local_faults().expect("nothing new");
}

/// Audit 2026-10 A-1: the batch paths drop the engine's `Fatal` for a vote
/// log that keeps failing (at debug), while the engine has halted voting.
/// The halt itself is what the service sees: it ends with the same fatal
/// fault as on the direct path, and the halted gauge is set, once.
#[tokio::test]
async fn a_vote_log_halt_reported_only_by_the_engine_still_stops_the_validator() {
    let recorder = Captured::default();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc;
    svc.engine.halt_voting("vote_log");
    let err = svc.check_local_faults().expect_err("the halt ends the step");
    assert!(matches!(err, ServiceError::Fatal { reason: "vote_log", .. }), "{err:?}");
    assert_eq!(recorder.value("n42_h2_voting_halted{reason=vote_log}"), Some(1.0));
    assert_eq!(recorder.value("n42_h2_fatal{reason=vote_log}"), Some(1.0));
    svc.check_local_faults().expect("reported once");
}

#[tokio::test]
async fn a_commit_forkchoice_refused_as_invalid_halts_voting_and_the_node_keeps_following() {
    let recorder = Captured::default();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let mut rig = node(1, 0, None).await;
    let mut events = Vec::new();
    let first = MockExecutionLayer::built_block(1);
    rig.svc.driver.cache_payload(first.hash, first.execution_data.clone());
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(first.hash), &mut events)).await.expect("executed");
    rig.svc.remember_imported(first.hash);
    assert!(rig.svc.engine.is_current_leader(), "a single validator leads");

    rig.el.set_behaviour(MockBehaviour {
        forkchoice_status: PayloadStatusEnum::Invalid { validation_error: "state root mismatch".into() },
        ..MockBehaviour::default()
    });
    within(rig.svc.handle_output(committed(1, first.hash), &mut events)).await.expect("a refused commit is not fatal");
    assert_eq!(rig.svc.driver.commits_refused(), 1);
    let refusal = rig.svc.driver.first_commit_refusal().expect("the divergence is kept").clone();
    assert_eq!(refusal.block_hash, first.hash);
    assert!(refusal.validation_error.contains("state root mismatch"), "{refusal:?}");
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"));
    assert_eq!(recorder.value("n42_h2_voting_halted{reason=commit_invalid}"), Some(1.0));
    rig.svc.check_local_faults().expect("a halt is not fatal: the node keeps running");

    // It no longer proposes or votes ...
    drained_votes_or_proposals(&mut rig.svc);
    assert!(!rig.svc.engine.is_current_leader());
    rig.svc.engine.process_event(ConsensusEvent::BlockReady(B256::repeat_byte(0x77), None)).expect("ignored");
    assert_eq!(drained_votes_or_proposals(&mut rig.svc), 0, "no proposal or vote after the halt");

    // ... but it still imports and follows the chain.
    rig.el.set_behaviour(MockBehaviour::default());
    let second = MockExecutionLayer::built_block_on(2, first.hash);
    rig.svc.driver.cache_payload(second.hash, second.execution_data.clone());
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(second.hash), &mut events)).await.expect("executed");
    assert_eq!(rig.svc.driver.head(), second.hash, "the import landed after the halt");
    rig.svc.remember_imported(second.hash);
    within(rig.svc.handle_output(committed(2, second.hash), &mut events)).await.expect("committed");
    let calls = rig.el.calls();
    assert!(
        calls.iter().any(|c| matches!(c, ElCall::ForkchoiceUpdated(s) if s.head_block_hash == second.hash)),
        "the commit is still followed: {calls:?}"
    );
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "the halt holds");
}

#[tokio::test]
async fn with_the_commit_invalid_halt_off_a_refused_commit_only_counts() {
    let rig = node(1, 0, None).await;
    let mut svc = rig.svc.with_halt_on_commit_invalid(false);
    let mut events = Vec::new();
    let first = MockExecutionLayer::built_block(1);
    svc.driver.cache_payload(first.hash, first.execution_data.clone());
    within(svc.handle_output(EngineOutput::ExecuteBlock(first.hash), &mut events)).await.expect("executed");
    svc.remember_imported(first.hash);
    rig.el.set_behaviour(MockBehaviour {
        forkchoice_status: PayloadStatusEnum::Invalid { validation_error: "bad".into() },
        ..MockBehaviour::default()
    });
    within(svc.handle_output(committed(1, first.hash), &mut events)).await.expect("not fatal");
    assert_eq!(svc.driver.commits_refused(), 1);
    assert_eq!(svc.voting_halted(), None, "N42_HALT_ON_COMMIT_INVALID=0 keeps voting");
    assert!(svc.engine.is_current_leader());
}

#[tokio::test]
async fn a_commit_forkchoice_answered_syncing_is_not_a_fault() {
    let mut rig = node(1, 0, None).await;
    let mut events = Vec::new();
    let first = MockExecutionLayer::built_block(1);
    rig.svc.driver.cache_payload(first.hash, first.execution_data.clone());
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(first.hash), &mut events)).await.expect("executed");
    rig.svc.remember_imported(first.hash);
    rig.el.set_behaviour(MockBehaviour { forkchoice_status: PayloadStatusEnum::Syncing, ..MockBehaviour::default() });
    within(rig.svc.handle_output(committed(1, first.hash), &mut events)).await.expect("the commit waits");
    assert_eq!(rig.svc.driver.commits_refused(), 0);
    assert_eq!(rig.svc.voting_halted(), None, "Syncing does not halt");
    rig.svc.check_local_faults().expect("not fatal");
}

// ---------------------------------------------------------------------------
// P1 (mxcp1-s): no own block for a view the engine will not propose in, and
// the seal journalled before it is made
// ---------------------------------------------------------------------------

/// A vote log that notes, at each R1 record, how many calls the execution
/// layer had seen: a record made before the build (and so before the seal,
/// which follows the payload's resolution) sees none of the build's calls.
#[derive(Debug, Default)]
struct BuildOrderLog {
    el: std::sync::OnceLock<MockExecutionLayer>,
    records: std::sync::Mutex<Vec<(u64, usize)>>,
}

impl n42_h2_consensus::VoteLogWriter for BuildOrderLog {
    fn record_vote(&self, view: u64, _lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        let builds = self.el.get().map_or(0, |el| {
            el.calls()
                .iter()
                .filter(|c| matches!(c, ElCall::ForkchoiceUpdatedWithAttrs(_) | ElCall::ResolvePayload(_)))
                .count()
        });
        self.records.lock().expect("records").push((view, builds));
        Ok(())
    }
    fn record_commit_vote(&self, _view: u64, _lock: &QuorumCertificate) -> n42_h2_consensus::ConsensusResult<()> {
        Ok(())
    }
}

/// Whether any own-block effect reached the outside: an execution-layer
/// call (a build's forkchoice, a resolve, an import, any forkchoice), a
/// published body, or a proposal.
fn own_block_effects(svc: &H2Service<MockExecutionLayer>, el: &MockExecutionLayer) -> (usize, usize, usize) {
    let proposals = svc.outbox.iter().filter(|m| matches!(m, Msg::Proposal(_))).count();
    (el.calls().len(), svc.body_outbox.len(), proposals)
}

/// The mxcp1-s blocker: a leader at a view at (or below) its AM43 vote floor
/// built, sealed, published and imported its block before the engine
/// refused to propose it. Now nothing leaves: no build, no seal, no body,
/// no import, no forkchoice, no proposal, no vote recorded; above the floor
/// the same leader proposes as before.
#[tokio::test]
async fn a_leader_at_or_below_its_floor_builds_seals_publishes_and_imports_nothing() {
    for floor_above in [0u64, 3] {
        let rig = node(1, 0, None).await;
        let mut svc = rig
            .svc
            .with_gov5_h2_profile(rig.keys[0].clone())
            .with_payload_attributes(|context| Some(attributes_for(&context)));
        let view = svc.engine().current_view();
        svc.engine.set_vote_floor(view + floor_above).expect("floor");
        assert!(svc.engine().is_current_leader());
        let mut events = Vec::new();
        within(svc.propose_if_leader(&mut events)).await.expect("ok");
        assert_eq!(own_block_effects(&svc, &rig.el), (0, 0, 0), "floor {}: nothing built, published or proposed", view + floor_above);
        assert!(svc.ready_bodies.is_empty() && svc.imported.is_empty(), "nothing imported");
        assert_eq!(svc.engine().last_voted_view(), 0, "nothing signed");
        assert_eq!(drained_votes_or_proposals(&mut svc), 0, "the engine emitted no proposal");
        // The build ahead for the next view: refused while that view is at
        // or below the floor too.
        svc.block_headers.insert(ID.genesis_hash, Header::default());
        let before = rig.el.calls().len();
        svc.prepare_next_build(ID.genesis_hash, false).await;
        // The build ahead's forkchoice runs on a spawned task.
        for _ in 0..50 {
            if rig.el.calls().len() > before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let ahead = rig.el.calls().len() - before;
        if view < view + floor_above {
            assert_eq!(ahead, 0, "no build ahead for view {} under the floor {}", view + 1, view + floor_above);
        } else {
            assert!(ahead > 0, "a build ahead for view {} above the floor (control)", view + 1);
        }
    }

    // Above the floor: as before.
    let rig = node(1, 0, None).await;
    let mut svc = rig
        .svc
        .with_gov5_h2_profile(rig.keys[0].clone())
        .with_payload_attributes(|context| Some(attributes_for(&context)));
    let view = svc.engine().current_view();
    svc.engine.set_vote_floor(view - 1).expect("floor");
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert!(svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(p) if p.view == view)), "proposes above the floor");
    assert!(!svc.body_outbox.is_empty(), "and publishes its body");
}

/// The seal is this key's signature at its view: the self-vote is durable
/// before the block is built and sealed (no build call precedes the
/// record), so the highest signed view covers the seal before it leaves.
#[tokio::test]
async fn the_seal_is_journalled_before_the_block_is_built() {
    let log = Arc::new(BuildOrderLog::default());
    let rig = node_with_vote_log(1, 0, log.clone()).await;
    log.el.set(rig.el.clone()).expect("el");
    let mut svc = rig
        .svc
        .with_gov5_h2_profile(rig.keys[0].clone())
        .with_payload_attributes(|context| Some(attributes_for(&context)));
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert!(svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(p) if p.view == view)), "proposed");
    let records = log.records.lock().expect("records").clone();
    assert_eq!(records.first(), Some(&(view, 0)), "the self-vote is recorded before any build call: {records:?}");
    assert_eq!(records.iter().filter(|(v, _)| *v == view).count(), 1, "recorded once: {records:?}");
    assert!(svc.engine().highest_signed_view() >= view);
}

/// Every hash an own-block effect named outside the service's memory: the
/// execution layer's imports and forkchoices (heads and parents of builds).
fn el_named(el: &MockExecutionLayer) -> Vec<B256> {
    el.calls()
        .iter()
        .filter_map(|c| match c {
            ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) => Some(*h),
            ElCall::ForkchoiceUpdated(s) | ElCall::ForkchoiceUpdatedWithAttrs(s) => Some(s.head_block_hash),
            _ => None,
        })
        .collect()
}

/// Review of 01ef018f4, AM38 item 6: the leader's first block for a view is
/// refused for its header view, and a fresh block is sealed for the same
/// view. The first must never have left the node: a body published before
/// the engine took the block put two seals by one key in one view on the
/// wire. At most one sealed header of the view is published, gossiped,
/// stored for peers or imported, and it is the proposed one.
#[tokio::test]
async fn an_item6_rebuild_leaves_one_sealed_header_of_the_view_on_the_wire() {
    let rig = node(1, 0, None).await;
    let mut svc = rig
        .svc
        .with_gov5_h2_profile(rig.keys[0].clone())
        .with_payload_attributes(|context| Some(attributes_for(&context)));
    // Item 6 is a Profile-1 rule: the node records header views only there.
    svc.header_rules.profile1 = true;
    // The gov5 normalizer, except that the first block is stamped with a
    // header view above the proposal's: the engine refuses it (item 6).
    let header_qc = Arc::clone(&svc.header_qc);
    let key = rig.keys[0].clone();
    let sealed = Arc::new(std::sync::Mutex::new(Vec::<B256>::new()));
    let seen = Arc::clone(&sealed);
    svc.driver.set_payload_normalizer(move |payload, header, view| {
        let mut seen = seen.lock().expect("sealed");
        let stamp = if seen.is_empty() { view + 5 } else { view };
        let number = header.map_or(payload.payload.as_v1().block_number, |h| h.number);
        let qc = HeaderQc::for_block(&header_qc, number, stamp);
        let finished = match header {
            Some(header) => {
                n42_h2_consensus::normalize_to_gov5_h2_from_header_with_qc(header.clone(), payload, stamp, &qc, Some(&key))
            }
            None => n42_h2_consensus::normalize_to_gov5_h2_with_header_with_qc(payload, stamp, &qc, Some(&key)),
        }
        .map(|(data, header)| (data, Some(header)))
        .map_err(|e| e.to_string())?;
        seen.push(finished.0.block_hash());
        Ok(finished)
    });
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    let first = *sealed.lock().expect("sealed").first().expect("the first block was sealed");
    assert_eq!(svc.item6_rebuilt_view, Some(view), "the item 6 rebuild was taken");
    assert_eq!(svc.proposed_view, None, "the view is asked for again");
    assert!(svc.body_outbox.is_empty(), "the refused block's body was not gossiped");
    assert!(!svc.body_store.contains_key(&first), "nor stored for peers");
    assert!(!svc.outbox.iter().any(|m| matches!(m, Msg::Proposal(_))), "nor proposed");
    assert!(!svc.imported.contains(&first), "nor counted as imported");

    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    let sealed_now = sealed.lock().expect("sealed").clone();
    assert_eq!(sealed_now.len(), 2, "a fresh block was sealed: {sealed_now:?}");
    let second = sealed_now[1];
    assert_ne!(first, second);
    let proposed: Vec<B256> =
        svc.outbox.iter().filter_map(|m| match m { Msg::Proposal(p) if p.view == view => Some(p.block_hash), _ => None }).collect();
    assert_eq!(proposed, vec![second], "the fresh block is the view's proposal");
    assert_eq!(svc.broadcast_proposal_view, Some(view), "the timeout line's proposed flag: this view's proposal went out");
    assert_eq!(svc.body_outbox.len(), 1, "one body of the view gossiped");
    assert!(svc.body_store.contains_key(&second) && !svc.body_store.contains_key(&first));
    // The own import runs on a spawned task.
    for _ in 0..50 {
        if rig.el.calls().iter().any(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == second)) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let named = el_named(&rig.el);
    assert!(named.contains(&second), "the proposed block was imported: {named:?}");
    assert!(!named.contains(&first), "the refused block reached the execution layer: {named:?}");
}

/// AM38 item 6 is a Profile-1 rule (gov5 and n42-26 apply it only there). On
/// a pre-profile chain the node records no header view, so a block whose
/// header view is outside (justify view, view] is still proposed: gov5
/// leaders there re-propose blocks sealed in an earlier view, and refusing
/// them stalled every gov5-led view of a mixed fleet.
#[tokio::test]
async fn a_pre_profile_chain_does_not_apply_item6() {
    let rig = node(1, 0, None).await;
    let mut svc = rig
        .svc
        .with_gov5_h2_profile(rig.keys[0].clone())
        .with_payload_attributes(|context| Some(attributes_for(&context)));
    assert!(!svc.header_rules.is_profile1());
    let header_qc = Arc::clone(&svc.header_qc);
    let key = rig.keys[0].clone();
    let sealed = Arc::new(std::sync::Mutex::new(Vec::<B256>::new()));
    let seen = Arc::clone(&sealed);
    svc.driver.set_payload_normalizer(move |payload, header, view| {
        let stamp = view + 5;
        let number = header.map_or(payload.payload.as_v1().block_number, |h| h.number);
        let qc = HeaderQc::for_block(&header_qc, number, stamp);
        let finished = match header {
            Some(header) => {
                n42_h2_consensus::normalize_to_gov5_h2_from_header_with_qc(header.clone(), payload, stamp, &qc, Some(&key))
            }
            None => n42_h2_consensus::normalize_to_gov5_h2_with_header_with_qc(payload, stamp, &qc, Some(&key)),
        }
        .map(|(data, header)| (data, Some(header)))
        .map_err(|e| e.to_string())?;
        seen.lock().expect("sealed").push(finished.0.block_hash());
        Ok(finished)
    });
    let view = svc.engine().current_view();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    let first = *sealed.lock().expect("sealed").first().expect("the block was sealed");
    assert_eq!(svc.item6_rebuilt_view, None, "no item 6 rebuild on a pre-profile chain");
    let proposed: Vec<B256> =
        svc.outbox.iter().filter_map(|m| match m { Msg::Proposal(p) if p.view == view => Some(p.block_hash), _ => None }).collect();
    assert_eq!(proposed, vec![first], "the block was proposed as built");
}

/// Review of 01ef018f4, item 2: the "QC moved during the build" rebuild is
/// memory only. The discarded block is sealed but never published, gossiped,
/// stored for peers, imported, named in a forkchoice or proposed.
#[tokio::test]
async fn a_build_the_moved_qc_discards_never_leaves_the_node() {
    let rig = node(1, 0, None).await;
    let mut svc = rig
        .svc
        .with_gov5_h2_profile(rig.keys[0].clone())
        .with_payload_attributes(|context| Some(attributes_for(&context)));
    let moved_to = B256::repeat_byte(0x99);
    svc.after_build_hook = Some(Box::new(move |engine: &mut ConsensusEngine| {
        let qc = QuorumCertificate { view: 1, block_hash: moved_to, ..QuorumCertificate::genesis() };
        assert!(engine.adopt_verified_qc(&qc), "the lock moves during the build");
    }));
    let calls_before_build = rig.el.calls().len();
    let mut events = Vec::new();
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(svc.defer_reason, Some("the QC moved during the build"));
    assert_eq!(svc.proposed_view, None, "built again on the new QC");
    assert!(svc.block_headers.values().all(|h| h.number != 1), "the discarded block's header is not even remembered");
    assert!(svc.body_outbox.is_empty(), "nothing gossiped");
    assert!(svc.body_store.is_empty(), "nothing stored for peers");
    assert!(svc.outbox.is_empty(), "nothing queued for the wire");
    assert!(svc.imported.is_empty() && svc.ready_bodies.is_empty(), "nothing imported");
    assert_eq!(drained_votes_or_proposals(&mut svc), 0, "the engine emitted no proposal");
    assert!(events.iter().all(|e| !matches!(e, ServiceEvent::Published { .. })), "nothing published: {events:?}");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let after: Vec<ElCall> = rig.el.calls().into_iter().skip(calls_before_build).collect();
    assert!(
        after.iter().all(|c| matches!(c, ElCall::ForkchoiceUpdatedWithAttrs(s) if s.head_block_hash == ID.genesis_hash)
            || matches!(c, ElCall::ResolvePayload(_))),
        "the only execution-layer calls are the build's own, on the genesis parent: {after:?}"
    );
}

/// Review of 01ef018f4, item 3: a view the engine refuses is logged at info
/// once, however many steps ask about it.
#[tokio::test]
async fn a_refused_view_is_logged_once_per_view() {
    let rig = node(1, 0, None).await;
    let mut svc = rig
        .svc
        .with_gov5_h2_profile(rig.keys[0].clone())
        .with_payload_attributes(|context| Some(attributes_for(&context)));
    let view = svc.engine().current_view();
    svc.engine.set_vote_floor(view + 3).expect("floor");
    svc.block_headers.insert(ID.genesis_hash, Header::default());
    let mut events = Vec::new();
    for _ in 0..3 {
        svc.proposed_view = None;
        within(svc.propose_if_leader(&mut events)).await.expect("ok");
    }
    assert_eq!(svc.refusal_logs, 1, "view {view}: one line");
    for _ in 0..3 {
        svc.prepare_next_build(ID.genesis_hash, false).await;
    }
    assert_eq!(svc.refusal_logs, 2, "view {}: one line more", view + 1);
    svc.proposed_view = None;
    within(svc.propose_if_leader(&mut events)).await.expect("ok");
    assert_eq!(svc.refusal_logs, 2, "view {view} asked again after view {}: still logged once", view + 1);
    assert_eq!(own_block_effects(&svc, &rig.el), (0, 0, 0), "nothing built, published or proposed");
    // mxv2 (rs1, VIEW 360 at its floor): the view is marked done for the
    // builder, but the timeout line must not say a proposal went out.
    assert_eq!(svc.proposed_view, Some(view));
    assert_eq!(svc.broadcast_proposal_view, None, "no proposal was broadcast");
}

// ---------------------------------------------------------------------------
// AM42 transport: a restarted member's TC from re-senders over consensus_msg
// ---------------------------------------------------------------------------

/// Pumps every rig's transport until `done`, draining all of them after each
/// event. An event `deliver` refuses is recorded in the rig's `seen` but not
/// handed to the service: a node that dropped it (catching up, not yet in
/// the view).
pub(super) async fn pump_rigs(
    stage: &str,
    rigs: &mut [Rig],
    secs: u64,
    deliver: impl Fn(usize, &TransportEvent) -> bool,
    done: impl Fn(&[Rig]) -> bool,
) {
    let mut ignored = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(secs), async {
        loop {
            if done(rigs) {
                return;
            }
            let picked = {
                let next: Vec<_> = rigs
                    .iter_mut()
                    .enumerate()
                    .map(|(i, rig)| {
                        Box::pin(async move { (i, rig.svc.transport.next_event().await.expect("transport open")) })
                    })
                    .collect();
                let sleep = tokio::time::sleep(Duration::from_millis(5));
                tokio::pin!(sleep);
                tokio::select! {
                    (picked, _, _) = futures::future::select_all(next) => Some(picked),
                    () = &mut sleep => None,
                }
            };
            if let Some((i, event)) = picked {
                rigs[i].seen.push(transport_event_kind(&event));
                if deliver(i, &event) {
                    rigs[i].svc.handle_transport_event(event).expect("handled");
                }
            }
            for rig in rigs.iter_mut() {
                rig.svc.drain_outputs(&mut ignored).await.expect("drains");
            }
        }
    })
    .await;
    assert!(result.is_ok(), "{stage}: the pump did not reach its condition in time: {:?}", rigs.iter().map(|r| &r.seen).collect::<Vec<_>>());
}

/// AM42 item 2 over the AM42 transport (stall cell (ii) shape): a restarted
/// member dropped the first copies of the others' Timeouts (it was not yet
/// in the view), so the gossip repeats are held by every duplicate cache.
/// The three re-senders' next re-sends reach it over `/rpc/consensus_msg/1`
/// and it forms the TC within one `base_eff` of them -- with the
/// `/n42/vote/1` fallback off, so nothing else can carry them.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_member_gets_its_tc_within_one_base_eff_from_three_re_senders() {
    set_profile1(true);
    let (keys, set) = keys(4);
    let mut senders = Vec::new();
    let mut timeouts = Vec::new();
    for index in 0..3 {
        let dial = (index > 0).then(|| senders.first().map(|r: &Rig| r.addr.clone())).flatten();
        let mut rig = node_in(&keys, &set, index, dial).await;
        rig.svc.engine.on_timeout().expect("times out");
        let mut events = Vec::new();
        within(rig.svc.drain_outputs(&mut events)).await.expect("drains");
        let timeout = rig.svc.outbox.last().expect("queued: no mesh yet").clone();
        assert!(matches!(timeout, Msg::Timeout(_)));
        timeouts.push(timeout);
        senders.push(rig);
    }
    let view = senders[0].svc.engine.current_view();
    let mut joiner = node_in(&keys, &set, 3, Some(senders[0].addr.clone())).await;
    assert_eq!(joiner.svc.engine.current_view(), view, "the joiner sits in the stalled view");
    for sender in &senders[1..] {
        joiner.svc.transport.dial(sender.addr.clone()).expect("dial");
    }
    let joiner_id = *joiner.svc.transport.local_peer_id();
    let mut rigs = senders;
    rigs.push(joiner);
    let consensus = |event: &TransportEvent| {
        matches!(event, TransportEvent::Held { .. } | TransportEvent::Envelope { .. } | TransportEvent::Native { .. })
    };
    // The re-senders stay in the stalled view: none of them takes another's
    // Timeout (by either path), so no TC or NewView of theirs can carry the
    // joiner out -- only the three Timeouts can.
    let stalled = move |i: usize, event: &TransportEvent| {
        i == 3 || !(consensus(event) || matches!(event, TransportEvent::ConsensusMsgRequest { .. }))
    };
    // Meshed, and the joiner connected to every re-sender.
    pump_rigs("mesh", &mut rigs, 30, stalled, |rigs| {
        rigs.iter().all(|r| r.svc.transport.mesh_size() > 0)
            && rigs[..3].iter().all(|r| r.svc.transport.connected_peer_ids().contains(&joiner_id))
    })
    .await;
    // The first copies: delivered to the joiner's transport and dropped
    // there (it was still catching up).
    let mut events = Vec::new();
    for rig in &mut rigs[..3] {
        rig.svc.flush_outbox(&mut events);
    }
    // A Timeout queued while the mesh was not ready goes over consensus_msg
    // too when it is flushed; the joiner drops those copies as well.
    pump_rigs("first copies", &mut rigs, 30, |i, event| i != 3 && stalled(i, event), |rigs| {
        let count = |want: &str| rigs[3].seen.iter().filter(|kind| **kind == want).count();
        count("consensus_msg_request") >= 3
    })
    .await;
    rigs[3].seen.clear();
    assert_eq!(rigs[3].svc.engine.current_view(), view, "the joiner has no TC yet");
    // A gossip repeat is a duplicate everywhere, and the re-senders know the
    // joiner speaks consensus_msg: the vote/1 fallback does not fire.
    for (rig, timeout) in rigs[..3].iter_mut().zip(&timeouts) {
        let envelope = wire_bridge::to_wire(timeout, rig.svc.identity, B256::ZERO).expect("wire");
        assert!(rig.svc.transport.publish(&envelope).expect_err("held").is_already_published());
        rig.svc.consensus_msgs.on_sent(joiner_id, Some(0), false, std::time::Instant::now(), Duration::from_secs(4));
    }
    let base_eff = rigs[3].svc.engine.pacemaker().timeout_duration(0);
    let start = std::time::Instant::now();
    for (rig, timeout) in rigs[..3].iter_mut().zip(&timeouts) {
        rig.svc.publish(timeout.clone(), &mut events);
    }
    // A first gossip copy still in flight is not taken either: only the
    // consensus_msg path may carry the Timeouts out of the stall.
    pump_rigs("re-sends", &mut rigs, 30, move |i, event| stalled(i, event) && (i != 3 || !consensus(event)), |rigs| rigs[3].svc.engine.current_view() > view).await;
    let took = start.elapsed();
    assert!(took <= base_eff, "the TC took {took:?}, base_eff {base_eff:?}");
    // f + 1 of them suffice: the joiner then joins the view's timeout
    // (AM33(b)) and its own Timeout completes the quorum.
    let requests = rigs[3].seen.iter().filter(|kind| **kind == "consensus_msg_request").count();
    assert!(requests >= 2, "{:?}", rigs[3].seen);
    assert!(!rigs[3].seen.contains(&"direct_vote"), "nothing came over the vote protocol");
    assert_eq!(rigs[3].svc.consensus_msgs.answered, [requests as u64, 0, 0], "every one taken");
}

/// F2 (coordinator, AM42 follow-ups): the AM42 transport is profile 1's
/// only, as gov5 gates it. A node off profile 1 neither sends on
/// `/rpc/consensus_msg/1` nor serves it, and its re-sent Timeout goes over
/// the `/n42/vote/1` fallback exactly as before AM42. A profile-1 node's
/// request to it fails with `UnsupportedProtocols`: the peer is skipped from
/// then on (until it reconnects), with no penalty (still connected), and
/// still gets the `/n42/vote/1` fallback.
#[tokio::test(flavor = "multi_thread")]
async fn off_profile1_consensus_msg_is_neither_sent_nor_served_and_the_vote_fallback_stays() {
    use n42_h2_primitives::consensus::{QuorumCertificate, TimeoutMessage};
    let (keys, set) = keys(4);
    set_profile1(false);
    let plain = node_in(&keys, &set, 1, None).await;
    set_profile1(true);
    let p1 = node_in(&keys, &set, 0, Some(plain.addr.clone())).await;
    set_profile1(false);
    assert!(!plain.svc.consensus_msg_on && !plain.svc.transport.speaks_consensus_msg());
    assert!(p1.svc.consensus_msg_on && p1.svc.transport.speaks_consensus_msg());
    let plain_id = *plain.svc.transport.local_peer_id();
    let p1_id = *p1.svc.transport.local_peer_id();
    let mut rigs = vec![p1, plain];
    // Nothing consensus reaches the engines: only the transport paths count.
    let quiet = |_: usize, event: &TransportEvent| {
        !matches!(
            event,
            TransportEvent::Held { .. }
                | TransportEvent::Envelope { .. }
                | TransportEvent::Native { .. }
                | TransportEvent::DirectVote { .. }
        )
    };
    pump_rigs("mesh", &mut rigs, 30, quiet, |rigs| {
        rigs.iter().all(|r| r.svc.transport.mesh_size() > 0)
            && rigs[0].svc.transport.connected_peer_ids().contains(&plain_id)
    })
    .await;
    let timeout_of = |rig: &Rig, index: usize| {
        let profile = rig.svc.engine.signing_profile();
        let view = rig.svc.engine.current_view();
        Msg::Timeout(TimeoutMessage {
            view,
            high_qc: QuorumCertificate::genesis(),
            sender: index as u32,
            signature: profile.sign(&keys[index], &profile.timeout_message(view)),
        })
    };
    let timeouts = [timeout_of(&rigs[0], 0), timeout_of(&rigs[1], 1)];
    let mut events = Vec::new();
    // A first send, then a re-send of the same Timeout: gossip refuses the
    // second as a duplicate, which is what both paths act on.
    for (rig, timeout) in rigs.iter_mut().zip(&timeouts) {
        rig.svc.publish(timeout.clone(), &mut events);
        rig.svc.publish(timeout.clone(), &mut events);
    }
    let direct_votes = |rig: &Rig| rig.seen.iter().filter(|kind| **kind == "direct_vote").count();
    pump_rigs("re-sends", &mut rigs, 30, quiet, |rigs| {
        rigs[0].seen.contains(&"consensus_msg_sent") && direct_votes(&rigs[0]) >= 1 && direct_votes(&rigs[1]) >= 1
    })
    .await;
    assert_eq!(rigs[0].svc.consensus_msgs.sent, 1, "the profile-1 node tried it once");
    assert_eq!(rigs[1].svc.consensus_msgs.sent, 0, "off profile 1 nothing is sent on it");
    assert!(!rigs[1].seen.contains(&"consensus_msg_request"), "never served off profile 1");
    assert!(!rigs[0].seen.contains(&"consensus_msg_request"), "never sent off profile 1");
    let now = std::time::Instant::now();
    assert!(rigs[0].svc.consensus_msgs.rpc_peers(&[plain_id], now).is_empty(), "skipped until it reconnects");
    assert_eq!(rigs[0].svc.consensus_msgs.fallback_peers(&[plain_id]), vec![plain_id], "it keeps the vote fallback");
    // The next re-send skips it on consensus_msg and still reaches it over
    // `/n42/vote/1`; no penalty, the connection stays.
    rigs[0].svc.publish(timeouts[0].clone(), &mut events);
    pump_rigs("skipped", &mut rigs, 30, quiet, |rigs| direct_votes(&rigs[1]) >= 2).await;
    assert_eq!(rigs[0].svc.consensus_msgs.sent, 1, "not tried again");
    assert!(rigs[0].svc.transport.connected_peer_ids().contains(&plain_id));
    assert!(rigs[1].svc.transport.connected_peer_ids().contains(&p1_id));
    // Off profile 1 a gossip Timeout always reaches the engine path: the
    // delivered set is not consulted.
    let envelope = wire_bridge::to_wire(&timeouts[0], rigs[1].svc.identity, B256::ZERO).expect("wire");
    assert!(!rigs[1].svc.gossip_timeout_delivered_by_rpc(&envelope));
    assert!(!rigs[1].svc.gossip_timeout_delivered_by_rpc(&envelope));
}
