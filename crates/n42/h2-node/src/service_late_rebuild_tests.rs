// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A leader builds its next block once more shortly before its tick: one
//! block of the view is sealed, recorded, proposed and imported, whether the
//! second build comes in time, late or never, whether the view ends early or
//! the process does.

use super::*;
use crate::persistence::ConsensusStore;
use n42_h2_execution::{ElCall, ReadyTransactions};
use n42_h2_primitives::consensus::ConsensusMessage as Msg;

const INTERVAL: Duration = Duration::from_secs(8);

fn attrs_of(view: u64) -> PayloadAttributes {
    PayloadAttributes {
        timestamp: 1_700_000_000 + view,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: Address::ZERO,
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        target_gas_limit: None,
        slot_number: None,
        mobile_registry_root: None,
    }
}

type Service = H2Service<MockExecutionLayer>;
type Sealed = Arc<std::sync::Mutex<Vec<B256>>>;

/// The leader of view 1 among `keys`, its votes recorded in `dir`.
async fn leader(keys: &[BlsSecretKey], set: &ValidatorSet, dir: &std::path::Path) -> (Rig, usize) {
    let index = {
        let probe = node_in(keys, set, 0, None).await;
        let key = probe.svc.engine().leader_public_key_for_view(1).expect("a leader");
        keys.iter().position(|k| k.public_key() == key).expect("in the set")
    };
    let store = ConsensusStore::open(dir).expect("store");
    let log = Arc::new(store.vote_log().expect("vote log"));
    (node_in_with_vote_log(keys, set, index, None, log).await, index)
}

/// `rig` as a proposer that seals through a recorder, `left` before its tick,
/// its block of two transactions built ahead; the next one it builds holds
/// five.
async fn before_the_tick(rig: Rig, left: Duration) -> (Service, MockExecutionLayer, Sealed) {
    let el = rig.el.clone();
    let mut svc = rig
        .svc
        .with_block_pacing(INTERVAL)
        .with_late_rebuild(true)
        .with_payload_attributes(|context| {
            let due = context.preparing || context.head_seen.is_some_and(|seen| seen.elapsed() >= INTERVAL);
            due.then(|| attrs_of(context.view))
        });
    let sealed = Sealed::default();
    let seen = Arc::clone(&sealed);
    svc.driver.set_payload_normalizer(move |payload, _header, _view| {
        seen.lock().expect("sealed").push(payload.block_hash());
        Ok((payload.clone(), None))
    });
    el.script_builds([2, 5]);
    let view = svc.engine().current_view();
    svc.driver.prepare_build_on(ID.genesis_hash, attrs_of(view)).await.expect("started");
    svc.prepared_view = Some(view);
    until(|| resolves(&el) == 1).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let seen_at = std::time::Instant::now().checked_sub(INTERVAL - left).expect("the clock is past one interval");
    svc.block_seen.insert(ID.genesis_hash, seen_at);
    (svc, el, sealed)
}

async fn until(done: impl Fn() -> bool) {
    within(async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
}

fn count(el: &MockExecutionLayer, wanted: impl Fn(&ElCall) -> bool) -> usize {
    el.calls().iter().filter(|call| wanted(call)).count()
}

fn resolves(el: &MockExecutionLayer) -> usize {
    count(el, |call| matches!(call, ElCall::ResolvePayload(_)))
}

fn starts(el: &MockExecutionLayer) -> usize {
    count(el, |call| matches!(call, ElCall::StartBuild(_)))
}

fn imports(el: &MockExecutionLayer) -> Vec<B256> {
    let calls = el.calls();
    calls
        .iter()
        .filter_map(|call| match call {
            ElCall::NewPayload(hash) | ElCall::NewPayloadBody(hash) => Some(*hash),
            _ => None,
        })
        .collect()
}

/// How many transactions the mock's block has: its extra data.
fn transactions(svc: &Service, block: B256) -> u64 {
    let extra = &svc.block_headers.get(&block).expect("remembered").extra_data;
    extra.iter().fold(0, |count, byte| (count << 8) | u64::from(*byte))
}

fn proposed(svc: &Service) -> Vec<B256> {
    svc.outbox.iter().filter_map(|m| match m { Msg::Proposal(p) => Some(p.block_hash), _ => None }).collect()
}

fn pool(count: u64) -> MockBehaviour {
    MockBehaviour { ready: Some(ReadyTransactions { count, state: Some(B256::repeat_byte(1)) }), ..Default::default() }
}

/// Asks for the proposal, which waits for the tick.
async fn declined(svc: &mut Service) {
    within(svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
    assert!(svc.proposal_deferred && proposed(svc).is_empty(), "before the tick");
}

/// Asks for the proposal at the tick; how long after it the call came back.
async fn at_the_tick(svc: &mut Service) -> Duration {
    let tick = svc.pacing_tick(&ID.genesis_hash, svc.engine().current_view()).expect("the tick");
    tokio::time::sleep_until(tokio::time::Instant::from_std(tick)).await;
    within(svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
    tick.elapsed()
}

#[tokio::test]
async fn the_second_build_is_the_views_only_sealed_and_proposed_block() {
    let (keys, set) = keys(4);
    let dir = tempfile::tempdir().expect("dir");
    let (rig, _) = leader(&keys, &set, dir.path()).await;
    let (mut svc, el, sealed) = before_the_tick(rig, Duration::from_millis(400)).await;
    el.set_behaviour(pool(5));
    declined(&mut svc).await;
    until(|| resolves(&el) == 2).await;
    declined(&mut svc).await;
    assert!(sealed.lock().expect("sealed").is_empty(), "neither is sealed before the tick");
    at_the_tick(&mut svc).await;

    assert_eq!((starts(&el), resolves(&el)), (1, 2), "one second build");
    let sealed = sealed.lock().expect("sealed").clone();
    assert_eq!(sealed.len(), 1, "sealed once: {sealed:?}");
    assert_eq!(proposed(&svc), sealed, "one proposal, of the sealed block");
    assert_eq!(transactions(&svc, sealed[0]), 5, "the second");
    until(|| !imports(&el).is_empty()).await;
    assert_eq!(imports(&el), sealed, "nothing of the first was imported");

    // The view is spent: asked again, the leader builds and signs nothing.
    svc.proposed_view = None;
    within(svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
    assert_eq!((resolves(&el), proposed(&svc).len()), (2, 1));
}

#[tokio::test]
async fn a_second_build_that_is_not_there_at_the_tick_costs_the_proposal_nothing() {
    let (keys, set) = keys(4);
    let dir = tempfile::tempdir().expect("dir");
    let (rig, _) = leader(&keys, &set, dir.path()).await;
    let (mut svc, el, sealed) = before_the_tick(rig, Duration::from_millis(400)).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    el.set_behaviour(MockBehaviour { resolve_gate: Some(gate.clone()), ..pool(5) });
    declined(&mut svc).await;
    until(|| starts(&el) == 1).await;
    let late = at_the_tick(&mut svc).await;
    assert!(late < Duration::from_millis(400), "nothing waited: {late:?}");
    let first = sealed.lock().expect("sealed").clone();
    assert_eq!((first.len(), proposed(&svc)), (1, first.clone()));
    assert_eq!(transactions(&svc, first[0]), 2, "the first");

    // The late block ends in the execution layer's answer and nowhere else.
    gate.add_permits(1);
    until(|| resolves(&el) == 2 && !imports(&el).is_empty()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(*sealed.lock().expect("sealed"), first, "not sealed");
    assert_eq!((imports(&el), proposed(&svc)), (first.clone(), first), "not imported, not proposed");
}

/// The view ends before its tick. Its two builds end with it: in this node's
/// next view on the same parent, with the same attributes, a block is built
/// anew.
#[tokio::test]
async fn a_view_that_ends_early_takes_both_builds_with_it() {
    let (keys, set) = keys(1);
    let dir = tempfile::tempdir().expect("dir");
    let (rig, _) = leader(&keys, &set, dir.path()).await;
    let (svc, el, sealed) = before_the_tick(rig, Duration::from_millis(400)).await;
    let mut svc = svc.with_payload_attributes(|context| {
        let due = context.preparing || context.head_seen.is_some_and(|seen| seen.elapsed() >= INTERVAL);
        due.then(|| attrs_of(1))
    });
    el.script_builds([5, 7]);
    el.set_behaviour(pool(5));
    declined(&mut svc).await;
    until(|| resolves(&el) == 2).await;
    svc.engine.on_timeout().expect("the view times out");
    assert!(svc.engine().current_view() > 1 && svc.engine().is_current_leader(), "a later view of its own");
    at_the_tick(&mut svc).await;
    let sealed = sealed.lock().expect("sealed").clone();
    assert_eq!((sealed.len(), proposed(&svc)), (1, sealed.clone()));
    assert_eq!(transactions(&svc, sealed[0]), 7, "built anew");
}

/// The process ends while the second build runs, before the tick and at the
/// seal. Before: nothing was recorded, and the restarted member proposes once.
/// At the seal: the vote record holds the view, and it proposes nothing in it.
#[tokio::test]
async fn an_end_with_a_second_build_under_way_gives_no_second_seal() {
    for at_the_seal in [false, true] {
        let (keys, set) = keys(4);
        let dir = tempfile::tempdir().expect("dir");
        let (rig, index) = leader(&keys, &set, dir.path()).await;
        let (mut svc, el, sealed) = before_the_tick(rig, Duration::from_millis(400)).await;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        el.set_behaviour(MockBehaviour { resolve_gate: Some(gate), ..pool(5) });
        declined(&mut svc).await;
        until(|| starts(&el) == 1).await;
        if at_the_seal {
            at_the_tick(&mut svc).await;
        }
        let before = sealed.lock().expect("sealed").len();
        assert_eq!(before, usize::from(at_the_seal));
        drop(svc);

        let store = ConsensusStore::open(dir.path()).expect("reopen");
        let recovered = store.load().expect("load");
        let log = Arc::new(store.vote_log().expect("vote log"));
        let mut rig = node_in_with_vote_log(&keys, &set, index, None, log.clone()).await;
        assert_eq!(recovered.is_some(), at_the_seal, "a record only of a view it sealed in");
        if let Some(recovered) = recovered {
            assert_eq!((recovered.view, recovered.last_voted_view), (1, 1));
            let (tx, rx) = mpsc::channel(256);
            let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
                index as u32,
                keys[index].clone(),
                n42_h2_consensus::EpochManager::new(set.clone()),
                1_000,
                4_000,
                tx,
                recovered.view,
                recovered.locked_qc,
                recovered.last_committed_qc,
                recovered.consecutive_timeouts,
                recovered.last_voted_view,
                recovered.last_commit_voted_view,
                log,
            );
            engine.enable_h2_v4_signing(ID);
            rig.svc.engine = engine;
            rig.svc.outputs = rx;
        }
        assert!(rig.svc.engine().is_current_leader(), "it still leads the view");
        let (mut svc, el, sealed) = before_the_tick(rig, Duration::from_millis(300)).await;
        el.set_behaviour(pool(5));
        within(svc.propose_if_leader(&mut Vec::new())).await.expect("ok");
        at_the_tick(&mut svc).await;
        let after = sealed.lock().expect("sealed").len();
        assert_eq!(before + after, 1, "one seal of the view over both lives (at the seal: {at_the_seal})");
        assert_eq!(proposed(&svc).len(), after);
    }
}

#[tokio::test]
async fn the_second_build_starts_a_sixteenth_of_the_interval_before_the_tick() {
    let mut rig = node(1, 0, None).await;
    let head = B256::repeat_byte(9);
    let seen = std::time::Instant::now();
    rig.svc.block_seen.insert(head, seen);
    let ms = |ms| seen + Duration::from_millis(ms);
    let mut svc = rig.svc.with_block_pacing(Duration::from_secs(2));
    assert_eq!(svc.late_rebuild_window(&head, 1), None, "off by default");
    svc = svc.with_late_rebuild(true);
    for (interval, window) in [(2_000, Some((1_875, 2_000))), (8_000, Some((7_500, 8_000))), (60_000, Some((59_500, 60_000))), (999, None)] {
        svc = svc.with_block_pacing(Duration::from_millis(interval));
        assert_eq!(svc.late_rebuild_window(&head, 1), window.map(|(start, tick)| (ms(start), ms(tick))));
    }
    svc = svc.with_block_pacing(INTERVAL);
    assert_eq!(svc.late_rebuild_window(&B256::repeat_byte(8), 1), None, "no tick known for this head");
    svc.late_asked = Some(1);
    assert_eq!(svc.late_rebuild_window(&head, 1), None, "once a view");
}
