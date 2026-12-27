// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A verified commit is carried out only on the committed chain: one found
//! on another chain moves nothing but the halt, one whose headers are missing
//! waits for them, and the same is true after a restart.

use n42_h2_consensus::{committed_head_marker, CommittedHead};
use n42_h2_execution::ElCall;

use super::super::committed_head_tests::{block_with_qc, round1_qc};
use super::*;

/// What a commit moves. The view is not among it.
#[derive(Debug, Clone, PartialEq)]
struct Moved {
    lock: (B256, u64),
    last_commit: (B256, u64),
    marker: Option<Vec<u8>>,
    head: B256,
    forkchoices: Vec<B256>,
    height: Option<u64>,
    ceiling: ServeCeiling,
    served_qc: Option<B256>,
    placed: Option<B256>,
}

struct Chain {
    m: Member,
    /// Blocks 2 and 3 on block 1, both committed, block 3 in view 6.
    two: (B256, Header),
    three: (B256, Header),
    /// Another block 2 on block 1.
    other: (B256, Header),
}

fn marker_file(dir: &std::path::Path) -> std::path::PathBuf {
    committed_head_marker::marker_path(dir)
}

fn forkchoices(rig: &Rig) -> Vec<B256> {
    let head = |call| if let ElCall::ForkchoiceUpdated(state) = call { Some(state.head_block_hash) } else { None };
    rig.el.calls().into_iter().filter_map(head).collect()
}

fn moved(rig: &Rig, dir: &std::path::Path) -> Moved {
    let svc = &rig.svc;
    let qc = |qc: &QuorumCertificate| (qc.block_hash, qc.view);
    Moved {
        lock: qc(svc.engine.locked_qc()),
        last_commit: qc(svc.engine.last_committed_qc()),
        marker: std::fs::read(marker_file(dir)).ok(),
        head: svc.driver.head(),
        forkchoices: forkchoices(rig),
        height: svc.committed_height,
        ceiling: svc.serve_ceiling(),
        served_qc: svc.carried_commit().map(|qc| qc.block_hash),
        placed: svc.engine.placed_commit().map(|(hash, ..)| hash),
    }
}

fn hold(rig: &Rig, header: &Header) {
    rig.el.hold_block(ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
}

/// Drains, and once more after each answer of the execution layer.
async fn drained(rig: &mut Rig) -> Vec<ServiceEvent> {
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    while answered(rig).await {
        within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    }
    events
}

/// Waits as the loop does for the question to the execution layer that is
/// open. Whether there was one.
async fn answered(rig: &mut Rig) -> bool {
    let Some(asked) = rig.svc.layer_asked.as_mut() else { return false };
    let answer = within(&mut asked.task).await.ok().flatten();
    rig.svc.settle_layer_answer(answer);
    true
}

fn committed_events(events: &[ServiceEvent]) -> Vec<u64> {
    let view = |event: &ServiceEvent| if let ServiceEvent::Committed { view, .. } = event { Some(*view) } else { None };
    events.iter().filter_map(view).collect()
}

/// A member that carried out the commits of blocks 1 and 3.
async fn chain(name: &str) -> Chain {
    let mut m = member(name, 0).await;
    let path = marker_file(&m.dir);
    m.rig.svc = m.rig.svc.with_committed_head_file(path).with_checkpoint(|_| Ok(()));
    let two = block_with_qc(2, m.ours.0, 3, Vec::new());
    let three = block_with_qc(3, two.0, 6, Vec::new());
    let other = block_with_qc(2, m.ours.0, 9, Vec::new());
    for (hash, header) in [&two, &three] {
        m.rig.svc.remember_block(*hash, header);
        m.rig.svc.remember_imported(*hash);
        hold(&m.rig, header);
    }
    let qc = commit_qc(&m.rig, 6, three.0);
    m.rig.svc.accept_message(decide(qc));
    assert_eq!(committed_events(&drained(&mut m.rig).await), vec![6], "control: a commit that jumps on the own chain");
    let state = moved(&m.rig, &m.dir);
    assert_eq!((state.head, state.height, state.lock.0), (three.0, Some(3), three.0));
    assert!(state.marker.is_some() && state.forkchoices == vec![three.0]);
    Chain { m, two, three, other }
}

type Give = (&'static str, fn(&mut Member, &(B256, Header)));

/// The roads a commit of the block given arrives by.
const GIVE: [Give; 5] = [
    ("a Decide", |m, block| {
        let qc = commit_qc(&m.rig, 9, block.0);
        m.rig.svc.accept_message(decide(qc));
    }),
    ("a header", |m, block| {
        let (hash, header) = header_with(&m.rig, 3, block.0, 9, block.0);
        m.rig.svc.awaiting_bodies.insert(hash);
        m.rig.svc.remember_block(hash, &header);
    }),
    ("a peer's certificate", |m, block| {
        let qc = commit_qc(&m.rig, 9, block.0);
        m.rig.svc.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
    }),
    ("a Timeout", |m, block| {
        let message = timeout(&m.rig, 9, 3, commit_qc(&m.rig, 8, block.0));
        m.rig.svc.accept_message(message);
    }),
    ("a pulled block", |m, block| {
        let qc = commit_qc(&m.rig, 9, block.0);
        m.rig.svc.adopt_pulled_qc(&qc);
        m.rig.svc.note_committed_head_sync(block.0, &block.1, qc);
    }),
];

/// The header of a commit's block is here and shows another chain: the halt
/// is written and nothing else moves, on every road, whether or not the block
/// is imported.
#[tokio::test]
async fn a_commit_on_another_chain_moves_nothing_but_the_halt() {
    for (at, (road, give)) in GIVE.into_iter().enumerate() {
        for imported in [true, false] {
            let what = format!("{road}, imported {imported}");
            let Chain { mut m, other, .. } = chain(&format!("other-{at}-{imported}")).await;
            m.rig.svc.remember_block(other.0, &other.1);
            if imported {
                m.rig.svc.remember_imported(other.0);
                hold(&m.rig, &other.1);
            }
            let before = moved(&m.rig, &m.dir);
            give(&mut m, &other);
            assert!(crate::safety_halt::load(&m.path).is_some_and(|halt| halt.evidence().is_some()), "{what}");
            let events = drained(&mut m.rig).await;
            assert_eq!(committed_events(&events), Vec::<u64>::new(), "{what}");
            assert_eq!(moved(&m.rig, &m.dir), before, "{what}");
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }
}

/// The header comes after the commit. Until then the lock and the last
/// commit may follow it, the marker, the execution layer and what is served
/// do not; then it is found on another chain and they never do.
#[tokio::test]
async fn a_commit_without_its_header_is_carried_out_nowhere_until_it_comes() {
    for (at, (road, give)) in GIVE.into_iter().enumerate() {
        // The road of a pulled block brings the header with it.
        for imported in [true, false].into_iter().filter(|_| road != "a pulled block") {
            let what = format!("{road}, imported {imported}");
            let Chain { mut m, other, .. } = chain(&format!("later-{at}-{imported}")).await;
            if imported {
                m.rig.svc.remember_imported(other.0);
            }
            let before = moved(&m.rig, &m.dir);
            give(&mut m, &other);
            m.rig.svc.committed_head_looked = Some(std::time::Instant::now());
            let mut events = drained(&mut m.rig).await;
            for looked in ["before the header", "after it"] {
                let now = moved(&m.rig, &m.dir);
                assert_eq!(committed_events(&events), Vec::<u64>::new(), "{what}, {looked}");
                assert_eq!(Moved { lock: before.lock, last_commit: before.last_commit, ..now }, before, "{what}, {looked}");
                m.rig.svc.remember_block(other.0, &other.1);
                events.extend(drained(&mut m.rig).await);
            }
            assert!(crate::safety_halt::load(&m.path).is_some(), "{what}: found when the header comes");
            assert!(m.rig.svc.held_commits.is_empty(), "{what}");
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }
}

/// The honest case beside it: a commit some heights above whose headers come
/// later is carried out as soon as they join it to the committed chain, once,
/// and a lower one that waited with it is not carried out after it.
#[tokio::test]
async fn a_commit_whose_headers_join_it_later_is_carried_out() {
    for top_first in [true, false] {
        let Chain { mut m, three, .. } = chain(&format!("joined-{top_first}")).await;
        let four = block_with_qc(4, three.0, 7, Vec::new());
        let five = block_with_qc(5, four.0, 8, Vec::new());
        let six = block_with_qc(6, five.0, 9, Vec::new());
        for (view, block) in [(8, &five), (9, &six)] {
            m.rig.svc.remember_imported(block.0);
            let qc = commit_qc(&m.rig, view, block.0);
            m.rig.svc.accept_message(decide(qc));
        }
        let before = moved(&m.rig, &m.dir);
        assert_eq!(committed_events(&drained(&mut m.rig).await), Vec::<u64>::new());
        assert_eq!(moved(&m.rig, &m.dir), Moved { lock: (six.0, 9), last_commit: (six.0, 9), ..before.clone() });
        assert_eq!(m.rig.svc.held_commits.len(), 2);
        let mut order = vec![&four, &five, &six];
        if top_first {
            order.reverse();
        }
        let last = order.pop().expect("three");
        for (hash, header) in order {
            m.rig.svc.remember_block(*hash, header);
        }
        // Two of the three: only from below may one be carried out.
        let first = drained(&mut m.rig).await;
        if top_first {
            assert_eq!(m.rig.svc.committed_head(), CommittedHead::Known { hash: six.0, height: 6 });
            assert_eq!(moved(&m.rig, &m.dir), Moved { lock: (six.0, 9), last_commit: (six.0, 9), ..before.clone() });
            // The header still missing is looked for, and votes wait for it.
            assert!(m.rig.svc.engine.committed_head_missing_links().0.contains(&four.0));
        } else {
            assert_eq!(committed_events(&first), vec![8]);
        }
        m.rig.svc.remember_block(last.0, &last.1);
        assert_eq!(committed_events(&drained(&mut m.rig).await), vec![9], "the highest, once");
        assert_eq!(committed_events(&drained(&mut m.rig).await), Vec::<u64>::new());
        let state = moved(&m.rig, &m.dir);
        assert_eq!((state.head, state.height, state.forkchoices.last()), (six.0, Some(6), Some(&six.0)));
        let marker = committed_head_marker::read(&marker_file(&m.dir)).expect("read").expect("a marker");
        assert_eq!((marker.hash, marker.height), (six.0, Some(6)));
        assert!(m.rig.svc.safety_halt().is_none() && m.rig.svc.held_commits.is_empty());
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A member started again in `dir` as `h2_validator` does: the engine from its
/// checkpoint, the driver where [`decide_start`] says, the journal, then the
/// first look for the committed head.
async fn again(m: Member, held: &[&Header]) -> (Rig, std::path::PathBuf, std::path::PathBuf) {
    again_with(m, held, |svc| svc).await
}

async fn again_with(
    m: Member,
    held: &[&Header],
    more: impl FnOnce(H2Service<MockExecutionLayer>) -> H2Service<MockExecutionLayer>,
) -> (Rig, std::path::PathBuf, std::path::PathBuf) {
    again_beside(m, held, None, more).await
}

/// [`again_with`], connected to `peer` before the start.
async fn again_beside(
    m: Member,
    held: &[&Header],
    peer: Option<&mut Rig>,
    more: impl FnOnce(H2Service<MockExecutionLayer>) -> H2Service<MockExecutionLayer>,
) -> (Rig, std::path::PathBuf, std::path::PathBuf) {
    let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
    let (keys, engine) = (m.rig.keys.clone(), &m.rig.svc.engine);
    let mut kept = crate::persistence::checkpoint_from(engine);
    if let Some((lock, last)) = m.kept.clone() {
        (kept.locked_qc, kept.last_committed_qc) = (lock, last);
    }
    let state = (kept.view, kept.locked_qc, kept.last_committed_qc);
    let (path, dir) = (m.path.clone(), m.dir.clone());
    drop(m);
    let dial = peer.as_ref().map(|peer| peer.addr.clone());
    let mut rig = node_in_with_vote_log(&keys, &set, 0, dial, Arc::new(Records::default())).await;
    if let Some(peer) = peer {
        within(async {
            while rig.svc.transport.connected_peer_ids().is_empty() {
                tokio::select! {
                    step = rig.svc.step() => { step.expect("a step"); }
                    step = peer.svc.step() => { step.expect("a step"); }
                }
            }
        })
        .await;
        rig.svc.catch_up = None;
    }
    for header in held {
        hold(&rig, header);
    }
    let (tx, rx) = mpsc::channel(256);
    let mut engine = n42_h2_consensus::ConsensusEngine::with_recovered_state(
        0,
        keys[0].clone(),
        n42_h2_consensus::EpochManager::new(set),
        1_000,
        4_000,
        tx,
        state.0,
        state.1,
        state.2.clone(),
        0,
        0,
    );
    engine.enable_h2_v4_signing(ID);
    engine.set_genesis_block(ID.genesis_hash);
    let retry = crate::settlement_start::StartRetry { attempts: 1, delay: Duration::ZERO };
    let start = crate::settlement_start::decide_start(&rig.el, &mut engine, Some(state.2.block_hash), true, Some(&dir), retry)
        .await
        .expect("a start");
    rig.svc.engine = engine;
    rig.svc.outputs = rx;
    rig.svc.driver = crate::settlement_start::start_driver(rig.el.clone(), start.start);
    rig.svc = rig
        .svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_safety_halt_file(path.clone())
        .with_committed_head_file(marker_file(&dir))
        .with_checkpoint(|_| Ok(()));
    rig.svc = more(rig.svc);
    within(rig.svc.restore_block_journal()).await.expect("restored");
    within(rig.svc.start_committed_head()).await;
    (rig, path, dir)
}

/// The heads after a restart are those before it: stopped after the halt, or
/// while the header of the other commit was missing (its checkpoint names
/// that commit), with the block known to the layer or not. A header that
/// comes then is the halt, and nothing has moved.
#[tokio::test]
async fn a_restart_does_not_carry_out_the_commit_of_another_chain() {
    for halted in [true, false] {
        for layer_holds in [true, false] {
            let what = format!("halted {halted}, the layer holds the block {layer_holds}");
            let Chain { mut m, two, three, other } = chain(&format!("restart-{halted}-{layer_holds}")).await;
            let qc = commit_qc(&m.rig, 9, other.0);
            m.rig.svc.accept_message(decide(qc));
            m.rig.svc.committed_head_looked = Some(std::time::Instant::now());
            drained(&mut m.rig).await;
            if halted {
                m.rig.svc.remember_block(other.0, &other.1);
            }
            assert_eq!(m.rig.svc.safety_halt().is_some(), halted, "{what}");
            let before = moved(&m.rig, &m.dir);
            assert_eq!((before.head, before.last_commit.0), (three.0, other.0), "{what}");
            let ours = m.ours.1.clone();
            let mut held = vec![&ours, &two.1, &three.1];
            // Last: what the mock layer serves by number is the first.
            held.extend(layer_holds.then_some(&other.1));
            let (mut rig, path, dir) = again(m, &held).await;
            assert_eq!(rig.svc.safety_halt().is_some(), halted || layer_holds, "{what}");
            drained(&mut rig).await;
            rig.svc.remember_block(other.0, &other.1);
            let events = drained(&mut rig).await;
            assert!(crate::safety_halt::load(&path).is_some(), "{what}");
            assert_eq!(committed_events(&events), Vec::<u64>::new(), "{what}");
            let after = moved(&rig, &dir);
            assert_eq!((after.head, &after.marker, after.served_qc), (before.head, &before.marker, before.served_qc), "{what}");
            assert!(!after.forkchoices.contains(&other.0), "{what}: {:?}", after.forkchoices);
            assert_eq!(after.ceiling, ServeCeiling::Height(3), "{what}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// The honest case beside it: the checkpoint names a commit above the
/// marker's whose headers were missing at the stop; when they come it is
/// carried out.
#[tokio::test]
async fn a_restart_carries_out_a_waiting_commit_of_its_own_chain() {
    for layer_holds in [true, false] {
        let Chain { mut m, two, three, .. } = chain(&format!("restart-own-{layer_holds}")).await;
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let five = block_with_qc(5, four.0, 9, Vec::new());
        let qc = commit_qc(&m.rig, 9, five.0);
        m.rig.svc.accept_message(decide(qc));
        drained(&mut m.rig).await;
        assert_eq!(m.rig.svc.driver.head(), three.0);
        let ours = m.ours.1.clone();
        let mut held = vec![&ours, &two.1, &three.1];
        if layer_holds {
            held.extend([&four.1, &five.1]);
        }
        let (mut rig, _, dir) = again(m, &held).await;
        assert_eq!(rig.svc.driver.head(), if layer_holds { five.0 } else { three.0 });
        for (hash, header) in [&four, &five] {
            hold(&rig, header);
            rig.svc.remember_block(*hash, header);
            rig.svc.remember_imported(*hash);
        }
        drained(&mut rig).await;
        let state = moved(&rig, &dir);
        assert_eq!((state.head, state.served_qc), (five.0, Some(five.0)), "the layer holds them {layer_holds}");
        assert!(rig.svc.safety_halt().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A pull's reported imports: a batch whose last block is found on another
/// chain moves no head, one on the committed chain does.
#[tokio::test]
async fn a_pulled_batch_on_another_chain_moves_no_head() {
    for own in [true, false] {
        let Chain { mut m, three, other, .. } = chain(&format!("batch-{own}")).await;
        let parent = if own { three.0 } else { block_with_qc(3, other.0, 7, Vec::new()).0 };
        let (hash, header) = block_with_qc(4, parent, 8, Vec::new());
        if !own {
            let (three, three_header) = block_with_qc(3, other.0, 7, Vec::new());
            hold(&m.rig, &three_header);
            hold(&m.rig, &other.1);
            assert_eq!(three, parent);
        }
        hold(&m.rig, &header);
        let before = moved(&m.rig, &m.dir);
        m.rig.svc.in_import.push_back(InImport { number: 4, hash, header, rlp: Vec::new().into(), proven: Some(None) });
        let batch = crate::sync_pipeline::ImportBatch {
            generation: m.rig.svc.import_generation,
            done: vec![(4, hash)],
            failed: None,
            new_payload: Duration::ZERO,
        };
        within(m.rig.svc.drain_pulled_imports(&mut Vec::new(), Some(batch))).await;
        let after = moved(&m.rig, &m.dir);
        assert_eq!(after.head, if own { hash } else { three.0 });
        assert_eq!(after.forkchoices.len(), before.forkchoices.len() + usize::from(own));
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A configured member in debt is heard later. A commit on another chain in a
/// message of it that waited, or in the TC beside one, is the halt when its
/// check is settled, and the Timeouts that waited behind it bring no answer.
#[tokio::test]
async fn a_late_message_that_shows_another_chain_halts_before_the_next_signature() {
    use super::super::checks_tests::{arrives, timeout as wire_timeout};
    use crate::check_queue::{Limits, Rate};
    use crate::service::checks::{Checks, Road as By};
    for (beside, block_is_ours) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("in the TC {beside}, the own chain {block_is_ours}");
        set_profile1(true);
        let mut m = member(&format!("late-{beside}-{block_is_ours}"), 0).await;
        set_profile1(false);
        m.rig.svc.checks = Checks::with_limits(Limits {
            member: Rate { burst: 1.0, per_sec: 0.001 },
            late_at_once: 1,
            ..Limits::default()
        });
        let peer = PeerId::random();
        m.rig.svc.view_certs.add_member(peer);
        m.rig.svc.checks.queue.configure([peer]);
        let genesis = super::super::checks_tests::genesis_qc();
        let forged = wire_timeout(&m.rig, 1, 2, 5, genesis.clone());
        arrives(&mut m.rig, peer, forged).await;
        assert!(m.rig.svc.checks.queue.state_of(&peer).1 < 1.0, "{what}: in debt");
        m.records.take();

        let block = if block_is_ours { m.ours.0 } else { m.theirs.0 };
        let commit = wire_bridge::qc_to_wire(&commit_qc(&m.rig, 3, block)).expect("wire");
        let first = wire_timeout(&m.rig, 1, 1, 5, genesis.clone());
        let mut second = wire_timeout(&m.rig, 2, 2, 5, if beside { genesis.clone() } else { commit });
        if beside && let H2Message::Timeout(timeout) = &mut second.message {
            // One that leads on: another is not looked at.
            let tc = tc(&m.rig, 5, commit_qc(&m.rig, 3, block));
            timeout.high_tc = Some(wire_bridge::tc_to_wire(&tc).expect("wire"));
        }
        let third = wire_timeout(&m.rig, 3, 3, 5, genesis);
        for envelope in [first, second, third] {
            m.rig.svc.message_arrived(peer, By::Direct, envelope);
        }
        assert_eq!(m.rig.svc.checks.under_way.len(), 1, "{what}: the others wait");
        for settled in 1..=3 {
            let checked = within(m.rig.svc.checks.back.1.recv()).await.expect("open");
            m.rig.svc.settle_check(checked);
            let found = settled > 1 && !block_is_ours;
            assert_eq!(crate::safety_halt::load(&m.path).is_some(), found, "{what}: after message {settled}");
            if settled == 2 && found {
                assert_found(&mut m, &what);
            }
        }
        if block_is_ours && beside {
            assert_eq!(m.rig.svc.engine.current_view(), 6, "{what}: control, the TC leads on");
        } else if block_is_ours {
            assert!(signed(&mut m.rig) > 0, "{what}: control, the Timeouts of two others are answered");
        } else {
            // Three true Timeouts may still lead to the next view.
            assert_silent(&mut m, &what);
        }
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

fn body_of(header: &Header) -> Bytes {
    n42_h2_net::encode_block_rlp_raw(header, &[], &[], None).into()
}

/// The journal's replay goes by the commit that was carried out: with a
/// checkpoint naming another block whose place is not known, that block is
/// executed back in as a side block, and the marker's chain is the head's.
#[tokio::test]
async fn the_journal_replays_the_chain_that_was_carried_out() {
    for (joined, last_first) in [(false, false), (false, true), (true, false)] {
        let Chain { mut m, two, three, other } = chain(&format!("journal-{joined}-{last_first}")).await;
        // On block 3 (its parent in the journal), or beside block 2.
        let last = if joined { block_with_qc(4, three.0, 9, Vec::new()) } else { other };
        let qc = commit_qc(&m.rig, 9, last.0);
        m.rig.svc.accept_message(decide(qc));
        m.rig.svc.committed_head_looked = Some(std::time::Instant::now());
        drained(&mut m.rig).await;
        let mut journal = crate::block_journal::BlockJournal::open(m.dir.join("journal")).expect("journal");
        // The blocks of one height come back in the order they are added in here.
        let mut blocks = vec![&m.ours, &two, &three, &last];
        if last_first {
            blocks.rotate_right(1);
        }
        for (hash, header) in blocks {
            journal.append(header.number, *hash, header.parent_hash, &body_of(header)).expect("append");
        }
        let ours = m.ours.1.clone();
        let (rig, path, dir) = again_with(m, &[&ours], |svc| svc.with_block_journal(journal)).await;
        assert!(rig.el.calls().iter().any(|call| matches!(call, ElCall::NewPayload(hash) if *hash == last.0)), "{joined}: executed");
        // Halted by the headers of the journal, it moves no head at all.
        assert_eq!(forkchoices(&rig).contains(&three.0), joined, "{joined}: {:?}", forkchoices(&rig));
        assert!(!forkchoices(&rig).contains(&last.0) || joined, "{joined}: {:?}", forkchoices(&rig));
        assert_eq!(crate::safety_halt::load(&path).is_some(), !joined, "{joined}: its header came with the body");
        let mut rig = rig;
        drained(&mut rig).await;
        assert_eq!(rig.svc.driver.head(), if joined { last.0 } else { two.0 }, "{joined}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The serial pull's import and the block executed before: above the placed
/// commit the head goes only to a block that descends from it, and nowhere
/// once this node is halted.
#[tokio::test]
async fn a_pulled_block_is_made_the_head_only_on_the_committed_chain() {
    for own in [true, false] {
        let Chain { mut m, three, other, .. } = chain(&format!("serial-{own}")).await;
        let (parent, header) = if own { three.clone() } else { block_with_qc(3, other.0, 7, Vec::new()) };
        let next = block_with_qc(4, parent, 8, Vec::new());
        let block = m.rig.svc.decode_body(&body_of(&next.1)).expect("decodes");
        // The parent's own header is nowhere: its place is not known.
        let imported = within(m.rig.svc.import_pulled_timed(block.execution_data())).await;
        assert_eq!(imported.is_ok(), own);
        assert_eq!(m.rig.svc.driver.head(), if own { next.0 } else { three.0 });
        assert!(m.rig.svc.safety_halt().is_none(), "not known is no conflict");
        // Another block of that height is the layer's: the head would move.
        if !own {
            hold(&m.rig, &block_with_qc(4, three.0, 7, Vec::new()).1);
        }
        within(m.rig.svc.make_pulled_canonical(4, next.0)).await;
        assert_eq!(forkchoices(&m.rig).contains(&next.0), own);
        // Its header comes, and the commit of it: found.
        if !own {
            m.rig.svc.remember_block(parent, &header);
            m.rig.svc.remember_block(other.0, &other.1);
            let qc = commit_qc(&m.rig, 9, next.0);
            m.rig.svc.accept_message(decide(qc));
            assert!(m.rig.svc.safety_halt().is_some());
            let five = block_with_qc(5, three.0, 10, Vec::new());
            let calls = m.rig.el.calls().len();
            let block = m.rig.svc.decode_body(&body_of(&five.1)).expect("decodes");
            assert!(within(m.rig.svc.import_pulled_timed(block.execution_data())).await.is_err());
            assert_eq!(m.rig.el.calls().len(), calls, "halted: nothing executed");
        }
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// The member knows a commit above the one it has executed: with its header
/// (the marker names it, the execution waits for the block) or without (the
/// marker is one lower). The commit of another block of that height, whichever
/// is the older, by every road and with its block executed here or not, moves
/// nothing when that header is here: it is compared with the highest commit
/// known. Nor does the newer one without it: its own headers leave the known
/// one out. The older one is placed; the header is the halt when it comes, and
/// nothing moves any more.
#[tokio::test]
async fn a_commit_beside_the_highest_known_one_moves_nothing() {
    const VIEWS: [(u64, bool); 2] = [(9, false), (7, true)];
    for (at, (road, give)) in GIVE_IN.into_iter().enumerate() {
        for ((view, older), known_header, executed) in
            VIEWS.into_iter().flat_map(|view| [(view, true, true), (view, true, false), (view, false, true), (view, false, false)])
        {
            let what = format!("{road}, older {older}, the known one's header {known_header}, executed {executed}");
            let Chain { mut m, three, .. } = chain(&format!("known-{at}-{older}-{known_header}-{executed}")).await;
            let four = block_with_qc(4, three.0, 7, Vec::new());
            let beside = block_with_qc(4, three.0, 6, Vec::new());
            if known_header {
                m.rig.svc.remember_block(four.0, &four.1);
            }
            let qc = commit_qc(&m.rig, 8, four.0);
            m.rig.svc.accept_message(decide(qc));
            drained(&mut m.rig).await;
            let before = moved(&m.rig, &m.dir);
            assert_eq!((before.head, before.last_commit.0), (three.0, four.0), "{what}");
            assert_eq!(before.placed, Some(if known_header { four.0 } else { three.0 }), "{what}");

            m.rig.svc.remember_block(beside.0, &beside.1);
            if executed {
                m.rig.svc.remember_imported(beside.0);
                hold(&m.rig, &beside.1);
            }
            give(&mut m, &beside, view);
            let mut events = drained(&mut m.rig).await;
            let now = moved(&m.rig, &m.dir);
            let found = known_header || !older;
            assert_eq!(m.rig.svc.safety_halt().is_some(), found, "{what}");
            if found {
                assert_eq!(now, before, "{what}");
                assert_eq!(committed_events(&events), Vec::<u64>::new(), "{what}");
            } else {
                assert_eq!(now.placed, Some(beside.0), "{what}");
                assert!([before.head, beside.0].contains(&now.head), "{what}");
                m.rig.svc.remember_block(four.0, &four.1);
                assert!(crate::safety_halt::load(&m.path).is_some(), "{what}: once the header is here");
                assert_eq!(moved(&m.rig, &m.dir), now, "{what}");
            }
            events.clear();
            m.rig.svc.remember_imported(four.0);
            events.extend(drained(&mut m.rig).await);
            let after = moved(&m.rig, &m.dir);
            assert_eq!((after.head, after.marker, after.forkchoices), (now.head, now.marker, now.forkchoices), "{what}");
            assert_eq!(committed_events(&events), Vec::<u64>::new(), "{what}");
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }
}

type GiveIn = (&'static str, fn(&mut Member, &(B256, Header), u64));

const GIVE_IN: [GiveIn; 4] = [
    ("a Decide", |m, block, view| {
        let qc = commit_qc(&m.rig, view, block.0);
        m.rig.svc.accept_message(decide(qc));
    }),
    ("a peer's certificate", |m, block, view| {
        let qc = commit_qc(&m.rig, view, block.0);
        m.rig.svc.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
    }),
    ("a header", |m, block, view| {
        let (hash, header) = header_with(&m.rig, 5, block.0, view, block.0);
        assert!(m.rig.svc.check_header_qc(&header).expect("verifies").is_some());
        m.rig.svc.awaiting_bodies.insert(hash);
        m.rig.svc.remember_block(hash, &header);
    }),
    ("a Timeout", |m, block, view| {
        let now = m.rig.svc.engine.current_view().max(view + 1);
        let message = timeout(&m.rig, now, 3, commit_qc(&m.rig, view, block.0));
        m.rig.svc.accept_message(message);
    }),
];

/// The honest case beside it: an older commit of the own chain that comes
/// after a newer one whose header is missing is placed at once, and carried
/// out with the newer one.
#[tokio::test]
async fn an_older_commit_after_a_newer_one_is_placed_with_it() {
    let Chain { mut m, three, .. } = chain("older-own").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let five = block_with_qc(5, four.0, 8, Vec::new());
    for (view, block) in [(8, &five), (7, &four)] {
        let qc = commit_qc(&m.rig, view, block.0);
        m.rig.svc.accept_message(decide(qc));
    }
    m.rig.svc.remember_block(four.0, &four.1);
    drained(&mut m.rig).await;
    assert_eq!(moved(&m.rig, &m.dir).placed, Some(four.0));
    m.rig.svc.remember_block(five.0, &five.1);
    for block in [&four, &five] {
        m.rig.svc.remember_imported(block.0);
    }
    assert_eq!(committed_events(&drained(&mut m.rig).await), vec![8]);
    let state = moved(&m.rig, &m.dir);
    assert_eq!((state.head, state.placed), (five.0, Some(five.0)));
    assert!(m.rig.svc.safety_halt().is_none());
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A certificate, older or newer than the own commit, for a block above the
/// marker whose parent is beside it. The peers give the blocks, the import of
/// none goes through: the headers reach the rule, the halt is written, and
/// the child of the own commit gets no vote.
#[tokio::test]
async fn the_headers_of_a_commit_count_though_its_block_cannot_be_imported() {
    for view in [8, 10] {
        let Chain { mut m, three, .. } = chain(&format!("no-parent-{view}")).await;
        let four = block_with_qc(4, three.0, 7, Vec::new());
        let beside = block_with_qc(4, three.0, 6, Vec::new());
        let middle = block_with_qc(5, beside.0, 7, Vec::new());
        let above = block_with_qc(6, middle.0, 8, Vec::new());
        m.rig.svc.remember_block(four.0, &four.1);
        m.rig.svc.remember_imported(four.0);
        let qc = commit_qc(&m.rig, 9, four.0);
        m.rig.svc.accept_message(decide(qc));
        drained(&mut m.rig).await;
        let before = moved(&m.rig, &m.dir);
        assert_eq!(before.head, four.0);
        m.rig.el.set_behaviour(MockBehaviour {
            new_payload_status: alloy_rpc_types_engine::PayloadStatusEnum::Syncing,
            ..Default::default()
        });
        let qc = commit_qc(&m.rig, view, above.0);
        m.rig.svc.accept_message(decide(qc));
        drained(&mut m.rig).await;
        // The older one is certified after block 3 and not below the own commit.
        assert_eq!(m.rig.svc.safety_halt().is_some(), view == 8, "view {view}, no header yet");
        for block in [&above, &middle] {
            if m.rig.svc.safety_halt().is_some() {
                assert_eq!(view, 8);
                break;
            }
            let asked = m.rig.svc.engine.committed_head_missing_links();
            assert!(asked.0.contains(&block.0) || asked.1.contains(&block.0), "asked for: {asked:?}");
            let rlp = body_of(&block.1);
            let body = Box::new(n42_h2_net::CheckedBody { block: m.rig.svc.decode_body_shared(&rlp).expect("reads"), rlp });
            let road = n42_h2_net::BodyRoad::Fetched { peer: PeerId::random(), hash: block.0 };
            m.rig.svc.handle_transport_event(TransportEvent::BodyChecked { road, body }).expect("taken");
            drained(&mut m.rig).await;
            assert!(!m.rig.svc.imported.contains(&block.0));
        }
        assert!(crate::safety_halt::load(&m.path).is_some(), "view {view}");
        signed(&mut m.rig);
        let now = m.rig.svc.engine.current_view();
        let child = block_with_qc(5, four.0, now, Vec::new());
        m.rig.svc.remember_block(child.0, &child.1);
        let message = proposal(&m.rig, now, child.0, commit_qc(&m.rig, 9, four.0));
        m.rig.svc.accept_message(message);
        let _ = m.rig.svc.tell_engine(ConsensusEvent::BlockImported(child.0));
        assert_eq!(signed(&mut m.rig), 0);
        let after = moved(&m.rig, &m.dir);
        assert_eq!(Moved { lock: before.lock, last_commit: before.last_commit, ..after }, before);
        assert!(after.lock == before.lock || view == 10);
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A certificate that was the lock while its header was missing, after the
/// halt and a restart that finds neither file of it: with the header at the execution
/// layer the start finds the two chains again, before anything is signed;
/// without it the member votes for neither chain until the header comes.
#[tokio::test]
async fn an_undecided_lock_gets_no_vote_after_a_restart_without_the_halts_files() {
    for layer_holds in [true, false] {
        let Chain { mut m, two, three, other } = chain(&format!("file-gone-{layer_holds}")).await;
        let qc = commit_qc(&m.rig, 9, other.0);
        m.rig.svc.accept_message(decide(qc.clone()));
        m.rig.svc.committed_head_looked = Some(std::time::Instant::now());
        drained(&mut m.rig).await;
        m.rig.svc.remember_block(other.0, &other.1);
        assert!(m.rig.svc.safety_halt().is_some());
        std::fs::rename(&m.path, m.dir.join("kept.json")).expect("moved");
        std::fs::rename(crate::safety_halt::record_path(&m.path), m.dir.join("kept-record.json")).expect("moved");
        let ours = m.ours.1.clone();
        let mut held = vec![&ours, &two.1, &three.1];
        held.extend(layer_holds.then_some(&other.1));
        let (mut rig, path, dir) = again(m, &held).await;
        assert_eq!(crate::safety_halt::load(&path).is_some(), layer_holds, "found again at the start");
        for (parent, justify) in [(three.0, commit_qc(&rig, 6, three.0)), (other.0, qc.clone())] {
            let view = rig.svc.engine.current_view();
            let child = block_with_qc(if parent == three.0 { 4 } else { 3 }, parent, view, Vec::new());
            rig.svc.remember_block(child.0, &child.1);
            assert!(!matches!(rig.svc.engine.committed_head_verdict(child.0), n42_h2_consensus::ChVerdict::Allow) || rig.svc.safety_halt().is_some());
            let message = proposal(&rig, view, child.0, justify);
            rig.svc.accept_message(message);
            let _ = rig.svc.tell_engine(ConsensusEvent::BlockImported(child.0));
        }
        let voted = std::iter::from_fn(|| rig.svc.outputs.try_recv().ok()).any(|out| {
            matches!(out, EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_)))
        });
        assert!(!voted, "the layer holds the header {layer_holds}");
        assert_eq!(rig.svc.driver.head(), three.0);
        rig.svc.remember_block(other.0, &other.1);
        assert!(crate::safety_halt::load(&path).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The execution layer's rows join the checkpoint's commit to the marker's
/// where the headers between them are nowhere: it is carried out.
#[tokio::test]
async fn rows_place_the_commit_of_a_restart() {
    let Chain { mut m, two, three, .. } = chain("rows-place").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let five = block_with_qc(5, four.0, 8, Vec::new());
    let qc = commit_qc(&m.rig, 9, five.0);
    m.rig.svc.accept_message(decide(qc));
    drained(&mut m.rig).await;
    let ours = m.ours.1.clone();
    let (rig, _, dir) = again(m, &[&ours, &two.1, &three.1, &five.1]).await;
    assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(five.0));
    assert!(rig.svc.safety_halt().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A commit step while a pull is below its anchor: the placed block's
/// certificate names the anchor, and no marker a start would refuse is
/// written from it.
#[tokio::test]
async fn the_marker_is_not_written_from_an_anchors_certificate() {
    let Chain { mut m, three, .. } = chain("anchor-marker").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let before = std::fs::read(marker_file(&m.dir)).expect("a marker");
    let anchor = commit_qc(&m.rig, 9, B256::repeat_byte(0x66));
    m.rig.svc.note_committed_head_sync(four.0, &four.1, anchor);
    assert_eq!(moved(&m.rig, &m.dir).placed, Some(four.0));
    let qc = commit_qc(&m.rig, 10, B256::repeat_byte(0x67));
    m.rig.svc.accept_message(decide(qc));
    drained(&mut m.rig).await;
    assert_eq!(std::fs::read(marker_file(&m.dir)).expect("a marker"), before);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// An older commit joined to the placed one, learnt after a higher one whose
/// header is missing: it is the placed one at once, also while the headers
/// between the two are missing. The newer one, carried out with them, covers
/// it.
#[tokio::test]
async fn an_older_commit_is_placed_before_the_headers_below_the_newer_one() {
    let Chain { mut m, three, .. } = chain("older-gap").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let five = block_with_qc(5, four.0, 8, Vec::new());
    let six = block_with_qc(6, five.0, 9, Vec::new());
    for (view, block) in [(10, &six), (8, &four)] {
        let qc = commit_qc(&m.rig, view, block.0);
        m.rig.svc.accept_message(decide(qc));
    }
    m.rig.svc.remember_block(four.0, &four.1);
    m.rig.svc.remember_imported(four.0);
    drained(&mut m.rig).await;
    assert_eq!(moved(&m.rig, &m.dir).placed, Some(four.0));
    m.rig.svc.remember_block(six.0, &six.1);
    assert_eq!(committed_events(&drained(&mut m.rig).await), Vec::<u64>::new());
    assert_eq!(moved(&m.rig, &m.dir).placed, Some(four.0));
    for block in [&five, &six] {
        m.rig.svc.remember_block(block.0, &block.1);
        m.rig.svc.remember_imported(block.0);
    }
    assert_eq!(committed_events(&drained(&mut m.rig).await), vec![10]);
    assert_eq!(moved(&m.rig, &m.dir).placed, Some(six.0));
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A block pulled under a verified anchor counts as committed when headers
/// show it on the placed commit, also while another commit has no header. That
/// one's header shows two chains: the halt.
#[tokio::test]
async fn a_pulled_block_is_placed_while_a_commit_has_no_header() {
    for waits in [true, false] {
        let Chain { mut m, three, .. } = chain(&format!("anchor-waits-{waits}")).await;
        let beside = block_with_qc(4, three.0, 7, Vec::new());
        let four = block_with_qc(4, three.0, 9, Vec::new());
        if waits {
            let qc = commit_qc(&m.rig, 8, beside.0);
            m.rig.svc.accept_message(decide(qc));
            drained(&mut m.rig).await;
        }
        let anchor = commit_qc(&m.rig, 12, B256::repeat_byte(0x66));
        m.rig.svc.remember_block(four.0, &four.1);
        m.rig.svc.note_committed_head_sync(four.0, &four.1, anchor);
        let block = m.rig.svc.decode_body(&body_of(&four.1)).expect("decodes");
        within(m.rig.svc.import_pulled_timed(block.execution_data())).await.expect("the head");
        drained(&mut m.rig).await;
        let after = moved(&m.rig, &m.dir);
        assert_eq!((after.head, after.placed), (four.0, Some(four.0)));
        assert!(m.rig.svc.engine.placed_covers(four.0) && m.rig.svc.safety_halt().is_none());
        if waits {
            m.rig.svc.remember_block(beside.0, &beside.1);
            assert!(crate::safety_halt::load(&m.path).is_some());
        }
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// The layer is far below the marker and holds none of the headers between: a
/// pulled block there may be its head, and nothing else follows it. Once the
/// headers show it beside the committed chain the head goes back by itself to
/// the highest block of that chain the layer holds, and the block is refused
/// from then on.
#[tokio::test]
async fn a_head_beside_the_committed_chain_goes_back_when_the_headers_come() {
    for holds_two in [false, true] {
        let Chain { m, two, three, other } = chain(&format!("head-back-{holds_two}")).await;
        let ours = m.ours.clone();
        let (mut rig, path, dir) = again(m, &[&ours.1]).await;
        drained(&mut rig).await;
        assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(three.0));
        let before = moved(&rig, &dir);
        rig.svc.in_import.push_back(InImport { number: 2, hash: other.0, header: other.1.clone(), rlp: Vec::new().into(), proven: None });
        let batch = crate::sync_pipeline::ImportBatch {
            generation: rig.svc.import_generation,
            done: vec![(2, other.0)],
            failed: None,
            new_payload: Duration::ZERO,
        };
        if holds_two {
            hold(&rig, &two.1);
        }
        hold(&rig, &other.1);
        within(rig.svc.drain_pulled_imports(&mut Vec::new(), Some(batch))).await;
        let after = moved(&rig, &dir);
        assert_eq!(after.head, other.0, "its place is not known");
        assert_eq!(Moved { head: before.head, forkchoices: before.forkchoices.clone(), ..after }, before, "the head and nothing else");
        assert!(!rig.svc.driver.is_committed(&other.0));
        let states = rig.el.calls().into_iter().filter_map(|call| if let ElCall::ForkchoiceUpdated(state) = call { Some(state) } else { None });
        assert!(states.into_iter().all(|state| state.safe_block_hash != other.0 && state.finalized_block_hash != other.0));

        // A pull runs, and a range of it is being judged off the loop.
        let peer = PeerId::random();
        let request = n42_h2_net::RangeRequest { start: 4, count: 1, step: 1 };
        let own = rig.svc.header_rules.clone();
        rig.svc.header_rules = super::super::unnamed_tests::chain_rules(&rig.keys, 1).1;
        rig.svc.catch_up = Some(CatchUp::new(peer, 3, 9));
        rig.svc.range_came(peer, request, Ok(vec![chunk(&Bytes::from(vec![0; 600 << 10]))]));
        rig.svc.header_rules = own;
        let judged = within(rig.svc.served_txns.1.recv()).await.expect("it comes back");

        for block in [&three, &two] {
            rig.svc.remember_block(block.0, &block.1);
        }
        rig.svc.head_looked = None;
        let events = drained(&mut rig).await;
        assert!(rig.svc.catch_up.is_none(), "the pull is over");
        assert!(rig.svc.blocks_of_a_pull_wait(), "its range is still out");
        rig.svc.respond_served(judged);
        assert!(!rig.svc.blocks_of_a_pull_wait() && rig.svc.pending_imports.is_empty());
        let to = if holds_two { two.0 } else { ours.0 };
        assert_eq!(rig.svc.driver.head(), to);
        assert_eq!(forkchoices(&rig).last(), Some(&to));
        assert_eq!(rig.svc.imported_height, Some(if holds_two { 2 } else { 1 }));
        assert_eq!(committed_events(&events), Vec::<u64>::new());
        assert!(rig.svc.safety_halt().is_none() && crate::safety_halt::load(&path).is_none());
        let sent = forkchoices(&rig).len();
        let block = rig.svc.decode_body(&body_of(&other.1)).expect("decodes");
        assert!(within(rig.svc.import_pulled_timed(block.execution_data())).await.is_err(), "refused, not unknown");
        assert_eq!(forkchoices(&rig).len(), sent);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The lines logged while a guard is alive.
#[derive(Clone, Default)]
struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the lines").extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Of more commits waiting than are kept, the oldest and the highest stay;
/// one that goes is named.
#[tokio::test]
async fn the_oldest_and_the_highest_waiting_commits_are_kept() {
    let Chain { mut m, .. } = chain("held-bound").await;
    // Two subscribers alive: every callsite asks them.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    {
        let _guard = tracing::subscriber::set_default(subscriber);
        for view in [20, 40].into_iter().chain(21..=36) {
            let qc = commit_qc(&m.rig, view, B256::repeat_byte(view as u8));
            m.rig.svc.hold_commit(qc);
        }
    }
    let said = |lines: &Lines| String::from_utf8(lines.0.lock().expect("the lines").clone()).expect("utf-8");
    let gone: Vec<String> = said(&lines).lines().filter(|line| line.contains("not carried out by itself any more")).map(str::to_owned).collect();
    assert_eq!(gone.len(), 1, "once: {gone:?}");
    assert!(gone[0].contains("ERROR") && gone[0].contains("view=21 ") && gone[0].contains(&format!("{}", B256::repeat_byte(21))), "{gone:?}");
    let first = m.rig.svc.held_lost.1.expect("since when");
    for (at, count) in [(59, None), (60, Some("count=2 ")), (120, None)] {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        tracing::subscriber::with_default(subscriber, || m.rig.svc.say_lost_commits(first + Duration::from_secs(at)));
        let said = said(&lines);
        assert_eq!(said.lines().count(), usize::from(count.is_some()), "{at}: {said}");
        assert!(count.is_none_or(|count| said.contains(count) && said.contains("WARN")), "{said}");
    }
    assert_eq!(m.rig.svc.held_lost, (0, None), "a quiet minute: the next is an error again");
    let kept: Vec<u64> = m.rig.svc.held_commits.iter().map(|qc| qc.view).collect();
    let expected: Vec<u64> = [20, 40].into_iter().chain(23..=36).collect();
    assert_eq!(kept, expected);
    // Looked at after a new link or a second, not at every step.
    drained(&mut m.rig).await;
    let looked = m.rig.svc.held_looked.expect("looked");
    drained(&mut m.rig).await;
    assert_eq!(m.rig.svc.held_looked, Some(looked));
    m.rig.svc.held_looked = Some((looked.0, looked.1 - Duration::from_secs(1)));
    drained(&mut m.rig).await;
    assert!(m.rig.svc.held_looked.is_some_and(|(_, at)| at >= looked.1));
    // An oldest one of a low view, and a newest that is the lowest of the rest.
    let qc = commit_qc(&m.rig, 10, B256::repeat_byte(10));
    m.rig.svc.hold_commit(qc);
    assert_eq!(m.rig.svc.held_commits.iter().map(|qc| qc.view).collect::<Vec<_>>(), expected);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// Two certificates of a pull, the lower one's header missing: both count, and
/// the headers of the higher one's block, which leave the lower one out, are
/// the halt.
#[tokio::test]
async fn a_lower_certificate_of_a_pull_is_not_forgotten() {
    let Chain { mut m, three, .. } = chain("pull-lower").await;
    let beside = block_with_qc(4, m.theirs.0, 7, Vec::new());
    let four = block_with_qc(4, three.0, 8, Vec::new());
    m.rig.svc.remember_block(four.0, &four.1);
    for (view, block, found) in [(7, beside.0, false), (8, four.0, true)] {
        let qc = commit_qc(&m.rig, view, block);
        assert_eq!(m.rig.svc.adopt_pulled_qc(&qc), found);
    }
    assert!(crate::safety_halt::load(&m.path).is_some());
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A pulled certificate that shows another chain is the halt before the lock
/// follows it, and the pull is told.
#[tokio::test]
async fn a_pulled_certificate_on_another_chain_raises_no_lock() {
    let Chain { mut m, other, .. } = chain("pull-lock").await;
    m.rig.svc.remember_block(other.0, &other.1);
    let view = m.rig.svc.engine.current_view();
    let lock = m.rig.svc.engine.locked_qc().clone();
    assert!(lock.view < view);
    let qc = commit_qc(&m.rig, view, other.0);
    assert!(m.rig.svc.adopt_pulled_qc(&qc));
    assert_eq!(*m.rig.svc.engine.locked_qc(), lock);
    assert!(crate::safety_halt::load(&m.path).is_some());
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// The highest commit known has no header here, and the header of an older one
/// comes that stands on the marker's block: that one is carried out. The other
/// is asked for, holds the votes for blocks that do not stand on it, and is
/// compared when its header comes, also after a restart, whether a Decide or
/// another message brought it. On the same chain the member goes on with it; on
/// another it halts, nothing is taken back, and the line at the halt names what
/// had moved.
#[tokio::test]
async fn an_older_commit_is_carried_out_while_the_highest_has_no_header() {
    for at in 0..8 {
        let (fits, restart, own) = (at & 1 == 0, at & 2 == 0, at & 4 == 0);
        let what = format!("fits {fits}, restart {restart}, by a Decide {own}");
        let Chain { mut m, two, three, .. } = chain(&format!("older-carried-{at}")).await;
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let known = if fits { block_with_qc(5, four.0, 20, Vec::new()) } else { block_with_qc(4, three.0, 20, Vec::new()) };
        for (view, block) in [(8, &four), (20, &known)] {
            let qc = commit_qc(&m.rig, view, block.0);
            if own || view == 8 {
                m.rig.svc.accept_message(decide(qc));
            } else {
                m.rig.svc.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
            }
            assert_eq!(committed_events(&drained(&mut m.rig).await), Vec::<u64>::new(), "{what}");
        }
        m.rig.svc.remember_block(four.0, &four.1);
        m.rig.svc.remember_imported(four.0);
        assert_eq!(committed_events(&drained(&mut m.rig).await), vec![8], "{what}");
        let state = moved(&m.rig, &m.dir);
        assert_eq!((state.placed, state.head, state.height), (Some(four.0), four.0, Some(4)), "{what}");
        let marker = committed_head_marker::read(&marker_file(&m.dir)).expect("read").expect("a marker");
        assert_eq!(marker.hash, four.0, "{what}");
        assert_eq!(m.rig.svc.engine.last_committed_qc().block_hash, if own { known.0 } else { four.0 }, "{what}");
        let path = m.path.clone();
        let ours = m.ours.1.clone();
        let (mut rig, dir) = if restart {
            let (rig, _, dir) = again(m, &[&ours, &two.1, &three.1, &four.1]).await;
            (rig, dir)
        } else {
            (m.rig, m.dir)
        };
        drained(&mut rig).await;
        assert!(rig.svc.engine.committed_head_missing_links().0.contains(&known.0), "{what}: asked for");
        assert_eq!(rig.svc.driver.head(), four.0, "{what}");
        let child = block_with_qc(5, four.0, 21, Vec::new());
        rig.svc.remember_block(child.0, &child.1);
        assert!(matches!(rig.svc.engine.committed_head_verdict(child.0), n42_h2_consensus::ChVerdict::Wait(_)), "{what}: no vote");
        let before = moved(&rig, &dir);
        let lines = Lines::default();
        let writer = lines.clone();
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        {
            let _guard = tracing::subscriber::set_default(subscriber);
            rig.svc.remember_block(known.0, &known.1);
        }
        assert_eq!(rig.svc.safety_halt().is_some(), !fits, "{what}");
        if fits {
            assert_eq!(moved(&rig, &dir).placed, Some(known.0), "{what}");
        } else {
            let halt = crate::safety_halt::load(&path).expect("on disk");
            let evidence = halt.evidence().expect("both certificates");
            let named = format!("{evidence:?}");
            assert!(named.contains(&format!("{:?}", four.0)) || named.contains(&format!("{}", four.0)), "{what}: {named}");
            assert_eq!(moved(&rig, &dir), before, "{what}");
            let said = String::from_utf8(lines.0.lock().expect("the lines").clone()).expect("utf-8");
            let line = said.lines().find(|line| line.contains("what this node had moved")).expect("the line");
            assert!(line.contains(&format!("placed={}", four.0)) && line.contains(&format!("other={}", known.0)), "{line}");
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.driver.head(), four.0, "{what}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A stop in a long pull: the layer is far above the marker, more headers than
/// a start reads, and the checkpoint names a tip whose header is nowhere. The
/// layer's own commit is the placed one, and the pull goes on above it.
#[tokio::test]
async fn a_long_pull_goes_on_after_a_restart_where_it_was() {
    let Chain { mut m, two, three, .. } = chain("long-pull").await;
    let tip = commit_qc(&m.rig, 5_000, B256::repeat_byte(0x79));
    m.rig.svc.accept_message(decide(tip));
    drained(&mut m.rig).await;
    let mut chain = vec![m.ours.1.clone(), two.1.clone(), three.1.clone()];
    let mut parent = three.0;
    for number in 4..=1_500_u64 {
        let block = block_with_qc(number, parent, number + 10, Vec::new());
        parent = block.0;
        chain.push(block.1);
    }
    let (hash, header) = header_with(&m.rig, 1_501, parent, 1_600, parent);
    chain.push(header);
    let held: Vec<&Header> = chain.iter().collect();
    let (mut rig, _, dir) = again(m, &held).await;
    drained(&mut rig).await;
    assert_eq!(rig.svc.engine.placed_commit().map(|(hash, height, _)| (hash, height)), Some((parent, 1_500)));
    assert_eq!(within(rig.svc.unproven_after_restart()).await, Some(1_501));
    let next = block_with_qc(1_502, hash, 1_700, Vec::new());
    rig.svc.remember_block(next.0, &next.1);
    assert!(within(rig.svc.may_head_pulled(1_502, next.0)).await);
    assert!(rig.svc.safety_halt().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the node logs while `act` runs.
pub(super) fn logged<T>(act: impl FnOnce() -> T) -> (T, String) {
    let lines = Lines::default();
    let writer = lines.clone();
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let out = tracing::subscriber::with_default(subscriber, act);
    let said = String::from_utf8(lines.0.lock().expect("the lines").clone()).expect("utf-8");
    (out, said)
}

/// A stop in the middle of a pull: the layer's head is above the marker. The
/// start raises no alarm and takes nothing back, and the pull goes on. A commit
/// beside the pulled blocks is the halt, and the ERROR lines name the head and
/// the heights the pull had given to the layer. Started again, the member is
/// halted.
#[tokio::test]
async fn a_commit_beside_the_blocks_of_a_pull_that_stopped_is_the_halt() {
    let Chain { m, two, three, .. } = chain("pull-stopped").await;
    let four = block_with_qc(4, three.0, 8, Vec::new());
    let five = header_with(&m.rig, 5, four.0, 9, four.0);
    let six = header_with(&m.rig, 6, five.0, 10, five.0);
    let seven = header_with(&m.rig, 7, six.0, 12, six.0);
    let beside = block_with_qc(5, four.0, 11, Vec::new());
    let ours = m.ours.1.clone();
    let marker = std::fs::read(marker_file(&m.dir)).expect("a marker");
    let (mut rig, path, dir) = again(m, &[&ours, &two.1, &three.1, &four.1, &five.1, &six.1]).await;
    drained(&mut rig).await;
    assert!(rig.svc.safety_halt().is_none());
    assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(five.0), "by the layer's own headers");
    let block = rig.svc.decode_body(&body_of(&seven.1)).expect("decodes");
    within(rig.svc.import_pulled_timed(block.execution_data())).await.expect("the pull goes on");
    assert_eq!(rig.svc.driver.head(), seven.0);

    let before = moved(&rig, &dir);
    rig.svc.remember_block(beside.0, &beside.1);
    let qc = commit_qc(&rig, 13, beside.0);
    let ((), said) = logged(|| rig.svc.accept_message(decide(qc)));
    assert_eq!(committed_events(&drained(&mut rig).await), Vec::<u64>::new());
    assert!(crate::safety_halt::load(&path).is_some());
    let after = moved(&rig, &dir);
    assert_eq!((after.head, after.forkchoices, after.placed), (before.head, before.forkchoices, before.placed));
    assert_eq!(after.marker, Some(marker), "not taken back, not moved on");
    let line = said.lines().find(|line| line.contains("what this node had moved")).expect("the line");
    assert!(line.contains(&format!("head={}", seven.0)) && line.contains(&format!("other={}", beside.0)), "{line}");
    let line = said.lines().find(|line| line.contains("they may not belong to this node's chain")).expect("the line");
    assert!(line.contains("lowest=7") && line.contains("highest=7"), "{line}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The layer holds blocks of another chain below the commit this node knows,
/// and the stop came before the halt was written. The commit is known from the
/// marker, from the checkpoint with the lock, or from the lock alone. A child
/// of it gets no vote: the layer can neither import nor check a block whose
/// parent it lacks. Under profile 1 neither `N42_VOTE_BEFORE_IMPORT` nor the
/// two-phase gate changes that. Its headers down to the other chain are the
/// halt.
#[tokio::test]
async fn a_child_of_the_known_commit_gets_no_vote_while_the_layer_is_on_another_chain() {
    const KNOBS: [&str; 4] = ["plain", "before import", "two-phase", "before import, other rules"];
    for (at, known_from) in ["marker", "checkpoint", "lock"].into_iter().enumerate() {
        for (check, knob) in [false, true].into_iter().flat_map(|check| KNOBS.map(|knob| (check, knob))) {
            let what = format!("the commit from the {known_from}, check first {check}, {knob}");
            let Chain { mut m, two, three, .. } = chain(&format!("window-{at}-{check}-{knob}")).await;
            let four = block_with_qc(4, three.0, 8, Vec::new());
            let five = block_with_qc(5, four.0, 9, Vec::new());
            if known_from == "marker" {
                for block in [&four, &five] {
                    m.rig.svc.remember_block(block.0, &block.1);
                    m.rig.svc.remember_imported(block.0);
                }
            }
            let qc = commit_qc(&m.rig, 9, five.0);
            if known_from == "lock" {
                m.rig.svc.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
            } else {
                m.rig.svc.accept_message(decide(qc.clone()));
            }
            drained(&mut m.rig).await;
            assert_eq!(moved(&m.rig, &m.dir).placed, Some(if known_from == "marker" { five.0 } else { three.0 }), "{what}");
            // The other chain leaves at block 1; its block 3 carries the
            // commit of its block 2.
            let foreign = block_with_qc(2, m.ours.0, 4, Vec::new());
            let above = header_with(&m.rig, 3, foreign.0, 5, foreign.0);
            let ours = m.ours.1.clone();
            let (mut rig, path, dir) = again(m, &[&ours, &foreign.1, &above.1]).await;
            drained(&mut rig).await;
            assert!(crate::safety_halt::load(&path).is_none(), "{what}: not to be seen without the headers between");
            rig.el.set_behaviour(n42_h2_execution::MockBehaviour {
                needs_parent_result: true,
                check_only: check.then_some(Some(B256::ZERO)),
                ..Default::default()
            });
            if check {
                rig.svc.driver.set_deferred_execution_time(Some(0));
                rig.svc.driver.set_check_before_slot(true);
            }
            let control = knob == "before import, other rules";
            if control {
                rig.svc.engine.set_vote_rules(n42_h2_consensus::VoteRules::TODAY);
                rig.svc.driver.set_vote_rules(n42_h2_consensus::VoteRules::TODAY);
            }
            if control || knob == "before import" {
                rig.svc.engine.set_vote_before_import(true);
                rig.svc.driver.set_spawn_imports(true);
            }
            rig.svc.engine.set_two_phase_vote_gate(knob == "two-phase");
            let view = rig.svc.engine.current_view();
            let six = block_with_qc(6, five.0, view, Vec::new());
            let message = proposal(&rig, view, six.0, qc.clone());
            rig.svc.accept_message(message);
            rig.svc.handle_direct_body(body_of(&six.1).into());
            let mut voted = false;
            for _ in 0..20 {
                while let Some(out) = rig.svc.next_output() {
                    voted |= matches!(
                        out,
                        EngineOutput::SendToValidator(_, ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_))
                    );
                    within(rig.svc.handle_output(out, &mut Vec::new())).await.expect("handled");
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if control {
                // From the checkpoint or the lock the block is not shown on the
                // placed commit: nothing is signed whatever the rules.
                assert_eq!(voted, known_from == "marker", "{what}: the control, a vote on the proposal alone is seen here");
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            }
            assert!(!voted && rig.svc.engine.last_voted_view() < view, "{what}");
            for block in [&five, &four, &three, &two] {
                rig.svc.remember_block(block.0, &block.1);
            }
            assert!(crate::safety_halt::load(&path).is_some(), "{what}: the headers show it");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// While the halt's evidence cannot be written the member signs nothing at
/// all, and says so in an ERROR at each try.
#[tokio::test]
async fn a_halt_that_cannot_be_written_signs_nothing_and_says_so_at_each_try() {
    fn fails(_: &std::path::Path, _: &crate::safety_halt::SafetyEvidence) -> std::io::Result<()> {
        Err(std::io::Error::other("injected"))
    }
    for me in 0..4 {
        let mut m = member("never-written", me).await;
        m.rig.svc = m.rig.svc.with_safety_halt_persist_for_tests(fails).with_halt_persist_retry_for_tests(Duration::ZERO);
        let qc = commit_qc(&m.rig, 4, m.theirs.0);
        let ((), said) = logged(|| m.rig.svc.accept_message(decide(qc)));
        assert_eq!(said.matches("could not persist the safety halt's evidence").count(), 1, "member {me}");
        for _ in 0..3 {
            let ((), said) = logged(|| m.rig.svc.retry_halt_persist());
            assert_eq!(said.matches("still cannot be persisted; halted in memory, never signing").count(), 1, "member {me}");
            provoke(&mut m.rig).await;
            assert_eq!(signed(&mut m.rig), 0, "member {me}");
            let written = m.records.take();
            assert!(written.iter().all(|(kind, _)| *kind == "entry"), "member {me}: {written:?}");
            let answer = m.rig.svc.answer_view_report(&PeerId::random(), B256::repeat_byte(0x31));
            assert_eq!(answer, Err(crate::view_reports::NoReply::Halted), "member {me}");
        }
        assert!(crate::safety_halt::load(&m.path).is_none() && m.rig.svc.safety_halt_unpersisted());
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A pulled block above the placed commit whose headers do not reach down to
/// it is not made the head; once they do, it is.
#[tokio::test]
async fn a_pulled_block_above_a_gap_is_not_made_the_head() {
    let Chain { mut m, three, .. } = chain("pulled-gap").await;
    let four = block_with_qc(4, three.0, 8, Vec::new());
    let five = block_with_qc(5, four.0, 9, Vec::new());
    let six = block_with_qc(6, five.0, 10, Vec::new());
    for block in [&five, &six] {
        m.rig.svc.remember_block(block.0, &block.1);
    }
    assert!(!m.rig.svc.engine.beside_placed_chain(six.0));
    let block = m.rig.svc.decode_body(&body_of(&six.1)).expect("decodes");
    assert!(within(m.rig.svc.import_pulled_timed(block.execution_data())).await.is_err());
    assert_eq!(m.rig.svc.driver.head(), three.0);
    m.rig.svc.remember_block(four.0, &four.1);
    let block = m.rig.svc.decode_body(&body_of(&six.1)).expect("decodes");
    within(m.rig.svc.import_pulled_timed(block.execution_data())).await.expect("on the chain now");
    assert_eq!(m.rig.svc.driver.head(), six.0);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A commit without its header that no record names (the lock is a later
/// certificate, the checkpoint an own commit): after a restart the member is as
/// one that never had it. It comes again with its header: the halt.
#[tokio::test]
async fn a_commit_no_record_names_is_compared_when_it_comes_again() {
    let Chain { mut m, two, three, .. } = chain("memory-only").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let five = block_with_qc(5, four.0, 9, Vec::new());
    let six = block_with_qc(6, five.0, 10, Vec::new());
    let beside = block_with_qc(5, four.0, 8, Vec::new());
    // The header of block 5 is missing: nothing shows the two apart yet.
    m.rig.svc.remember_block(six.0, &six.1);
    // The checkpoint keeps the lowest that waits, the lock the highest.
    for (view, block) in [(7, four.0), (10, six.0)] {
        let qc = commit_qc(&m.rig, view, block);
        m.rig.svc.adopt_fetched_qc(&qc, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
    }
    let known = commit_qc(&m.rig, 8, beside.0);
    m.rig.svc.adopt_fetched_qc(&known, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
    drained(&mut m.rig).await;
    let (wanted, aside) = m.rig.svc.engine.committed_head_missing_links();
    assert!(m.rig.svc.safety_halt().is_none() && wanted.iter().chain(&aside).any(|hash| *hash == beside.0));
    let ours = m.ours.1.clone();
    let (mut rig, path, dir) = again(m, &[&ours, &two.1, &three.1, &four.1, &five.1, &six.1]).await;
    drained(&mut rig).await;
    assert_eq!(rig.svc.engine.locked_qc().block_hash, six.0);
    assert!(rig.svc.safety_halt().is_none() && !rig.svc.engine.committed_head_missing_links().1.contains(&beside.0));
    rig.svc.adopt_fetched_qc(&known, "commit_qc/1", Some(SYNC_ANCHOR_DOMAIN));
    rig.svc.remember_block(beside.0, &beside.1);
    assert!(crate::safety_halt::load(&path).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pulled block's certificate names the block pulled before it, whose header
/// is known only to the pull: on another chain the member halts before the
/// lock follows the certificate, and the pull ends.
#[tokio::test]
async fn a_pulled_blocks_certificate_is_compared_with_the_block_before_it() {
    let Chain { mut m, other, .. } = chain("pull-before").await;
    let lock = m.rig.svc.engine.locked_qc().clone();
    let (_, header) = header_with(&m.rig, 3, other.0, 9, other.0);
    let rlp = body_of(&header);
    let block = m.rig.svc.decode_body(&rlp).expect("decodes");
    let peer = PeerId::random();
    m.rig.svc.catch_up = Some(CatchUp { next: 3, prev_hash: Some(other.0), ..CatchUp::new(peer, 1, 4) });
    m.rig.svc.last_pulled_header = Some(other.1.clone());
    assert!(!within(m.rig.svc.buffer_pulled(peer, block, rlp, &mut Vec::new(), true)).await);
    assert!(crate::safety_halt::load(&m.path).is_some());
    assert_eq!(*m.rig.svc.engine.locked_qc(), lock);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A lower commit whose header comes after a higher one is carried out is not
/// carried out after it.
#[tokio::test]
async fn a_lower_commit_is_not_carried_out_after_a_higher_one() {
    let Chain { mut m, three, .. } = chain("held-covered").await;
    let four = block_with_qc(4, three.0, 8, Vec::new());
    let five = block_with_qc(5, four.0, 9, Vec::new());
    let qc = commit_qc(&m.rig, 8, four.0);
    m.rig.svc.accept_message(decide(qc));
    assert_eq!(committed_events(&drained(&mut m.rig).await), Vec::<u64>::new());
    for block in [&four, &five] {
        m.rig.svc.remember_block(block.0, &block.1);
        m.rig.svc.remember_imported(block.0);
    }
    let qc = commit_qc(&m.rig, 9, five.0);
    m.rig.svc.accept_message(decide(qc));
    assert_eq!(committed_events(&drained(&mut m.rig).await), vec![9]);
    assert!(m.rig.svc.held_commits.is_empty());
    assert_eq!(m.rig.svc.driver.head(), five.0);
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// The header that joins a lower commit to the committed chain comes while a
/// higher one still lacks one: the lower one is carried out, and the marker
/// names it.
#[tokio::test]
async fn the_marker_names_the_lower_commit_a_header_joined() {
    let Chain { mut m, three, .. } = chain("lower-joined").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let five = block_with_qc(5, four.0, 8, Vec::new());
    let six = block_with_qc(6, five.0, 9, Vec::new());
    let seven = block_with_qc(7, six.0, 20, Vec::new());
    for (view, block) in [(8, &five), (20, &seven)] {
        m.rig.svc.remember_block(block.0, &block.1);
        m.rig.svc.remember_imported(block.0);
        let qc = commit_qc(&m.rig, view, block.0);
        m.rig.svc.accept_message(decide(qc));
        assert_eq!(committed_events(&drained(&mut m.rig).await), Vec::<u64>::new());
    }
    m.rig.svc.remember_block(four.0, &four.1);
    assert_eq!(committed_events(&drained(&mut m.rig).await), vec![8]);
    let marker = committed_head_marker::read(&marker_file(&m.dir)).expect("read").expect("a marker");
    assert_eq!((marker.hash, moved(&m.rig, &m.dir).placed), (five.0, Some(five.0)));
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// The checkpoint alone names a commit without its header (the lock is a later
/// certificate): a start asks for the header, and it is the halt.
#[tokio::test]
async fn a_commit_only_the_checkpoint_names_is_compared_after_a_restart() {
    let Chain { mut m, two, three, other } = chain("checkpoint-only").await;
    let qc = commit_qc(&m.rig, 9, other.0);
    m.rig.svc.accept_message(decide(qc));
    drained(&mut m.rig).await;
    let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
    let later = round1_qc(&m.rig, &set, 10, B256::repeat_byte(0x7a));
    m.rig.svc.adopt_fetched_qc(&later, "commit_qc/1", None);
    assert_eq!(m.rig.svc.engine.locked_qc().view, 10);
    let ours = m.ours.1.clone();
    let (mut rig, path, dir) = again(m, &[&ours, &two.1, &three.1]).await;
    drained(&mut rig).await;
    let (wanted, aside) = rig.svc.engine.committed_head_missing_links();
    assert!(wanted.contains(&other.0) || aside.contains(&other.0));
    rig.svc.remember_block(other.0, &other.1);
    assert!(crate::safety_halt::load(&path).is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pulled block that is itself a verified commit on another chain is not
/// executed: its payload's link is the halt.
#[tokio::test]
async fn a_pulled_commit_on_another_chain_is_not_executed() {
    let Chain { mut m, other, .. } = chain("pulled-commit").await;
    let qc = commit_qc(&m.rig, 9, other.0);
    m.rig.svc.accept_message(decide(qc));
    drained(&mut m.rig).await;
    let calls = m.rig.el.calls().len();
    let block = m.rig.svc.decode_body(&body_of(&other.1)).expect("decodes");
    assert!(within(m.rig.svc.import_pulled_timed(block.execution_data())).await.is_err());
    assert_eq!(m.rig.el.calls().len(), calls);
    assert!(crate::safety_halt::load(&m.path).is_some());
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A commit without its header, then a later one whose headers are here down
/// to the committed chain and do not hold the first: that shows two chains.
/// The member halts before the later one moves anything, the checkpoint
/// included, whether the headers were here before it or came after, also with
/// a restart between the two commits. Where the headers do hold the first, both
/// are placed.
#[tokio::test]
async fn a_later_commit_shows_the_one_without_a_header_on_another_chain() {
    for at in 0..8 {
        let (fits, restart, late) = (at & 1 == 0, at & 2 == 0, at & 4 == 0);
        let what = format!("fits {fits}, restart {restart}, headers late {late}");
        let Chain { mut m, two, three, .. } = chain(&format!("left-out-{at}")).await;
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let five = block_with_qc(5, four.0, 10, Vec::new());
        let first = if fits { four.0 } else { block_with_qc(4, three.0, 7, Vec::new()).0 };
        let qc = commit_qc(&m.rig, 8, first);
        m.rig.svc.accept_message(decide(qc));
        drained(&mut m.rig).await;
        let path = m.path.clone();
        let ours = m.ours.1.clone();
        let (mut rig, dir) = if restart {
            let (rig, _, dir) = again(m, &[&ours, &two.1, &three.1]).await;
            (rig, dir)
        } else {
            (m.rig, m.dir)
        };
        drained(&mut rig).await;
        let before = moved(&rig, &dir);
        assert_eq!((before.placed, before.last_commit), (Some(three.0), (first, 8)), "{what}");
        let give = |rig: &mut Rig| {
            for block in [&five, &four] {
                rig.svc.remember_block(block.0, &block.1);
                rig.svc.remember_imported(block.0);
            }
        };
        if !late {
            give(&mut rig);
        }
        let qc = commit_qc(&rig, 10, five.0);
        rig.svc.accept_message(decide(qc));
        let mut events = drained(&mut rig).await;
        if late {
            assert!(rig.svc.safety_halt().is_none(), "{what}: nothing is shown yet");
            give(&mut rig);
            events.extend(drained(&mut rig).await);
        }
        assert_eq!(crate::safety_halt::load(&path).is_some(), !fits, "{what}");
        let after = moved(&rig, &dir);
        if fits {
            assert_eq!(after.placed, Some(five.0), "{what}");
        } else {
            assert_eq!(committed_events(&events), Vec::<u64>::new(), "{what}");
            let expected = if late { Moved { lock: after.lock, last_commit: after.last_commit, ..before } } else { before };
            assert_eq!(after, expected, "{what}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Two commits wait for their headers when the node stops. The checkpoint
/// names the lower one, the lock is the higher one, and nothing the node says
/// or serves after the start is lower than before. The headers of the higher
/// one are compared with the lower one as without a restart.
#[tokio::test]
async fn two_commits_without_headers_are_both_there_after_a_restart() {
    for fits in [true, false] {
        let Chain { m, two, three, .. } = chain(&format!("both-{fits}")).await;
        let (path, dir, ours) = (m.path.clone(), m.dir.clone(), m.ours.1.clone());
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let five = block_with_qc(5, four.0, 10, Vec::new());
        let first = if fits { four.0 } else { block_with_qc(4, three.0, 7, Vec::new()).0 };
        let mut m = m;
        for (view, block) in [(8, first), (10, five.0)] {
            let qc = commit_qc(&m.rig, view, block);
            m.rig.svc.accept_message(decide(qc));
            drained(&mut m.rig).await;
        }
        let told = |rig: &Rig| {
            let engine = &rig.svc.engine;
            (engine.current_view(), engine.least_vote_floor(), engine.view_report_certificate().map(|(cert, view)| (view, cert.view())))
        };
        let (before, said) = (moved(&m.rig, &dir), told(&m.rig));
        assert_eq!((before.last_commit, before.lock), ((five.0, 10), (five.0, 10)));
        let kept = crate::persistence::checkpoint_from(&m.rig.svc.engine);
        assert_eq!((kept.last_committed_qc.block_hash, kept.locked_qc.block_hash), (first, five.0), "fits {fits}");
        let store = crate::persistence::ConsensusStore::open(dir.join("evidence")).expect("a store");
        store.save(&kept).expect("saved");
        let lowest = store.start_evidence().expect("evidence").least_floor(crate::start_rules::ElHead::GENESIS);
        assert!(lowest >= 10, "the start rules see the lock: {lowest}");

        let (mut rig, _, dir) = again(m, &[&ours, &two.1, &three.1]).await;
        let after = moved(&rig, &dir);
        assert_eq!(after, Moved { forkchoices: after.forkchoices.clone(), ..before }, "fits {fits}");
        let now = told(&rig);
        assert!(now.0 >= said.0 && now.1 >= said.1 && now.2 >= said.2, "{now:?} after {said:?}");
        assert!(rig.svc.engine.known_commits().contains(&first), "fits {fits}");
        assert_eq!(crate::persistence::checkpoint_from(&rig.svc.engine).last_committed_qc.block_hash, first);

        for block in [&five, &four] {
            rig.svc.remember_block(block.0, &block.1);
            rig.svc.remember_imported(block.0);
        }
        drained(&mut rig).await;
        assert_eq!(crate::safety_halt::load(&path).is_some(), !fits, "fits {fits}");
        assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(if fits { five.0 } else { three.0 }));
        if fits {
            assert_eq!(crate::persistence::checkpoint_from(&rig.svc.engine).last_committed_qc.block_hash, five.0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The certificate `qc` in a file the start reads, one of [`SOURCES`]; the
/// checkpoint's was brought before the stop.
fn keep_in(
    source: &str,
    svc: H2Service<MockExecutionLayer>,
    dir: &std::path::Path,
    qc: QuorumCertificate,
    highest: &QuorumCertificate,
) -> H2Service<MockExecutionLayer> {
    let wire = |qc: &QuorumCertificate| {
        let wire = n42_h2_consensus::wire_bridge::qc_to_wire(qc).expect("wire");
        n42_h2_wire::h2_wire::encode_h2_qc(&wire).expect("bytes")
    };
    match source {
        "a lock" => svc.with_recorded_locks(vec![qc]),
        "the anchor" => svc.with_start_anchor(qc, Vec::new()),
        "the first commit" => {
            let path = n42_h2_consensus::first_commit_file::first_commit_path(&marker_file(dir));
            let record = n42_h2_consensus::first_commit_file::FirstCommitRecord { height: 4, commit: wire(&qc), locks: vec![(false, wire(highest))] };
            n42_h2_consensus::first_commit_file::write(&path, &record).expect("written");
            svc
        }
        "the entry record" => {
            let mut svc = svc;
            let domain = n42_h2_primitives::consensus::QcDomain::Commit(B256::ZERO);
            let entry = n42_h2_primitives::consensus::EntryCertificate::Qc(qc);
            svc.engine.restore_entry_certificates_with_domains([(entry, domain)]);
            svc
        }
        _ => svc,
    }
}

const SOURCES: [&str; 5] = ["the checkpoint", "a lock", "the anchor", "the first commit", "the entry record"];

/// A commit on disk without its header, below the highest one, which has its
/// own: whichever file names it, the start votes for nothing on the highest,
/// names the commit, asks for its header and for those between, and goes on
/// or halts by the first way down that is whole. Where that one is whole at the
/// start already, the answer is there before anything is signed.
#[tokio::test]
async fn a_start_holds_the_votes_for_a_commit_below_the_highest_one_without_its_header() {
    for source in SOURCES {
        for (fits, whole) in [(true, false), (false, false), (true, true), (false, true)] {
            let what = format!("{source}, fits {fits}, whole {whole}");
            let Chain { mut m, two, three, .. } = chain("below-highest").await;
            let four = block_with_qc(4, three.0, 8, Vec::new());
            let five = block_with_qc(5, four.0, 9, Vec::new());
            let six = block_with_qc(6, five.0, 10, Vec::new());
            let known = if fits { four.0 } else { block_with_qc(4, three.0, 7, Vec::new()).0 };
            let low = commit_qc(&m.rig, 8, known);
            if source == "the checkpoint" {
                m.rig.svc.accept_message(decide(low.clone()));
                drained(&mut m.rig).await;
            }
            let high = commit_qc(&m.rig, 10, six.0);
            m.rig.svc.accept_message(decide(high.clone()));
            drained(&mut m.rig).await;
            let marker = std::fs::read(marker_file(&m.dir)).expect("a marker");
            let (ours, dir) = (m.ours.1.clone(), m.dir.clone());
            let mut held = vec![&ours, &two.1, &three.1, &six.1];
            if whole {
                held.extend([&four.1, &five.1]);
            }
            let lines = Lines::default();
            let writer = lines.clone();
            let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
            let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
            let guard = tracing::subscriber::set_default(subscriber);
            let (mut rig, path, dir) = again_with(m, &held, |svc| keep_in(source, svc, &dir, low, &high)).await;
            drop(guard);
            let said = String::from_utf8(lines.0.lock().expect("the lines").clone()).expect("utf-8");
            assert_eq!(rig.svc.safety_halt().is_some(), whole && !fits, "{what}");
            let child = block_with_qc(7, six.0, 11, Vec::new());
            rig.svc.remember_block(child.0, &child.1);
            let placed = |rig: &Rig| rig.svc.engine.placed_commit().map(|(hash, ..)| hash);
            if !whole {
                assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: six.0, height: 6 }, "{what}");
                assert!(matches!(rig.svc.engine.committed_head_verdict(child.0), n42_h2_consensus::ChVerdict::Wait(_)), "{what}");
                assert!(matches!(rig.svc.engine.committed_head_child_verdict(six.0), n42_h2_consensus::ChVerdict::Wait(_)), "{what}");
                let line = said.lines().find(|line| line.contains("is not shown on the chain this node votes for")).expect("the line");
                assert!(line.contains(&format!("block={known}")), "{what}: {line}");
                let (wanted, _) = rig.svc.engine.committed_head_missing_links();
                assert!(wanted.contains(&known) && wanted.contains(&five.0), "{what}: {wanted:?}");
                assert_eq!(placed(&rig), Some(three.0), "{what}");
                assert_eq!(std::fs::read(marker_file(&dir)).expect("a marker"), marker, "{what}");
                rig.svc.engine.on_timeout().expect("a timeout");
                let out: Vec<_> = std::iter::from_fn(|| rig.svc.outputs.try_recv().ok()).collect();
                let timed_out = |out: &EngineOutput| matches!(out, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(_)));
                assert!(out.iter().any(timed_out), "{what}: a Timeout goes on");
                for block in [&five, &four] {
                    rig.svc.remember_block(block.0, &block.1);
                }
            }
            assert_eq!(crate::safety_halt::load(&path).is_some(), !fits, "{what}");
            assert_eq!(placed(&rig), Some(if fits { six.0 } else { three.0 }), "{what}");
            if fits {
                assert_eq!(rig.svc.engine.committed_head_verdict(child.0), n42_h2_consensus::ChVerdict::Allow, "{what}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// A certificate on disk that does not verify, and a lock that is no commit,
/// hold nothing.
#[tokio::test]
async fn a_source_that_is_no_verified_commit_holds_no_vote_at_a_start() {
    for source in &SOURCES[1..] {
        for prepared in [false, true] {
            let Chain { mut m, two, three, .. } = chain("no-commit").await;
            let four = block_with_qc(4, three.0, 8, Vec::new());
            let five = block_with_qc(5, four.0, 10, Vec::new());
            let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
            let low = if prepared {
                round1_qc(&m.rig, &set, 8, B256::repeat_byte(0x77))
            } else {
                QuorumCertificate { block_hash: B256::repeat_byte(0x77), ..commit_qc(&m.rig, 8, four.0) }
            };
            let high = commit_qc(&m.rig, 10, five.0);
            m.rig.svc.accept_message(decide(high.clone()));
            drained(&mut m.rig).await;
            let (ours, dir) = (m.ours.1.clone(), m.dir.clone());
            let held = [&ours, &two.1, &three.1, &five.1];
            let (rig, _, dir) = again_with(m, &held, |svc| keep_in(source, svc, &dir, low, &high)).await;
            assert_eq!(rig.svc.engine.commit_passed_over(), None, "{source}, prepared {prepared}");
            let verdict = rig.svc.engine.committed_head_child_verdict(five.0);
            assert_eq!(verdict, n42_h2_consensus::ChVerdict::Allow, "{source}, prepared {prepared}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// A healthy member stopped with such a commit: its peer is asked for both
/// ways down at the first look, not a second later, and the votes go on
/// without any message about a commit and in the view it started in.
#[tokio::test]
async fn a_member_that_waits_for_a_passed_commit_votes_after_one_exchange() {
    let Chain { mut m, two, three, .. } = chain("one-exchange").await;
    let four = block_with_qc(4, three.0, 7, Vec::new());
    let five = block_with_qc(5, four.0, 8, Vec::new());
    let six = block_with_qc(6, five.0, 10, Vec::new());
    for (view, block) in [(7, &four), (10, &six)] {
        let qc = commit_qc(&m.rig, view, block.0);
        m.rig.svc.accept_message(decide(qc));
        drained(&mut m.rig).await;
    }
    let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
    let mut peer = node_in(&m.rig.keys, &set, 1, None).await;
    let ours = m.ours.1.clone();
    for header in [&ours, &two.1, &three.1, &four.1, &five.1, &six.1] {
        hold(&peer, header);
    }
    let (mut rig, path, dir) = again_beside(m, &[&ours, &two.1, &three.1, &six.1], Some(&mut peer), |svc| svc).await;
    let view = rig.svc.engine.current_view();
    assert_eq!(rig.svc.engine.commit_passed_over(), Some((four.0, 7)));
    rig.svc.fill_committed_head_links().await;
    let asked = |block: &(B256, Header)| rig.svc.body_requested_at.contains_key(&block.0);
    assert!(asked(&four) && asked(&five), "asked for at the first look");
    let started = std::time::Instant::now();
    within(async {
        while rig.svc.engine.committed_head_child_verdict(six.0) != n42_h2_consensus::ChVerdict::Allow {
            tokio::select! {
                step = rig.svc.step() => { step.expect("a step"); }
                step = peer.svc.step() => { step.expect("a step"); }
            }
        }
    })
    .await;
    assert!(crate::safety_halt::load(&path).is_none());
    assert_eq!(rig.svc.engine.current_view(), view, "after {:?}", started.elapsed());
    assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(six.0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stop between the marker's write and the checkpoint's: the last commit is
/// the marker's, not the lower one the checkpoint still names. And a member
/// halted by two commits serves no more after a second start than before.
#[tokio::test]
async fn a_start_between_two_writes_or_after_a_halt_takes_nothing_for_more_than_it_was() {
    for halted in [false, true] {
        let Chain { mut m, two, three, .. } = chain(&format!("two-writes-{halted}")).await;
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let five = block_with_qc(5, four.0, 10, Vec::new());
        let low = if halted { block_with_qc(4, three.0, 7, Vec::new()).0 } else { four.0 };
        for (view, block) in [(8, low), (10, five.0)] {
            let qc = commit_qc(&m.rig, view, block);
            m.rig.svc.accept_message(decide(qc));
            drained(&mut m.rig).await;
        }
        let ours = m.ours.1.clone();
        if halted {
            for block in [&five, &four] {
                m.rig.svc.remember_block(block.0, &block.1);
            }
            assert!(crate::safety_halt::load(&m.path).is_some());
        } else {
            let qc = commit_qc(&m.rig, 10, five.0);
            let wire = n42_h2_wire::h2_wire::encode_h2_qc(&n42_h2_consensus::wire_bridge::qc_to_wire(&qc).expect("wire")).expect("bytes");
            let marker = committed_head_marker::Marker { hash: five.0, height: Some(5), qc: wire };
            committed_head_marker::write(&marker_file(&m.dir), &marker).expect("written");
        }
        let held = [&ours, &two.1, &three.1, &four.1, &five.1];
        let (rig, _, dir) = again(m, &held).await;
        assert_eq!(rig.svc.safety_halt().is_some(), halted);
        if halted {
            assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(three.0));
            assert!(rig.svc.committed_height.is_none_or(|height| height <= 3), "{:?}", rig.svc.committed_height);
        } else {
            assert_eq!(rig.svc.engine.last_committed_qc().block_hash, five.0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A start whose marker is gone or unreadable: a commit without its header
/// below the highest one is measured from genesis.
#[tokio::test]
async fn a_start_without_a_marker_measures_a_passed_commit_from_genesis() {
    for (fits, damaged) in [(true, false), (false, false), (true, true), (false, true)] {
        let what = format!("fits {fits}, damaged {damaged}");
        let Chain { mut m, two, three, .. } = chain("no-marker").await;
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let five = block_with_qc(5, four.0, 9, Vec::new());
        let six = block_with_qc(6, five.0, 10, Vec::new());
        let known = if fits { four.0 } else { block_with_qc(4, three.0, 7, Vec::new()).0 };
        for (view, block) in [(8, known), (10, six.0)] {
            let qc = commit_qc(&m.rig, view, block);
            m.rig.svc.accept_message(decide(qc));
            drained(&mut m.rig).await;
        }
        let marker = marker_file(&m.dir);
        if damaged {
            std::fs::write(&marker, b"no marker").expect("written");
        } else {
            std::fs::remove_file(&marker).expect("removed");
        }
        let ours = m.ours.1.clone();
        let (mut rig, path, dir) = again(m, &[&ours, &two.1, &three.1, &six.1]).await;
        assert!(rig.svc.safety_halt().is_none(), "{what}");
        assert!(matches!(rig.svc.engine.committed_head_child_verdict(six.0), n42_h2_consensus::ChVerdict::Wait(_)), "{what}");
        let (wanted, _) = rig.svc.engine.committed_head_missing_links();
        assert!(wanted.contains(&known) && wanted.contains(&five.0), "{what}: {wanted:?}");
        for block in [&five, &four] {
            rig.svc.remember_block(block.0, &block.1);
        }
        rig.svc.fill_committed_head_links().await;
        assert_eq!(crate::safety_halt::load(&path).is_some(), !fits, "{what}");
        assert_eq!(rig.svc.engine.committed_head_child_verdict(six.0) == n42_h2_consensus::ChVerdict::Allow, fits, "{what}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What reaches a member of one view, in some order.
enum Comes<'a> {
    Decide(u64, &'a (B256, Header)),
    Body(&'a (B256, Header)),
    /// The proposal of the view, on the `PrepareQC` of the view given for the
    /// block's parent.
    Proposal(&'a (B256, Header), u64),
    /// The views up to this one pass without a commit.
    Passed(u64),
}

/// Gives `rig` all of it, handling what it puts out in between; the import of a
/// body ends once its parent's has. The Round-1 votes for `block`, each with
/// its view.
async fn votes_after(rig: &mut Rig, comes: &[Comes<'_>], block: B256) -> Vec<u64> {
    let mut votes = Vec::new();
    let mut bodies: Vec<(B256, B256)> = Vec::new();
    for what in comes {
        match what {
            Comes::Decide(view, block) => {
                let qc = commit_qc(rig, *view, block.0);
                rig.svc.accept_message(decide(qc));
            }
            Comes::Body(block) => {
                rig.svc.remember_block(block.0, &block.1);
                rig.svc.handle_direct_body(body_of(&block.1).into());
                let extra = n42_h2_consensus::HeaderExtra::decode(&block.1.extra_data).expect("an extra");
                rig.svc.engine.remember_header_view(block.0, extra.view);
                rig.svc.engine.remember_parent(block.0, block.1.parent_hash);
                bodies.push((block.0, block.1.parent_hash));
            }
            Comes::Proposal(block, on) => {
                let view = rig.svc.engine.current_view();
                let qc = engine_qc(&prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], *on, block.1.parent_hash));
                let message = proposal(rig, view, block.0, qc);
                rig.svc.accept_message(message);
            }
            Comes::Passed(view) => {
                let tc = tc(rig, *view, rig.svc.engine.locked_qc().clone());
                rig.svc.engine.adopt_embedded_tc(&tc).expect("the view");
            }
        }
        for _ in 0..10 {
            if let Some(at) = bodies.iter().position(|(_, parent)| rig.svc.imported.contains(parent) || rig.svc.driver.head() == *parent) {
                let (body, _) = bodies.remove(at);
                rig.svc.remember_imported(body);
                for event in [ConsensusEvent::BlockImported(body), ConsensusEvent::BlockDurable(body)] {
                    rig.svc.tell_engine(event).expect("the import");
                }
            }
            while let Some(out) = rig.svc.next_output() {
                if let EngineOutput::SendToValidator(_, ConsensusMessage::Vote(vote)) = &out
                    && vote.block_hash == block
                {
                    votes.push(vote.view);
                }
                within(rig.svc.handle_output(out, &mut Vec::new())).await.expect("handled");
            }
            rig.svc.look_below_held();
            answered(rig).await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    votes
}

/// A healthy member's votes do not wait: it votes once, in the view the
/// proposal is of, whatever order the Decide, the bodies and the proposal come
/// in, after a pull and after a restart.
#[tokio::test]
async fn a_healthy_member_votes_in_the_same_view_whatever_comes_first() {
    let roads =
        ["the Decide before its body", "the body last", "two commits without headers", "after a pull", "after a restart", "a prepared lock"];
    for road in roads {
        let Chain { mut m, two, three, .. } = chain("healthy").await;
        let four = block_with_qc(4, three.0, 7, Vec::new());
        let five = block_with_qc(5, four.0, 8, Vec::new());
        let six = block_with_qc(6, five.0, 9, Vec::new());
        let seven = block_with_qc(7, six.0, 10, Vec::new());
        let ours = m.ours.1.clone();
        // On five, which has only a certificate of round 1.
        let on_five = block_with_qc(6, five.0, 10, Vec::new());
        use Comes::{Body, Decide, Passed, Proposal};
        for block in [&four, &five] {
            let missing = (block.0 == five.0 && road == "two commits without headers") || (block.0 == four.0 && road == "a prepared lock");
            if road != "after a pull" && !missing {
                votes_after(&mut m.rig, &[Body(block)], block.0).await;
            }
        }
        let below = [Decide(7, &four), Decide(8, &five)];
        let (mut rig, dir) = match road {
            "after a restart" => {
                votes_after(&mut m.rig, &below, B256::ZERO).await;
                votes_after(&mut m.rig, &[Body(&six), Decide(9, &six)], B256::ZERO).await;
                let (rig, _, dir) = again(m, &[&ours, &two.1, &three.1, &four.1, &five.1, &six.1]).await;
                (rig, dir)
            }
            "after a pull" => {
                votes_after(&mut m.rig, &[Decide(8, &five)], B256::ZERO).await;
                for block in [&four, &five, &six] {
                    let decoded = m.rig.svc.decode_body(&body_of(&block.1)).expect("decodes");
                    within(m.rig.svc.import_pulled_timed(decoded.execution_data())).await.expect("pulled");
                    m.rig.svc.remember_block(block.0, &block.1);
                    m.rig.svc.remember_imported(block.0);
                }
                votes_after(&mut m.rig, &[Decide(9, &six)], B256::ZERO).await;
                (m.rig, m.dir)
            }
            "two commits without headers" | "a prepared lock" => (m.rig, m.dir),
            _ => {
                votes_after(&mut m.rig, &below, B256::ZERO).await;
                (m.rig, m.dir)
            }
        };
        let comes = match road {
            "the Decide before its body" => vec![Decide(9, &six), Body(&six), Proposal(&seven, 9), Body(&seven)],
            "the body last" => vec![Decide(9, &six), Proposal(&seven, 9), Body(&seven), Body(&six)],
            "two commits without headers" => {
                vec![Decide(8, &five), Decide(9, &six), Proposal(&seven, 9), Body(&seven), Body(&six), Body(&five)]
            }
            // The commit of the parent's parent, whose block only the layer has.
            "a prepared lock" => vec![Passed(9), Proposal(&on_five, 8), Decide(7, &four), Body(&on_five)],
            _ => vec![Proposal(&seven, 9), Body(&seven)],
        };
        let voted = if road == "a prepared lock" { on_five.0 } else { seven.0 };
        if road == "a prepared lock" {
            for header in [&ours, &two.1, &three.1, &four.1, &five.1] {
                hold(&rig, header);
            }
            rig.svc.remember_imported(five.0);
        }
        let votes = votes_after(&mut rig, &comes, voted).await;
        assert_eq!(votes, vec![10], "{road}");
        assert_eq!(rig.svc.engine.current_view(), 10, "{road}");
        assert!(rig.svc.safety_halt().is_none(), "{road}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A directory without a marker (an earlier version wrote none): the start
/// measures from its checkpoint's commit, which the layer's chain holds, or
/// from the anchor of an imported chain when that is later, writes the marker
/// and votes. A commit above that without its header holds the votes until the
/// headers decide.
#[tokio::test]
async fn a_first_start_without_a_marker_measures_from_its_own_commit() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Known {
        Nothing,
        Fits,
        Other,
        /// An earlier commit whose header is not here.
        Older,
        /// The anchor of the chain's import, below the checkpoint or above it.
        AnchorBelow,
        AnchorAbove,
    }
    for known in [Known::Nothing, Known::Fits, Known::Other, Known::Older, Known::AnchorBelow, Known::AnchorAbove] {
        let Chain { m, two, three, .. } = chain("older").await;
        let four = block_with_qc(4, three.0, 8, Vec::new());
        let five = block_with_qc(5, four.0, 9, Vec::new());
        let six = block_with_qc(6, five.0, 10, Vec::new());
        let beside = block_with_qc(4, three.0, 7, Vec::new());
        let waits = if known == Known::Other { beside.0 } else { four.0 };
        let locks = match known {
            Known::Fits | Known::Other => vec![commit_qc(&m.rig, 8, waits), commit_qc(&m.rig, 10, six.0)],
            Known::Older => vec![commit_qc(&m.rig, 4, B256::repeat_byte(0x99))],
            _ => Vec::new(),
        };
        let anchor = match known {
            Known::AnchorBelow => Some((commit_qc(&m.rig, 3, two.0), vec![two.clone()])),
            Known::AnchorAbove => Some((commit_qc(&m.rig, 10, six.0), vec![six.clone()])),
            _ => None,
        };
        std::fs::remove_file(marker_file(&m.dir)).expect("removed");
        let ours = m.ours.1.clone();
        let (mut rig, path, dir) = again_with(m, &[&ours, &two.1, &three.1, &six.1], |svc| {
            let svc = svc.with_recorded_locks(locks);
            match anchor {
                Some((qc, headers)) => svc.with_start_anchor(qc, headers),
                None => svc,
            }
        })
        .await;
        let base = if known == Known::AnchorAbove { &six } else { &three };
        assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(base.0), "{known:?}");
        let marker = committed_head_marker::read(&marker_file(&dir)).expect("read").expect("a marker");
        assert_eq!(marker.hash, base.0, "{known:?}: written by the start");
        assert!(rig.svc.safety_halt().is_none(), "{known:?}");
        let held = matches!(known, Known::Fits | Known::Other);
        let top = if held { six.0 } else { base.0 };
        let allowed = |rig: &Rig| rig.svc.engine.committed_head_child_verdict(top) == n42_h2_consensus::ChVerdict::Allow;
        assert_eq!(allowed(&rig), !held, "{known:?}");
        if held {
            for block in [&five, &four] {
                rig.svc.remember_block(block.0, &block.1);
            }
            assert_eq!(crate::safety_halt::load(&path).is_some(), known == Known::Other, "{known:?}");
            assert_eq!(allowed(&rig), known == Known::Fits, "{known:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The marker of such a start cannot be written: nothing is signed for until a
/// later try writes it.
#[tokio::test]
async fn a_first_start_signs_nothing_before_its_marker_is_written() {
    let Chain { m, two, three, .. } = chain("unwritten").await;
    let (ours, gone) = (m.ours.1.clone(), m.dir.join("gone"));
    let marker = committed_head_marker::marker_path(&gone);
    let (mut rig, _, dir) = again_with(m, &[&ours, &two.1, &three.1], |svc| svc.with_committed_head_file(marker.clone())).await;
    let verdict = |rig: &Rig| rig.svc.engine.committed_head_child_verdict(three.0);
    assert!(matches!(verdict(&rig), n42_h2_consensus::ChVerdict::Wait(_)), "not written");
    std::fs::create_dir_all(&gone).expect("a dir");
    rig.svc.committed_head_looked = None;
    rig.svc.fill_committed_head_links().await;
    assert_eq!(committed_head_marker::read(&marker).expect("read").map(|marker| marker.hash), Some(three.0));
    assert_eq!(verdict(&rig), n42_h2_consensus::ChVerdict::Allow);
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a restart the links below the lock stop above a commit far over the
/// placed one: the layer's chain, which holds both, shows it below the lock,
/// and it holds nothing back, also when that chain has them only later.
#[tokio::test]
async fn a_restart_goes_by_the_rows_where_the_links_do_not_reach_the_commit() {
    const COMMIT: u64 = 2_800;
    const LOCK: u64 = 4_200;
    for later in [false, true] {
        let Chain { mut m, two, three, .. } = chain(&format!("rows-{later}")).await;
        let mut held = vec![m.ours.1.clone(), two.1.clone(), three.1.clone()];
        let (mut top, mut commit) = (three.0, B256::ZERO);
        for number in 4..=LOCK {
            let (hash, header) = block_with_qc(number, top, number + 5, Vec::new());
            held.push(header);
            top = hash;
            if number == COMMIT {
                commit = hash;
            }
        }
        let lock = engine_qc(&prepare_qc(&m.rig.svc, &m.rig.keys, &[0, 1, 2], LOCK + 5, top));
        let entered = tc(&m.rig, LOCK + 5, QuorumCertificate::genesis());
        m.rig.svc.engine.adopt_embedded_tc(&entered).expect("the view");
        assert!(m.rig.svc.engine.adopt_qc(&lock));
        let qc = commit_qc(&m.rig, COMMIT + 5, commit);
        let held: Vec<&Header> = held.iter().collect();
        m.rig.svc.tell_engine(ConsensusEvent::BlockDurable(top)).expect("durable");
        let at_start = if later { vec![held[0], held[1], held[COMMIT as usize - 1], held[LOCK as usize - 1]] } else { held.clone() };
        let (mut rig, _, dir) = again_with(m, &at_start, |svc| svc.with_recorded_locks(vec![qc])).await;
        if later {
            assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(three.0), "no rows yet");
            assert!(rig.svc.engine.commit_not_on_the_locks_chain().is_some());
            for header in held {
                hold(&rig, header);
            }
            rig.svc.committed_head_looked = None;
            rig.svc.fill_committed_head_links().await;
            // The question goes with the drain.
            drained(&mut rig).await;
        }
        assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(if later { three.0 } else { commit }), "{later}: later it takes the headers");
        assert_eq!(rig.svc.engine.locked_qc().block_hash, top);
        assert_eq!(rig.svc.engine.commit_not_on_the_locks_chain(), None, "{later}: by the layer's chain");
        assert!(rig.svc.safety_halt().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A commit the lock's chain does not show is not reported while a pull runs.
#[tokio::test]
async fn an_unmet_commit_is_said_only_outside_a_pull() {
    let Chain { mut m, three, .. } = chain("quiet-pull").await;
    let five = block_with_qc(5, B256::repeat_byte(0x44), 8, Vec::new());
    m.rig.svc.remember_block(five.0, &five.1);
    let lock = engine_qc(&prepare_qc(&m.rig.svc, &m.rig.keys, &[0, 1, 2], 8, five.0));
    let entered = tc(&m.rig, 8, QuorumCertificate::genesis());
    m.rig.svc.engine.adopt_embedded_tc(&entered).expect("the view");
    assert!(m.rig.svc.engine.adopt_qc(&lock));
    let beside = block_with_qc(4, three.0, 7, Vec::new()).0;
    let qc = commit_qc(&m.rig, 7, beside);
    m.rig.svc.engine.note_verified_commit(beside, qc).expect("noted");
    for pulls in [true, false] {
        m.rig.svc.catch_up = pulls.then(|| CatchUp::new(PeerId::random(), 1, 9));
        m.rig.svc.committed_head_looked = None;
        m.rig.svc.fill_committed_head_links().await;
        assert_eq!(m.rig.svc.committed_head_unmet, (!pulls).then_some((beside, 7)), "pulls {pulls}");
    }
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A certificate for a block beside the later commit, wherever a start reads
/// one. Of round 1 it is ordinary: the view ended without a commit, and the
/// member votes again. A commit there is the halt.
#[tokio::test]
async fn a_start_goes_on_beside_a_prepared_sibling_and_halts_on_a_committed_one() {
    use n42_h2_primitives::consensus::QcDomain;
    for place in ["the entry", "the entry's timeout certificate", "a recorded lock"] {
        for commit in [false, true] {
            let what = format!("{place}, commit {commit}");
            let Chain { m, two, three, .. } = chain("sibling").await;
            // Prepared in view 5 at the height of the block committed in view 6.
            let beside = block_with_qc(3, two.0, 5, Vec::new());
            let qc = if commit {
                commit_qc(&m.rig, 5, beside.0)
            } else {
                engine_qc(&prepare_qc(&m.rig.svc, &m.rig.keys, &[0, 1, 2], 5, beside.0))
            };
            let domain = if commit { QcDomain::Commit(B256::ZERO) } else { QcDomain::Vote };
            let entry = match place {
                "the entry" => Some(EntryCertificate::Qc(qc.clone())),
                "the entry's timeout certificate" => Some(EntryCertificate::Tc(tc(&m.rig, 5, qc.clone()))),
                _ => None,
            };
            let ours = m.ours.1.clone();
            let (mut rig, path, dir) = again_with(m, &[&ours, &two.1, &three.1, &beside.1], |mut svc| {
                match entry {
                    Some(entry) => svc.engine.restore_entry_certificates_with_domains([(entry, domain)]),
                    None => svc = svc.with_recorded_locks(vec![qc]),
                }
                svc
            })
            .await;
            assert_eq!(crate::safety_halt::load(&path).is_some(), commit, "{what}");
            if !commit {
                rig.svc.remember_block(beside.0, &beside.1);
                let four = block_with_qc(4, three.0, 7, Vec::new());
                let votes = votes_after(&mut rig, &[Comes::Proposal(&four, 6), Comes::Body(&four)], four.0).await;
                assert_eq!(votes, vec![7], "{what}");
                assert!(rig.svc.safety_halt().is_none(), "{what}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// A halted member's start serves by its checkpoint's commit when the marker
/// names an earlier one on the same chain.
#[tokio::test]
async fn a_halted_start_takes_the_checkpoints_commit_above_the_marker() {
    let Chain { mut m, two, three, other } = chain("halted-above").await;
    let earlier = std::fs::read(marker_file(&m.dir)).expect("a marker");
    let four = block_with_qc(4, three.0, 8, Vec::new());
    votes_after(&mut m.rig, &[Comes::Body(&four), Comes::Decide(8, &four)], B256::ZERO).await;
    assert_eq!(m.rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(four.0));
    m.rig.svc.remember_block(other.0, &other.1);
    let qc = commit_qc(&m.rig, 9, other.0);
    m.rig.svc.accept_message(decide(qc));
    assert!(crate::safety_halt::load(&m.path).is_some(), "halted");
    assert_eq!(m.rig.svc.engine.last_committed_qc().block_hash, four.0);
    std::fs::write(marker_file(&m.dir), earlier).expect("the earlier marker");
    let ours = m.ours.1.clone();
    let (rig, _, dir) = again(m, &[&ours, &two.1, &three.1, &four.1]).await;
    assert!(rig.svc.safety_halt().is_some());
    assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(four.0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A halt names the heights the last pull gave to the execution layer.
#[tokio::test]
async fn a_halt_after_a_pull_names_its_heights() {
    for pulled in [true, false] {
        let Chain { mut m, other, .. } = chain("pull-heights").await;
        for number in [5, 4, 6].into_iter().filter(|_| pulled) {
            m.rig.svc.note_pull_released(number);
        }
        m.rig.svc.remember_block(other.0, &other.1);
        let qc = commit_qc(&m.rig, 9, other.0);
        let ((), said) = logged(|| m.rig.svc.accept_message(decide(qc)));
        let line = said.lines().find(|line| line.contains("the last pull gave the execution layer"));
        assert_eq!(line.is_some(), pulled, "{said}");
        assert!(line.is_none_or(|line| line.contains("lowest=4") && line.contains("highest=6")), "{said}");
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// The layer's chain holds the checkpoint's commit and another block than the
/// anchor at the anchor's height: neither is taken, no marker is written and
/// nothing is signed for. The headers between them are the halt.
#[tokio::test]
async fn a_first_start_with_an_anchor_beside_its_checkpoint_takes_neither() {
    const TOP: u64 = 1_500;
    let Chain { mut m, two, three, other } = chain("anchor-beside").await;
    let mut held = vec![m.ours.1.clone(), two.1.clone(), three.1.clone()];
    let mut top = three.0;
    for number in 4..=TOP {
        let (hash, header) = block_with_qc(number, top, number + 5, Vec::new());
        held.push(header);
        top = hash;
    }
    let qc = commit_qc(&m.rig, TOP + 5, top);
    m.rig.svc.accept_message(decide(qc));
    assert_eq!(m.rig.svc.engine.checkpoint_commit().block_hash, top);
    std::fs::remove_file(marker_file(&m.dir)).expect("removed");
    let anchor = commit_qc(&m.rig, 3, other.0);
    let held: Vec<&Header> = held.iter().collect();
    let (mut rig, path, dir) = again_with(m, &held, |svc| svc.with_start_anchor(anchor, vec![other.clone()])).await;
    assert!(rig.svc.safety_halt().is_none(), "the rows are no proof");
    assert!(matches!(rig.svc.engine.committed_head_child_verdict(top), n42_h2_consensus::ChVerdict::Wait(_)));
    let next = commit_qc(&rig, TOP + 6, B256::repeat_byte(0x77));
    rig.svc.accept_message(decide(next));
    drained(&mut rig).await;
    assert!(!marker_file(&dir).exists(), "no marker, at a later commit neither");
    for _ in 0..40 {
        rig.svc.fill_committed_head_links().await;
    }
    assert!(crate::safety_halt::load(&path).is_some(), "the headers show two chains");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block committed in view 6 and certified again in view 10, another commit
/// of view 8 between the two: the halt names the earlier view too, which the
/// proof rests on.
#[tokio::test]
async fn a_halt_by_an_earlier_certificate_names_its_view() {
    let Chain { mut m, three, .. } = chain("earlier-view").await;
    for (view, block) in [(8, B256::repeat_byte(0x99)), (10, three.0)] {
        assert!(m.rig.svc.safety_halt().is_none(), "view {view}");
        let qc = commit_qc(&m.rig, view, block);
        m.rig.svc.accept_message(decide(qc));
        drained(&mut m.rig).await;
    }
    let halt = crate::safety_halt::load(&m.path).expect("a halt");
    let source = &halt.evidence().expect("its evidence").source;
    assert!(source.ends_with(&format!("{} was committed in view 6 already", three.0)), "{source}");
    let _ = std::fs::remove_dir_all(&m.dir);
}

/// A start without a marker, its checkpoint's commit 1,500 blocks above an
/// earlier commit it knows: where the execution layer's chain holds both, the
/// checkpoint's is the one the others are measured from, and is in the marker.
/// Where that chain holds another block at its height, the earlier one is, and
/// the block below the checkpoint's shows it on that chain.
#[tokio::test]
async fn a_first_start_takes_its_checkpoint_only_from_the_layers_chain() {
    const TOP: u64 = 1_500;
    for on_the_chain in [true, false] {
        let Chain { mut m, two, three, .. } = chain(&format!("far-{on_the_chain}")).await;
        let mut held = vec![m.ours.1.clone(), two.1.clone(), three.1.clone()];
        let mut top = three.0;
        for number in 4..=TOP {
            let (hash, header) = block_with_qc(number, top, number + 5, Vec::new());
            held.push(header);
            top = hash;
        }
        if !on_the_chain {
            held.push(block_with_qc(TOP, held[TOP as usize - 2].hash_slow(), TOP + 9, Vec::new()).1);
        }
        let qc = commit_qc(&m.rig, TOP + 5, top);
        m.rig.svc.accept_message(decide(qc));
        std::fs::remove_file(marker_file(&m.dir)).expect("removed");
        let early = commit_qc(&m.rig, 3, two.0);
        let held: Vec<&Header> = held.iter().collect();
        let (rig, _, dir) = again_with(m, &held, |svc| if on_the_chain { svc.with_start_anchor(early, vec![two.clone()]) } else { svc.with_recorded_locks(vec![early]) }).await;
        let base = if on_the_chain { top } else { two.0 };
        assert!(rig.svc.safety_halt().is_none(), "{on_the_chain}");
        assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(base), "{on_the_chain}");
        let marker = committed_head_marker::read(&marker_file(&dir)).expect("read").expect("a marker");
        assert_eq!(marker.hash, base, "{on_the_chain}");
        assert_eq!(rig.svc.engine.committed_head_child_verdict(top), n42_h2_consensus::ChVerdict::Allow, "{on_the_chain}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn restart_attributes(context: ProposalContext) -> Option<PayloadAttributes> {
    Some(PayloadAttributes {
        timestamp: 1_700_000_000 + context.view,
        prev_randao: B256::ZERO,
        suggested_fee_recipient: alloy_primitives::Address::ZERO,
        withdrawals: Some(Vec::new()),
        parent_beacon_block_root: Some(B256::ZERO),
        target_gas_limit: None,
        slot_number: None,
        mobile_registry_root: None,
    })
}

/// Every member of a fleet starts again with the marker on block 1 and a
/// checkpoint and lock that name block 3; blocks 2 and 3 are on one member
/// only. Each holds its votes, asks, is served, and the fleet commits on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fleet_that_restarts_above_a_gap_one_member_can_fill_goes_on() {
    let (keys, set) = keys(4);
    let (one, one_header, _) = block(1, ID.genesis_hash);
    let (two, two_header, _) = block(2, one);
    let (three, three_header, _) = block(3, two);
    let root = tempfile::tempdir().expect("a dir");
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (events_tx, mut events_rx) = mpsc::unbounded_channel();
    let (mut dial, mut handles) = (None, Vec::new());
    for index in 0..4 {
        let mut rig = node_in(&keys, &set, index, dial.clone()).await;
        dial.get_or_insert_with(|| rig.addr.clone());
        hold(&rig, &one_header);
        if index == 0 {
            hold(&rig, &two_header);
            hold(&rig, &three_header);
        }
        let marker = marker_file(&root.path().join(index.to_string()));
        std::fs::create_dir_all(marker.parent().expect("a dir")).expect("created");
        let qc = header_qc(&rig.svc, &keys, &[0, 1, 2], 2, one, one);
        committed_head_marker::write(&marker, &committed_head_marker::Marker { hash: one, height: Some(1), qc }).expect("a marker");
        let last = commit_qc(&rig, 9, three);
        let (tx, rx) = mpsc::channel(256);
        let mut engine = n42_h2_consensus::ConsensusEngine::with_recovered_state(
            index as u32,
            keys[index].clone(),
            n42_h2_consensus::EpochManager::new(set.clone()),
            1_000,
            4_000,
            tx,
            10,
            last.clone(),
            last,
            0,
            9,
        );
        engine.enable_h2_v4_signing(ID);
        engine.set_genesis_block(ID.genesis_hash);
        rig.svc.engine = engine;
        rig.svc.outputs = rx;
        rig.svc.driver = ExecutionDriver::new(rig.el.clone(), one);
        let mut svc = rig
            .svc
            .with_committed_head_rule_for_tests()
            .with_committed_head_file(marker)
            .with_checkpoint(|_| Ok(()))
            .with_payload_attributes(restart_attributes);
        let (events_tx, stop) = (events_tx.clone(), stop.clone());
        handles.push(tokio::spawn(async move {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok(events) = svc.step().await else { break };
                for event in events {
                    if let ServiceEvent::Committed { view, .. } = event {
                        let _ = events_tx.send((index, view));
                    }
                }
            }
            svc
        }));
    }
    let mut commits = [0; 4];
    let went_on = tokio::time::timeout(Duration::from_secs(90), async {
        while commits.iter().any(|count| *count < 2) {
            let Some((index, view)) = events_rx.recv().await else { break };
            commits[index] += usize::from(view > 9);
        }
    })
    .await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for handle in handles {
        let svc = tokio::time::timeout(Duration::from_secs(30), handle).await.expect("stops").expect("its task");
        assert!(svc.safety_halt().is_none());
    }
    assert!(went_on.is_ok(), "commits above view 9 on each member: {commits:?}");
}

/// A stop between the marker's write and the checkpoint's, of a node whose
/// execution layer then does not hold the last block: `kept` is the checkpoint's
/// commit, the lock too with `lock`. The marker names block 3.
async fn cut(name: &str, lock: bool, held: &[&Header], mut m: Member, kept: QuorumCertificate) -> (Rig, std::path::PathBuf) {
    let locked = if lock { m.rig.svc.engine.locked_qc().clone() } else { kept.clone() };
    m.kept = Some((locked, kept));
    let (rig, _, dir) = again(m, held).await;
    assert!(rig.svc.safety_halt().is_none(), "{name}");
    (rig, dir)
}

/// One more look at what the execution layer holds.
async fn look(rig: &mut Rig) {
    rig.svc.committed_head_looked = None;
    within(rig.svc.fill_committed_head_links()).await;
    drained(rig).await;
}

/// The commit below the last one is served while the execution layer does not
/// hold the last one's block, and the last one as soon as it does, for good.
/// What this node stands on is the last one throughout.
#[tokio::test]
async fn a_start_without_the_last_block_serves_the_commit_below_until_it_is_held() {
    for lock in [true, false] {
        let what = format!("the lock names the last block: {lock}");
        let Chain { m, two, three, .. } = chain(&format!("cut-{lock}")).await;
        let (ours, kept) = (m.ours.1.clone(), commit_qc(&m.rig, 3, two.0));
        let before = moved(&m.rig, &m.dir);
        let (mut rig, dir) = cut(&what, lock, &[&ours, &two.1], m, kept).await;
        for _ in 0..3 {
            let el = rig.svc.driver.execution_layer_arc();
            assert_eq!(resolve_serve_ceiling(&*el, rig.svc.serve_ceiling()).await, (2, None), "{what}");
            assert_eq!(rig.svc.transport.advertised_height(), Some(2), "{what}");
            let now = moved(&rig, &dir);
            assert_eq!((now.placed, now.served_qc, now.height), (Some(three.0), Some(three.0), None), "{what}");
            assert_eq!(now.marker, before.marker, "{what}");
            look(&mut rig).await;
        }
        hold(&rig, &three.1);
        look(&mut rig).await;
        assert_eq!((rig.svc.serve_ceiling(), rig.svc.held_below_placed), (ServeCeiling::Height(3), None), "{what}");
        assert_eq!(rig.svc.transport.advertised_height(), Some(3), "{what}");
        look(&mut rig).await;
        assert_eq!((rig.svc.serve_ceiling(), moved(&rig, &dir).placed), (ServeCeiling::Height(3), Some(three.0)), "{what}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Only a verified commit below the last one, on the execution layer's own
/// chain, is served in its place.
#[tokio::test]
async fn a_start_without_the_last_block_serves_no_other_block_in_its_place() {
    // At the last block's height: the commit its header carries is below both.
    let Chain { m, two, .. } = chain("cut-beside").await;
    let (ours, beside) = (m.ours.1.clone(), header_with(&m.rig, 3, two.0, 4, two.0));
    let kept = commit_qc(&m.rig, 5, beside.0);
    let (rig, dir) = cut("beside", false, &[&ours, &two.1, &beside.1], m, kept).await;
    assert_eq!(rig.svc.held_below_placed, Some((two.0, 2)));
    let _ = std::fs::remove_dir_all(&dir);

    // Known to the layer by its hash, another block at its height on its chain
    // (the mock layer: the one held last), whose header carries block 1's commit.
    let Chain { m, other, .. } = chain("cut-off-chain").await;
    let (ours, kept) = (m.ours.clone(), commit_qc(&m.rig, 3, other.0));
    let two = header_with(&m.rig, 2, ours.0, 2, ours.0);
    let (rig, dir) = cut("off the chain", false, &[&ours.1, &other.1, &two.1], m, kept).await;
    assert_eq!(rig.svc.held_below_placed, Some((ours.0, 1)));
    let _ = std::fs::remove_dir_all(&dir);

    // On the layer's chain, and beside the last block as soon as that one's
    // header shows it.
    let Chain { m, three, other, .. } = chain("cut-other-chain").await;
    let (ours, kept) = (m.ours.1.clone(), commit_qc(&m.rig, 3, other.0));
    let (mut rig, dir) = cut("another chain", false, &[&ours, &other.1], m, kept).await;
    assert_eq!(rig.svc.serve_ceiling(), ServeCeiling::Block(three.0, 2));
    rig.svc.remember_block(three.0, &three.1);
    look(&mut rig).await;
    assert!(rig.svc.engine.beside_placed_chain(other.0));
    let el = rig.svc.driver.execution_layer_arc();
    assert_ne!(resolve_serve_ceiling(&*el, rig.svc.serve_ceiling()).await.0, 2);
    let _ = std::fs::remove_dir_all(&dir);

    // A certificate that does not verify: the lock's.
    let Chain { m, two, .. } = chain("cut-unverified").await;
    let (ours, kept) = (m.ours.clone(), commit_qc(&m.rig, 2, m.ours.0));
    let mut m = m;
    let mut lock = commit_qc(&m.rig, 3, two.0);
    lock.aggregate_signature = commit_qc(&m.rig, 4, two.0).aggregate_signature;
    m.kept = Some((lock, kept));
    let (rig, _, dir) = again(m, &[&ours.1, &two.1]).await;
    assert_eq!(rig.svc.held_below_placed, Some((ours.0, 1)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A member on block 3 and, `gap` blocks above it, a block committed in view 9
/// with its child: what only the execution layer has executed in between.
struct Gap {
    rig: Rig,
    records: Arc<Records>,
    dir: std::path::PathBuf,
    three: (B256, Header),
    between: Vec<(B256, Header)>,
    top: (B256, Header),
    child: (B256, Header),
}

async fn gap(name: &str, gap: u64) -> Gap {
    let Chain { m, three, .. } = chain(name).await;
    let mut between = Vec::new();
    let mut parent = three.0;
    for number in 4..4 + gap {
        between.push(block_with_qc(number, parent, 7, Vec::new()));
        parent = between.last().expect("one").0;
    }
    let top = block_with_qc(4 + gap, parent, 9, Vec::new());
    let child = block_with_qc(5 + gap, top.0, 10, Vec::new());
    Gap { rig: m.rig, records: m.records, dir: m.dir, three, between, top, child }
}

/// The body of `block` is here, and the layer has executed it.
fn executed(rig: &mut Rig, block: &(B256, Header)) {
    rig.svc.remember_block(block.0, &block.1);
    let extra = n42_h2_consensus::HeaderExtra::decode(&block.1.extra_data).expect("an extra");
    rig.svc.engine.remember_header_view(block.0, extra.view);
    rig.svc.engine.remember_parent(block.0, block.1.parent_hash);
    rig.svc.remember_imported(block.0);
    for event in [ConsensusEvent::BlockImported(block.0), ConsensusEvent::BlockDurable(block.0)] {
        rig.svc.tell_engine(event).expect("the import");
    }
}

/// The proposal of view 10 for the child, on the certificate of the block below
/// it.
fn propose(rig: &mut Rig, top: B256, child: B256) {
    let qc = engine_qc(&prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 9, top));
    let message = proposal(rig, 10, child, qc);
    rig.svc.accept_message(message);
}

/// A later commit above blocks whose headers are not here, and a layer that has
/// executed them: the vote for its child leaves in the view of the proposal,
/// whether the commit was known before its block came, before that was executed
/// or after. Where these blocks are on the layer's chain, one answer is enough
/// however many they are, and none of their headers is read, but the one next
/// below the commit's block while the layer has not executed that. Where they
/// are not and the layer serves them by hash all the same, the headers are read
/// down to the chain. One of this node serves none it only executed: these cases
/// show how the question goes on, not what such a layer answers.
#[tokio::test]
async fn a_vote_above_a_gap_the_layer_has_executed_leaves_in_the_same_view() {
    for (between, on_chain) in [(1, true), (64, true), (5_000, true), (1, false), (64, false), (5_000, false)] {
        for order in ["before its body", "before its execution", "after it"] {
            let what = format!("{between} blocks between, on the layer's chain {on_chain}, the commit comes {order}");
            let Gap { mut rig, dir, three, between, top, child, .. } = gap("gap-same-view", between).await;
            hold(&rig, &three.1);
            let executed = |rig: &mut Rig, block: &(B256, Header)| {
                hold_as(rig, &block.1, on_chain);
                executed(rig, block);
            };
            for (_, header) in &between {
                hold_as(&rig, header, on_chain);
            }
            let qc = commit_qc(&rig, 9, top.0);
            let (mut asked, from) = (0, std::time::Instant::now());
            if order == "before its execution" {
                rig.svc.remember_block(top.0, &top.1);
            }
            if order == "after it" {
                executed(&mut rig, &top);
                asked += drained_asking(&mut rig).await;
            }
            rig.svc.accept_message(decide(qc));
            asked += drained_asking(&mut rig).await;
            if order != "after it" {
                executed(&mut rig, &top);
                asked += drained_asking(&mut rig).await;
            }
            assert_eq!(rig.svc.engine.current_view(), 10, "{what}");
            // A leader builds on it in this view.
            assert_eq!(rig.svc.engine.committed_head_child_verdict(top.0), n42_h2_consensus::ChVerdict::Allow, "{what}");
            let took = from.elapsed();
            propose(&mut rig, top.0, child.0);
            drained_asking(&mut rig).await;
            assert!(rig.svc.engine.last_voted_view() < 10, "{what}: not executed yet");
            executed(&mut rig, &child);
            asked += drained_asking(&mut rig).await;
            assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.current_view()), (10, 10), "{what}");
            println!("{what}: {asked} questions, {} ms", took.as_millis());
            // One while the commit's block is not here, and those that bring it.
            let answers = if on_chain { 1 } else { between.len().div_ceil(64) + 1 };
            assert!(asked <= answers + 1, "{what}: {asked} questions");
            if on_chain {
                let read = between.iter().filter(|(hash, _)| rig.svc.engine.header_link(hash).is_some()).count();
                assert_eq!(read, usize::from(order == "before its execution"), "{what}: not by the headers");
                // One header may be the whole way down.
                let placed = if read == between.len() { top.0 } else { three.0 };
                assert_eq!(rig.svc.engine.placed_commit().map(|(hash, ..)| hash), Some(placed), "{what}");
            }
            assert!(rig.svc.safety_halt().is_none(), "{what}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Holds `header`'s block, on the layer's chain or only executed.
fn hold_as(rig: &Rig, header: &Header, on_chain: bool) {
    let block = ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None };
    if on_chain {
        rig.el.hold_block(block);
    } else {
        rig.el.hold_block_aside(block);
    }
}

/// [`drained`], and how many questions the execution layer answered.
async fn drained_asking(rig: &mut Rig) -> usize {
    let mut asked = 0;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    while answered(rig).await {
        asked += 1;
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    }
    asked
}

/// A member whose vote for the child of a later commit waits for the way down,
/// the question to the execution layer open; that answers after `delay`.
async fn asking(name: &str, delay: Duration) -> Gap {
    let mut g = gap(name, 1).await;
    for (_, header) in [&g.three, &g.between[0], &g.top, &g.child] {
        hold(&g.rig, header);
    }
    g.rig.el.delay_reads(delay);
    let qc = commit_qc(&g.rig, 9, g.top.0);
    executed(&mut g.rig, &g.top);
    g.rig.svc.accept_message(decide(qc));
    propose(&mut g.rig, g.top.0, g.child.0);
    executed(&mut g.rig, &g.child);
    let from = std::time::Instant::now();
    within(g.rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    assert!(from.elapsed() < Duration::from_millis(100), "the loop does not wait for the layer: {:?}", from.elapsed());
    assert!(g.rig.svc.layer_asked.is_some() && g.rig.svc.engine.last_voted_view() < 10);
    g
}

/// The layer answers late: the vote leaves with the answer, in its view. While
/// it is open there is no other question.
#[tokio::test]
async fn a_late_answer_of_the_layer_lets_the_vote_go() {
    let Gap { mut rig, dir, .. } = asking("late-answer", Duration::from_millis(20)).await;
    let open = |rig: &Rig| rig.svc.layer_asked.as_ref().map(|asked| asked.task.id());
    let first = open(&rig);
    rig.svc.committed_head_looked = Some(std::time::Instant::now());
    let reads = rig.el.block_reads();
    rig.svc.fill_committed_head_links().await;
    assert!(rig.el.block_reads() <= reads + 1, "no header is read beside the question");
    // As after a header that came meanwhile.
    rig.svc.committed_head_held = None;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    assert!(first.is_some() && open(&rig) == first && rig.svc.engine.last_voted_view() < 10, "one question at a time");
    drained(&mut rig).await;
    assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.current_view()), (10, 10));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A layer so slow that no question about both commits ends within the longest
/// limit: what came before each cut stays, and the votes come back.
#[tokio::test]
async fn a_slow_layer_lets_the_votes_go_in_the_end() {
    let Gap { mut rig, dir, three, between, .. } = gap("slow-layer", 3).await;
    let commit = block_with_qc(7, between[2].0, 8, Vec::new());
    let top = block_with_qc(8, commit.0, 9, Vec::new());
    let child = block_with_qc(9, top.0, 10, Vec::new());
    for block in between.iter().chain([&three, &commit, &top, &child]) {
        hold(&rig, &block.1);
    }
    let qc = commit_qc(&rig, 8, commit.0);
    rig.svc.accept_message(decide(qc));
    let entered = tc(&rig, 9, QuorumCertificate::genesis());
    rig.svc.engine.adopt_embedded_tc(&entered).expect("view 10");
    // Seven at most in a second; the commits take six for each of the two.
    rig.el.delay_reads(Duration::from_millis(125));
    let mut events = Vec::new();
    within(async {
        propose(&mut rig, top.0, child.0);
        executed(&mut rig, &child);
        while rig.svc.engine.last_voted_view() < 10 {
            let from = std::time::Instant::now();
            rig.svc.drain_outputs(&mut events).await.expect("drained");
            assert!(from.elapsed() < Duration::from_millis(100), "the loop does not wait: {:?}", from.elapsed());
            if !answered(&mut rig).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    })
    .await;
    assert!(rig.svc.safety_halt().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A layer that takes a while for each header, and a long way down: no step waits
/// for all of them, and this member's Timeout leaves in time.
#[tokio::test]
async fn the_headers_of_a_slow_layer_do_not_hold_the_loop() {
    let Gap { mut rig, records, dir, three, between, top, child, .. } = gap("slow-headers", 60).await;
    hold(&rig, &three.1);
    for block in between.iter().chain([&top]) {
        hold_as(&rig, &block.1, false);
    }
    let qc = commit_qc(&rig, 9, top.0);
    executed(&mut rig, &top);
    rig.svc.accept_message(decide(qc));
    propose(&mut rig, top.0, child.0);
    executed(&mut rig, &child);
    rig.el.delay_reads(Duration::from_millis(40));
    let (from, mut longest) = (std::time::Instant::now(), Duration::ZERO);
    while !records.0.lock().expect("records").contains(&("timeout", 10)) {
        let look = std::time::Instant::now();
        within(rig.svc.fill_committed_head_links()).await;
        longest = longest.max(look.elapsed());
        within(rig.svc.step()).await.expect("a step");
    }
    // The view timer of this member is a second long; a look takes 250 ms.
    assert!(longest < Duration::from_millis(700) && from.elapsed() < Duration::from_millis(2_500), "{longest:?} {:?}", from.elapsed());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The view ends while the question is open, and the next leader builds beside
/// the block it was asked for: what the layer said of the commit below both
/// counts for the new one, without another question.
#[tokio::test]
async fn an_answer_about_the_commit_counts_for_the_next_block_on_it() {
    let Gap { mut rig, dir, three, between, top, child, .. } = gap("next-block", 3).await;
    for block in between.iter().chain([&three, &top]) {
        hold(&rig, &block.1);
    }
    rig.el.delay_reads(Duration::from_millis(10));
    let qc = commit_qc(&rig, 9, top.0);
    executed(&mut rig, &top);
    propose(&mut rig, top.0, child.0);
    executed(&mut rig, &child);
    rig.svc.accept_message(decide(qc));
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    let first = rig.svc.layer_asked.as_ref().map(|asked| asked.task.id()).expect("asked");
    let entered = tc(&rig, 10, QuorumCertificate::genesis());
    rig.svc.engine.adopt_embedded_tc(&entered).expect("view 11");
    let next = block_with_qc(child.1.number, top.0, 11, Vec::new());
    let qc = engine_qc(&prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 9, top.0));
    let message = proposal(&rig, 11, next.0, qc);
    rig.svc.accept_message(message);
    executed(&mut rig, &next);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    assert_eq!(rig.svc.layer_asked.as_ref().map(|asked| asked.task.id()), Some(first));
    assert!(rig.svc.engine.last_voted_view() < 11);
    assert_eq!(drained_asking(&mut rig).await, 1);
    assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.current_view()), (11, 11));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Over more blocks than the headers are followed for, only the upper ones are
/// asked for: the votes wait until the layer has them on its chain, and leave
/// then.
#[tokio::test]
async fn a_gap_too_long_for_the_headers_waits_for_the_layers_chain() {
    let Gap { mut rig, dir, three, between, top, child, .. } = gap("too-long", 8_200).await;
    hold(&rig, &three.1);
    let qc = commit_qc(&rig, 9, top.0);
    executed(&mut rig, &top);
    rig.svc.accept_message(decide(qc));
    propose(&mut rig, top.0, child.0);
    executed(&mut rig, &child);
    look(&mut rig).await;
    assert!(rig.svc.engine.last_voted_view() < 10);
    assert!(matches!(rig.svc.engine.committed_head_child_verdict(top.0), n42_h2_consensus::ChVerdict::Wait(_)));
    // Headers that come one by one, from peers.
    let mut asked = 0;
    while let Some(missing) = rig.svc.engine.committed_head_missing_links().0.first().copied() {
        let (_, header) = between.iter().rev().skip(asked).find(|(hash, _)| *hash == missing).expect("one of the gap");
        rig.svc.note_committed_head_link(missing, header);
        asked += 1;
    }
    assert_eq!(asked, 1_280);
    let now = std::time::Instant::now();
    assert!(!rig.svc.report_committed_head_wait(now) && rig.svc.report_committed_head_wait(now + Duration::from_secs(61)), "reported");
    for block in between.iter().chain([&top]) {
        hold(&rig, &block.1);
    }
    look(&mut rig).await;
    assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.current_view()), (10, 10));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A look of the loop waits for a silent layer once and not long, and then not at
/// all for a while.
#[tokio::test]
async fn a_look_at_a_silent_layer_is_bounded() {
    let Gap { mut rig, dir, three, .. } = gap("silent-look", 1).await;
    hold(&rig, &three.1);
    assert!(rig.svc.layer().canonical(3, three.0).await, "control");
    rig.el.delay_reads(Duration::MAX);
    for longest in [Duration::from_secs(1), Duration::from_millis(100)] {
        let from = std::time::Instant::now();
        assert!(!within(rig.svc.layer().canonical(3, three.0)).await);
        assert!(from.elapsed() < longest, "{:?}", from.elapsed());
    }
    rig.svc.layer_pace = Default::default();
    rig.el.delay_reads(Duration::ZERO);
    assert!(rig.svc.layer().canonical(3, three.0).await);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same where the layer's chain ends far below the block: what a question
/// found of that chain is not looked for again.
#[tokio::test]
async fn a_slow_layer_is_asked_on_from_the_block_it_was_found_to_hold() {
    let Gap { mut rig, dir, three, between, .. } = gap("slow-search", 3).await;
    let commit = block_with_qc(7, between[2].0, 8, Vec::new());
    let mut above = vec![block_with_qc(8, commit.0, 9, Vec::new())];
    for number in 9..80 {
        above.push(block_with_qc(number, above.last().expect("one").0, 9, Vec::new()));
    }
    let top = above.last().expect("one").clone();
    let child = block_with_qc(80, top.0, 10, Vec::new());
    for block in between.iter().chain([&three, &commit]).chain(&above[..40]) {
        hold(&rig, &block.1);
    }
    let qc = commit_qc(&rig, 8, commit.0);
    rig.svc.accept_message(decide(qc));
    for (hash, header) in &above {
        rig.svc.note_committed_head_link(*hash, header);
    }
    let entered = tc(&rig, 9, QuorumCertificate::genesis());
    rig.svc.engine.adopt_embedded_tc(&entered).expect("view 10");
    propose(&mut rig, top.0, child.0);
    executed(&mut rig, &child);
    rig.el.delay_reads(Duration::from_millis(125));
    within(async {
        while rig.svc.engine.last_voted_view() < 10 {
            rig.svc.drain_outputs(&mut Vec::new()).await.expect("drained");
            if !answered(&mut rig).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    })
    .await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A walk down from a certificate reads no longer than a look may take, and goes on
/// from there with the next one.
#[tokio::test]
async fn a_walk_over_the_headers_of_a_slow_layer_goes_on_later() {
    let Gap { mut rig, dir, between, .. } = gap("slow-walk", 60).await;
    for block in &between {
        hold(&rig, &block.1);
    }
    let lock = rig.svc.engine.locked_qc().clone();
    let from = between[59].0;
    let walk = committed_head::HeadWalk::new(from, lock.view + 1);
    let left = |rig: &Rig| rig.svc.committed_head_withheld.as_ref().map_or(0, |walk| walk.left);
    let whole = walk.left;
    rig.svc.committed_head_withheld = Some(walk);
    rig.el.delay_reads(Duration::from_millis(40));
    let at = std::time::Instant::now();
    rig.svc.committed_head_looked = None;
    within(rig.svc.fill_committed_head_links()).await;
    let read = whole - left(&rig);
    assert!(at.elapsed() < Duration::from_millis(1_200) && (1..=8).contains(&read), "{read} in {:?}", at.elapsed());
    rig.el.delay_reads(Duration::ZERO);
    rig.svc.committed_head_looked = None;
    within(rig.svc.fill_committed_head_links()).await;
    assert!(rig.svc.engine.header_link(&between[0].0).is_some(), "the rest");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The answer wakes the loop, which waits for nothing else then.
#[tokio::test]
async fn the_answer_of_the_layer_wakes_the_loop() {
    let Gap { mut rig, dir, .. } = asking("answer-wakes", Duration::from_millis(20)).await;
    let from = std::time::Instant::now();
    while rig.svc.engine.last_voted_view() < 10 {
        within(rig.svc.step()).await.expect("a step");
    }
    // The next wake but this one is the view timer, a second away.
    assert!(from.elapsed() < Duration::from_millis(700) && rig.svc.engine.current_view() == 10, "{:?}", from.elapsed());
    assert_eq!(rig.svc.engine.current_phase(), n42_h2_consensus::Phase::Voting);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Between the block to vote for, on the layer's chain, and a commit there is a
/// block without a header here, and none of the commit's own: the question
/// brings that one, and the vote leaves.
#[tokio::test]
async fn the_question_brings_the_header_of_the_commit_itself() {
    let Gap { mut rig, dir, three, between, .. } = gap("commit-header", 3).await;
    let commit = block_with_qc(7, between[2].0, 8, Vec::new());
    let top = block_with_qc(8, commit.0, 9, Vec::new());
    let child = block_with_qc(9, top.0, 10, Vec::new());
    for block in between.iter().chain([&three, &commit, &top, &child]) {
        hold(&rig, &block.1);
    }
    let qc = commit_qc(&rig, 8, commit.0);
    rig.svc.accept_message(decide(qc));
    let entered = tc(&rig, 9, QuorumCertificate::genesis());
    rig.svc.engine.adopt_embedded_tc(&entered).expect("view 10");
    propose(&mut rig, top.0, child.0);
    executed(&mut rig, &child);
    let link = |rig: &Rig, block: &(B256, Header)| rig.svc.engine.header_link(&block.0);
    assert!(link(&rig, &top).is_none() && link(&rig, &commit).is_none());
    assert_eq!(drained_asking(&mut rig).await, 1);
    assert!(link(&rig, &top).is_none() && link(&rig, &commit) == Some((7, between[2].0)));
    assert!(rig.svc.engine.header_link(&between[2].0).is_none(), "the layer's chain by number shows the rest");
    assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.current_view()), (10, 10));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A header the layer had not when it was asked comes: it is asked again in
/// that step, not only with the next look, and its chain shows the rest.
#[tokio::test]
async fn a_header_that_comes_asks_the_layer_again() {
    let Gap { mut rig, dir, three, between, top, child, .. } = gap("asked-again", 200).await;
    for block in between[..199].iter().chain([&three]) {
        hold(&rig, &block.1);
    }
    let qc = commit_qc(&rig, 9, top.0);
    rig.svc.accept_message(decide(qc));
    executed(&mut rig, &top);
    propose(&mut rig, top.0, child.0);
    executed(&mut rig, &child);
    drained_asking(&mut rig).await;
    assert!(rig.svc.engine.last_voted_view() < 10);
    hold(&rig, &between[199].1);
    // Between two looks.
    (rig.svc.committed_head_looked, rig.svc.committed_head_link_miss) = (Some(std::time::Instant::now()), None);
    rig.svc.fill_committed_head_links().await;
    assert!(rig.svc.engine.last_voted_view() < 10, "the headers alone are not enough yet");
    drained_asking(&mut rig).await;
    assert_eq!((rig.svc.engine.last_voted_view(), rig.svc.engine.current_view()), (10, 10));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The layer never answers: the vote stays held, this member's Timeout leaves
/// all the same, and the layer is asked again after a pause and not more. Once
/// it answers the votes go on.
#[tokio::test]
async fn a_silent_layer_holds_the_vote_and_nothing_else() {
    let Gap { mut rig, records, dir, top, .. } = asking("silent-layer", Duration::MAX).await;
    let (from, reads) = (std::time::Instant::now(), rig.el.block_reads());
    let first = rig.svc.layer_asked.as_ref().map(|asked| asked.task.id());
    // The view timer of this member is a second long.
    let timed_out = async {
        while !rig.svc.engine.pacemaker().is_timed_out() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    within(timed_out).await;
    while rig.svc.engine.current_view() == 10 && from.elapsed() < Duration::from_millis(3_500) {
        // Longer than one look of this loop at the layer may last.
        let _ = tokio::time::timeout(Duration::from_millis(600), rig.svc.step()).await.map(|step| step.expect("a step"));
    }
    // The watermark of the votes rises with the Timeout: the records tell them apart.
    let written = records.take();
    assert!(written.contains(&("timeout", 10)), "{written:?}");
    assert!(!written.iter().any(|(kind, view)| kind.contains("vote") && *view >= 10), "no answer lets nothing go: {written:?}");
    assert_eq!(rig.svc.engine.current_phase(), n42_h2_consensus::Phase::TimedOut, "the Timeout left");
    let asked = rig.el.block_reads() - reads;
    assert!((1..=6).contains(&asked), "{asked} more reads in {:?}", from.elapsed());
    assert_ne!(rig.svc.layer_asked.as_ref().map(|asked| asked.task.id()), first, "the first question ended without an answer");
    rig.el.delay_reads(Duration::ZERO);
    within(async {
        while rig.svc.engine.commits_to_join().is_some() {
            let _ = tokio::time::timeout(Duration::from_millis(50), rig.svc.step()).await;
        }
    })
    .await;
    assert_eq!(rig.svc.engine.committed_head_child_verdict(top.0), n42_h2_consensus::ChVerdict::Allow);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An answer to a question of before lets nothing go: another commit came, the
/// member halted, or the task was lost. It is asked again, but not after a halt.
#[tokio::test]
async fn an_answer_counts_only_for_what_was_asked() {
    for change in ["another commit", "a halt", "a lost task"] {
        let Gap { mut rig, dir, top, .. } = asking("stale-answer", Duration::from_millis(30)).await;
        let answer = {
            let asked = rig.svc.layer_asked.as_mut().expect("asked");
            if change == "a lost task" {
                asked.task.abort();
            }
            within(&mut asked.task).await.ok().flatten()
        };
        assert_eq!(answer.is_none(), change == "a lost task");
        match change {
            "another commit" => {
                let unknown = block_with_qc(9, B256::repeat_byte(0x77), 11, Vec::new());
                let qc = commit_qc(&rig, 11, unknown.0);
                rig.svc.engine.note_verified_commit(unknown.0, qc).expect("noted");
            }
            "a halt" => {
                // What holds back the votes stays as it was asked for.
                let [first, second] = [1, 2].map(|block| crate::sync_safety::Certified {
                    hash: B256::repeat_byte(block),
                    number: None,
                    qc: commit_qc(&rig, 12, B256::repeat_byte(block)),
                    origin: crate::sync_safety::Origin::Committed,
                });
                let halt = crate::sync_safety::SyncHalt { kind: crate::sync_safety::HaltKind::Conflict, first, second };
                rig.svc.enter_safety_halt(&halt, "a test", None);
                assert!(rig.svc.safety_halt().is_some());
            }
            _ => {}
        }
        assert!(!rig.svc.settle_layer_answer(answer), "{change}");
        assert!(rig.svc.layer_asked.is_none(), "{change}");
        assert!(matches!(rig.svc.engine.committed_head_child_verdict(top.0), n42_h2_consensus::ChVerdict::Wait(_)) || change == "a halt", "{change}");
        rig.svc.committed_head_held = None;
        if change == "a lost task" {
            rig.svc.look_below_held();
            assert!(rig.svc.layer_asked.is_none(), "not at once after no answer");
        }
        rig.svc.layer_unanswered = None;
        rig.svc.look_below_held();
        assert_eq!(rig.svc.layer_asked.is_some(), change != "a halt", "{change}: asked anew");
        assert!(rig.svc.engine.last_voted_view() < 10, "{change}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// While the layer does not show the way down, because it does not answer for
/// the block or has another one than the last placed there, nothing is signed
/// above the gap. The wait is reported at a bounded rate, and the headers end
/// it: with the vote, or with the halt where they show another chain.
#[tokio::test]
async fn a_vote_above_a_gap_the_layer_does_not_show_waits_for_the_headers() {
    for (layer, beside) in [("does not answer", false), ("has another", false), ("has another", true)] {
        let what = format!("the layer {layer}, the headers beside {beside}");
        let Gap { mut rig, dir, three, mut between, mut top, mut child, .. } = gap("gap-waits", 1).await;
        let other = block_with_qc(3, three.1.parent_hash, 8, Vec::new());
        if beside {
            between = vec![block_with_qc(4, other.0, 7, Vec::new())];
            top = block_with_qc(5, between[0].0, 9, Vec::new());
            child = block_with_qc(6, top.0, 10, Vec::new());
        }
        if layer == "has another" {
            for header in [&other.1, &top.1, &child.1] {
                hold(&rig, header);
            }
        }
        let qc = commit_qc(&rig, 9, top.0);
        rig.svc.accept_message(decide(qc));
        executed(&mut rig, &top);
        propose(&mut rig, top.0, child.0);
        executed(&mut rig, &child);
        let now = std::time::Instant::now();
        for _ in 0..3 {
            look(&mut rig).await;
            assert!(rig.svc.engine.last_voted_view() < 10, "{what}");
            assert!(matches!(rig.svc.engine.committed_head_child_verdict(top.0), n42_h2_consensus::ChVerdict::Wait(_)), "{what}");
        }
        assert!(!rig.svc.report_committed_head_wait(now), "{what}: too early");
        let later = |seconds| now + Duration::from_secs(seconds);
        assert_eq!([61, 62, 122].map(|at| rig.svc.report_committed_head_wait(later(at))), [true, false, true], "{what}");
        assert!(rig.svc.engine.committed_head_missing_links().0.contains(&between[0].0), "{what}: asked for");
        rig.svc.remember_block(between[0].0, &between[0].1);
        if beside {
            rig.svc.remember_block(other.0, &other.1);
        }
        drained(&mut rig).await;
        assert_eq!(rig.svc.safety_halt().is_some(), beside, "{what}");
        assert_eq!(rig.svc.engine.last_voted_view() == 10, !beside, "{what}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
