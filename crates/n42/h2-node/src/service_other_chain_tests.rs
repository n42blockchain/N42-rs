// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A verified commit is carried out only on the committed chain: one found
//! on another chain moves nothing but the halt, one whose headers are missing
//! waits for them, and the same is true after a restart.

use n42_h2_consensus::committed_head_marker;
use n42_h2_execution::ElCall;

use super::super::committed_head_tests::block_with_qc;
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
    }
}

fn hold(rig: &Rig, header: &Header) {
    rig.el.hold_block(ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
}

async fn drained(rig: &mut Rig) -> Vec<ServiceEvent> {
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    events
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
        assert_eq!(moved(&m.rig, &m.dir), Moved { lock: (six.0, 9), last_commit: (six.0, 9), ..before });
        assert_eq!(m.rig.svc.held_commits.len(), 2);
        let mut order = vec![&four, &five, &six];
        if top_first {
            order.reverse();
        }
        for (hash, header) in order {
            m.rig.svc.remember_block(*hash, header);
        }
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
    let set = m.rig.svc.engine.epoch_manager().current_validator_set().clone();
    let (keys, engine) = (m.rig.keys.clone(), &m.rig.svc.engine);
    let state = (engine.current_view(), engine.locked_qc().clone(), engine.last_committed_qc().clone());
    let (path, dir) = (m.path.clone(), m.dir.clone());
    drop(m);
    let mut rig = node_in_with_vote_log(&keys, &set, 0, None, Arc::new(Records::default())).await;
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
    for joined in [false, true] {
        let Chain { mut m, two, three, other } = chain(&format!("journal-{joined}")).await;
        // On block 3 (its parent in the journal), or beside block 2.
        let last = if joined { block_with_qc(4, three.0, 9, Vec::new()) } else { other };
        let qc = commit_qc(&m.rig, 9, last.0);
        m.rig.svc.accept_message(decide(qc));
        m.rig.svc.committed_head_looked = Some(std::time::Instant::now());
        drained(&mut m.rig).await;
        let mut journal = crate::block_journal::BlockJournal::open(&m.dir.join("journal")).expect("journal");
        for (hash, header) in [&m.ours, &two, &three, &last] {
            journal.append(header.number, *hash, header.parent_hash, &body_of(header)).expect("append");
        }
        drop(journal);
        let journal = m.dir.join("journal");
        let ours = m.ours.1.clone();
        let (rig, path, dir) = again_with(m, &[&ours], |svc| {
            svc.with_block_journal(crate::block_journal::BlockJournal::open(&journal).expect("journal"))
        })
        .await;
        assert!(rig.el.calls().iter().any(|call| matches!(call, ElCall::NewPayload(hash) if *hash == last.0)), "{joined}: executed");
        assert!(forkchoices(&rig).contains(&three.0), "{joined}: {:?}", forkchoices(&rig));
        assert!(!forkchoices(&rig).contains(&last.0) || joined, "{joined}: {:?}", forkchoices(&rig));
        assert_eq!(crate::safety_halt::load(&path).is_some(), !joined, "{joined}: its header came with the body");
        let mut rig = rig;
        drained(&mut rig).await;
        assert_eq!(rig.svc.driver.head(), if joined { last.0 } else { three.0 }, "{joined}");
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
