// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--consensus.void-views` on the node's roads: bodies, pulls and messages.

use super::net_tests::{block_with_extra, catching_up, chunks, header_qc, prepare_qc};
use super::*;
use n42_h2_consensus::{VoidGate, VoidViews};

const L: u64 = 2;
const F: u64 = 6;

type Block = (B256, Header, alloy_primitives::Bytes);

/// The common blocks 1 and 2, then one chain above the range and one inside.
struct Chains {
    good: Vec<Block>,
    left: Vec<Block>,
}

fn next(rig: &Rig, parent: &Block, parent_view: u64, view: u64) -> Block {
    let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], parent_view, parent.0, parent.0);
    block_with_extra(parent.1.number + 1, parent.0, view, qc)
}

fn chains(rig: &Rig) -> Chains {
    let one = block_with_extra(1, B256::ZERO, 1, Vec::new());
    let two = next(rig, &one, 1, L);
    let branch = |from: u64, count: u64| {
        let mut blocks = vec![one.clone(), two.clone()];
        for step in 0..count {
            let parent = blocks.last().expect("a parent").clone();
            blocks.push(next(rig, &parent, if step == 0 { L } else { from + step - 1 }, from + step));
        }
        blocks
    };
    Chains { good: branch(F + 1, 3), left: branch(L + 1, 4) }
}

/// Member 0 of four with the range behind block 2, and the chains.
async fn rig() -> (Rig, Chains) {
    let mut rig = node(4, 0, None).await;
    rig.svc.sync_lazy_verify = false;
    let chains = chains(&rig);
    let range = VoidViews::new(2, chains.good[1].0, L, F).expect("a range");
    rig.svc.engine.set_void_views(Arc::new(VoidGate::new(range))).expect("nothing is held");
    rig.svc = rig.svc.with_void_views();
    (rig, chains)
}

fn refused(rig: &Rig) -> u64 {
    rig.svc.engine.void_gate().expect("set").refused()
}

#[tokio::test]
async fn a_header_is_refused_for_its_view_its_certificate_its_parent_and_its_place() {
    let (rig, chains) = rig().await;
    for block in &chains.good {
        assert_eq!(rig.svc.void_header_refusal(&block.1), None, "block {}", block.1.number);
    }
    for block in &chains.left[2..] {
        assert!(rig.svc.void_header_refusal(&block.1).is_some(), "view {}", header_view_of(&block.1));
        assert!(rig.svc.is_void_block(&block.0));
    }
    let two = &chains.good[1];
    // The borders of the view.
    for (view, void) in [(L + 1, true), (F, true), (F + 1, false)] {
        assert_eq!(rig.svc.void_header_refusal(&next(&rig, two, L, view).1).is_some(), void, "view {view}");
    }
    // Above the range, but on a certificate or a block of it.
    let on_left = block_with_extra(9, chains.left[4].0, F + 5, Vec::new());
    assert!(rig.svc.void_header_refusal(&on_left.1).is_some(), "its parent was refused");
    assert!(rig.svc.is_void_block(&on_left.0), "and so on");
    let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], F, B256::repeat_byte(3), B256::repeat_byte(3));
    assert!(rig.svc.void_header_refusal(&block_with_extra(9, B256::repeat_byte(3), F + 5, qc).1).is_some());
    // Another block in the place of the last one before the range, or after it.
    assert!(rig.svc.void_header_refusal(&block_with_extra(2, B256::repeat_byte(7), L, Vec::new()).1).is_some());
    assert!(rig.svc.void_header_refusal(&block_with_extra(3, B256::repeat_byte(7), F + 1, Vec::new()).1).is_some());
    assert!(rig.svc.void.as_ref().expect("set").wrong.borrow().is_none(), "none of it says that the setting is wrong");
}

fn header_view_of(header: &Header) -> u64 {
    n42_h2_consensus::header_view(header).expect("a view")
}

/// Every road a body comes by. None is imported, none is asked for again.
#[tokio::test]
async fn no_body_of_the_range_is_taken_by_any_road() {
    let (mut rig, chains) = rig().await;
    let peer = PeerId::random();
    let roads: [(&str, fn(PeerId, &Block) -> TransportEvent); 3] = [
        ("pushed", |peer, block| TransportEvent::BlockPushed { peer, chunk: chunk(&block.2) }),
        ("fetched", |peer, block| TransportEvent::BlockFetched { peer, hash: block.0, reply: Ok(chunk(&block.2)) }),
        ("gossiped", |peer, block| TransportEvent::Block { from: Some(peer), data: compress_block_rlp(&block.2).expect("snappy") }),
    ];
    for (name, road) in roads {
        let before = refused(&rig);
        let left = &chains.left[2];
        rig.svc.awaiting_bodies.insert(left.0);
        rig.svc.handle_transport_event(road(peer, left)).expect("no fault");
        assert!(refused(&rig) > before, "{name}");
        assert!(rig.svc.received_bodies.is_empty() && rig.svc.ready_bodies.is_empty(), "{name}");
        assert!(!rig.svc.driver.has_payload(&left.0), "{name}");
    }
    rig.svc.handle_transport_event(roads[0].1(peer, &chains.good[0])).expect("no fault");
    assert_eq!(rig.svc.received_bodies, vec![chains.good[0].0], "the others are");
}

/// Two peers: the one on the left branch announces the highest height. Its
/// answer counts as none, it is not charged, and the other one is asked.
#[tokio::test]
async fn a_pull_goes_on_with_the_others_after_a_refused_answer() {
    let (mut rig, chains) = rig().await;
    let (left, good) = (PeerId::random(), PeerId::random());
    rig.svc.note_peer_height(left, 6);
    rig.svc.note_peer_height(good, 5);
    catching_up(&mut rig, left, 1, 6);
    rig.svc.pending_imports.push((left, RangeRequest { start: 1, count: 6, step: 1 }, chunks(&chains.left)));
    let mut events = Vec::new();
    within(rig.svc.import_ranges(&mut events)).await;
    assert!(rig.svc.imported.contains(&chains.good[0].0), "what a block outside the range proved stays");
    assert!(!rig.svc.imported.contains(&chains.left[2].0));
    assert!(rig.svc.is_set_aside(&left) && rig.svc.refused_range_peers.is_empty());

    within(rig.svc.consider_catch_up(&mut events)).await;
    let pull = rig.svc.catch_up.as_ref().expect("a pull at once");
    assert_eq!((pull.peer, pull.next), (good, 2), "from the other peer");
    assert!(pull.target <= 5, "its height is nobody's aim: {}", pull.target);
    // The answers of that pull, handed over by the test.
    catching_up(&mut rig, good, 2, 5);
    rig.svc.pending_imports.push((good, RangeRequest { start: 2, count: 4, step: 1 }, chunks(&chains.good[1..])));
    within(rig.svc.import_ranges(&mut events)).await;
    // The last one waits for what proves it, as in every pull.
    let held: Vec<bool> = chains.good.iter().map(|block| rig.svc.imported.contains(&block.0)).collect();
    assert_eq!(held, [true, true, true, true, false], "{events:?}");
}

/// The certificate behind a pull, and the highest one a new member asks for.
#[tokio::test]
async fn a_void_commit_answer_sets_the_peer_aside_only() {
    use n42_h2_net::sync_v11::commit_qc::CommitQcRequest;
    for highest in [false, true] {
        let (mut rig, chains) = rig().await;
        let peer = PeerId::random();
        let left = &chains.left[2];
        let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], L + 1, left.0, left.0);
        let qc = wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&qc).expect("decodes"), 4, "test").expect("a QC");
        let rlps = chains.left[1..3].iter().rev().map(|block| alloy_rlp::encode(&block.1).into()).collect();
        let answer = crate::cp1_anchor::encode_anchor_payload(&qc, rlps).expect("payload");
        let request = if highest {
            rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
            let _ = rig.svc.engine.await_first_commit();
            CommitQcRequest::HIGHEST
        } else {
            CommitQcRequest { number: 2, hash: chains.left[1].0 }
        };
        catching_up(&mut rig, peer, 1, 3);
        rig.svc.catch_up.as_mut().expect("a pull").commit_qc = CommitQcAsk::Waiting(peer, request);
        rig.svc.commit_qc_fetched(peer, request, Ok(answer));
        assert!(rig.svc.is_set_aside(&peer), "highest {highest}");
        assert!(rig.svc.refused_range_peers.is_empty() && rig.svc.sync_faults.is_empty());
        assert_eq!(rig.svc.engine.locked_qc().view, 0);
    }
}

/// The bodies that reach the node by other ways than an event with its bytes:
/// checked on their way here, on the direct channel, and as a compact body.
#[tokio::test]
async fn no_checked_direct_or_compact_body_of_the_range_is_taken() {
    let (mut rig, chains) = rig().await;
    let (left, peer) = (chains.left[2].clone(), PeerId::random());
    for once in [false, true] {
        let block = rig.svc.decode_body_shared(&left.2).expect("reads");
        let body = n42_h2_net::CheckedBody { block, rlp: left.2.clone() };
        rig.svc.keep_checked_body(n42_h2_net::BodyRoad::Topic { peer, from: Some(peer) }, body, once);
    }
    assert_eq!(refused(&rig), 2);
    rig.svc.handle_direct_body(left.2.clone().into());
    assert_eq!(refused(&rig), 3);
    let compact = n42_h2_consensus::encode_compact_body(&left.2, &[], HeaderProfile::Ethereum).expect("compact");
    assert!(rig.svc.accept_compact_body(compact.into(), Some(peer)).is_err());
    assert!(rig.svc.received_bodies.is_empty() && rig.svc.ready_bodies.is_empty());
    assert!(!rig.svc.driver.has_payload(&left.0) && !rig.svc.driver.has_body(&left.0));
}

/// One function asks peers for a block, and it asks for no refused one.
#[test]
fn every_ask_for_a_block_goes_through_the_check() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let asks: Vec<String> = std::fs::read_dir(dir)
        .expect("the sources")
        .flatten()
        .filter_map(|file| {
            let name = file.file_name().into_string().ok()?;
            let text = std::fs::read_to_string(file.path()).ok()?;
            (!name.ends_with("_tests.rs")).then(|| vec![name; text.matches("transport.request_block(").count()])
        })
        .flatten()
        .collect();
    assert_eq!(asks, ["service_void_views.rs"]);
}

/// Blocks of an earlier view above the range on another branch, imported and
/// higher than the next real block, hold up neither its import nor its commit.
#[tokio::test]
async fn a_higher_branch_of_an_earlier_view_does_not_hold_up_the_next_block() {
    let (mut rig, chains) = rig().await;
    let mut events = Vec::new();
    let mut side = chains.good.clone();
    side.push(next(&rig, &chains.good[4], F + 3, F + 4));
    for block in &side {
        rig.svc.handle_transport_event(TransportEvent::BlockPushed { peer: PeerId::random(), chunk: chunk(&block.2) }).expect("ok");
        within(rig.svc.handle_output(EngineOutput::ExecuteBlock(block.0), &mut events)).await.expect("ok");
    }
    assert!(side.iter().all(|block| rig.svc.imported.contains(&block.0)), "the branch is here, up to 6");
    let real = next(&rig, &chains.good[1], L, F + 9);
    rig.svc.handle_transport_event(TransportEvent::BlockPushed { peer: PeerId::random(), chunk: chunk(&real.2) }).expect("ok");
    within(rig.svc.handle_output(EngineOutput::ExecuteBlock(real.0), &mut events)).await.expect("ok");
    assert!(rig.svc.imported.contains(&real.0), "block 3 of the later view is executed at once");
}

#[tokio::test]
async fn a_message_of_the_range_ends_before_its_check() {
    let (mut rig, chains) = rig().await;
    let peer = PeerId::random();
    let qc = |rig: &Rig, view| {
        let wire = prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, chains.good[1].0);
        n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("decodes")
    };
    for (view, void) in [(L, false), (L + 1, true), (F, true), (F + 1, false)] {
        let before = refused(&rig);
        let qc = qc(&rig, view);
        let message = n42_h2_wire::h2_wire::H2PrepareQc { view, block_hash: qc.block_hash, qc };
        let envelope = H2V4Envelope {
            identity: ID,
            changes_hash: B256::ZERO,
            message: n42_h2_wire::h2_wire::H2Message::PrepareQc(message),
        };
        rig.svc.message_arrived(peer, checks::Road::Direct, envelope);
        assert_eq!(refused(&rig) > before, void, "view {view}");
    }
}

/// A block or a certificate that this chain's rules prove, and that the setting
/// contradicts, ends the run with a text.
#[tokio::test]
async fn a_wrong_last_view_ends_the_run() {
    for (after, wrong) in [(L - 1, true), (L, false), (L + 1, true)] {
        let (keys, set) = keys(4);
        let mut rig = node_in(&keys, &set, 0, None).await;
        let chains = chains(&rig);
        let range = VoidViews::new(2, chains.good[1].0, after, F).expect("a range");
        rig.svc.engine.set_void_views(Arc::new(VoidGate::new(range))).expect("nothing is held");
        rig.svc = rig.svc.with_void_views();
        for block in &chains.good[1..3] {
            let _ = rig.svc.void_header_refusal(&block.1);
        }
        rig.svc.report_void_views();
        assert_eq!(rig.svc.fatal.as_ref().map(|(reason, _)| *reason), wrong.then_some(VOID_VIEWS_WRONG), "last view {after}");
    }
}

#[tokio::test]
async fn without_the_setting_every_header_goes_on() {
    let mut rig = node(4, 0, None).await;
    let chains = chains(&rig);
    rig.svc = rig.svc.with_void_views();
    assert!(rig.svc.void.is_none());
    assert!(chains.left.iter().all(|block| rig.svc.void_header_refusal(&block.1).is_none()));
}
