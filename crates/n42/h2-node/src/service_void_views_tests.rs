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
    rig.svc = rig.svc.with_void_views(None);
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

/// Certificates of the range's views prove no block, held or not; those above
/// the range prove the good chain as on any other.
#[tokio::test]
async fn a_certificate_of_the_range_moves_no_pulls_start() {
    for good in [false, true] {
        let (mut rig, chains) = rig().await;
        rig.svc = rig.svc.with_sync_anchor_mode(SyncAnchorMode::Enforce);
        let blocks = if good { &chains.good } else { &chains.left };
        rig.svc.unproven_from = Some(1);
        let peer = PeerId::random();
        catching_up(&mut rig, peer, 1, blocks.len() as u64);
        rig.svc.pending_imports.push((peer, RangeRequest { start: 1, count: blocks.len() as u64, step: 1 }, chunks(blocks)));
        let mut events = Vec::new();
        for _ in 0..60 {
            within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let committed = rig.svc.committed_height.unwrap_or(0);
        assert!(if good { committed > 2 } else { committed <= 2 }, "good {good}: {committed}");
        assert_eq!(rig.svc.unproven_from, Some(committed + 1), "good {good}");
    }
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

/// Member 0 of four that has nothing of the chain, with a range whose last view
/// that counts is `after`; the block before it, and a child of it with the
/// commit certificate of view `certified`.
async fn new_node(after: u64, certified: u64, head_checked: bool) -> (Rig, Block, Block) {
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.svc.sync_lazy_verify = false;
    let one = block_with_extra(1, B256::ZERO, 1, Vec::new());
    let two = next(&rig, &one, 1, 2);
    let child = next(&rig, &two, certified, F + 1);
    let range = VoidViews::new(2, two.0, after, F).expect("a range");
    rig.svc.engine.set_void_views(Arc::new(VoidGate::new(range))).expect("nothing is held");
    rig.svc = rig.svc.with_void_views(head_checked.then_some(crate::void_views::HeadLook::Holds));
    (rig, two, child)
}

fn commit_on(rig: &Rig, view: u64, block: B256) -> n42_h2_wire::h2_wire::H2QuorumCertificate {
    let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, block, block);
    n42_h2_wire::h2_wire::decode_h2_qc(&qc).expect("decodes")
}

/// A TC above the range; only its high QC is signed by a quorum.
fn tc_with(high_qc: n42_h2_wire::h2_wire::H2QuorumCertificate) -> n42_h2_wire::h2_wire::H2TimeoutCertificate {
    let (aggregate_signature, signers_bitmap) = (high_qc.aggregate_signature.clone(), high_qc.signers_bitmap.clone());
    n42_h2_wire::h2_wire::H2TimeoutCertificate { view: F + 1, aggregate_signature, signers_bitmap, high_qc }
}

/// A message above the range with `qc` in the place that `road` names.
fn carrying(rig: &Rig, road: &str, qc: n42_h2_wire::h2_wire::H2QuorumCertificate) -> H2Message {
    use n42_h2_wire::h2_wire::{H2NewView, H2Proposal, H2Timeout, H2Vote};
    let (view, signature, block_hash) = (F + 1, rig.keys[1].sign(b"not looked at"), B256::repeat_byte(9));
    match road {
        "proposal" => H2Message::Proposal(H2Proposal {
            view,
            block_hash,
            justify_qc: qc,
            proposer: 1,
            signature,
            prepare_qc: None,
            tx_root_hash: B256::ZERO,
        }),
        "timeout" => H2Message::Timeout(H2Timeout { view, high_qc: qc, sender: 1, signature, high_tc: None }),
        "timeout's TC" => {
            let high_qc = commit_on(rig, F + 1, block_hash);
            H2Message::Timeout(H2Timeout { view: F + 2, high_qc, sender: 1, signature, high_tc: Some(tc_with(qc)) })
        }
        "new view" => H2Message::NewView(H2NewView { view: F + 2, timeout_certificate: tc_with(qc), leader: 1, signature }),
        "vote's TC" => H2Message::Vote(H2Vote { view: F + 2, block_hash, voter: 1, signature, high_tc: Some(tc_with(qc)) }),
        other => panic!("{other}"),
    }
}

/// The start had no certificate on the block before the range to compare. The
/// first one that comes, in the header of a child or by itself, ends the run
/// with a text when it is of another view, below the setting's or above it.
#[tokio::test]
async fn the_first_certificate_on_the_block_before_the_range_shows_a_wrong_last_view() {
    use n42_h2_net::sync_v11::commit_qc::CommitQcRequest;
    use n42_h2_wire::h2_wire::{decode_h2_qc, H2Decide};
    let roads = ["pushed", "fetched", "gossiped", "checked", "direct", "compact", "range", "commit_qc", "commit_qc header", "highest", "highest header", "decide", "proposal", "timeout", "timeout's TC", "new view", "vote's TC", "view_cert", "view_cert TC", "view report"];
    // The block's own view is 2: the setting names 3 in the end, or 4.
    for (after, certified, wrong) in [(3, 3, false), (3, 4, true), (3, F, true), (4, 3, true)] {
        for road in roads {
            let (mut rig, two, child) = new_node(after, certified, false).await;
            let peer = PeerId::random();
            let mut events = Vec::new();
            match road {
                "pushed" => rig.svc.handle_transport_event(TransportEvent::BlockPushed { peer, chunk: chunk(&child.2) }).expect("ok"),
                "fetched" => {
                    rig.svc.awaiting_bodies.insert(child.0);
                    let event = TransportEvent::BlockFetched { peer, hash: child.0, reply: Ok(chunk(&child.2)) };
                    rig.svc.handle_transport_event(event).expect("ok");
                }
                "gossiped" => {
                    let data = compress_block_rlp(&child.2).expect("snappy");
                    rig.svc.handle_transport_event(TransportEvent::Block { from: Some(peer), data }).expect("ok");
                }
                "checked" => {
                    let block = rig.svc.decode_body_shared(&child.2).expect("reads");
                    let body = n42_h2_net::CheckedBody { block, rlp: child.2.clone() };
                    rig.svc.keep_checked_body(n42_h2_net::BodyRoad::Push { peer }, body, false);
                }
                "direct" => rig.svc.handle_direct_body(child.2.clone().into()),
                "compact" => {
                    let compact = n42_h2_consensus::encode_compact_body(&child.2, &[], HeaderProfile::Ethereum).expect("compact");
                    let _ = rig.svc.accept_compact_body(compact.into(), Some(peer));
                }
                "range" => {
                    catching_up(&mut rig, peer, 2, 3);
                    let request = RangeRequest { start: 2, count: 2, step: 1 };
                    rig.svc.pending_imports.push((peer, request, chunks(&[two.clone(), child.clone()])));
                    within(rig.svc.import_ranges(&mut events)).await;
                }
                "view_cert" | "view_cert TC" | "view report" => {
                    use n42_h2_wire::view_report::{ViewReport, ViewReportCert};
                    let commit = commit_on(&rig, certified, two.0);
                    let cert = if road == "view_cert TC" { ViewReportCert::Tc(tc_with(commit)) } else { ViewReportCert::CommitQc(commit) };
                    let event = if road == "view report" {
                        let report = ViewReport::unsigned(1, F, &cert, B256::ZERO).expect("a report");
                        TransportEvent::ViewReportFetched { peer, nonce: B256::ZERO, reply: Ok(report.encode()) }
                    } else {
                        let body = n42_h2_wire::view_cert::ViewCertReply::new(&cert, B256::ZERO).expect("an answer").encode();
                        TransportEvent::ViewCertFetched { peer, view: 1, reply: Ok(n42_h2_net::view_cert::ViewCertResponse::Cert(body)) }
                    };
                    rig.svc.handle_transport_event(event).expect("ok");
                }
                "proposal" | "timeout" | "timeout's TC" | "new view" | "vote's TC" => {
                    let commit = commit_on(&rig, certified, two.0);
                    let message = carrying(&rig, road, commit);
                    let envelope = H2V4Envelope { identity: ID, changes_hash: B256::ZERO, message };
                    rig.svc.message_arrived(peer, checks::Road::Direct, envelope);
                }
                "decide" => {
                    let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], certified, two.0, two.0);
                    let commit_qc = decode_h2_qc(&qc).expect("decodes");
                    let message = H2Message::Decide(H2Decide { view: certified, block_hash: two.0, commit_qc });
                    let envelope = H2V4Envelope { identity: ID, changes_hash: B256::ZERO, message };
                    rig.svc.message_arrived(peer, checks::Road::Direct, envelope);
                }
                _ => {
                    // The certificate itself is on the block, or on its child
                    // whose header carries the one on the block.
                    let named = if road.ends_with("header") { &child } else { &two };
                    let view = if road.ends_with("header") { F + 1 } else { certified };
                    let qc = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, named.0, named.0);
                    let qc = wire_bridge::qc_to_engine(&decode_h2_qc(&qc).expect("decodes"), 4, "test").expect("a QC");
                    let mut rlps: Vec<alloy_primitives::Bytes> = vec![alloy_rlp::encode(&named.1).into()];
                    if road.ends_with("header") {
                        rlps.push(alloy_rlp::encode(&two.1).into());
                    }
                    let answer = crate::cp1_anchor::encode_anchor_payload(&qc, rlps).expect("payload");
                    let request = if road.starts_with("highest") {
                        rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
                        let _ = rig.svc.engine.await_first_commit();
                        CommitQcRequest::HIGHEST
                    } else {
                        CommitQcRequest { number: 2, hash: two.0 }
                    };
                    catching_up(&mut rig, peer, 1, 3);
                    rig.svc.catch_up.as_mut().expect("a pull").commit_qc = CommitQcAsk::Waiting(peer, request);
                    rig.svc.commit_qc_fetched(peer, request, Ok(answer));
                }
            }
            rig.svc.report_void_views();
            let what = format!("{road}: view {certified}, the setting says {after}");
            assert_eq!(rig.svc.fatal.as_ref().map(|(reason, _)| *reason), wrong.then_some(VOID_VIEWS_WRONG), "{what}");
            assert_eq!(rig.svc.void.as_ref().expect("set").head_checked.get(), !wrong, "{what}");
            if wrong {
                let text = &rig.svc.fatal.as_ref().expect("the end").1;
                assert!(text.contains(&format!("is of view {certified}, not {after}")), "{text}");
                assert!(!rig.svc.imported.contains(&child.0), "{what}");
            }
        }
    }
}

/// Once compared, at the start or by a child, another one ends nothing. Nor does
/// one that nobody signed as a commit.
#[tokio::test]
async fn a_checked_last_view_is_not_questioned_again() {
    for (at_start, by_child) in [(true, false), (false, true), (false, false)] {
        let (mut rig, two, _) = new_node(3, 3, at_start).await;
        if by_child {
            assert_eq!(rig.svc.void_header_refusal(&next(&rig, &two, 3, F + 1).1), None);
        }
        for view in [2, 4] {
            let child = if at_start || by_child {
                next(&rig, &two, view, F + 1)
            } else {
                let qc = prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, two.0);
                block_with_extra(3, two.0, F + 1, qc)
            };
            assert_eq!(rig.svc.void_header_refusal(&child.1).is_some(), view == 4, "view {view}");
        }
        rig.svc.report_void_views();
        assert!(rig.svc.fatal.is_none());
    }
}

/// Certificates that nobody signed cost a bounded number of checks when they
/// come in messages; one in a header is looked at after that too.
#[tokio::test]
async fn false_certificates_in_messages_are_checked_so_many_times_a_minute() {
    let (rig, two, child) = new_node(4, 3, false).await;
    let mut unsigned = commit_on(&rig, 3, two.0);
    unsigned.block_hash = B256::repeat_byte(1);
    assert!(!rig.svc.sent_a_wrong_last_view(&unsigned), "another block's");
    let mut unsigned = commit_on(&rig, 2, two.0);
    unsigned.view = 3;
    let real = commit_on(&rig, 3, two.0);
    for _ in 1..void_views::TRIES_A_MINUTE {
        assert!(!rig.svc.sent_a_wrong_last_view(&unsigned));
    }
    assert!(rig.svc.sent_a_wrong_last_view(&real), "within the bound");
    assert!(!rig.svc.sent_a_wrong_last_view(&unsigned));
    assert!(!rig.svc.sent_a_wrong_last_view(&real), "past it, till the minute is over");
    rig.svc.void.as_ref().expect("set").wrong.borrow_mut().take();
    assert!(rig.svc.void_header_refusal(&child.1).is_some());
    assert!(rig.svc.void.as_ref().expect("set").wrong.borrow().is_some(), "the header's ends the run");
}

/// Another block stands at the height of the one before the range, and nothing
/// certifies it: the pull starts at that height, not above it.
#[tokio::test]
async fn a_pull_replaces_a_left_proposal_at_the_height_of_the_block() {
    use crate::void_views::HeadLook;
    let mut start = Vec::new();
    for (left, imported) in [(true, false), (true, true), (false, false)] {
        let (mut rig, chains) = rig().await;
        let other = block_with_extra(2, chains.good[0].0, 1, Vec::new());
        for block in [&chains.good[0], &other] {
            rig.el.hold_block(n42_h2_execution::ChainBlock { header: block.1.clone(), transactions: Vec::new(), withdrawals: None });
        }
        rig.svc = rig.svc.with_void_views(left.then_some(HeadLook::LeftProposal(other.0)));
        if imported {
            rig.svc.remember_imported(chains.good[1].0);
        }
        rig.svc.note_peer_height(PeerId::random(), 5);
        within(rig.svc.consider_catch_up(&mut Vec::new())).await;
        start.push(rig.svc.catch_up.as_ref().expect("a pull").next);
    }
    assert_eq!(start, [2, 3, 3], "once the block is here the pull goes on above it");
}

/// The block before the range is itself of a later view than the last that
/// counts.
#[tokio::test]
async fn a_block_of_a_later_view_than_its_certificates_ends_the_run() {
    let (mut rig, two, _) = new_node(1, 3, false).await;
    assert!(rig.svc.void_header_refusal(&two.1).is_some());
    rig.svc.report_void_views();
    assert_eq!(rig.svc.fatal.as_ref().map(|(reason, _)| *reason), Some(VOID_VIEWS_WRONG));
}

#[tokio::test]
async fn without_the_setting_every_header_goes_on() {
    let mut rig = node(4, 0, None).await;
    let chains = chains(&rig);
    rig.svc = rig.svc.with_void_views(None);
    assert!(rig.svc.void.is_none());
    assert!(chains.left.iter().all(|block| rig.svc.void_header_refusal(&block.1).is_none()));
}
