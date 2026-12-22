// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The L mode's AM35 gate in the service (`N42_PERF_L=1`): a
//! frame-described block is made durable (its compact record journalled,
//! the engine told) only once every frame it names is durable in the frame
//! log; a missing frame is fetched from a peer's feed first; a node whose
//! frame log has failed never makes it durable.

use super::*;
use crate::frame_log::{FrameLog, FrameLogConfig, FrameStatus};

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("n42-l-svc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A frame of the ingest wire holding `txs` raw transactions.
fn wire_frame(txs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (txs.len() as u32).to_le_bytes().to_vec();
    for tx in txs {
        out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        out.extend_from_slice(tx);
    }
    out
}

fn frames(n: u8) -> Vec<(B256, Vec<u8>)> {
    (0..n)
        .map(|i| {
            let bytes = wire_frame(&[vec![i; 120], vec![i ^ 0xff; 130]]);
            (crate::frame_feed::parse_frame(&bytes).expect("frame").id, bytes)
        })
        .collect()
}

/// Block 1 on genesis, known to the service only by its frame description.
fn described_block(rig: &mut Rig, named: &[(B256, Vec<u8>)]) -> (B256, alloy_primitives::Bytes) {
    let (hash, header, rlp) = block(1, ID.genesis_hash);
    let layout: Vec<(B256, u32)> = named.iter().map(|(id, _)| (*id, 2)).collect();
    let compact = alloy_primitives::Bytes::from(
        n42_h2_consensus::encode_compact_frame_body(&rlp, &layout, rig.svc.header_profile).expect("description"),
    );
    rig.svc.remember_block(hash, &header);
    rig.svc.compact_bodies.insert(hash, compact.clone());
    (hash, compact)
}

async fn l_rig(name: &str, peers: Vec<String>) -> (Rig, FrameLog, std::path::PathBuf) {
    let dir = tmp(name);
    let (log, _) = FrameLog::open(&dir.join("frame-log"), FrameLogConfig::default()).expect("log");
    let rig = node(4, 0, None).await;
    let mut rig = rig;
    let svc = rig.svc;
    rig.svc = svc
        .with_vote_rules(n42_h2_consensus::VoteRules::TODAY.with_durable_commit_gate(true))
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir.join("block-journal")).expect("journal"))
        .with_l_mode(crate::l_mode::LMode::new(log.clone(), peers, None));
    (rig, log, dir)
}

async fn until_durable(log: &FrameLog, ids: &[B256]) {
    within(async {
        while ids.iter().any(|id| log.status(id) != FrameStatus::Durable) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_commit_vote_gate_holds_until_the_named_frames_are_durable() {
    let named = frames(3);
    let (mut rig, log, dir) = l_rig("hold", Vec::new()).await;
    let (b, compact) = described_block(&mut rig, &named);
    // Two of three frames durable: held.
    for (id, bytes) in &named[..2] {
        log.admit(*id, bytes.clone()).expect("admit");
    }
    until_durable(&log, &[named[0].0, named[1].0]).await;
    rig.svc.make_durable(b).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b), "held: a frame is missing");
    assert!(rig.svc.durability_pending.contains(&b), "and retried on the drain");
    // The third arrives over the feed and is synced: the drain releases it.
    log.admit(named[2].0, named[2].1.clone()).expect("admit");
    until_durable(&log, &[named[2].0]).await;
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    let journal = rig.svc.block_journal().expect("journal");
    assert!(journal.contains(&b), "released once every frame is durable");
    let entry = journal.entries().expect("entries").into_iter().find(|e| e.hash == b).expect("entry");
    assert_eq!(entry.body, compact, "the record is the compact frame description, not the full body");
    assert!(rig.svc.durability_pending.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_frame_is_fetched_appended_and_synced_before_the_vote() {
    let named = frames(2);
    // The peer (node0's feed) holds both frames.
    let peer_dir = tmp("fetch-peer");
    let (peer, _) = FrameLog::open(&peer_dir, FrameLogConfig::default()).expect("peer log");
    for (id, bytes) in &named {
        peer.admit(*id, bytes.clone()).expect("admit");
    }
    until_durable(&peer, &named.iter().map(|(id, _)| *id).collect::<Vec<_>>()).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = crate::frame_feed::spawn_server(listener, peer.clone(), None).expect("serve");

    let (mut rig, log, dir) = l_rig("fetch", vec![addr.to_string()]).await;
    let (b, _) = described_block(&mut rig, &named);
    // This node received only the first frame.
    log.admit(named[0].0, named[0].1.clone()).expect("admit");
    until_durable(&log, &[named[0].0]).await;
    rig.svc.make_durable(b).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b), "held while the frame is fetched");
    // The fetch lands in this node's log, synced.
    until_durable(&log, &[named[1].0]).await;
    assert_eq!(log.read(&named[1].0).as_deref(), Some(named[1].1.as_slice()));
    assert!(log.counters().fetch_in_bytes.load(std::sync::atomic::Ordering::Relaxed) > 0);
    let mut events = Vec::new();
    within(async {
        while !rig.svc.block_journal().expect("journal").contains(&b) {
            rig.svc.drain_outputs(&mut events).await.expect("drain");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&peer_dir);
}

/// A node that cannot make the block durable does not commit-vote: with a
/// failed frame log the block is never journalled nor reported durable,
/// and with no peer to fetch from a missing frame holds it the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_cannot_be_made_durable_gets_no_commit_vote() {
    let named = frames(2);
    let (mut rig, log, dir) = l_rig("never", Vec::new()).await;
    let (b, _) = described_block(&mut rig, &named);
    log.admit(named[0].0, named[0].1.clone()).expect("admit");
    until_durable(&log, &[named[0].0]).await;
    // Missing, nowhere to fetch it from.
    for _ in 0..3 {
        rig.svc.make_durable(b).await;
    }
    assert!(!rig.svc.block_journal().expect("journal").contains(&b));
    // The log fails; even the frame that was durable does not release it.
    log.fail_for_test();
    let mut events = Vec::new();
    for _ in 0..3 {
        within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    }
    assert!(!rig.svc.block_journal().expect("journal").contains(&b), "never faked");
    assert!(rig.svc.durability_pending.contains(&b));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without the L mode a frame description is never taken as the journal
/// record: today's AM35 path wants the full body, which the layer does not
/// have here, so the block waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_l_a_compact_body_is_never_journalled_as_its_record() {
    let named = frames(1);
    let dir = tmp("no-l");
    let mut rig = node(4, 0, None).await;
    let svc = rig.svc;
    rig.svc = svc
        .with_vote_rules(n42_h2_consensus::VoteRules::TODAY.with_durable_commit_gate(true))
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    let (b, _) = described_block(&mut rig, &named);
    rig.svc.make_durable(b).await;
    // Today's AM35 path: the layer has no body, so the block waits.
    assert!(!rig.svc.block_journal().expect("journal").contains(&b));
    let _ = std::fs::remove_dir_all(&dir);
}
