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

/// Block 1 on genesis carrying `named` (the last cut to `last_count`
/// transactions when given), its header's transactions root the frame
/// tree, or `wrong_root` when given. Returns the hash, the header, the full
/// gov5 body and its frame description.
fn frame_block(
    named: &[(B256, Vec<u8>)],
    last_count: Option<usize>,
    wrong_root: Option<B256>,
) -> (B256, Header, alloy_primitives::Bytes, alloy_primitives::Bytes) {
    let last = named.len() - 1;
    let mut txs: Vec<alloy_primitives::Bytes> = Vec::new();
    let mut layout = Vec::new();
    for (k, (id, bytes)) in named.iter().enumerate() {
        let frame = crate::frame_feed::frame_transactions(bytes).expect("frame");
        let count = if k == last { last_count.unwrap_or(frame.len()) } else { frame.len() };
        txs.extend(frame[..count].iter().map(|tx| alloy_primitives::Bytes::copy_from_slice(tx)));
        layout.push((*id, count as u32));
    }
    let hashes: Vec<B256> = txs.iter().map(keccak256).collect();
    let counts: Vec<usize> = layout.iter().map(|(_, c)| *c as usize).collect();
    let root = n42_tx_types::frame_tree_root_of(&hashes, &counts).expect("layout");
    let built = MockExecutionLayer::built_block_on(1, ID.genesis_hash);
    let mut raw = built.execution_data.into_block_raw().expect("raw block").header;
    raw.transactions_root = wrong_root.unwrap_or(root);
    raw.gas_limit = 30_000_000;
    let header = n42_h2_consensus::N42Header::from(raw);
    let rlp = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &txs, &[], None));
    let compact = alloy_primitives::Bytes::from(
        n42_h2_consensus::encode_compact_frame_body(&rlp, &layout, n42_h2_consensus::header_profile::N42HeaderProfile::Ethereum)
            .expect("description"),
    );
    (header.hash_slow(), header, rlp, compact)
}

/// [`frame_block`], known to the service only by its frame description.
fn described_block(rig: &mut Rig, named: &[(B256, Vec<u8>)]) -> (B256, alloy_primitives::Bytes) {
    let (hash, header, _, compact) = frame_block(named, None, None);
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
        .with_block_journal(crate::block_journal::BlockJournal::open(dir.join("block-journal")).expect("journal"))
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

/// (3) The frames a description names must give the header's transactions
/// root: on a mismatch the block is never made durable (no commit vote).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frames_that_do_not_give_the_header_root_get_no_commit_vote() {
    let named = frames(2);
    let (mut rig, log, dir) = l_rig("root", Vec::new()).await;
    let (b, header, _, compact) = frame_block(&named, None, Some(B256::repeat_byte(0xEE)));
    rig.svc.remember_block(b, &header);
    rig.svc.compact_bodies.insert(b, compact);
    for (id, bytes) in &named {
        log.admit(*id, bytes.clone()).expect("admit");
    }
    until_durable(&log, &named.iter().map(|(id, _)| *id).collect::<Vec<_>>()).await;
    rig.svc.make_durable(b).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b), "every frame durable, but the root is wrong");
    assert!(rig.svc.durability_pending.contains(&b));
    // The verdict is cached: later wakeups neither read nor hash the
    // frames again.
    assert!(rig.svc.l_mode().expect("L").root_refused(&b));
    // A block refused for its root does not move inclusion.
    assert_eq!(log.latest_named_for_test(), 0);
    rig.svc.make_durable(b).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b));
    assert!(rig.svc.l_mode().expect("L").root_refused(&b));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The root check and the rebuild agree with the producer on a block whose
/// last frame is cut to a prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prefix_last_frame_gives_the_root_and_rebuilds_byte_for_byte() {
    let named = frames(3);
    let dir = tmp("prefix");
    let (log, _) = FrameLog::open(&dir, FrameLogConfig::default()).expect("log");
    for (id, bytes) in &named {
        log.admit(*id, bytes.clone()).expect("admit");
    }
    until_durable(&log, &named.iter().map(|(id, _)| *id).collect::<Vec<_>>()).await;
    let (_, header, rlp, compact) = frame_block(&named, Some(1), None);
    let layout: Vec<(B256, u32)> = vec![(named[0].0, 2), (named[1].0, 2), (named[2].0, 1)];
    assert_eq!(crate::l_mode::description_root(&log, &layout), Ok(header.transactions_root));
    let profile = n42_h2_consensus::header_profile::N42HeaderProfile::Ethereum;
    assert_eq!(crate::l_mode::rebuild_body(&log, &compact, profile, false).expect("rebuilt"), rlp);
    // A prefix anywhere but last is refused.
    let bad = vec![(named[0].0, 1), (named[1].0, 2)];
    assert!(crate::l_mode::description_root(&log, &bad).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Child of [`a_restart_after_sigkill_rebuilds_the_lost_block_from_the_frame_log`]:
/// takes the commit-vote gate on the block (frames durable, compact record
/// journalled), says so, and waits to be killed.
async fn sigkill_child(dir: &std::path::Path) {
    let named = frames(3);
    let (log, _) = FrameLog::open(&dir.join("frame-log"), FrameLogConfig::default()).expect("log");
    for (id, bytes) in &named {
        log.admit(*id, bytes.clone()).expect("admit");
    }
    until_durable(&log, &named.iter().map(|(id, _)| *id).collect::<Vec<_>>()).await;
    let mut rig = node(4, 0, None).await;
    let svc = rig.svc;
    rig.svc = svc
        .with_vote_rules(n42_h2_consensus::VoteRules::TODAY.with_durable_commit_gate(true))
        .with_block_journal(crate::block_journal::BlockJournal::open(dir.join("block-journal")).expect("journal"))
        .with_l_mode(crate::l_mode::LMode::new(log, Vec::new(), None));
    let (b, _) = described_block(&mut rig, &named);
    rig.svc.make_durable(b).await;
    assert!(rig.svc.block_journal().expect("journal").contains(&b), "the gate passed: the vote would leave now");
    println!("L-CHILD-READY {b}");
    use std::io::Write as _;
    std::io::stdout().flush().expect("flush");
    tokio::time::sleep(Duration::from_secs(600)).await;
}

/// (2) Commit-vote gate passed in a child process, SIGKILL, restart: the
/// block the layer never got is rebuilt from the frame log byte for byte,
/// re-imported and served. The same restart with one frame gone from the
/// log fails loudly and serves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_after_sigkill_rebuilds_the_lost_block_from_the_frame_log() {
    const CHILD_ENV: &str = "N42_L_SIGKILL_CHILD_DIR";
    if let Ok(dir) = std::env::var(CHILD_ENV) {
        sigkill_child(std::path::Path::new(&dir)).await;
        return;
    }
    use std::io::BufRead as _;
    let dir = tmp("sigkill");
    std::fs::create_dir_all(&dir).expect("dir");
    let mut child = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([
            "service::service_tests::l_tests::a_restart_after_sigkill_rebuilds_the_lost_block_from_the_frame_log",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, &dir)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("child");
    let stdout = child.stdout.take().expect("stdout");
    let mut ready = None;
    for line in std::io::BufReader::new(stdout).lines() {
        let line = line.expect("line");
        // libtest's "test <name> ... " precedes it on the same line.
        if let Some(at) = line.find("L-CHILD-READY ") {
            ready = Some(line[at + "L-CHILD-READY ".len()..].trim().to_owned());
            break;
        }
    }
    assert!(ready.is_some(), "the child passed the gate");
    child.kill().expect("SIGKILL");
    let status = child.wait().expect("reaped");
    {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(9), "killed by SIGKILL: {status:?}");
    }

    let named = frames(3);
    let (b, _, rlp, _) = frame_block(&named, None, None);
    assert_eq!(ready.as_deref(), Some(b.to_string().as_str()));
    // The negative first, on a copy with one frame's segment data gone.
    let broken = tmp("sigkill-broken");
    std::fs::create_dir_all(broken.join("frame-log")).expect("dir");
    std::fs::create_dir_all(broken.join("block-journal")).expect("dir");
    for file in std::fs::read_dir(dir.join("block-journal")).expect("journal") {
        let file = file.expect("entry");
        std::fs::copy(file.path(), broken.join("block-journal").join(file.file_name())).expect("copy");
    }
    {
        // A log holding only the first two frames.
        let (log, _) = FrameLog::open(&broken.join("frame-log"), FrameLogConfig::default()).expect("log");
        for (id, bytes) in &named[..2] {
            log.admit(*id, bytes.clone()).expect("admit");
        }
        until_durable(&log, &[named[0].0, named[1].0]).await;
        log.close();
    }
    for (root, rebuilt) in [(&broken, false), (&dir, true)] {
        let (log, recovery) = FrameLog::open(&root.join("frame-log"), FrameLogConfig::default()).expect("reopen");
        assert!(recovery.frames >= 2);
        let mut rig = node(4, 0, None).await;
        let svc = rig.svc;
        rig.svc = svc
            .with_vote_rules(n42_h2_consensus::VoteRules::TODAY.with_durable_commit_gate(true))
            .with_block_journal(crate::block_journal::BlockJournal::open(root.join("block-journal")).expect("journal"))
            .with_l_mode(crate::l_mode::LMode::new(log, Vec::new(), None));
        let imported = within(rig.svc.restore_block_journal()).await.expect("restore");
        let new_payloads = rig
            .el
            .calls()
            .iter()
            .filter(|c| matches!(c, n42_h2_execution::ElCall::NewPayload(h) | n42_h2_execution::ElCall::NewPayloadBody(h) if *h == b))
            .count();
        if rebuilt {
            assert_eq!(imported, 1, "rebuilt and re-imported");
            assert!(new_payloads >= 1, "the layer got it: {:?}", rig.el.calls());
            let served = rig.svc.queued_body(b).await.expect("served");
            assert_eq!(served, rlp, "the rebuilt body is the original byte for byte");
        } else {
            assert_eq!(imported, 0, "a frame is missing: nothing imported");
            assert_eq!(new_payloads, 0);
            assert!(rig.svc.queued_body(b).await.is_none(), "never a partial body");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&broken);
}

/// The block of [`frame_block`]'s shape without transactions, or with `root`
/// as its transactions root: hash, header, full body, and the compact body
/// that lists no hashes.
fn empty_block(root: B256) -> (B256, Header, alloy_primitives::Bytes, alloy_primitives::Bytes) {
    let built = MockExecutionLayer::built_block_on(1, ID.genesis_hash);
    let mut raw = built.execution_data.into_block_raw().expect("raw block").header;
    raw.transactions_root = root;
    raw.gas_limit = 30_000_000;
    let header = n42_h2_consensus::N42Header::from(raw);
    let rlp = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None));
    let compact = alloy_primitives::Bytes::from(
        n42_h2_consensus::encode_compact_body(&rlp, &[], n42_h2_consensus::header_profile::N42HeaderProfile::Ethereum)
            .expect("compact"),
    );
    (header.hash_slow(), header, rlp, compact)
}

/// An empty block that came in compact form is journalled at once as its full
/// body, L mode or not, though the execution layer does not have it yet. A
/// compact body that names nothing for a block that has transactions is not:
/// it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_compact_body_is_journalled_at_once_as_the_full_body() {
    for l_mode in [false, true] {
        let (mut rig, _log, dir) = l_rig(if l_mode { "empty-l" } else { "empty" }, Vec::new()).await;
        if !l_mode {
            rig.svc.l_mode = None;
        }
        let (b, _, full, compact) = empty_block(alloy_consensus::EMPTY_ROOT_HASH);
        let (_, _, new) = rig.svc.accept_compact_body(compact, None).expect("accepted");
        assert!(new && !rig.svc.body_store.contains_key(&b), "held in compact form only");
        rig.svc.make_durable(b).await;
        assert!(rig.svc.durability_pending.is_empty(), "nothing to wait for (L mode {l_mode})");
        let journal = rig.svc.block_journal().expect("journal");
        let entry = journal.entries().expect("entries").into_iter().find(|e| e.hash == b).expect("journalled");
        assert_eq!(entry.body, full, "the full body, byte for byte");
        assert_eq!(rig.svc.decode_body(&entry.body).expect("a full body").block_hash, b);

        let (c, _, _, hollow) = empty_block(B256::repeat_byte(0xAB));
        rig.svc.accept_compact_body(hollow, None).expect("accepted");
        rig.svc.make_durable(c).await;
        assert!(!rig.svc.block_journal().expect("journal").contains(&c), "its transactions are not here");
        assert_eq!(rig.svc.durability_pending, vec![c]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The guard stays for a block with transactions named by hash: held in
/// compact form only, it waits for the execution layer's full body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compact_body_with_transactions_still_waits_for_the_full_body() {
    let (mut rig, _log, dir) = l_rig("hashes", Vec::new()).await;
    let (b, header, rlp, _) = frame_block(&frames(1), None, None);
    let hashes: Vec<B256> =
        rig.svc.decode_body(&rlp).expect("full").transactions.iter().map(keccak256).collect();
    let compact = n42_h2_consensus::encode_compact_body(
        &rlp,
        &hashes,
        n42_h2_consensus::header_profile::N42HeaderProfile::Ethereum,
    )
    .expect("compact");
    rig.svc.remember_block(b, &header);
    rig.svc.compact_bodies.insert(b, compact.clone().into());
    rig.svc.make_durable(b).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b));
    // Even were it in the store, it is not taken as a body.
    rig.svc.remember_body(b, alloy_primitives::Bytes::from(compact));
    rig.svc.make_durable(b).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b));
    rig.svc.remember_body(b, rlp.clone());
    rig.svc.make_durable(b).await;
    let entry = rig.svc.block_journal().expect("journal").entries().expect("entries").pop().expect("journalled");
    assert_eq!((entry.hash, entry.body), (b, rlp));
    let _ = std::fs::remove_dir_all(&dir);
}
