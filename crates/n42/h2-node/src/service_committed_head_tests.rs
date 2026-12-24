// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The service's half of the committed-head vote rule
//! ([`super::super::committed_head`]): which sources give C at start and
//! which never do, the marker written at the commit step and fail closed,
//! the conflict halt (evidence first, marker and checkpoint not advanced,
//! surviving a restart), and a bundle-started member.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::net_tests::{header_qc, prepare_qc};
use super::*;
use n42_h2_consensus::committed_head_marker::{self, Marker};
use n42_h2_consensus::{ChVerdict, CommittedHead};
use n42_h2_execution::ChainBlock;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("n42-chrule-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// A profile-1 rig (the rule on, C unavailable until the first step).
async fn ruled() -> Rig {
    let (keys, set) = keys(4);
    ruled_in(&keys, &set).await
}

/// [`ruled`] on a given key set (a restart: the same validators).
async fn ruled_in(keys: &[BlsSecretKey], set: &ValidatorSet) -> Rig {
    let mut rig = node_in(keys, set, 0, None).await;
    rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    assert!(rig.svc.engine.committed_head_rule_active());
    rig
}

fn hold(rig: &Rig, header: &Header) {
    rig.el.hold_block(ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
}

/// A commit-domain `CommitQC` on `block` signed by three of four keys (the
/// gov5 wire bytes and the engine form).
fn commit_qc(rig: &Rig, view: u64, block: B256) -> (Vec<u8>, QuorumCertificate) {
    let wire = header_qc(&rig.svc, &rig.keys, &[0, 1, 2], view, block, block);
    let decoded = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
    (wire, wire_bridge::qc_to_engine(&decoded, 4, "test").expect("an engine QC"))
}

fn write_marker(path: &std::path::Path, hash: B256, qc: Vec<u8>) {
    committed_head_marker::write(path, &Marker { hash, height: None, qc }).expect("marker");
}

/// Another block at `number` on `parent` than the mock's own.
fn sibling(number: u64, parent: B256) -> (B256, Header) {
    let (_, mut header, _) = block(number, parent);
    header.timestamp += 1;
    (header.hash_slow(), header)
}

/// A mock block whose header carries gov5's extra layout with `qc`.
fn block_with_qc(number: u64, parent: B256, view: u64, qc: Vec<u8>) -> (B256, Header) {
    let built = MockExecutionLayer::built_block_on(number, parent);
    let mut header = n42_h2_consensus::N42Header::from(built.execution_data.into_block_raw().expect("raw block").header);
    let extra = n42_h2_consensus::HeaderExtra { view, qc, seal: Some([0; n42_h2_consensus::EXTRA_SEAL_LEN]) };
    header.extra_data = extra.encode();
    (header.hash_slow(), header)
}

/// Condition 4 / design f.2 (S131): the checkpoint is gone, the marker
/// kept: C is the marker's block, and a same-height sibling is refused.
/// The verified marker and the checkpoint on one chain at different
/// heights: the higher is C, no halt.
#[tokio::test]
async fn ch_start_takes_c_from_the_marker_and_the_higher_source_on_one_chain() {
    let dir = scratch("marker");
    let path = committed_head_marker::marker_path(&dir);
    let blocks = super::net_tests::chain(3);
    let mut rig = ruled().await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    let (wire, _) = commit_qc(&rig, 2, blocks[1].0);
    write_marker(&path, blocks[1].0, wire);
    rig.svc = rig.svc.with_committed_head_file(path.clone());
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[1].0, height: 2 });
    let (sibling, header) = sibling(2, blocks[0].0);
    rig.svc.remember_block(sibling, &header);
    assert!(matches!(rig.svc.engine.committed_head_verdict(sibling), ChVerdict::Refuse(_)), "S131: a same-height sibling");
    rig.svc.remember_block(blocks[2].0, &blocks[2].1);
    assert_eq!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Allow);
    assert!(rig.svc.safety_halt().is_none());
    let _ = std::fs::remove_dir_all(&dir);

    // The marker (block 2) and a verified source above it on its chain
    // (block 3): C is the higher, no halt.
    let dir = scratch("marker-higher");
    let path = committed_head_marker::marker_path(&dir);
    let mut rig = ruled().await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    write_marker(&path, blocks[1].0, commit_qc(&rig, 2, blocks[1].0).0);
    let higher = commit_qc(&rig, 3, blocks[2].0).1;
    rig.svc = rig.svc.with_committed_head_file(path).with_start_anchor(higher, Vec::new());
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[2].0, height: 3 });
    assert!(rig.svc.safety_halt().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Condition 1 + 2 / design f.4: what never gives C. A marker whose QC
/// is prepare-domain, signed by too few keys, or names another block; a
/// bare execution-layer head (no QC in its extra) -- with nothing verified
/// and a store that is not empty C is unavailable: never genesis, never
/// allowing, and never a halt.
#[tokio::test]
async fn ch_start_rejects_unverified_sources_and_waits_never_halts() {
    let blocks = super::net_tests::chain(3);
    for case in ["prepare-domain", "two-signers", "names-another", "corrupt"] {
        let dir = scratch(case);
        let path = committed_head_marker::marker_path(&dir);
        let mut rig = ruled().await;
        for (_, header, _) in &blocks {
            hold(&rig, header);
        }
        let named = blocks[2].0;
        match case {
            "prepare-domain" => write_marker(&path, named, prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 3, named)),
            "two-signers" => write_marker(&path, named, header_qc(&rig.svc, &rig.keys, &[0, 1], 3, named, named)),
            "names-another" => write_marker(&path, named, commit_qc(&rig, 3, blocks[1].0).0),
            _ => std::fs::write(&path, b"not a marker").expect("write"),
        }
        rig.svc = rig.svc.with_committed_head_file(path.clone());
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "{case}: not a source, store not empty");
        assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Wait(_)), "{case}");
        assert!(rig.svc.safety_halt().is_none(), "{case}: never a halt from unverified input");
        let _ = std::fs::remove_dir_all(&dir);
    }
    // A bare head above genesis on an empty store: unavailable (design f.3).
    let mut rig = ruled().await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "a bare execution-layer head is not a source");
    // A truly empty store at block 0: genesis.
    let mut rig = ruled().await;
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Genesis);
}

/// Condition 2 / design f.1 (R2): with no marker, checkpoint or anchor, the
/// `CommitQC` embedded in the execution layer's head gives C = the block it
/// certifies (hash-linked below the head); a prepare-domain one does not.
#[tokio::test]
async fn ch_start_takes_c_from_the_head_headers_verified_commit_qc_only() {
    for verified in [true, false] {
        let mut rig = ruled().await;
        let blocks = super::net_tests::chain(2);
        for (_, header, _) in &blocks {
            hold(&rig, header);
        }
        let certified = blocks[1].0;
        let qc = if verified {
            commit_qc(&rig, 2, certified).0
        } else {
            prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 2, certified)
        };
        let (head, header) = block_with_qc(3, certified, 3, qc);
        hold(&rig, &header);
        rig.svc.start_committed_head().await;
        if verified {
            assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: certified, height: 2 });
            assert_eq!(rig.svc.engine.committed_head_verdict(head), ChVerdict::Allow);
        } else {
            assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "an unverified header QC is no source");
        }
        assert!(rig.svc.safety_halt().is_none());
    }
}

/// Two verified commits where neither is an ancestor of the
/// other (the marker and the anchor) halt, evidence first. Two that cannot
/// be joined (a link missing) never do: the higher counts and nothing waits
/// for the lower one, which is still judged when the link arrives.
#[tokio::test]
async fn ch_start_halts_only_on_a_proven_conflict_and_takes_the_higher_over_a_gap() {
    let blocks = super::net_tests::chain(3);
    // Conflict: the marker names block 2, the anchor a sibling of it.
    let dir = scratch("conflict");
    let marker = committed_head_marker::marker_path(&dir);
    let halt = crate::safety_halt::evidence_path(&dir);
    let mut rig = ruled().await;
    for (_, header, _) in &blocks[..2] {
        hold(&rig, header);
    }
    let (sibling, sibling_header) = sibling(2, blocks[0].0);
    write_marker(&marker, blocks[1].0, commit_qc(&rig, 2, blocks[1].0).0);
    let anchor_qc = commit_qc(&rig, 5, sibling).1;
    rig.svc = rig
        .svc
        .with_committed_head_file(marker.clone())
        .with_safety_halt_file(halt.clone())
        .with_start_anchor(anchor_qc, vec![(sibling, sibling_header)]);
    rig.svc.start_committed_head().await;
    assert!(rig.svc.safety_halt().is_some(), "two verified commits on different chains halt");
    assert!(crate::safety_halt::load(&halt).is_some_and(|h| h.evidence().is_some()), "evidence written");
    let _ = std::fs::remove_dir_all(&dir);

    // Undecidable: the anchor names block 3 whose parent link is missing.
    for other_chain in [false, true] {
        let dir = scratch("undecided");
        let marker = committed_head_marker::marker_path(&dir);
        let mut rig = ruled().await;
        let low = if other_chain { self::sibling(1, B256::ZERO) } else { (blocks[0].0, blocks[0].1.clone()) };
        hold(&rig, &low.1);
        write_marker(&marker, low.0, commit_qc(&rig, 1, low.0).0);
        let anchor_qc = commit_qc(&rig, 5, blocks[2].0).1;
        rig.svc = rig.svc.with_committed_head_file(marker).with_start_anchor(anchor_qc, vec![(blocks[2].0, blocks[2].1.clone())]);
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[2].0, height: 3 }, "the higher counts");
        assert_eq!((rig.svc.engine.committed_head_pending(), rig.svc.engine.committed_head_aside().len()), (0, 1));
        assert!(rig.svc.safety_halt().is_none(), "undecidable is never a halt");
        assert_eq!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Allow, "nothing waits for the lower one");
        rig.svc.remember_block(blocks[1].0, &blocks[1].1);
        assert_eq!(rig.svc.engine.committed_head_aside().len(), 0, "judged when the link arrives");
        assert_eq!(rig.svc.safety_halt().is_some(), other_chain, "and a halt only on another chain");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Condition 3 + 2: the commit step writes the marker before the
/// checkpoint; a failed write stops every endorsement and saves no
/// checkpoint, the next successful write releases them.
#[tokio::test]
async fn ch_the_commit_step_writes_the_marker_first_and_fails_closed() {
    let dir = scratch("write");
    let blocks = super::net_tests::chain(2);
    let saved = Arc::new(AtomicUsize::new(0));
    let mut rig = ruled().await;
    let counter = saved.clone();
    rig.svc = rig
        .svc
        .with_committed_head_file(dir.join("missing-dir").join(committed_head_marker::MARKER_FILE))
        .with_checkpoint(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Genesis);
    for (hash, header, _) in &blocks {
        rig.svc.remember_block(*hash, header);
    }
    let qc = commit_qc(&rig, 1, blocks[0].0).1;
    rig.svc.engine.note_verified_commit(blocks[0].0, qc.clone()).expect("own commit");
    let mut events = Vec::new();
    let output = EngineOutput::BlockCommitted { view: 1, block_hash: blocks[0].0, commit_qc: qc.clone(), validator_changes: None };
    rig.svc.handle_output(output, &mut events).await.expect("handled");
    assert_eq!(saved.load(Ordering::SeqCst), 0, "no checkpoint after a failed marker write");
    assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[1].0), ChVerdict::Wait(_)), "every endorsement waits");
    // The directory appears: the next commit's write succeeds.
    std::fs::create_dir_all(dir.join("missing-dir")).expect("dir");
    let qc2 = commit_qc(&rig, 2, blocks[1].0).1;
    rig.svc.engine.note_verified_commit(blocks[1].0, qc2.clone()).expect("own commit");
    let output = EngineOutput::BlockCommitted { view: 2, block_hash: blocks[1].0, commit_qc: qc2, validator_changes: None };
    rig.svc.handle_output(output, &mut events).await.expect("handled");
    assert_eq!(saved.load(Ordering::SeqCst), 1, "the checkpoint follows the marker");
    let written = committed_head_marker::read(&dir.join("missing-dir").join(committed_head_marker::MARKER_FILE))
        .expect("readable")
        .expect("written");
    assert_eq!((written.hash, written.height), (blocks[1].0, Some(2)));
    assert!(rig.svc.engine.decode_commit_qc_strict(&written.qc).is_ok(), "the marker's QC verifies");
    let (child, child_header, _) = block(3, blocks[1].0);
    rig.svc.remember_block(child, &child_header);
    assert_eq!(rig.svc.engine.committed_head_verdict(child), ChVerdict::Allow);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Condition 3 / design f.6 (n42-26 residual b): a commit that does not
/// extend C writes the halt file and stops; the marker still names the old
/// head and no checkpoint is saved; a rebuilt node starts halted. A halt
/// whose file cannot be written still halts this process.
#[tokio::test]
async fn ch_a_conflicting_commit_halts_before_the_marker_and_the_checkpoint() {
    let blocks = super::net_tests::chain(2);
    for writable in [true, false] {
        let dir = scratch(if writable { "halt" } else { "halt-unwritable" });
        let marker = committed_head_marker::marker_path(&dir);
        let halt = if writable { crate::safety_halt::evidence_path(&dir) } else { dir.join("missing").join("safety-halt.json") };
        let saved = Arc::new(AtomicUsize::new(0));
        let counter = saved.clone();
        let mut rig = ruled().await;
        for (_, header, _) in &blocks {
            hold(&rig, header);
        }
        write_marker(&marker, blocks[1].0, commit_qc(&rig, 2, blocks[1].0).0);
        rig.svc = rig.svc.with_committed_head_file(marker.clone()).with_safety_halt_file(halt.clone()).with_checkpoint(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[1].0, height: 2 });
        // A verified commit of a sibling of C (as the engine's own commit).
        let (sibling, header) = sibling(2, blocks[0].0);
        rig.svc.remember_block(sibling, &header);
        let qc = commit_qc(&rig, 7, sibling).1;
        rig.svc.engine.note_verified_commit(sibling, qc.clone()).expect("commit");
        let mut events = Vec::new();
        let output = EngineOutput::BlockCommitted { view: 7, block_hash: sibling, commit_qc: qc, validator_changes: None };
        rig.svc.handle_output(output, &mut events).await.expect("handled");
        assert!(rig.svc.safety_halt().is_some(), "halted (writable {writable})");
        assert!(rig.svc.voting_halted().is_some(), "no votes (writable {writable})");
        assert_eq!(saved.load(Ordering::SeqCst), 0, "no checkpoint of the conflicting commit");
        let kept = committed_head_marker::read(&marker).expect("readable").expect("kept");
        assert_eq!(kept.hash, blocks[1].0, "the marker is not advanced to the conflicting commit");
        if writable {
            let rebuilt = node(4, 0, None).await.svc.with_safety_halt_file(halt.clone());
            assert!(rebuilt.voting_halted().is_some(), "the halt survives a restart");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Condition 4 (bundle start): a member started from a pin-tool bundle
/// (`n42-init-snapshot` wrote no marker) takes C from the seeded anchor --
/// its block above the execution layer's head, the bundle's headers giving
/// the links. An anchor that does not verify gives nothing: C waits.
#[tokio::test]
async fn ch_a_bundle_started_member_takes_c_from_its_anchor_above_the_head() {
    let blocks = super::net_tests::chain(4);
    for verified in [true, false] {
        let mut rig = ruled().await;
        // The execution layer holds the pivot P = 2; the anchor names 4.
        for (_, header, _) in &blocks[..2] {
            hold(&rig, header);
        }
        let anchor = blocks[3].0;
        let qc = if verified {
            commit_qc(&rig, 9, anchor).1
        } else {
            let wire = header_qc(&rig.svc, &rig.keys, &[0, 1], 9, anchor, anchor);
            wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("qc"), 4, "test").expect("qc")
        };
        let headers = blocks.iter().rev().map(|(hash, header, _)| (*hash, header.clone())).collect();
        rig.svc = rig.svc.with_start_anchor(qc, headers);
        rig.svc.start_committed_head().await;
        if verified {
            assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: anchor, height: 4 });
            let (child, header, _) = block(5, anchor);
            rig.svc.remember_block(child, &header);
            assert_eq!(rig.svc.engine.committed_head_verdict(child), ChVerdict::Allow);
            assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Allow), "below C on its chain");
        } else {
            assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "a refused anchor: wait");
        }
        assert!(rig.svc.safety_halt().is_none());
    }
}

/// Profile 1 only: today's rules leave the rule off.
#[tokio::test]
async fn ch_the_rule_is_on_only_under_profile1() {
    let rig = node(4, 0, None).await;
    assert!(!rig.svc.engine.committed_head_rule_active());
    let rig = node(4, 0, None).await;
    let svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::TODAY);
    assert!(!svc.engine.committed_head_rule_active());
}

/// Review (a): a verified commit whose relation to C is still undecided
/// (its header link missing) does not replace the marker: the marker keeps
/// the placed C, the commit's QC goes on (to the checkpoint). After a
/// restart both are sources again -- C is still the old head, the commit
/// pending -- and when the commit's header arrives and shows another chain,
/// the node halts. (The restart's second source stands in for the
/// checkpoint's `last_committed_qc` through the start-anchor slot: both are
/// verified sources noted the same way.)
#[tokio::test]
async fn ch_an_undecided_commit_keeps_the_marker_and_a_restart_still_halts_on_its_conflict() {
    let (keys, set) = keys(4);
    let dir = scratch("undecided-commit");
    let marker = committed_head_marker::marker_path(&dir);
    let halt = crate::safety_halt::evidence_path(&dir);
    let blocks = super::net_tests::chain(2);
    let (other, other_header) = sibling(2, blocks[0].0);
    let saved = Arc::new(AtomicUsize::new(0));
    let counter = saved.clone();
    let mut rig = ruled_in(&keys, &set).await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    write_marker(&marker, blocks[1].0, commit_qc(&rig, 2, blocks[1].0).0);
    rig.svc = rig.svc.with_committed_head_file(marker.clone()).with_checkpoint(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[1].0, height: 2 });
    // A verified commit of a block this node holds no header of.
    let qc = commit_qc(&rig, 7, other).1;
    rig.svc.engine.note_verified_commit(other, qc.clone()).expect("commit");
    let mut events = Vec::new();
    let output = EngineOutput::BlockCommitted { view: 7, block_hash: other, commit_qc: qc.clone(), validator_changes: None };
    rig.svc.handle_output(output, &mut events).await.expect("handled");
    assert!(rig.svc.safety_halt().is_none(), "undecided: no halt");
    let kept = committed_head_marker::read(&marker).expect("readable").expect("kept");
    assert_eq!((kept.hash, kept.height), (blocks[1].0, Some(2)), "the marker keeps the placed head");
    assert_eq!(saved.load(Ordering::SeqCst), 1, "the commit goes on to the checkpoint");
    assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[1].0), ChVerdict::Wait(_)));

    // Restart: the marker and the undecided commit's QC are both sources.
    let mut rig = ruled_in(&keys, &set).await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    rig.svc = rig.svc.with_committed_head_file(marker.clone()).with_safety_halt_file(halt.clone()).with_start_anchor(qc, Vec::new());
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[1].0, height: 2 }, "the old C is still known");
    assert_eq!(rig.svc.engine.committed_head_pending(), 1);
    assert!(rig.svc.safety_halt().is_none());
    // The commit's header arrives: a sibling of C, a proven conflict.
    rig.svc.remember_block(other, &other_header);
    assert!(rig.svc.safety_halt().is_some(), "a later real conflict halts");
    assert!(crate::safety_halt::load(&halt).is_some_and(|h| h.evidence().is_some()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review (c) / M1: while every endorsement waits (C unavailable, or a
/// verified commit whose block never reaches this node), the service
/// reports it as an ERROR once the wait passes the bound and then at most
/// once per bound; a placed C ends the wait.
#[tokio::test]
async fn ch_a_long_wait_on_the_committed_head_is_reported_once_a_minute() {
    use super::super::committed_head::CH_WAIT_ALERT;
    let blocks = super::net_tests::chain(2);
    let second = std::time::Duration::from_secs(1);
    // No verified source on a chain past genesis: unavailable.
    let mut rig = ruled().await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
    let t0 = std::time::Instant::now();
    assert!(!rig.svc.report_committed_head_wait(t0));
    assert!(!rig.svc.report_committed_head_wait(t0 + CH_WAIT_ALERT - second), "not before the bound");
    assert!(rig.svc.report_committed_head_wait(t0 + CH_WAIT_ALERT + second), "past the bound");
    assert!(!rig.svc.report_committed_head_wait(t0 + CH_WAIT_ALERT + 30 * second), "once per bound");
    assert!(rig.svc.report_committed_head_wait(t0 + 2 * CH_WAIT_ALERT + 2 * second), "and again a bound later");

    // C known, a commit pending whose block never arrives.
    let dir = scratch("wait-pending");
    let marker = committed_head_marker::marker_path(&dir);
    let mut rig = ruled().await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    write_marker(&marker, blocks[1].0, commit_qc(&rig, 2, blocks[1].0).0);
    rig.svc = rig.svc.with_committed_head_file(marker);
    rig.svc.start_committed_head().await;
    let t0 = std::time::Instant::now();
    assert!(!rig.svc.report_committed_head_wait(t0 + CH_WAIT_ALERT + second), "C placed, nothing pending: no wait");
    let (never, _) = sibling(3, B256::repeat_byte(0x42));
    rig.svc.engine.note_verified_commit(never, commit_qc(&rig, 9, never).1).expect("commit");
    assert_eq!(rig.svc.engine.committed_head_pending_commits(), vec![(never, None)], "named in the report");
    assert!(!rig.svc.report_committed_head_wait(t0));
    assert!(rig.svc.report_committed_head_wait(t0 + CH_WAIT_ALERT + second));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A profile-1 rig whose engine is restored from a checkpoint with `qc` as
/// its `last_committed_qc` and lock, as a restart builds it.
async fn restored_from_checkpoint(keys: &[BlsSecretKey], set: &ValidatorSet, qc: QuorumCertificate) -> Rig {
    let mut rig = node_in(keys, set, 0, None).await;
    let (tx, rx) = mpsc::channel::<EngineOutput>(256);
    let view = qc.view;
    let mut engine = ConsensusEngine::with_recovered_state(
        0,
        keys[0].clone(),
        n42_h2_consensus::EpochManager::new(set.clone()),
        1_000,
        4_000,
        tx,
        view + 1,
        qc.clone(),
        qc,
        0,
        view,
    );
    engine.enable_h2_v4_signing(ID);
    rig.svc.engine = engine;
    rig.svc.outputs = rx;
    rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    rig
}

/// Follow-up 1 (coordinator ruling): the checkpoint's `last_committed_qc`
/// is checked in full at load. One that does not verify is corrupt local
/// consensus state: the node refuses to run (the first step and the journal
/// replay are a fatal `restored_commit_corrupt`, `h2_validator` exit 4) and
/// it never halts on it. Until then (the gates kept for an embedder that
/// inspects the service) it is no committed-head source, never reaches
/// sync safety -- a contradicting anchor already recorded does not halt the
/// node -- and the engine no longer takes a QC equal to it as an anchor.
#[tokio::test]
async fn ch_a_corrupt_checkpoint_commit_qc_refuses_to_run_and_never_halts() {
    let (keys, set) = keys(4);
    let dir = scratch("corrupt-checkpoint");
    let marker = committed_head_marker::marker_path(&dir);
    let halt = crate::safety_halt::evidence_path(&dir);
    let blocks = super::net_tests::chain(2);
    let probe = ruled_in(&keys, &set).await;
    // A valid commit QC on block 2, made corrupt: its view changed, so its
    // aggregate signature no longer verifies.
    let mut corrupt = commit_qc(&probe, 2, blocks[1].0).1;
    corrupt.view = 3;
    let marker_qc = commit_qc(&probe, 1, blocks[0].0).0;
    drop(probe);

    let mut rig = restored_from_checkpoint(&keys, &set, corrupt.clone()).await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    write_marker(&marker, blocks[0].0, marker_qc);
    rig.svc = rig.svc.with_committed_head_file(marker).with_safety_halt_file(halt.clone());
    // A verified anchor of another block at height 2, recorded before the
    // restored commit's number is known.
    let (other, _) = sibling(2, blocks[0].0);
    let anchor = commit_qc(&rig, 5, other).1;
    rig.svc.sync_safety.note_anchor(Some(2), other, &anchor).expect("recorded");

    rig.svc.check_restored_commit();
    assert!(rig.svc.committed_qc_verdict(&corrupt).is_err(), "the corrupt checkpoint QC fails its check");
    rig.svc.start_committed_head().await;
    assert_eq!(
        rig.svc.committed_head(),
        CommittedHead::Known { hash: blocks[0].0, height: 1 },
        "C comes from the other verified source (the marker), not the checkpoint"
    );
    rig.svc.learn_restored_commit((corrupt.block_hash, 2));
    assert!(rig.svc.sync_halt().is_none(), "not recorded with sync safety: no sync halt");
    assert!(rig.svc.safety_halt().is_none(), "a corrupt checkpoint never halts the node");
    assert!(crate::safety_halt::load(&halt).is_none(), "no evidence written");
    let wire = wire_bridge::qc_to_wire(&corrupt).expect("wire");
    assert!(
        !matches!(rig.svc.engine.verify_sync_anchor_qc(&wire), n42_h2_consensus::SyncQcVerdict::Anchor(_)),
        "the engine no longer takes a QC equal to it as an anchor unchecked"
    );
    match within(rig.svc.restore_block_journal()).await {
        Err(ServiceError::Fatal { reason, .. }) => assert_eq!(reason, RESTORED_COMMIT_CORRUPT),
        other => panic!("the journal replay refuses: {other:?}"),
    }
    match within(rig.svc.step()).await {
        Err(ServiceError::Fatal { reason, .. }) => assert_eq!(reason, RESTORED_COMMIT_CORRUPT),
        other => panic!("the first step refuses to run: {other:?}"),
    }
    assert!(rig.svc.safety_halt().is_none() && crate::safety_halt::load(&halt).is_none(), "never a halt");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Follow-up 1, the valid case: a checkpoint QC that verifies is a
/// committed-head source and is recorded with sync safety, so a verified
/// anchor that contradicts it is a proven conflict and halts.
#[tokio::test]
async fn ch_a_valid_checkpoint_commit_qc_is_a_source_and_reaches_sync_safety() {
    let (keys, set) = keys(4);
    let dir = scratch("valid-checkpoint");
    let halt = crate::safety_halt::evidence_path(&dir);
    let blocks = super::net_tests::chain(2);
    let probe = ruled_in(&keys, &set).await;
    let valid = commit_qc(&probe, 2, blocks[1].0).1;
    drop(probe);

    let mut rig = restored_from_checkpoint(&keys, &set, valid.clone()).await;
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    rig.svc = rig.svc.with_safety_halt_file(halt.clone());
    rig.svc.check_restored_commit();
    assert!(rig.svc.committed_qc_verdict(&valid).is_ok());
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[1].0, height: 2 }, "C from the checkpoint");
    let wire = wire_bridge::qc_to_wire(&valid).expect("wire");
    assert!(matches!(rig.svc.engine.verify_sync_anchor_qc(&wire), n42_h2_consensus::SyncQcVerdict::Anchor(_)));
    // A verified anchor of another block at height 2 now contradicts it.
    let (other, _) = sibling(2, blocks[0].0);
    let anchor = commit_qc(&rig, 5, other).1;
    assert!(rig.svc.sync_safety.note_anchor(Some(2), other, &anchor).is_err(), "the checkpoint commit was recorded");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Upgrade in place: a healthy checkpoint written by the store (the format
/// is unchanged since the pin c603986c0: same `ConsensusCheckpoint` JSON,
/// same `QuorumCertificate` serde) holds a commit QC that passes the load
/// check after a reload, so it is a committed-head source and not absent.
#[tokio::test]
async fn a_healthy_checkpoint_written_by_the_store_verifies_at_load() {
    let (keys, set) = keys(4);
    let dir = scratch("healthy-checkpoint");
    let blocks = super::net_tests::chain(2);
    let probe = ruled_in(&keys, &set).await;
    let valid = commit_qc(&probe, 2, blocks[1].0).1;
    drop(probe);
    let writer = restored_from_checkpoint(&keys, &set, valid.clone()).await;
    {
        let store = crate::persistence::ConsensusStore::open(&dir).expect("store");
        let _log = store.vote_log().expect("vote log");
        let mut checkpoint = crate::persistence::checkpoint_from(&writer.svc.engine);
        // The vote counters are the vote log's business (empty here).
        checkpoint.last_voted_view = 0;
        checkpoint.last_commit_voted_view = 0;
        store.save(&checkpoint).expect("saved");
    }
    let store = crate::persistence::ConsensusStore::open(&dir).expect("store");
    let loaded = store.load().expect("readable").expect("a checkpoint");
    assert_eq!(loaded.last_committed_qc, valid, "the QC round-trips byte for byte");
    let mut rig = restored_from_checkpoint(&keys, &set, loaded.last_committed_qc.clone()).await;
    assert!(rig.svc.engine.check_restored_commit().is_ok(), "verifies at load");
    assert_eq!(rig.svc.engine.trusted_last_committed_qc(), Some(&valid));
    for (_, header, _) in &blocks {
        hold(&rig, header);
    }
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[1].0, height: 2 }, "a committed-head source");
    let _ = std::fs::remove_dir_all(&dir);
}
