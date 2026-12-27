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
use n42_h2_consensus::first_commit_file;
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

/// The commit a pull or a `commit_qc/1` answer showed goes into the next header, over the last
/// one this node decided itself; a pulled block's certificate that names one above it does not.
#[tokio::test]
async fn a_header_embeds_the_newest_commit_of_a_pull() {
    let (keys, set) = keys(4);
    let blocks = super::net_tests::chain(4);
    let mut rig = ruled_in(&keys, &set).await;
    let own = commit_qc(&rig, 5, blocks[0].0).1;
    super::net_tests::restore_commit_qc(&mut rig, &keys, &set, own.clone());
    rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    rig.svc.engine.note_verified_commit(own.block_hash, own.clone()).expect("the own commit");
    for (hash, header, _) in &blocks {
        rig.svc.remember_block(*hash, header);
    }
    let embedded = |svc: &mut H2Service<MockExecutionLayer>| {
        svc.refresh_header_qc();
        n42_h2_wire::h2_wire::decode_h2_qc(&svc.header_qc.lock().expect("held").current).expect("a QC").view
    };
    assert_eq!(embedded(&mut rig.svc), 5, "its own last commit");
    let above = commit_qc(&rig, 12, blocks[3].0).1;
    rig.svc.engine.note_verified_commit(blocks[1].0, above).expect("a pulled block");
    assert_eq!(rig.svc.engine.placed_commit().map(|(_, height, _)| height), Some(2));
    assert_eq!(embedded(&mut rig.svc), 5, "block 2 has no certificate of its own");
    let ahead = commit_qc(&rig, 6, blocks[1].0).1;
    rig.svc.engine.note_verified_commit(blocks[1].0, ahead).expect("block 2's own");
    assert_eq!((rig.svc.engine.current_view(), embedded(&mut rig.svc)), (6, 5), "a header's certificate is of an earlier view");
    let newest = commit_qc(&rig, 9, blocks[2].0).1;
    rig.svc.adopt_fetched_qc(&newest, "commit_qc/1", Some(super::SYNC_ANCHOR_DOMAIN));
    assert_eq!(rig.svc.engine.last_committed_qc().view, 5, "no commit of its own");
    assert_eq!(embedded(&mut rig.svc), 9, "the pull's commit");
}

/// Another block at `number` on `parent` than the mock's own.
fn sibling(number: u64, parent: B256) -> (B256, Header) {
    let (_, mut header, _) = block(number, parent);
    header.timestamp += 1;
    (header.hash_slow(), header)
}

/// A mock block whose header carries gov5's extra layout with `qc`.
pub(super) fn block_with_qc(number: u64, parent: B256, view: u64, qc: Vec<u8>) -> (B256, Header) {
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
        assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Wait(_)), "not shown on the marker's commit yet");
        assert!(rig.svc.engine.committed_head_missing_links().0.contains(&blocks[1].0), "asked for");
        rig.svc.remember_block(blocks[1].0, &blocks[1].1);
        assert_eq!(rig.svc.engine.committed_head_verdict(blocks[2].0) == ChVerdict::Allow, !other_chain);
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
            assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Wait(_)), "below C on its chain");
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
    // As its Decide does: the lock, then the rule.
    rig.svc.engine.adopt_verified_qc_and_enter(&qc, None).expect("the lock");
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

/// While endorsements wait (C unavailable, or a verified
/// commit whose block never reaches this node), the service reports it as an ERROR once the wait passes the bound and then at most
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

/// A profile-1 rig that restarts at `view` with a vote in the view before
/// it, `lock` as its lock and no commit in its vote record.
async fn restarted_without_a_commit(view: u64, lock: QuorumCertificate, keys: &[BlsSecretKey], set: &ValidatorSet) -> Rig {
    let mut rig = node_in(keys, set, 0, None).await;
    let (tx, rx) = mpsc::channel::<EngineOutput>(256);
    let mut engine = ConsensusEngine::with_recovered_state(
        0,
        keys[0].clone(),
        n42_h2_consensus::EpochManager::new(set.clone()),
        1_000,
        4_000,
        tx,
        view,
        lock,
        QuorumCertificate::genesis(),
        0,
        view - 1,
    );
    engine.enable_h2_v4_signing(ID);
    engine.set_genesis_block(ID.genesis_hash);
    rig.svc.engine = engine;
    rig.svc.outputs = rx;
    rig.svc = rig
        .svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_start_record(StartRecord { intact: true, lost: false, anchor_file: false });
    rig
}

/// `count` blocks on `parent` whose headers carry gov5's layout and no QC.
fn commitless(count: u64, mut parent: B256) -> Vec<(B256, Header)> {
    (1..=count)
        .map(|number| {
            let (hash, header) = block_with_qc(number, parent, number, Vec::new());
            parent = hash;
            (hash, header)
        })
        .collect()
}

/// A member that signed and restarts before the
/// first commit has genesis as its commit, also when it built on block 1 and
/// that is its execution layer's head. It then votes for a child of block 1.
#[tokio::test]
async fn ch_a_restart_before_the_first_commit_starts_at_genesis() {
    let (keys, set) = keys(4);
    let blocks = commitless(2, ID.genesis_hash);
    for head in [0, 1, 2] {
        let mut rig = restarted_without_a_commit(2, QuorumCertificate::genesis(), &keys, &set).await;
        for (_, header) in &blocks[..head] {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Genesis, "execution head {head}");
        assert_eq!(rig.svc.engine.committed_head_pending(), 0);
        for (hash, header) in &blocks {
            rig.svc.remember_block(*hash, header);
        }
        assert_eq!(rig.svc.engine.committed_head_verdict(blocks[1].0), ChVerdict::Allow);
        assert!(rig.svc.safety_halt().is_none());
    }
}

/// Genesis never because a file is missing or cannot be read,
/// and never against what the execution layer's chain says.
#[tokio::test]
async fn ch_a_restart_starts_at_genesis_only_when_nothing_speaks_against_it() {
    let (keys, set) = keys(4);
    let good = commitless(2, ID.genesis_hash);
    let foreign = commitless(2, B256::repeat_byte(0x77));
    let bare = block(1, ID.genesis_hash);
    let zero = sibling(0, B256::ZERO);
    let on_zero = [vec![zero.clone()], commitless(2, zero.0)].concat();
    let record = StartRecord { intact: true, lost: false, anchor_file: false };
    let layer = |case: &str| match case {
        "another genesis" => foreign.clone(),
        "another genesis at height 0" => on_zero.clone(),
        "a header that does not decode" => vec![(bare.0, bare.1.clone())],
        "a gap" => good[1..].to_vec(),
        "an empty layer and an unreadable anchor" => Vec::new(),
        _ => good.clone(),
    };
    for case in [
        "no vote record",
        "an anchor file that gives nothing",
        "an empty layer and an unreadable anchor",
        "an unreadable marker",
        "another genesis",
        "another genesis at height 0",
        "a header that does not decode",
        "a gap",
    ] {
        let dir = scratch("start-rule");
        let marker = committed_head_marker::marker_path(&dir);
        let mut rig = restarted_without_a_commit(2, QuorumCertificate::genesis(), &keys, &set).await;
        for (_, header) in &layer(case) {
            hold(&rig, header);
        }
        rig.svc = match case {
            "no vote record" => rig.svc.with_start_record(StartRecord { intact: false, ..record }),
            "an anchor file that gives nothing" | "an empty layer and an unreadable anchor" => {
                rig.svc.with_start_record(StartRecord { anchor_file: true, ..record })
            }
            _ => rig.svc,
        };
        if case == "an unreadable marker" {
            std::fs::write(&marker, b"not a marker").expect("write");
        }
        rig.svc = rig.svc.with_committed_head_file(marker);
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "{case}");
        assert!(matches!(rig.svc.engine.committed_head_verdict(good[0].0), ChVerdict::Wait(_)), "{case}");
        assert!(rig.svc.safety_halt().is_none(), "{case}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    // A store that never ran with an anchor file it could not read.
    let mut rig = ruled().await;
    rig.svc = rig.svc.with_start_record(StartRecord { intact: false, lost: false, anchor_file: true });
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
}

/// What each decision about the vote floor says of the vote record.
#[test]
fn ch_the_record_is_whole_only_when_nothing_says_it_may_be_lost() {
    use crate::FloorStart::{Abstain, AbstainAfterLoss, AbstainForLock, AbstainUnder, Floor, None as NoFloor};
    let row = |floor| {
        // A value added later has to be judged here too.
        match floor {
            NoFloor | Floor(0) => false,
            Floor(_) | Abstain | AbstainAfterLoss(_) | AbstainUnder(_) | AbstainForLock(_) => true,
        }
    };
    let waits = [Abstain, AbstainAfterLoss(0), AbstainAfterLoss(100), AbstainUnder(100), AbstainForLock(100)];
    for floor in [NoFloor, Floor(0), Floor(1), Floor(100)].into_iter().chain(waits) {
        for journal in [false, true] {
            for anchor_file in [false, true] {
                let lost = row(floor);
                assert_eq!(
                    StartRecord::at_start(floor, journal, true, anchor_file),
                    StartRecord { intact: journal && !lost, lost, anchor_file },
                    "{floor:?}, journal {journal}"
                );
                assert_eq!(
                    StartRecord::at_start(floor, journal, false, anchor_file),
                    StartRecord { intact: false, lost: false, anchor_file },
                    "no directory: {floor:?}"
                );
            }
        }
    }
}

/// A start from the files in `dir`, in the validator's order: the floor is
/// decided, the record is read, the decision is written, the engine is built,
/// and the committed head is looked for on an empty execution layer.
async fn started_from(dir: &std::path::Path, operator: Option<u64>, keys: &[BlsSecretKey], set: &ValidatorSet) -> (Rig, crate::FloorStart) {
    let store = crate::ConsensusStore::open(dir).expect("a store");
    let plan = store.check_start_rules(operator, crate::start_rules::ElHead::GENESIS).expect("not refused");
    let loaded = store.load().expect("readable");
    store.begin_start(&plan).expect("written");
    let mut rig = match &loaded {
        Some(back) => {
            assert_eq!(back.last_committed_qc.view, 0, "no commit here");
            restarted_without_a_commit(back.view.max(2), back.locked_qc.clone(), keys, set).await
        }
        None => ruled_in(keys, set).await,
    };
    rig.svc = rig
        .svc
        .with_start_record(StartRecord::at_start(plan.floor, loaded.is_some(), true, false))
        .with_committed_head_file(committed_head_marker::marker_path(dir));
    rig.svc.start_committed_head().await;
    (rig, plan.floor)
}

/// Genesis is the committed head of a member whose vote record was never
/// lost: at its first start with floor 0, and at a restart before the first
/// commit. A lost record beside a checkpoint or a floor file, a floor above 0
/// and an abstention do not take it, nor does the start after that one. Such
/// a member waits for a commit of its peers.
#[tokio::test]
async fn ch_a_start_from_files_takes_genesis_only_with_a_record_never_lost() {
    use crate::FloorStart::{Abstain, AbstainAfterLoss, Floor, None as NoFloor};
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let block = commitless(1, ID.genesis_hash).remove(0);
    let vote = |dir: &std::path::Path, view| {
        let log = crate::ConsensusStore::open(dir).expect("a store").vote_log().expect("a log");
        n42_h2_consensus::VoteLogWriter::record_vote(&log, view, &QuorumCertificate::genesis()).expect("a vote");
    };
    for (case, operator, first, second, genesis) in [
        ("a first start with floor 0", Some(0), Floor(0), Floor(0), true),
        ("a whole record", None, NoFloor, NoFloor, true),
        ("a lost record beside a checkpoint", None, AbstainAfterLoss(0), AbstainAfterLoss(0), false),
        ("a lost record beside a floor file", None, AbstainAfterLoss(0), AbstainAfterLoss(0), false),
        ("a first start with a floor", Some(100), Floor(100), Floor(100), false),
        ("a first start without a floor", None, Abstain, Abstain, false),
    ] {
        let dir = tempfile::tempdir().expect("a dir");
        let dir = dir.path();
        match case {
            "a whole record" => vote(dir, 1),
            "a lost record beside a checkpoint" => {
                vote(dir, 5);
                let store = crate::ConsensusStore::open(dir).expect("a store");
                let back = store.load().expect("readable").expect("a record");
                store.save(&crate::ConsensusCheckpoint { view: 6, ..back }).expect("a checkpoint");
                std::fs::remove_file(dir.join("vote-log.bin")).expect("the log is lost");
            }
            "a lost record beside a floor file" => {
                let store = crate::ConsensusStore::open(dir).expect("a store");
                store.floor_start(Some(0), crate::start_rules::ElHead::GENESIS).expect("an earlier start");
                std::fs::remove_file(dir.join("vote-log.bin")).expect("the log is lost");
            }
            _ => {}
        }
        for (life, operator, floor) in [("first", operator, first), ("second", None, second)] {
            let (mut rig, decided) = started_from(dir, operator, &keys, &set).await;
            assert_eq!(decided, floor, "{case}, {life} start");
            let want = if genesis { CommittedHead::Genesis } else { CommittedHead::Unavailable };
            assert_eq!(rig.svc.committed_head(), want, "{case}, {life} start");
            assert!(rig.svc.safety_halt().is_none(), "{case}, {life} start");
            if !genesis {
                assert!(matches!(rig.svc.engine.committed_head_verdict(block.0), ChVerdict::Wait(_)), "{case}: no vote");
                hold(&rig, &block.1);
                rig.svc.remember_block(block.0, &block.1);
                rig.svc.engine.note_verified_commit(block.0, commit_qc(&probe, 1, block.0).1).expect("a peer's commit");
                assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: block.0, height: 1 }, "{case}: the wait ends");
            }
            // It signs before it stops, so the next start finds a journal.
            vote(dir, 7);
        }
    }
}

/// The checkpoint is gone but a commit is still on disk: as the lock of the
/// vote record, or in a header below the execution layer's head. It is the
/// committed head, and genesis is out of the question.
#[tokio::test]
async fn ch_a_commit_the_vote_record_or_the_chain_still_holds_is_the_head() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = commitless(1, ID.genesis_hash);
    let (wire, qc) = commit_qc(&probe, 1, blocks[0].0);
    let bad = header_qc(&probe.svc, &probe.keys, &[0, 1], 1, blocks[0].0, blocks[0].0);
    drop(probe);
    let one = CommittedHead::Known { hash: blocks[0].0, height: 1 };

    let mut rig = restarted_without_a_commit(2, qc, &keys, &set).await;
    hold(&rig, &blocks[0].1);
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), one, "the lock is a CommitQC");

    for (qc, head) in [(wire, one), (bad, CommittedHead::Unavailable)] {
        let mut rig = restarted_without_a_commit(4, QuorumCertificate::genesis(), &keys, &set).await;
        let two = block_with_qc(2, blocks[0].0, 2, qc);
        let three = block_with_qc(3, two.0, 3, Vec::new());
        for header in [&blocks[0].1, &two.1, &three.1] {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), head);
    }
}

/// The way back: this version writes a marker, one that
/// knows none runs for more than the walk's 1,280 blocks, then this version
/// again. The checkpoint counts and nothing waits; an old marker (or an
/// anchor) that far below on another chain is the conflict.
#[tokio::test]
async fn ch_an_old_marker_far_below_the_checkpoint_stops_no_vote() {
    let (keys, set) = keys(4);
    let blocks = super::net_tests::chain(1_400);
    let (top, _, _) = blocks.last().expect("a chain").clone();
    let probe = ruled_in(&keys, &set).await;
    let checkpoint = commit_qc(&probe, 1_500, top).1;
    drop(probe);
    for other_chain in [false, true] {
        for by_anchor in [false, true] {
            let dir = scratch("far-marker");
            let marker = committed_head_marker::marker_path(&dir);
            let halt = crate::safety_halt::evidence_path(&dir);
            let mut rig = restored_from_checkpoint(&keys, &set, checkpoint.clone()).await;
            for (_, header, _) in &blocks {
                hold(&rig, header);
            }
            let old = if other_chain { sibling(3, blocks[1].0) } else { (blocks[2].0, blocks[2].1.clone()) };
            let (wire, qc) = commit_qc(&rig, 3, old.0);
            rig.svc = rig.svc.with_safety_halt_file(halt.clone());
            rig.svc = if by_anchor {
                rig.svc.with_start_anchor(qc, vec![old.clone()])
            } else {
                // The layer serves the marker's block by hash.
                rig.svc.engine.note_header_link(old.0, 3, old.1.parent_hash).expect("link");
                write_marker(&marker, old.0, wire);
                rig.svc.with_committed_head_file(marker)
            };
            rig.svc.start_committed_head().await;
            assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: top, height: 1_400 });
            // The row alone proves nothing: votes wait, the headers decide.
            assert_eq!(rig.svc.engine.committed_head_pending(), 0);
            assert_eq!(rig.svc.engine.committed_head_aside().len(), usize::from(other_chain));
            assert!(rig.svc.safety_halt().is_none());
            let (child, header, _) = block(1_401, top);
            rig.svc.remember_block(child, &header);
            assert_eq!(rig.svc.engine.committed_head_verdict(child) == ChVerdict::Allow, !other_chain);
            look_for_links(&mut rig).await;
            assert_eq!(rig.svc.safety_halt().is_some(), other_chain);
            assert_eq!(rig.svc.engine.committed_head_verdict(child) == ChVerdict::Allow, !other_chain);
            assert_eq!(crate::safety_halt::load(&halt).is_some_and(|h| h.evidence().is_some()), other_chain, "evidence written");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// A header missing on the way down to genesis is waited for AND
/// fetched: the execution layer first, then every peer by hash. Not on the
/// first miss (a block's own body is usually on its way), and not in a pull.
#[tokio::test]
async fn ch_a_missing_header_is_asked_of_the_peers_by_hash() {
    let (keys, set) = keys(4);
    let mut peer = node_in(&keys, &set, 1, None).await;
    let blocks = commitless(2, ID.genesis_hash);
    let mut rig = node_in(&keys, &set, 0, Some(peer.addr.clone())).await;
    within(async {
        let connect = async {
            while rig.svc.transport.connected_peer_ids().is_empty() {
                rig.svc.step().await.expect("a step");
            }
        };
        let serve = async { while peer.svc.step().await.is_ok() {} };
        tokio::select! {
            () = connect => {}
            () = serve => panic!("the peer stopped"),
        }
    })
    .await;
    rig.svc.engine.enable_committed_head_rule();
    rig.svc.engine.set_committed_head_genesis().expect("genesis");
    // The lock names block 2; its parent is nowhere here.
    let lock = QuorumCertificate { view: 1, block_hash: blocks[1].0, ..QuorumCertificate::genesis() };
    rig.svc.engine.adopt_verified_qc(&lock);
    rig.svc.remember_block(blocks[1].0, &blocks[1].1);
    let missing = blocks[0].0;
    assert_eq!(rig.svc.engine.committed_head_missing_link(), Some(missing));
    let asked = |rig: &Rig| rig.svc.body_requested_at.contains_key(&missing);
    let a_second_later = |rig: &mut Rig| {
        let (hash, at) = rig.svc.committed_head_link_miss.expect("missed");
        rig.svc.committed_head_link_miss = at.checked_sub(std::time::Duration::from_secs(1)).map(|at| (hash, at));
    };
    rig.svc.catch_up = None;
    rig.svc.fill_committed_head_links().await;
    assert!(!asked(&rig), "the first miss");
    rig.svc.fill_committed_head_links().await;
    assert!(!asked(&rig), "within the second");
    a_second_later(&mut rig);
    rig.svc.fill_committed_head_links().await;
    assert!(asked(&rig), "still missing a second later");
    rig.svc.remember_block(missing, &blocks[0].1);
    assert_eq!(rig.svc.engine.committed_head_verdict(blocks[1].0), ChVerdict::Allow, "and the wait ends");
}

/// A source that cannot be read or does not verify, beside one that does:
/// an error line and no wait, the verified one counts.
#[tokio::test]
async fn ch_an_unreadable_source_beside_a_verified_one_makes_nothing_wait() {
    let (keys, set) = keys(4);
    let blocks = commitless(1, ID.genesis_hash);
    let probe = ruled_in(&keys, &set).await;
    let (wire, qc) = commit_qc(&probe, 1, blocks[0].0);
    let bad_anchor = {
        let wire = header_qc(&probe.svc, &probe.keys, &[0, 1], 9, blocks[0].0, blocks[0].0);
        wire_bridge::qc_to_engine(&n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("qc"), 4, "test").expect("qc")
    };
    drop(probe);
    let two = block_with_qc(2, blocks[0].0, 2, wire);
    let three = block_with_qc(3, two.0, 3, Vec::new());
    for (bad, good) in [("marker", "checkpoint"), ("anchor", "checkpoint"), ("marker", "chain"), ("anchor", "chain")] {
        let dir = scratch("unreadable-beside");
        let marker = committed_head_marker::marker_path(&dir);
        let mut rig = if good == "checkpoint" {
            restored_from_checkpoint(&keys, &set, qc.clone()).await
        } else {
            restarted_without_a_commit(4, QuorumCertificate::genesis(), &keys, &set).await
        };
        for header in [&blocks[0].1, &two.1, &three.1] {
            hold(&rig, header);
        }
        rig.svc = if bad == "marker" {
            std::fs::write(&marker, b"N42CHD02 of a later version").expect("write");
            rig.svc.with_committed_head_file(marker)
        } else {
            rig.svc
                .with_start_record(StartRecord { intact: true, lost: false, anchor_file: true })
                .with_start_anchor(bad_anchor.clone(), Vec::new())
        };
        rig.svc.start_committed_head().await;
        let case = format!("{bad} unreadable, {good} good");
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[0].0, height: 1 }, "{case}");
        assert_eq!(rig.svc.engine.committed_head_pending(), 0, "{case}");
        rig.svc.fill_committed_head_links().await;
        rig.svc.remember_block(two.0, &two.1);
        assert_eq!(rig.svc.engine.committed_head_verdict(two.0), ChVerdict::Allow, "{case}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Lets the service look for links, as its steps do, without the second
/// between two questions.
async fn look_for_links(rig: &mut Rig) {
    for _ in 0..60 {
        rig.svc.committed_head_link_miss = None;
        rig.svc.fill_committed_head_links().await;
    }
}

/// An old marker beside a checkpoint (a version without markers ran in
/// between) makes nothing wait at any distance, 1,280 blocks and more. The live
/// commits then move the marker up.
#[tokio::test]
async fn ch_a_marker_at_any_distance_below_the_checkpoint_stops_nothing() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    for gap in [1_280u64, 1_281, 1_282, 3_000] {
        let dir = scratch(&format!("marker-gap-{gap}"));
        let marker = committed_head_marker::marker_path(&dir);
        let blocks = super::net_tests::chain(gap + 3);
        let (low, top) = (&blocks[0], &blocks[gap as usize]);
        write_marker(&marker, low.0, commit_qc(&probe, 2, low.0).0);
        for life in 0..2u64 {
            let at = gap as usize + life as usize;
            let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 5_000, top.0).1).await;
            rig.svc = rig.svc.with_committed_head_file(marker.clone());
            for (_, header, _) in &blocks[..=at] {
                hold(&rig, header);
            }
            rig.svc.start_committed_head().await;
            look_for_links(&mut rig).await;
            let (next, header, _) = &blocks[at + 1];
            rig.svc.remember_block(*next, header);
            assert_eq!(rig.svc.engine.committed_head_verdict(*next), ChVerdict::Allow, "gap {gap}, life {life}");
            assert_eq!(rig.svc.engine.committed_head_pending(), 0);
            let live = commit_qc(&rig, 5_001 + life, *next).1;
            rig.svc.engine.note_verified_commit(*next, live.clone()).expect("commit");
            assert!(rig.svc.commit_committed_head(*next, &live));
            let written = committed_head_marker::read(&marker).expect("readable").expect("a marker");
            assert_eq!(written.hash, *next, "gap {gap}, life {life}: the marker moves up");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Marker and checkpoint both far below the execution layer: a member that
/// stopped right after a pull. The commit in the layer's head header is the
/// head at once, without any new commit.
#[tokio::test]
async fn ch_a_layer_far_above_marker_and_checkpoint_gives_the_head() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    for gap in [1_270u64, 1_400] {
        let dir = scratch(&format!("layer-gap-{gap}"));
        let marker = committed_head_marker::marker_path(&dir);
        let blocks = commitless(gap, ID.genesis_hash);
        let (low, below) = (&blocks[0], &blocks[gap as usize - 1]);
        let (wire, qc) = commit_qc(&probe, 2, low.0);
        write_marker(&marker, low.0, wire);
        let head = block_with_qc(gap + 1, below.0, 5_001, commit_qc(&probe, 5_000, below.0).0);
        let mut rig = restored_from_checkpoint(&keys, &set, qc).await;
        rig.svc = rig.svc.with_committed_head_file(marker);
        for (_, header) in blocks.iter().chain([&head]) {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: below.0, height: gap }, "gap {gap}");
        assert_eq!(rig.svc.engine.committed_head_pending(), 0);
        let next = block_with_qc(gap + 2, head.0, 5_002, Vec::new());
        rig.svc.remember_block(next.0, &next.1);
        look_for_links(&mut rig).await;
        assert_eq!(rig.svc.engine.committed_head_verdict(next.0), ChVerdict::Allow, "gap {gap}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The same while running: a verified commit more than 1,280 blocks above C
/// counts at once; votes on it wait until the execution layer's chain or the
/// headers say whether the old C is below it.
#[tokio::test]
async fn ch_a_commit_far_above_the_head_while_running_counts() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = super::net_tests::chain(1_401);
    let (top, top_header, _) = &blocks[1_399];
    let (next, next_header, _) = &blocks[1_400];
    for case in ["its chain", "another chain", "not held"] {
        let low = if case == "another chain" { sibling(1, B256::ZERO) } else { (blocks[0].0, blocks[0].1.clone()) };
        let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 2, low.0).1).await;
        hold(&rig, &low.1);
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: low.0, height: 1 });
        if case != "not held" {
            for (_, header, _) in &blocks[..1_400] {
                hold(&rig, header);
            }
        }
        rig.svc.remember_block(*top, top_header);
        rig.svc.remember_block(*next, next_header);
        rig.svc.engine.note_verified_commit(*top, commit_qc(&probe, 5_000, *top).1).expect("commit");
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: *top, height: 1_400 }, "{case}");
        assert!(matches!(rig.svc.engine.committed_head_verdict(*next), ChVerdict::Wait(_)), "{case}");
        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert!(rig.svc.safety_halt().is_none(), "{case}: a row alone");
        look_for_links(&mut rig).await;
        assert_eq!(rig.svc.engine.committed_head_aside().len(), usize::from(case == "not held"), "{case}");
        assert_eq!(rig.svc.safety_halt().is_some(), case == "another chain", "{case}");
        assert_eq!(rig.svc.engine.committed_head_verdict(*next) == ChVerdict::Allow, case == "its chain", "{case}");
        if case == "not held" {
            for (_, header, _) in &blocks[..1_400] {
                hold(&rig, header);
            }
            rig.svc.committed_head_looked = None;
            look_for_links(&mut rig).await;
            assert_eq!(rig.svc.engine.committed_head_verdict(*next), ChVerdict::Allow, "held since");
        }
    }
}

/// The highest source has no header here: the lower one counts, and the lock
/// (what is written before the next signature too) is the higher one's QC. Its
/// header makes it the head; a vote for its child goes once the headers show
/// it on the lower one.
#[tokio::test]
async fn ch_a_source_without_its_header_raises_the_lock_and_holds_votes_until_it_is_shown() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = super::net_tests::chain(5);
    let dir = scratch("no-header");
    let marker = committed_head_marker::marker_path(&dir);
    let (wire, high) = commit_qc(&probe, 7, blocks[3].0);
    write_marker(&marker, blocks[3].0, wire);
    let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 2, blocks[0].0).1).await;
    for (_, header, _) in &blocks[..2] {
        hold(&rig, header);
    }
    rig.svc = rig.svc.with_committed_head_file(marker);
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[0].0, height: 1 });
    assert_eq!(rig.svc.engine.committed_head_pending(), 1);
    assert_eq!(rig.svc.engine.locked_qc(), &high);
    assert_eq!(rig.svc.engine.persistable_lock(), &high, "written although its block is not durable here");
    assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[0].0), ChVerdict::Wait(_)), "not shown to extend it");
    rig.svc.remember_block(blocks[4].0, &blocks[4].1);
    assert!(matches!(rig.svc.engine.committed_head_verdict(blocks[4].0), ChVerdict::Wait(_)), "its child, not shown on the checkpoint's yet");
    assert_eq!(rig.svc.engine.committed_head_missing_link(), Some(blocks[3].0), "fetched");
    rig.svc.remember_block(blocks[3].0, &blocks[3].1);
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[3].0, height: 4 });
    rig.svc.remember_block(blocks[2].0, &blocks[2].1);
    assert_eq!(rig.svc.engine.committed_head_verdict(blocks[4].0), ChVerdict::Allow, "shown");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A verified commit X (height 200) waits for its link when a pull with an
/// anchor above it stops at block 3. A block pulled without a certificate of
/// its own does not make X a lower commit: a fork at 4 is held, and refused
/// once the links are here. The same for the pull's anchor.
#[tokio::test]
async fn ch_a_pull_that_stops_below_a_waiting_commit_does_not_drop_it() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = commitless(400, ID.genesis_hash);
    let at = |number: usize| &blocks[number - 1];
    let fork = block_with_qc(4, at(3).0, 450, Vec::new());
    let anchor = commit_qc(&probe, 400, at(400).0).1;
    for (x_verified, x_header) in [(true, true), (true, false), (false, false)] {
        let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 2, at(1).0).1).await;
        hold(&rig, &at(1).1);
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: at(1).0, height: 1 });
        if x_header {
            rig.svc.note_committed_head_link(at(200).0, &at(200).1);
        }
        if x_verified {
            let x = commit_qc(&probe, 300, at(200).0).1;
            rig.svc.engine.note_verified_commit(x.block_hash, x).expect("X");
        }
        for (hash, header) in &blocks[1..3] {
            rig.svc.note_committed_head_sync(*hash, header, anchor.clone());
        }
        rig.svc.note_committed_head_link(fork.0, &fork.1);
        let what = format!("X verified {x_verified}, its header {x_header}");
        assert!(matches!(rig.svc.engine.committed_head_verdict(fork.0), ChVerdict::Wait(_)), "{what}");
        assert!(matches!(rig.svc.engine.committed_head_child_verdict(fork.0), ChVerdict::Wait(_)), "{what}");
        let waits: Vec<B256> = rig.svc.engine.committed_head_pending_commits().into_iter().map(|(hash, _)| hash).collect();
        let is_head = rig.svc.committed_head() == CommittedHead::Known { hash: at(200).0, height: 200 };
        assert!(!x_verified || is_head || waits.contains(&at(200).0), "{what}: X still waits, or is C");
        assert!(waits.contains(&at(400).0), "{what}: so does the anchor");
        for (hash, header) in &blocks[3..] {
            rig.svc.note_committed_head_link(*hash, header);
        }
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: at(400).0, height: 400 }, "{what}");
        assert_eq!((rig.svc.engine.committed_head_pending(), rig.svc.engine.committed_head_aside().len()), (0, 0));
        assert!(matches!(rig.svc.engine.committed_head_verdict(fork.0), ChVerdict::Refuse(_)), "{what}");
        assert!(rig.svc.safety_halt().is_none());
    }
}

/// A pull that goes on below its anchor is no stand; one that stops is.
#[tokio::test]
async fn ch_the_wait_alarm_counts_from_the_last_move_of_the_head() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = commitless(4, ID.genesis_hash);
    let anchor = commit_qc(&probe, 400, B256::repeat_byte(0x40)).1;
    let mut rig = ruled_in(&keys, &set).await;
    rig.svc.start_committed_head().await;
    let t0 = std::time::Instant::now();
    for (at, (hash, header)) in blocks.iter().enumerate() {
        rig.svc.note_committed_head_sync(*hash, header, anchor.clone());
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: *hash, height: at as u64 + 1 });
        assert_eq!(rig.svc.engine.committed_head_pending(), 1, "the anchor waits");
        assert!(!rig.svc.report_committed_head_wait(t0 + at as u32 * committed_head::CH_WAIT_ALERT), "block {}", at + 1);
    }
    assert!(rig.svc.report_committed_head_wait(t0 + 4 * committed_head::CH_WAIT_ALERT));
}

/// The proposal of `block` in the view the rig is in, held and executed:
/// the Round-1 votes it gets.
async fn votes_on(rig: &mut Rig, block: &(B256, Header), justify: QuorumCertificate) -> usize {
    let (view, leader) = (rig.svc.engine.current_view(), rig.svc.engine.current_leader_index());
    let message = n42_h2_primitives::consensus::h2_v4_proposal_signing_message(ID, view, block.0, B256::ZERO);
    let proposal = n42_h2_primitives::consensus::Proposal {
        view,
        block_hash: block.0,
        justify_qc: justify,
        proposer: leader,
        signature: rig.keys[leader as usize].sign_h2_v4(&message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    };
    rig.svc.remember_block(block.0, &block.1);
    let _ = rig.svc.engine.process_event(ConsensusEvent::Message(n42_h2_primitives::consensus::ConsensusMessage::Proposal(proposal)));
    rig.svc.engine.remember_header_view(block.0, view);
    let _ = rig.svc.engine.header_known(block.0, block.1.parent_hash);
    let _ = rig.svc.engine.process_event(ConsensusEvent::BlockImported(block.0));
    // The block's links, which the vote may wait for.
    rig.svc.fill_committed_head_links().await;
    std::iter::from_fn(|| rig.svc.outputs.try_recv().ok())
        .filter(|out| matches!(out, EngineOutput::SendToValidator(_, n42_h2_primitives::consensus::ConsensusMessage::Vote(vote)) if vote.block_hash == block.0))
        .count()
}

/// The marker names C = 1, the lock is at 205 and its header chain names the
/// commit of X = 200. The start asks for the headers of the lock's chain at
/// once and takes the commit in them; a fork at 4 gets no
/// vote before (by the lock) or after, and votes go on.
#[tokio::test]
async fn ch_a_start_reads_the_headers_from_the_lock_down_for_commits() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let mut chain = commitless(200, ID.genesis_hash);
    let x = chain[199].0;
    chain.push(block_with_qc(201, x, 201, commit_qc(&probe, 200, x).0));
    chain.extend((202..=205u64).fold(Vec::new(), |mut up: Vec<(B256, Header)>, number| {
        let parent = up.last().unwrap_or(&chain[200]).0;
        up.push(block_with_qc(number, parent, number, Vec::new()));
        up
    }));
    let lock = round1_qc(&probe, &set, 205, chain[204].0);
    for fork_proposed in [true, false] {
        let mut peer = node_in(&keys, &set, 1, None).await;
        let mut rig = node_in(&keys, &set, 0, Some(peer.addr.clone())).await;
        within(async {
            let connect = async {
                while rig.svc.transport.connected_peer_ids().is_empty() {
                    rig.svc.step().await.expect("a step");
                }
            };
            let serve = async { while peer.svc.step().await.is_ok() {} };
            tokio::select! {
                () = connect => {}
                () = serve => panic!("the peer stopped"),
            }
        })
        .await;
        // The first view past the lock that this member does not lead.
        let view = (206..).find(|view| rig.svc.engine.leader_public_key_for_view(*view) != Some(keys[0].public_key())).expect("a view");
        let (tx, rx) = mpsc::channel::<EngineOutput>(1024);
        let epochs = n42_h2_consensus::EpochManager::new(set.clone());
        let mut engine = ConsensusEngine::with_recovered_state(
            0, keys[0].clone(), epochs, 60_000, 120_000, tx, view, lock.clone(), QuorumCertificate::genesis(), 0, 205,
        );
        engine.enable_h2_v4_signing(ID);
        engine.set_genesis_block(ID.genesis_hash);
        (rig.svc.engine, rig.svc.outputs) = (engine, rx);
        rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1).with_start_record(StartRecord { intact: true, lost: false, anchor_file: false });
        rig.svc.catch_up = None;
        let dir = scratch("lock-far-above");
        let marker = committed_head_marker::marker_path(&dir);
        write_marker(&marker, chain[0].0, commit_qc(&probe, 1, chain[0].0).0);
        rig.svc = rig.svc.with_committed_head_file(marker);
        for (_, header) in &chain[..3] {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: chain[0].0, height: 1 });

        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert!(rig.svc.body_requested_at.contains_key(&chain[204].0), "the lock's block, at once");
        let fork = block_with_qc(4, chain[2].0, view, Vec::new());
        if fork_proposed {
            assert_eq!(votes_on(&mut rig, &fork, round1_qc(&probe, &set, 3, chain[2].0)).await, 0, "by the lock");
        }
        rig.svc.remember_block(fork.0, &fork.1);

        for number in (200..=205usize).rev() {
            assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: chain[0].0, height: 1 }, "before {number}");
            rig.svc.remember_block(chain[number - 1].0, &chain[number - 1].1);
            rig.svc.committed_head_looked = None;
            rig.svc.fill_committed_head_links().await;
        }
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: x, height: 200 });
        assert!(matches!(rig.svc.engine.committed_head_verdict(fork.0), ChVerdict::Wait(_) | ChVerdict::Refuse(_)));
        assert!(rig.svc.committed_head_lock.is_none(), "done");
        let next = block_with_qc(206, chain[204].0, view, Vec::new());
        // One proposal a view: the fork's was this one's.
        if !fork_proposed {
            rig.svc.remember_block(next.0, &next.1);
            assert!(matches!(rig.svc.engine.committed_head_verdict(next.0), ChVerdict::Wait(_)), "X is not shown on C");
            for (_, header) in &chain {
                hold(&rig, header);
            }
            look_for_links(&mut rig).await;
            assert_eq!(votes_on(&mut rig, &next, lock.clone()).await, 1, "votes go on");
        }
    }
}

/// A member that went down after a certificate at 205 without its block: it
/// commit-voted in view `voted` for a block it held, C = 1 is in the marker,
/// X = 200 is on no file. Restarted from its files, with a
/// peer that holds nothing; its layer has the chain up to `held`. Returns it
/// with the chain up to 205, where the child of each of `commits` carries its
/// commit QC and 203 one that does not verify.
async fn restarted_after_a_far_certificate(voted: u64, held: usize, commits: &[u64]) -> (Rig, Rig, Vec<(B256, Header)>) {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let (schedule, rules) = super::unnamed_tests::chain_rules(&keys, 1);
    let mut chain: Vec<(B256, Header)> = Vec::new();
    for number in 1..=205 {
        let parent = chain.last().map_or(ID.genesis_hash, |block| block.0);
        let qc = match number {
            _ if commits.contains(&(number - 1)) => commit_qc(&probe, number - 1, parent).0,
            203 => header_qc(&probe.svc, &probe.keys, &[0, 1, 2], 202, parent, B256::repeat_byte(0x77)),
            _ => Vec::new(),
        };
        let above = chain.last().map(|block| &block.1);
        let mut header = super::unnamed_tests::unsealed(&schedule, parent, above, number, 0);
        header.extra_data = n42_h2_consensus::HeaderExtra { view: number, qc, seal: Some([0; n42_h2_consensus::EXTRA_SEAL_LEN]) }.encode();
        let leader = (0..4).find(|index| schedule.proposer(number).is_some_and(|leads| leads.bls_public_key == keys[*index].public_key()));
        n42_h2_consensus::seal_header(&mut header, &keys[leader.expect("a leader")]).expect("sealed");
        chain.push((header.hash_slow(), header));
    }
    let leads = |index: usize, view: u64| probe.svc.engine.leader_public_key_for_view(view) == Some(keys[index].public_key());
    let me = (0..4).find(|index| ![voted, 206].iter().any(|view| leads(*index, *view))).expect("a follower");
    let files = tempfile::tempdir().expect("a dir");
    let dir = files.path();
    let store = || crate::ConsensusStore::open(dir).expect("a store");
    let engine = |view, lock, voted, commit_voted| {
        let (tx, rx) = mpsc::channel::<EngineOutput>(1024);
        let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
            me as u32,
            keys[me].clone(),
            n42_h2_consensus::EpochManager::new(set.clone()),
            60_000,
            120_000,
            tx,
            view,
            lock,
            QuorumCertificate::genesis(),
            0,
            voted,
            commit_voted,
            Arc::new(store().vote_log().expect("a log")),
        );
        engine.enable_h2_v4_signing(ID);
        engine.set_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
        engine.set_genesis_block(ID.genesis_hash);
        (engine, rx)
    };
    // Its first life.
    {
        let (mut e, mut rx) = engine(voted, QuorumCertificate::genesis(), 0, 0);
        let block = chain[voted as usize - 1].0;
        e.process_event(ConsensusEvent::BlockImported(block)).expect("the import");
        e.process_event(ConsensusEvent::BlockDurable(block)).expect("durable");
        let prepare = n42_h2_primitives::consensus::PrepareQC { view: voted, block_hash: block, qc: round1_qc(&probe, &set, voted, block) };
        e.process_event(ConsensusEvent::Message(n42_h2_primitives::consensus::ConsensusMessage::PrepareQC(prepare)))
            .expect("the PrepareQC");
        let far = round1_qc(&probe, &set, 205, chain[204].0);
        let entered = e.adopt_qc_by(&far, n42_h2_consensus::QcCarrier::AboveView).expect("the entry is written");
        assert!(entered.lock_moved());
        let commit_votes = std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|out| matches!(out, EngineOutput::SendToValidator(_, n42_h2_primitives::consensus::ConsensusMessage::CommitVote(_))))
            .count();
        assert_eq!((commit_votes, e.current_view()), (1, 206));
    }
    // The files alone.
    let (back, entries) = {
        let store = store();
        (store.load().expect("it starts").expect("a record"), store.entry_certificates().expect("the entries"))
    };
    assert_eq!((back.locked_qc.view, back.last_commit_voted_view, back.view), (voted, voted, 206), "the lock of its last commit vote");
    let mut peer = node_in(&keys, &set, (me + 1) % 4, None).await;
    let mut rig = node_in(&keys, &set, me, None).await;
    // The blocks that come are judged by the chain's rules, as on a node.
    rig.svc = rig.svc.with_header_profile(HeaderProfile::Gov5H2).with_header_rules(rules.clone());
    peer.svc = peer.svc.with_header_profile(HeaderProfile::Gov5H2).with_header_rules(rules);
    super::unnamed_tests::judge_blocks_of(&mut rig);
    rig.svc.transport.dial(peer.addr.clone()).expect("dial");
    within(async {
        let connect = async {
            while rig.svc.transport.connected_peer_ids().is_empty() {
                rig.svc.step().await.expect("a step");
            }
        };
        let serve = async { while peer.svc.step().await.is_ok() {} };
        tokio::select! {
            () = connect => {}
            () = serve => panic!("the peer stopped"),
        }
    })
    .await;
    let (mut e, rx) = engine(back.view, back.locked_qc, back.last_voted_view, back.last_commit_voted_view);
    e.restore_entry_certificates(entries);
    assert_eq!(e.withheld_entry_qc().map(|qc| (qc.view, qc.block_hash)), Some((205, chain[204].0)), "no lock, but wanted");
    (rig.svc.engine, rig.svc.outputs) = (e, rx);
    let marker = committed_head_marker::marker_path(dir);
    write_marker(&marker, chain[0].0, commit_qc(&probe, 1, chain[0].0).0);
    rig.svc = rig
        .svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_start_record(StartRecord { intact: true, lost: false, anchor_file: false })
        .with_block_journal(crate::block_journal::BlockJournal::open(dir).expect("a journal"))
        .with_committed_head_file(marker);
    rig.svc.catch_up = None;
    for (_, header) in &chain[..held] {
        hold(&rig, header);
    }
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: chain[0].0, height: 1 });
    (rig, peer, chain)
}

/// Steps `rig` beside its peer until `done`, looking each time.
async fn pull_until(rig: &mut Rig, peer: &mut Rig, done: impl Fn(&Rig) -> bool) {
    within(async {
        while !done(rig) {
            rig.svc.committed_head_looked = None;
            tokio::select! {
                step = rig.svc.step() => { step.expect("a step"); }
                step = peer.svc.step() => { step.expect("a step"); }
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    })
    .await;
}

/// It last commit-voted in view 1. The certificate's block and the headers
/// below it are fetched from the peer, and the commit in them is the committed
/// head, not the one that does not verify. A header under another's hash
/// changes nothing. The certificate is not the lock, nor what a proposal
/// extends, before or after.
#[tokio::test]
async fn ch_a_start_takes_the_commit_in_the_headers_below_a_withheld_certificate() {
    let (mut rig, mut peer, chain) = restarted_after_a_far_certificate(1, 3, &[200]).await;
    let withheld = |rig: &Rig| {
        rig.svc.engine.withheld_entry_qc().is_some_and(|qc| qc.block_hash == chain[204].0)
            && rig.svc.engine.locked_qc().block_hash != chain[204].0
            && rig.svc.engine.proposal_parent() != chain[204].0
    };
    assert!(withheld(&rig));
    hold(&peer, &chain[204].1);
    let below = chain[203].0;
    pull_until(&mut rig, &mut peer, |rig| rig.svc.body_requested_at.contains_key(&below)).await;
    assert!(withheld(&rig));
    assert_eq!(rig.svc.engine.locked_qc().view, 1, "the lock of its last commit vote");

    // Another block's header in answer, on another chain with a commit of it.
    let other = block_with_qc(3, chain[1].0, 3, Vec::new());
    let wrong = block_with_qc(204, other.0, 204, commit_qc(&rig, 203, other.0).0);
    let rlp = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&wrong.1, &[], &[], None));
    let from = rig.svc.transport.connected_peer_ids()[0];
    let road = n42_h2_net::BodyRoad::Fetched { peer: from, hash: below };
    let refused = TransportEvent::BodyRefused { peer: from, road, block_hash: Some(wrong.0), reason: "another block".into() };
    for event in [TransportEvent::BlockFetched { peer: from, hash: below, reply: Ok(chunk(&rlp)) }, refused] {
        rig.svc.handle_transport_event(event).expect("taken");
    }
    rig.svc.committed_head_looked = None;
    rig.svc.fill_committed_head_links().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: chain[0].0, height: 1 });
    assert!(rig.svc.safety_halt().is_none());

    for (_, header) in &chain[3..204] {
        hold(&peer, header);
    }
    pull_until(&mut rig, &mut peer, |rig| rig.svc.committed_head() == CommittedHead::Known { hash: chain[199].0, height: 200 }).await;
    assert!(withheld(&rig));
    assert_eq!((rig.svc.engine.locked_qc().view, rig.svc.engine.locked_qc().block_hash), (200, chain[199].0), "the commit's own QC");
    assert!(rig.svc.safety_halt().is_none());
}

/// The peer has all but the certificate's block, which it never sends: the
/// headers from the lock's block down are fetched and read all the same.
#[tokio::test]
async fn ch_a_withheld_certificate_nobody_answers_for_stops_nothing() {
    let (mut rig, mut peer, chain) = restarted_after_a_far_certificate(200, 3, &[150, 200]).await;
    for (_, header) in &chain[3..200] {
        hold(&peer, header);
    }
    pull_until(&mut rig, &mut peer, |rig| rig.svc.committed_head() == CommittedHead::Known { hash: chain[149].0, height: 150 }).await;
    assert!(rig.svc.body_requested_at.contains_key(&chain[204].0), "asked for");
    assert!(rig.svc.committed_head_withheld.is_some(), "and still looked for");
    assert!(rig.svc.engine.withheld_entry_qc().is_some());
}

/// A header may name any committed ancestor. A commit QC of block 1 or 3 in
/// the first header read does not end the walk: 201 names 200.
#[tokio::test]
async fn ch_a_header_that_names_an_old_commit_does_not_end_a_walk() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    for (old, below) in [(1usize, "a withheld certificate"), (3, "a withheld certificate"), (1, "the lock"), (3, "the lock"), (3, "the layer's head")] {
        let mut chain = commitless(200, ID.genesis_hash);
        let x = chain[199].0;
        chain.push(block_with_qc(201, x, 201, commit_qc(&probe, 200, x).0));
        for number in 202..=205 {
            let parent = chain[number as usize - 2].0;
            let qc = if number == 205 { commit_qc(&probe, old as u64, chain[old - 1].0).0 } else { Vec::new() };
            chain.push(block_with_qc(number, parent, number, qc));
        }
        let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 1, chain[0].0).1).await;
        let held = if below == "the layer's head" { 205 } else { 3 };
        for (_, header) in &chain[..held] {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        if held == 3 {
            let far = committed_head::HeadWalk::new(chain[204].0, 205);
            if below == "the lock" {
                let lock = round1_qc(&probe, &set, 205, chain[204].0);
                assert!(rig.svc.engine.adopt_qc_by(&lock, n42_h2_consensus::QcCarrier::AboveView).expect("the entry").lock_moved());
                rig.svc.committed_head_lock = Some(far);
            } else {
                rig.svc.committed_head_withheld = Some(far);
            }
        }
        for (hash, header) in &chain[3..] {
            rig.svc.remember_block(*hash, header);
        }
        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: x, height: 200 }, "{old} named below {below}");
        assert!(rig.svc.safety_halt().is_none());
        assert!(rig.svc.committed_head_withheld.is_none(), "over at the parent's commit");
    }
}

/// A lock more links above the committed head than the rule follows is
/// reported, whatever the execution layer holds; one within them is not.
#[tokio::test]
async fn ch_a_lock_too_far_above_the_head_is_reported() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let chain = commitless(1_300, ID.genesis_hash);
    for (lock, reported) in [(1_200u64, false), (1_300, true)] {
        let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 1, chain[0].0).1).await;
        for (_, header) in &chain[..3] {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        let qc = round1_qc(&probe, &set, lock, chain[lock as usize - 1].0);
        assert!(rig.svc.engine.adopt_qc_by(&qc, n42_h2_consensus::QcCarrier::AboveView).expect("the entry").lock_moved());
        for (hash, header) in &chain[..lock as usize] {
            rig.svc.remember_block(*hash, header);
        }
        assert_eq!((rig.svc.engine.committed_head_pending(), rig.svc.committed_head_layer.is_some()), (0, false));
        let t0 = std::time::Instant::now();
        assert!(!rig.svc.report_committed_head_wait(t0));
        assert_eq!(rig.svc.report_committed_head_wait(t0 + committed_head::CH_WAIT_ALERT), reported, "lock at {lock}");
    }
}

/// A missing header is asked of one peer, and of the next at the first look
/// after the request interval, whether the first answered or not.
#[tokio::test]
async fn ch_a_header_below_a_certificate_is_asked_of_one_peer_at_a_time() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let chain = commitless(3, ID.genesis_hash);
    let mut servers = [node_in(&keys, &set, 1, None).await, node_in(&keys, &set, 2, None).await];
    let mut rig = node_in(&keys, &set, 0, Some(servers[0].addr.clone())).await;
    rig.svc.transport.dial(servers[1].addr.clone()).expect("dial");
    within(async {
        let [one, two] = &mut servers;
        while rig.svc.transport.connected_peer_ids().len() < 2 {
            tokio::select! {
                _ = one.svc.transport.next_event() => {}
                _ = two.svc.transport.next_event() => {}
                _ = rig.svc.transport.next_event() => {}
            }
        }
    })
    .await;
    rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    rig.svc.engine.set_genesis_block(ID.genesis_hash);
    rig.svc.engine.note_verified_commit(chain[0].0, commit_qc(&probe, 1, chain[0].0).1).expect("commit");
    rig.svc.engine.note_header_link(chain[0].0, 1, ID.genesis_hash).expect("link");
    rig.svc.catch_up = None;
    rig.svc.committed_head_withheld = Some(committed_head::HeadWalk::new(chain[2].0, 3));
    let mut asked = Vec::new();
    for _ in 0..2 {
        // Twice: the second look is within the interval.
        for _ in 0..2 {
            rig.svc.committed_head_looked = None;
            rig.svc.fill_committed_head_links().await;
        }
        let [one, two] = &mut servers;
        let until = tokio::time::Instant::now() + Duration::from_millis(500);
        while tokio::time::Instant::now() < until {
            let (server, event) = tokio::select! {
                event = one.svc.transport.next_event() => (1, event),
                event = two.svc.transport.next_event() => (2, event),
                event = rig.svc.transport.next_event() => (0, event),
                () = tokio::time::sleep_until(until) => break,
            };
            // Never answered.
            if matches!(event, Some(TransportEvent::BlockRequest { hash, .. }) if hash == chain[2].0) {
                asked.push(server);
            }
        }
        rig.svc.body_requested_at.clear();
    }
    asked.sort_unstable();
    assert_eq!(asked, [1, 2], "one peer each time, not the same");
}

/// The walk below a withheld certificate ends at the lock's block.
#[tokio::test]
async fn ch_the_walk_below_a_withheld_certificate_ends_at_the_locks_block() {
    let (mut rig, _peer, chain) = restarted_after_a_far_certificate(200, 3, &[]).await;
    for (hash, header) in &chain {
        rig.svc.remember_block(*hash, header);
    }
    // The lock's own walk goes on from there.
    rig.svc.committed_head_lock = None;
    rig.svc.committed_head_looked = None;
    rig.svc.fill_committed_head_links().await;
    assert!(rig.svc.committed_head_withheld.is_none(), "five headers, not two hundred");
    assert!(rig.svc.engine.withheld_entry_qc().is_some());
}

/// A commit decided at or above a withheld certificate's view ends its walk.
#[tokio::test]
async fn ch_a_later_commit_ends_the_walk_below_a_withheld_certificate() {
    for view in [204u64, 206] {
        let (mut rig, _peer, chain) = restarted_after_a_far_certificate(1, 3, &[200]).await;
        let block = block_with_qc(206, chain[204].0, 206, Vec::new());
        let commit_qc = commit_qc(&rig, view, block.0).1;
        let decide = n42_h2_primitives::consensus::Decide { view, block_hash: block.0, commit_qc, validator_changes_hash: B256::ZERO };
        let _ = rig.svc.engine.process_event(ConsensusEvent::Message(n42_h2_primitives::consensus::ConsensusMessage::Decide(decide)));
        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert_eq!(rig.svc.committed_head_withheld.is_some(), view == 204, "{view}");
    }
}

/// The headers read below a certificate are bounded.
#[tokio::test]
async fn ch_the_headers_read_below_a_withheld_certificate_are_bounded() {
    for (left, height) in [(4, 1), (5, 200)] {
        let (mut rig, _peer, chain) = restarted_after_a_far_certificate(1, 3, &[200]).await;
        rig.svc.committed_head_withheld.as_mut().expect("a walk").left = left;
        for (hash, header) in &chain[199..] {
            rig.svc.remember_block(*hash, header);
        }
        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: chain[height - 1].0, height: height as u64 }, "{left} headers");
        assert!(rig.svc.committed_head_withheld.is_none(), "over");
    }
}

/// It commit-voted for X in view 200. That lock survives the certificate:
/// a fork at 4 gets no vote, before and after the certificate's block comes.
#[tokio::test]
async fn ch_a_far_certificate_without_its_block_keeps_the_lock_of_the_last_commit_vote() {
    for block_came in [false, true] {
        let (mut rig, _peer, chain) = restarted_after_a_far_certificate(200, 200, &[200]).await;
        if block_came {
            for (hash, header) in chain[200..].iter().rev() {
                rig.svc.remember_block(*hash, header);
                rig.svc.committed_head_looked = None;
                rig.svc.fill_committed_head_links().await;
            }
        }
        let fork = block_with_qc(4, chain[2].0, 206, Vec::new());
        let set = rig.svc.engine.epoch_manager().current_validator_set().clone();
        let justify = round1_qc(&rig, &set, 3, chain[2].0);
        assert_eq!(votes_on(&mut rig, &fork, justify).await, 0, "the block came: {block_came}");
        assert!(rig.svc.engine.locked_qc().view >= 200);
    }
}

/// Asks the layer again now, as after the pause.
async fn look_at_the_layer(rig: &mut Rig) {
    if let Some(look) = &mut rig.svc.committed_head_layer {
        look.next = std::time::Instant::now();
    }
    rig.svc.committed_head_looked = None;
    look_for_links(rig).await;
}

/// The layer far above the files, and the start does not get its chain at
/// once: one failed read of the head, or a block it serves a moment later.
/// Nothing says "pending 0" then, the 60 s alarm sees it, and it is asked
/// again until the chain is judged.
#[tokio::test]
async fn ch_a_layer_not_judged_at_the_start_is_asked_again_and_reported() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let gap = 1_400usize;
    let blocks = commitless(gap as u64, ID.genesis_hash);
    let head = block_with_qc(gap as u64 + 1, blocks[gap - 1].0, 5_001, commit_qc(&probe, 5_000, blocks[gap - 1].0).0);
    let next = block_with_qc(gap as u64 + 2, head.0, 5_002, Vec::new());
    let top = block_with_qc(gap as u64 + 3, next.0, 5_003, Vec::new());
    for case in ["a failed read", "a late block", "a head without a QC"] {
        let mut rig = restored_from_checkpoint(&keys, &set, commit_qc(&probe, 2, blocks[0].0).1).await;
        for (_, header) in blocks.iter().chain([&head]) {
            hold(&rig, header);
        }
        match case {
            // The head's own number, then the height alone.
            "a failed read" => rig.el.fail_head_reads(2),
            "a late block" => hold(&rig, &top.1),
            _ => hold(&rig, &next.1),
        }
        rig.svc.start_committed_head().await;
        let settled = CommittedHead::Known { hash: blocks[gap - 1].0, height: gap as u64 };
        if case != "a head without a QC" {
            assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[0].0, height: 1 }, "{case}");
            assert!(!rig.svc.committed_head_said && rig.svc.committed_head_layer.is_some(), "{case}: not called settled");
            let t0 = std::time::Instant::now();
            assert!(!rig.svc.report_committed_head_wait(t0));
            assert!(rig.svc.report_committed_head_wait(t0 + committed_head::CH_WAIT_ALERT), "{case}: the alarm sees it");
            if case == "a late block" {
                look_at_the_layer(&mut rig).await;
                assert!(rig.svc.committed_head_layer.is_some(), "still not served");
                hold(&rig, &next.1);
            }
            look_at_the_layer(&mut rig).await;
        }
        assert_eq!(rig.svc.committed_head(), settled, "{case}");
        assert!(rig.svc.committed_head_said && rig.svc.committed_head_layer.is_none(), "{case}");
        assert!(!rig.svc.report_committed_head_wait(std::time::Instant::now()));
        rig.svc.remember_block(next.0, &next.1);
        look_for_links(&mut rig).await;
        assert_eq!(rig.svc.engine.committed_head_verdict(next.0), ChVerdict::Allow, "{case}");
    }
}

/// The start rule is judged again too: genesis once the layer answers, and
/// not when it then shows a commit.
#[tokio::test]
async fn ch_the_start_rule_is_judged_again_after_a_failed_read() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = commitless(2, ID.genesis_hash);
    let three = block_with_qc(3, blocks[1].0, 3, commit_qc(&probe, 2, blocks[1].0).0);
    for (late, commit) in [(false, false), (true, false), (false, true)] {
        let mut rig = restarted_without_a_commit(4, QuorumCertificate::genesis(), &keys, &set).await;
        hold(&rig, &blocks[1].1);
        if !late {
            hold(&rig, &blocks[0].1);
            rig.el.fail_head_reads(2);
        }
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
        hold(&rig, &blocks[0].1);
        if commit {
            hold(&rig, &three.1);
        }
        look_at_the_layer(&mut rig).await;
        let two = CommittedHead::Known { hash: blocks[1].0, height: 2 };
        assert_eq!(rig.svc.committed_head(), if commit { two } else { CommittedHead::Genesis }, "late {late}");
        assert!(!rig.svc.engine.awaits_first_commit(), "the wait is over");
        assert!(rig.svc.committed_head_said);
    }
}

/// A commit the vote record holds as its lock counts beside a lower
/// checkpoint, its header here or not; a Round-1 lock is no commit.
#[tokio::test]
async fn ch_a_commit_that_is_the_lock_counts_beside_the_checkpoint() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = commitless(3, ID.genesis_hash);
    let low = CommittedHead::Known { hash: blocks[0].0, height: 1 };
    let checkpoint = commit_qc(&probe, 2, blocks[0].0).1;
    let commit = commit_qc(&probe, 5, blocks[2].0).1;
    let fork = block_with_qc(2, blocks[0].0, 6, Vec::new());
    for (lock, held, head, pending) in [
        (commit.clone(), 3, CommittedHead::Known { hash: blocks[2].0, height: 3 }, 0),
        (commit, 1, low, 1),
        (round1_qc(&probe, &set, 5, blocks[2].0), 3, low, 0),
    ] {
        let mut rig = restored_from_checkpoint(&keys, &set, checkpoint.clone()).await;
        rig.svc.engine.adopt_verified_qc_and_enter(&lock, None).expect("the lock");
        for (_, header) in &blocks[..held] {
            hold(&rig, header);
        }
        rig.svc.start_committed_head().await;
        assert_eq!((rig.svc.committed_head(), rig.svc.engine.committed_head_pending()), (head, pending), "held {held}");
        rig.svc.remember_block(fork.0, &fork.1);
        assert_eq!(rig.svc.engine.committed_head_verdict(fork.0) == ChVerdict::Allow, head == low && pending == 0);
    }
}

/// Votes recorded, no commit yet, no checkpoint, restart from
/// the files: the member starts, its lock binds, and the start rule decides.
#[tokio::test]
async fn ch_a_vote_record_without_a_checkpoint_starts_and_its_lock_binds() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = commitless(2, ID.genesis_hash);
    let lock = round1_qc(&probe, &set, 1, blocks[0].0);
    let dir = scratch("no-checkpoint");
    {
        let log = crate::ConsensusStore::open(&dir).expect("a store").vote_log().expect("a log");
        n42_h2_consensus::VoteLogWriter::record_vote(&log, 1, &QuorumCertificate::genesis()).expect("the vote");
        n42_h2_consensus::VoteLogWriter::record_commit_vote(&log, 1, &lock).expect("the commit vote");
    }
    let back = crate::ConsensusStore::open(&dir).expect("a store").load().expect("it starts").expect("a record");
    assert_eq!((back.last_voted_view, back.last_commit_voted_view, back.last_committed_qc.view), (1, 1, 0));
    assert_eq!(back.locked_qc, lock);
    let mut rig = restarted_without_a_commit(back.view + 1, back.locked_qc, &keys, &set).await;
    hold(&rig, &blocks[0].1);
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Genesis);
    assert_eq!(rig.svc.engine.locked_qc(), &lock);
    rig.svc.remember_block(blocks[1].0, &blocks[1].1);
    assert_eq!(rig.svc.engine.committed_head_verdict(blocks[1].0), ChVerdict::Allow);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An anchor's header that does not hash to the block it is given for sets no
/// height.
#[tokio::test]
async fn ch_an_anchor_header_of_another_block_places_nothing() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let (one, other) = (block(1, ID.genesis_hash), sibling(7, B256::repeat_byte(0x33)));
    let mut rig = ruled_in(&keys, &set).await;
    rig.svc = rig.svc.with_start_anchor(commit_qc(&probe, 2, one.0).1, vec![(one.0, other.1)]);
    rig.svc.start_committed_head().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
    assert!(rig.svc.engine.header_link(&one.0).is_none());
}

/// A rig that restarted at `view` locked on `lock`, its marker unreadable and
/// no other source: it waits for a commit.
async fn waiting(keys: &[BlsSecretKey], set: &ValidatorSet, view: u64, lock: QuorumCertificate, held: &[&Header]) -> Rig {
    static RIGS: AtomicUsize = AtomicUsize::new(0);
    let dir = scratch(&format!("waiting-{}", RIGS.fetch_add(1, Ordering::Relaxed)));
    let marker = committed_head_marker::marker_path(&dir);
    std::fs::write(&marker, b"N42CHD02 of a later version").expect("write");
    let mut rig = restarted_without_a_commit(view, lock, keys, set).await;
    for header in held {
        hold(&rig, header);
    }
    rig.svc = rig.svc.with_committed_head_file(marker);
    rig.svc.start_committed_head().await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
    assert!(rig.svc.engine.awaits_first_commit());
    rig
}

/// A Round-1 QC of `block` in `view`.
pub(super) fn round1_qc(rig: &Rig, set: &ValidatorSet, view: u64, block: B256) -> QuorumCertificate {
    let message = rig.svc.engine.signing_profile().vote_message(view, block);
    let mut votes = n42_h2_consensus::protocol::quorum::VoteCollector::new(view, block, 4);
    for signer in 0..3u32 {
        votes.add_vote(signer, rig.svc.engine.signing_profile().sign(&rig.keys[signer as usize], &message)).expect("a vote");
    }
    votes.build_qc_with_profile_message(set, &message, rig.svc.engine.signing_profile()).expect("a QC")
}

/// A peer's answer to the question for its highest commit.
fn highest(wire: &[u8], header: &Header) -> Result<Vec<u8>, String> {
    n42_h2_consensus::commit_qc_chain::CommitQcResponse { qc: wire.to_vec(), headers: vec![alloy_rlp::encode(header).into()] }.encode()
}

/// A peer's OLD commit QC ends the wait when
/// it agrees with the lock, without any new commit.
#[tokio::test]
async fn ch_a_peers_old_commit_ends_the_wait_when_it_agrees_with_the_lock() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let peer = probe.svc.transport.local_peer_id().to_owned();
    let blocks = commitless(3, ID.genesis_hash);
    let other = block_with_qc(1, ID.genesis_hash, 4, Vec::new());
    let held: Vec<&Header> = blocks.iter().map(|(_, header)| header).collect();
    let answer = |view: u64, (hash, header): &(B256, Header)| highest(&commit_qc(&probe, view, *hash).0, header);
    let known = |at: usize| CommittedHead::Known { hash: blocks[at].0, height: at as u64 + 1 };

    // (a) above the lock's view: it becomes the lock too, also on disk.
    let mut rig = waiting(&keys, &set, 9, round1_qc(&probe, &set, 2, blocks[0].0), &held).await;
    rig.svc.highest_commit_fetched(peer, answer(5, &blocks[1]));
    assert_eq!(rig.svc.committed_head(), known(1), "(a)");
    assert_eq!((rig.svc.engine.locked_qc().view, rig.svc.engine.persistable_lock().view), (5, 5));
    rig.svc.remember_block(blocks[2].0, &blocks[2].1);
    assert_eq!(rig.svc.engine.committed_head_verdict(blocks[2].0), ChVerdict::Allow);

    // (b) the lock's block descends from it.
    let lock = round1_qc(&probe, &set, 8, blocks[2].0);
    let mut rig = waiting(&keys, &set, 9, lock.clone(), &held).await;
    rig.svc.highest_commit_fetched(peer, answer(5, &blocks[0]));
    assert_eq!(rig.svc.committed_head(), known(0), "(b)");
    assert_eq!(rig.svc.engine.locked_qc(), &lock, "the lock stays");

    // (b) with the lock's headers not here: waits, and they are fetched.
    let mut rig = waiting(&keys, &set, 9, lock.clone(), &[]).await;
    hold(&rig, &bare_head(5).1);
    rig.svc.highest_commit_fetched(peer, answer(5, &blocks[0]));
    for at in [2, 1] {
        assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
        assert!(rig.svc.safety_halt().is_none());
        assert_eq!(rig.svc.engine.committed_head_missing_link(), Some(blocks[at].0));
        rig.svc.remember_block(blocks[at].0, &blocks[at].1);
    }
    assert_eq!(rig.svc.committed_head(), known(0), "(b) after the fetch");

    // Neither: another chain by its headers, or another block of the view.
    for view in [5, 8] {
        let mut rig = waiting(&keys, &set, 9, lock.clone(), &held).await;
        rig.svc.highest_commit_fetched(peer, answer(view, &other));
        assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
        assert!(rig.svc.safety_halt().is_some(), "the fork alarm, view {view}");
    }

    // A QC that does not verify, or a broken answer, changes nothing.
    let mut rig = waiting(&keys, &set, 9, lock, &held).await;
    let bad = header_qc(&probe.svc, &probe.keys, &[0, 1], 5, blocks[0].0, blocks[0].0);
    rig.svc.highest_commit_fetched(peer, highest(&bad, &blocks[0].1));
    rig.svc.highest_commit_fetched(peer, Err("no".to_owned()));
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable);
    assert!(rig.svc.safety_halt().is_none());
}

/// A head for a layer that serves nothing of the test's chain.
fn bare_head(number: u64) -> (B256, Header) {
    sibling(number, B256::repeat_byte(0x99))
}

/// The other roads: the commit in the header of the lock's block (also when a
/// peer brings it), a stale Decide, a commit the execution layer's chain
/// joins to the lock, and a restart of the whole wait by a carried QC.
#[tokio::test]
async fn ch_every_road_of_an_old_commit_ends_the_wait() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let one = commitless(1, ID.genesis_hash).remove(0);
    let (wire, commit) = commit_qc(&probe, 1, one.0);
    let two = block_with_qc(2, one.0, 2, wire);
    let known = CommittedHead::Known { hash: one.0, height: 1 };
    let lock = round1_qc(&probe, &set, 2, two.0);

    // The lock's block reaches this node after the start.
    let mut rig = waiting(&keys, &set, 9, lock.clone(), &[&bare_head(5).1]).await;
    rig.svc.remember_block(two.0, &two.1);
    rig.svc.remember_block(one.0, &one.1);
    look_for_links(&mut rig).await;
    rig.svc.committed_head_looked = None;
    rig.svc.fill_committed_head_links().await;
    assert_eq!(rig.svc.committed_head(), known, "the header of the lock's block");

    // A stale Decide.
    let mut rig = waiting(&keys, &set, 9, lock.clone(), &[&bare_head(5).1]).await;
    rig.svc.engine.note_header_link(one.0, 1, one.1.parent_hash).expect("link");
    rig.svc.engine.note_header_link(two.0, 2, one.0).expect("link");
    let decide = n42_h2_primitives::consensus::Decide {
        view: 1,
        block_hash: one.0,
        commit_qc: commit.clone(),
        validator_changes_hash: B256::ZERO,
    };
    let message = n42_h2_primitives::consensus::ConsensusMessage::Decide(decide);
    rig.svc.engine.process_event(n42_h2_consensus::ConsensusEvent::Message(message)).expect("a stale Decide");
    assert_eq!(rig.svc.committed_head(), known, "a stale Decide");

    // Far below the lock: the layer holds both.
    let blocks = super::net_tests::chain(20_000);
    let lock = round1_qc(&probe, &set, 20_000, blocks[19_999].0);
    let headers: Vec<&Header> = blocks.iter().map(|(_, header, _)| header).collect();
    let mut rig = waiting(&keys, &set, 20_001, lock, &headers).await;
    rig.svc.engine.note_header_link(blocks[0].0, 1, blocks[0].1.parent_hash).expect("link");
    rig.svc.engine.note_verified_commit(blocks[0].0, commit_qc(&probe, 1, blocks[0].0).1).expect("commit");
    assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "past every walk");
    rig.svc.committed_head_looked = None;
    rig.svc.fill_committed_head_links().await;
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: blocks[0].0, height: 1 }, "the layer's chain joins them");
}

/// The lock against the committed head a start finds: another block of one
/// view, or a lock above it on another chain, is the fork alarm; a lock on
/// its chain, and a Round-1 lock below it, are not.
#[tokio::test]
async fn ch_a_start_whose_lock_contradicts_its_committed_head_halts() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = super::net_tests::chain(3);
    let other = sibling(3, blocks[0].0);
    for (view, block, halts) in [(5, other.0, true), (8, other.0, true), (3, other.0, false), (8, blocks[2].0, false)] {
        let dir = scratch("lock-against");
        let marker = committed_head_marker::marker_path(&dir);
        write_marker(&marker, blocks[1].0, commit_qc(&probe, 5, blocks[1].0).0);
        let mut rig = restarted_without_a_commit(9, round1_qc(&probe, &set, view, block), &keys, &set).await;
        for (_, header, _) in &blocks {
            hold(&rig, header);
        }
        rig.svc.engine.note_header_link(other.0, 3, other.1.parent_hash).expect("link");
        rig.svc = rig.svc.with_committed_head_file(marker);
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.safety_halt().is_some(), halts, "lock at view {view}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A restored lock whose signatures do not verify proves nothing against the
/// committed head, whatever its view and block; the same lock, right, does.
#[tokio::test]
async fn ch_a_restored_lock_that_does_not_verify_never_halts() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let blocks = super::net_tests::chain(2);
    let other = sibling(3, blocks[0].0);
    for right in [true, false] {
        let dir = scratch("false-lock");
        let marker = committed_head_marker::marker_path(&dir);
        write_marker(&marker, blocks[1].0, commit_qc(&probe, 5, blocks[1].0).0);
        let signed_over = if right { other.0 } else { B256::repeat_byte(0x5A) };
        let lock = QuorumCertificate { block_hash: other.0, ..round1_qc(&probe, &set, 8, signed_over) };
        let mut rig = restarted_without_a_commit(9, lock, &keys, &set).await;
        for (_, header, _) in &blocks {
            hold(&rig, header);
        }
        rig.svc.engine.note_header_link(other.0, 3, other.1.parent_hash).expect("link");
        rig.svc = rig.svc.with_committed_head_file(marker);
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.safety_halt().is_some(), right, "the lock verifies: {right}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The layer's rows alone join the first commit after a start to the lock: the
/// chain is held by number, the headers between the two are not to be had by
/// hash until `serve`.
struct ByRows {
    keys: Vec<BlsSecretKey>,
    set: ValidatorSet,
    /// Block 1 (the commit), 2, 3 and 4 (the lock's).
    blocks: Vec<(B256, Header)>,
    dir: std::path::PathBuf,
}

impl ByRows {
    /// The lock's chain leads to block 1, or to another block 1.
    fn new(name: &str, one_chain: bool) -> (Self, (B256, Header)) {
        let (keys, set) = keys(4);
        let one = commitless(1, ID.genesis_hash).remove(0);
        let base = if one_chain { one.clone() } else { block_with_qc(1, ID.genesis_hash, 77, Vec::new()) };
        let mut blocks = vec![one];
        let mut parent = base.0;
        for number in 2..=4 {
            blocks.push(block_with_qc(number, parent, number, Vec::new()));
            parent = blocks[number as usize - 1].0;
        }
        (Self { keys, set, blocks, dir: scratch(name) }, base)
    }

    fn halt_file(&self) -> std::path::PathBuf {
        crate::safety_halt::evidence_path(&self.dir)
    }

    /// A start in view 9 that knows no commit, then the answer of a peer: the
    /// commit joined by the rows of the layer.
    async fn start(&self) -> Rig {
        let probe = ruled_in(&self.keys, &self.set).await;
        let lock = round1_qc(&probe, &self.set, 8, self.blocks[3].0);
        let mut rig = restarted_without_a_commit(9, lock, &self.keys, &self.set).await;
        rig.svc = rig.svc.with_safety_halt_file(self.halt_file());
        // An unreadable marker: no genesis rule.
        let marker = committed_head_marker::marker_path(&self.dir);
        std::fs::write(&marker, b"N42CHD02 of a later version").expect("write");
        rig.svc = rig.svc.with_committed_head_file(marker);
        hold(&rig, &bare_head(5).1);
        rig.svc.start_committed_head().await;
        if rig.svc.safety_halt().is_some() {
            return rig;
        }
        assert!(rig.svc.engine.awaits_first_commit());
        let four = &self.blocks[3];
        rig.svc.remember_block(four.0, &four.1);
        let peer = probe.svc.transport.local_peer_id().to_owned();
        rig.svc.highest_commit_fetched(peer, highest(&commit_qc(&probe, 2, self.blocks[0].0).0, &self.blocks[0].1));
        assert_eq!(rig.svc.committed_head(), CommittedHead::Unavailable, "links alone decide nothing");
        // The rows of the lock's block and of block 1.
        hold(&rig, &four.1);
        hold(&rig, &self.blocks[0].1);
        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: self.blocks[0].0, height: 1 }, "the rows join them");
        rig
    }
}

#[derive(Debug, Clone, Copy)]
enum Restart {
    No,
    /// Nothing but the vote record is left: the start asks again.
    BeforeTheMarker,
    /// A later commit is the marker: the start goes on with the two kept.
    AfterTheMarker,
}

/// The member votes at once, view after view, while nobody serves the headers
/// below its lock, and asking for these keeps back no header votes wait for.
/// When they come and lead to another block, the halt is on disk before
/// anything else is signed; a start in between compares again; when they lead
/// to the commit nothing is asked for any more.
#[tokio::test]
async fn ch_a_first_commit_joined_by_rows_is_compared_by_the_headers() {
    let restarts = [Restart::No, Restart::BeforeTheMarker, Restart::AfterTheMarker];
    for (one_chain, restart) in restarts.into_iter().flat_map(|restart| [(true, restart), (false, restart)]) {
        let what = format!("one chain {one_chain}, restart {restart:?}");
        let (case, base) = ByRows::new("by-rows", one_chain);
        let mut rig = case.start().await;
        let probe = ruled_in(&case.keys, &case.set).await;
        let four = case.blocks[3].clone();
        let (mut parent, mut above) = (four.0, Vec::new());
        for view in 9..15u64 {
            if rig.svc.engine.current_view() < view {
                let qc = round1_qc(&probe, &case.set, view - 1, parent);
                rig.svc.engine.adopt_qc_by(&qc, n42_h2_consensus::QcCarrier::AboveView).expect("the view");
                assert_eq!(rig.svc.engine.current_view(), view);
            }
            let next = block_with_qc(view - 4, parent, view, Vec::new());
            if rig.svc.engine.is_current_leader() {
                rig.svc.remember_block(next.0, &next.1);
                assert_eq!(rig.svc.engine.committed_head_child_verdict(parent), ChVerdict::Allow, "{what}: view {view}");
            } else {
                assert_eq!(votes_on(&mut rig, &next, round1_qc(&probe, &case.set, view - 1, parent)).await, 1, "{what}: view {view}");
            }
            parent = next.0;
            above.push(next.1);
            look_for_links(&mut rig).await;
            assert!(rig.svc.safety_halt().is_none(), "{what}");
            assert_eq!(rig.svc.engine.committed_head_missing_links(), (vec![], vec![case.blocks[2].0]), "{what}: view {view}");
            assert!(!rig.svc.report_committed_head_wait(std::time::Instant::now() + committed_head::CH_WAIT_ALERT * 9), "{what}: no wait");
        }
        // A commit whose header votes wait for, held by the layer: found in
        // the same call, before the other's next turn.
        let wanted = block_with_qc(11, parent, 15, Vec::new());
        rig.svc.engine.note_verified_commit(wanted.0, commit_qc(&probe, 15, wanted.0).1).expect("commit");
        hold(&rig, &wanted.1);
        rig.svc.committed_head_link_miss = None;
        rig.svc.fill_committed_head_links().await;
        assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: wanted.0, height: 11 }, "{what}");
        assert!(rig.svc.engine.committed_head_missing_links().1.contains(&case.blocks[2].0), "{what}: compared further");
        let path = first_commit_file::first_commit_path(&committed_head_marker::marker_path(&case.dir));
        assert!(path.exists(), "{what}");
        match restart {
            Restart::No => {}
            Restart::BeforeTheMarker => {
                std::fs::remove_file(&path).expect("removed");
                rig = case.start().await;
            }
            Restart::AfterTheMarker => {
                let commit = commit_qc(&probe, 15, wanted.0).1;
                assert!(rig.svc.commit_committed_head(wanted.0, &commit));
                let lock = round1_qc(&probe, &case.set, 16, wanted.0);
                rig = restarted_without_a_commit(17, lock, &case.keys, &case.set).await;
                rig.svc = rig.svc.with_safety_halt_file(case.halt_file());
                rig.svc = rig.svc.with_committed_head_file(committed_head_marker::marker_path(&case.dir));
                // The lock of this start has a way of its own.
                for header in above.iter().chain([&wanted.1, &four.1, &case.blocks[0].1]) {
                    hold(&rig, header);
                }
                rig.svc.start_committed_head().await;
                assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: wanted.0, height: 11 }, "{what}");
            }
        }
        for (_, header) in case.blocks[1..3].iter().chain([&base]) {
            assert!(rig.svc.safety_halt().is_none(), "{what}: the headers are not here");
            hold(&rig, header);
        }
        for _ in 0..4 {
            rig.svc.committed_head_link_miss = None;
            rig.svc.committed_head_looked = None;
            rig.svc.fill_committed_head_links().await;
        }
        assert_eq!(rig.svc.safety_halt().is_some(), !one_chain, "{what}");
        let written = crate::safety_halt::load(&case.halt_file()).is_some_and(|halt| halt.evidence().is_some());
        assert_eq!(written, !one_chain, "{what}: on disk");
        if one_chain {
            let asked = rig.svc.engine.committed_head_missing_links();
            assert!(case.blocks.iter().all(|(hash, _)| !asked.0.contains(hash) && !asked.1.contains(hash)), "{what}: no more asking");
        } else {
            assert!(rig.svc.engine.voting_halted().is_some(), "{what}");
        }
        assert!(!path.exists(), "{what}: removed once decided");
        let _ = std::fs::remove_dir_all(&case.dir);
    }
}

/// The record of the first commit is damaged: like a damaged marker it is no
/// source, no genesis is taken beside it, and it stays where it is. A
/// temporary file alone is no record, as for the marker.
#[tokio::test]
async fn ch_a_damaged_record_of_the_first_commit_is_not_nothing() {
    let (keys, set) = keys(4);
    let probe = ruled_in(&keys, &set).await;
    let wire = commit_qc(&probe, 2, B256::repeat_byte(0x61)).0;
    let good = first_commit_file::FirstCommitRecord { height: 1, commit: wire.clone(), locks: vec![(true, wire.clone())] };
    let mut forged = wire;
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let lock = first_commit_file::FirstCommitRecord { locks: vec![(true, forged.clone())], ..good.clone() }.encode();
    let forged = first_commit_file::FirstCommitRecord { commit: forged, ..good.clone() }.encode();
    let cut = good.encode()[..40].to_vec();
    for (case, name, bytes, genesis) in [
        ("cut", "first-commit.bin", cut.clone(), false),
        ("empty", "first-commit.bin", Vec::new(), false),
        ("a certificate that does not verify", "first-commit.bin", forged, false),
        ("a lock that does not verify", "first-commit.bin", lock, false),
        ("the marker cut", "committed-head.bin", cut.clone(), false),
        ("a temporary file alone", "first-commit.bin.tmp", cut.clone(), true),
        ("the marker's temporary file alone", "committed-head.bin.tmp", cut, true),
    ] {
        let dir = scratch("damaged-first");
        std::fs::write(dir.join(name), &bytes).expect("write");
        let mut rig = restarted_without_a_commit(1, QuorumCertificate::genesis(), &keys, &set).await;
        rig.svc = rig.svc.with_committed_head_file(committed_head_marker::marker_path(&dir));
        rig.svc.start_committed_head().await;
        assert_eq!(rig.svc.committed_head() == CommittedHead::Genesis, genesis, "{case}");
        assert_eq!(rig.svc.engine.committed_head_pending(), 0, "{case}: no source");
        assert_eq!(rig.svc.engine.compared_first_commit(), None, "{case}");
        rig.svc.committed_head_looked = None;
        rig.svc.fill_committed_head_links().await;
        assert_eq!(std::fs::read(dir.join(name)).expect("still there"), bytes, "{case}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// While the record cannot be written the marker names no later commit, and
/// nothing is voted for: the process may end at any point between the two.
#[tokio::test]
async fn ch_the_marker_waits_for_the_record_of_the_first_commit() {
    let (case, _) = ByRows::new("record-first", true);
    let path = first_commit_file::first_commit_path(&committed_head_marker::marker_path(&case.dir));
    // A directory in the place of the temporary file: every write fails.
    let blocker = path.with_extension("bin.tmp");
    std::fs::create_dir_all(&blocker).expect("dir");
    let mut rig = case.start().await;
    let probe = ruled_in(&case.keys, &case.set).await;
    let later = block_with_qc(5, case.blocks[3].0, 9, Vec::new());
    rig.svc.remember_block(later.0, &later.1);
    let qc = commit_qc(&probe, 9, later.0).1;
    rig.svc.engine.note_verified_commit(later.0, qc.clone()).expect("commit");
    let marker = committed_head_marker::marker_path(&case.dir);
    assert!(!rig.svc.commit_committed_head(later.0, &qc));
    assert!(rig.svc.engine.committed_head_write_blocked());
    assert!(committed_head_marker::read(&marker).is_err(), "not written: still the unreadable one of the start");
    std::fs::remove_dir(&blocker).expect("removed");
    assert!(rig.svc.commit_committed_head(later.0, &qc));
    assert!(!rig.svc.engine.committed_head_write_blocked());
    let record = first_commit_file::read(&path).expect("readable").expect("written");
    assert_eq!((record.height, record.locks.len()), (1, 1));
    assert_eq!(committed_head_marker::read(&marker).expect("readable").map(|marker| marker.hash), Some(later.0));
    let _ = std::fs::remove_dir_all(&case.dir);
}

/// A conflict whose evidence could not be written leaves the record of the
/// first commit where it is; it goes once the halt is on disk.
#[tokio::test]
async fn ch_the_record_of_the_first_commit_outlives_a_failed_halt_write() {
    fn fails(_: &std::path::Path, _: &crate::safety_halt::SafetyEvidence) -> std::io::Result<()> {
        Err(std::io::Error::other("injected"))
    }
    let (case, base) = ByRows::new("record-halt", false);
    let path = first_commit_file::first_commit_path(&committed_head_marker::marker_path(&case.dir));
    let mut rig = case.start().await;
    rig.svc.try_keep_first_commit();
    assert!(path.exists());
    rig.svc = rig.svc.with_safety_halt_persist_for_tests(fails).with_halt_persist_retry_for_tests(Duration::ZERO);
    for (hash, header) in case.blocks[1..3].iter().chain([&base]) {
        rig.svc.remember_block(*hash, header);
    }
    assert!(rig.svc.safety_halt().is_some() && rig.svc.safety_halt_unpersisted());
    rig.svc.try_keep_first_commit();
    assert!(path.exists(), "the halt is not on disk");
    rig.svc = rig.svc.with_safety_halt_persist_for_tests(crate::safety_halt::persist);
    rig.svc.retry_halt_persist();
    rig.svc.try_keep_first_commit();
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&case.dir);
}

/// An unreadable record is moved aside under a name of its own before the
/// member writes another one, and never written over.
#[tokio::test]
async fn ch_a_damaged_record_is_kept_when_another_is_written() {
    let (case, _) = ByRows::new("damaged-kept", true);
    let path = first_commit_file::first_commit_path(&committed_head_marker::marker_path(&case.dir));
    for (damage, kept) in [(b"first".as_slice(), "first-commit.bin.damaged"), (b"second", "first-commit.bin.damaged.1")] {
        std::fs::write(&path, damage).expect("write");
        let mut rig = case.start().await;
        rig.svc.try_keep_first_commit();
        assert!(first_commit_file::read(&path).expect("readable").is_some());
        assert_eq!(std::fs::read(case.dir.join(kept)).expect("kept"), damage);
    }
    assert_eq!(std::fs::read(case.dir.join("first-commit.bin.damaged")).expect("kept"), b"first");
    // Taken away by the operator before the member writes its own.
    let mut rig = case.start().await;
    std::fs::remove_file(&path).expect("taken away");
    (rig.svc.first_commit_kept, rig.svc.first_commit_damaged) = (None, true);
    rig.svc.try_keep_first_commit();
    assert!(first_commit_file::read(&path).expect("readable").is_some());
    assert!(!case.dir.join("first-commit.bin.damaged.2").exists());
    let _ = std::fs::remove_dir_all(&case.dir);
}

/// The record's commit is a source of a start that finds it nowhere else, and
/// the lock goes on being compared with it.
#[tokio::test]
async fn ch_the_record_of_the_first_commit_is_a_source_of_a_start() {
    let (case, _) = ByRows::new("record-source", true);
    let mut rig = case.start().await;
    rig.svc.try_keep_first_commit();
    let probe = ruled_in(&case.keys, &case.set).await;
    let lock = round1_qc(&probe, &case.set, 8, case.blocks[3].0);
    let mut rig = restarted_without_a_commit(9, lock.clone(), &case.keys, &case.set).await;
    rig.svc = rig.svc.with_committed_head_file(committed_head_marker::marker_path(&case.dir));
    hold(&rig, &case.blocks[0].1);
    rig.svc.start_committed_head().await;
    let first = (case.blocks[0].0, 1);
    assert_eq!(rig.svc.committed_head(), CommittedHead::Known { hash: first.0, height: 1 });
    let (low, _, locks) = rig.svc.engine.compared_first_commit().expect("compared");
    assert_eq!((low, locks), (first, vec![(lock, true)]));
    let _ = std::fs::remove_dir_all(&case.dir);
}

/// A commit vote that is on record and never left: after a restart the member
/// signs for no other block in that view, in neither round, and goes on in the
/// next.
#[tokio::test]
async fn ch_a_recorded_commit_vote_binds_after_a_restart_though_it_never_left() {
    const VIEW: u64 = 9;
    let (keys, set) = keys(4);
    let one = commitless(1, ID.genesis_hash).remove(0);
    let voted = block_with_qc(2, one.0, VIEW, Vec::new());
    let other = block_with_qc(2, one.0, VIEW, vec![7]);
    let other = if other.0 == voted.0 { block_with_qc(2, one.0, VIEW - 1, Vec::new()) } else { other };
    let probe = ruled_in(&keys, &set).await;
    let justify = commit_qc(&probe, VIEW - 1, one.0).1;
    let dir = scratch("vote-record");
    {
        let store = crate::ConsensusStore::open(&dir).expect("store");
        let log = store.vote_log().expect("vote log");
        n42_h2_consensus::VoteLogWriter::record_vote(&log, VIEW, &justify).expect("the first vote");
        n42_h2_consensus::VoteLogWriter::record_commit_vote(&log, VIEW, &round1_qc(&probe, &set, VIEW, voted.0)).expect("the commit vote");
    }
    let store = crate::ConsensusStore::open(&dir).expect("store");
    let found = store.load().expect("readable").expect("a record");
    assert_eq!((found.last_voted_view, found.last_commit_voted_view), (VIEW, VIEW));
    for (control, first, commit) in [(false, found.last_voted_view, found.last_commit_voted_view), (true, 0, 0)] {
        for only_the_commit_vote in [false, true] {
            let what = format!("control {control}, only the commit vote {only_the_commit_vote}");
            let mut rig = restarted_without_a_commit(VIEW, justify.clone(), &keys, &set).await;
            let me = u32::from(rig.svc.engine.current_leader_index() == 0);
            let (tx, rx) = mpsc::channel::<EngineOutput>(256);
            // The lock of the record would refuse the block too: a lower one here.
            rig.svc.engine = ConsensusEngine::with_recovered_state_and_vote_log(
                me, keys[me as usize].clone(), n42_h2_consensus::EpochManager::new(set.clone()), 1_000, 4_000, tx,
                VIEW, justify.clone(), justify.clone(), 0, if only_the_commit_vote { 0 } else { first }, commit,
                Arc::new(n42_h2_consensus::NoopVoteLog),
            );
            rig.svc.engine.enable_h2_v4_signing(ID);
            rig.svc.engine.set_genesis_block(ID.genesis_hash);
            rig.svc.outputs = rx;
            rig.svc = rig.svc.with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
            rig.svc.remember_block(one.0, &one.1);
            rig.svc.engine.note_verified_commit(one.0, justify.clone()).expect("C");
            assert_eq!(votes_on(&mut rig, &other, justify.clone()).await, usize::from(control), "{what}");
            let _ = rig.svc.engine.process_event(ConsensusEvent::BlockDurable(other.0));
            let qc = round1_qc(&probe, &set, VIEW, other.0);
            let message = n42_h2_primitives::consensus::PrepareQC { view: VIEW, block_hash: other.0, qc };
            let _ = rig.svc.engine.process_event(ConsensusEvent::Message(n42_h2_primitives::consensus::ConsensusMessage::PrepareQC(message)));
            let commits = std::iter::from_fn(|| rig.svc.outputs.try_recv().ok())
                .filter(|out| matches!(out, EngineOutput::SendToValidator(_, n42_h2_primitives::consensus::ConsensusMessage::CommitVote(_))))
                .count();
            assert_eq!(commits, usize::from(control), "{what}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
