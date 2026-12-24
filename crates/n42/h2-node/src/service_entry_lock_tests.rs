// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ruling 49: a restart locks on the journalled entry certificate's QC only
//! when its block, with every ancestor, is durable and verified on this node.
//! An ordinary datadir (no anchor file): the lock on disk is at view 10, the
//! entry QC of view 20 certifies block B (2) on block A (1). A `PrepareQC`
//! unless a test says otherwise: a `CommitQC` raises the lock in every case.

use super::halt_tests::commit_qc_for;
use super::*;
use super::net_tests::prepare_qc;
use crate::service::lock_fetch::LockBlockWish;
use crate::cp1_anchor::{lock_from_entry_commit, seed_from_anchor, AnchorSeed};
use n42_h2_execution::{MockBehaviour, PersistedHeight};
use n42_h2_primitives::consensus::{EntryCertificate, QcDomain, TimeoutCertificate};

const LOCK: u64 = 10;
const ENTRY: u64 = 20;

/// What the restarted node finds.
struct Found {
    /// The blocks in the block journal.
    journalled: &'static [u64],
    /// The blocks the execution layer still holds.
    in_layer: &'static [u64],
    /// A sibling of block 1 is the layer's canonical block 1.
    sibling_canonical: bool,
    persisted: PersistedHeight,
    behaviour: MockBehaviour,
    /// The view of the entry QC.
    entry_view: u64,
    /// The view was entered by a TC whose high QC is the entry QC.
    by_tc: bool,
    /// The entry QC is a `CommitQC`.
    commit: bool,
    /// The entry QC's signature is not over its block.
    forged: bool,
    /// Whom the restarted node dials.
    dial: Option<libp2p::Multiaddr>,
}

impl Default for Found {
    fn default() -> Self {
        Self {
            journalled: &[],
            in_layer: &[],
            sibling_canonical: false,
            persisted: PersistedHeight::NotReported,
            behaviour: MockBehaviour::default(),
            entry_view: ENTRY,
            by_tc: false,
            commit: false,
            forged: false,
            dial: None,
        }
    }
}

/// `h2_validator`'s restart: the engine from the checkpoint, the entry
/// certificates, the anchor step (no anchor file), the block journal's
/// replay. Returns the rig, B's hash and the lock's view after the restart.
async fn restart(found: Found) -> (Rig, B256, u64) {
    let (mut rig, b) = before_the_replay(found).await;
    within(rig.svc.restore_block_journal()).await.expect("restore");
    let lock = rig.svc.engine.locked_qc().view;
    (rig, b, lock)
}

/// [`restart`] up to the block journal's replay.
async fn before_the_replay(found: Found) -> (Rig, B256) {
    let dir = tempfile::tempdir().expect("a dir");
    let (a, header_a, body_a) = block(1, ID.genesis_hash);
    let (b, header_b, body_b) = block(2, a);
    let blocks = [(a, ID.genesis_hash, header_a, body_a), (b, a, header_b, body_b)];
    {
        let mut journal = crate::block_journal::BlockJournal::open(dir.path()).expect("journal");
        for number in found.journalled {
            let (hash, parent, _, body) = &blocks[*number as usize - 1];
            journal.append(*number, *hash, *parent, body).expect("append");
        }
    }
    let mut rig = node(4, 0, found.dial).await;
    rig.el.set_behaviour(found.behaviour);
    for number in found.in_layer {
        let header = blocks[*number as usize - 1].2.clone();
        rig.el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    }
    if found.sibling_canonical {
        let mut header = blocks[0].2.clone();
        header.gas_limit += 1;
        rig.el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    }

    let low = commit_qc_for(&rig, &[1, 2, 3], LOCK, B256::repeat_byte(0x10));
    let mut entry = if found.commit {
        commit_qc_for(&rig, &[1, 2, 3], found.entry_view, b)
    } else {
        let wire = prepare_qc(&rig.svc, &rig.keys, &[1, 2, 3], found.entry_view, if found.forged { a } else { b });
        let wire = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
        wire_bridge::qc_to_engine(&wire, 4, "test").expect("an engine QC")
    };
    entry.block_hash = b;
    let (tx, rx) = mpsc::channel(256);
    rig.svc.outputs = rx;
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        0,
        rig.keys[0].clone(),
        n42_h2_consensus::EpochManager::new(rig.svc.engine.epoch_manager().current_validator_set().clone()),
        1_000,
        4_000,
        tx,
        ENTRY + 1,
        low.clone(),
        low,
        0,
        LOCK,
        LOCK,
        Arc::new(n42_h2_consensus::NoopVoteLog),
    );
    engine.enable_h2_v4_signing(ID);
    let cert = if found.by_tc {
        // A restart verifies the certificate, so this one is signed.
        let (view, profile) = (found.entry_view + 1, rig.svc.engine.signing_profile());
        let mut timeouts = n42_h2_consensus::TimeoutCollector::new(view, 4);
        for i in [1u32, 2, 3] {
            let signature = profile.sign(&rig.keys[i as usize], &profile.timeout_message(view));
            timeouts.add_timeout(i, signature, QuorumCertificate::genesis()).expect("a timeout");
        }
        let set = rig.svc.engine.epoch_manager().current_validator_set();
        let tc = timeouts.build_tc_with_profile(set, profile).expect("a TC");
        EntryCertificate::Tc(TimeoutCertificate { high_qc: entry, ..tc })
    } else {
        EntryCertificate::Qc(entry)
    };
    engine.restore_entry_certificates_with_domains([(cert, if found.commit { QcDomain::Commit(B256::ZERO) } else { QcDomain::Vote })]);
    assert_eq!(seed_from_anchor(&mut engine, None, true, None), AnchorSeed::JournalPresent);
    assert_eq!(engine.locked_qc().view, LOCK, "the seed alone leaves the restored lock");
    let raised = found.commit && found.entry_view > LOCK;
    assert_eq!(lock_from_entry_commit(&mut engine), raised.then_some(found.entry_view));

    rig.svc.engine = engine;
    let svc = rig.svc;
    rig.svc = svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(dir.path()).expect("journal"));
    // The poller has not answered yet when the replay asks.
    let asked = std::sync::atomic::AtomicU64::new(0);
    let persisted = found.persisted;
    rig.svc.driver.set_persisted_height(Arc::new(move || {
        // The journal's directory lives as long as the node.
        let _ = &dir;
        if persisted != PersistedHeight::NotReported && asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            PersistedHeight::Unknown
        } else {
            persisted
        }
    }));
    (rig, b)
}

/// A halt file that cannot be read refuses the start before the journal's
/// replay: no block goes to the execution layer and the lock stays.
#[tokio::test]
async fn a_start_refused_for_an_unread_halt_file_replays_no_journalled_block() {
    use n42_h2_execution::ElCall;
    for refused in [false, true] {
        let (mut rig, _) = before_the_replay(Found { journalled: &[1, 2], ..Found::default() }).await;
        let halt = tempfile::tempdir().expect("a dir");
        let path = crate::safety_halt::evidence_path(halt.path());
        if refused {
            // The read of a directory fails.
            std::fs::create_dir(&path).expect("in its place");
        }
        rig.svc = rig.svc.with_safety_halt_file(path);
        assert_eq!(rig.svc.refusal_to_run().is_err(), refused);
        let replayed = within(rig.svc.restore_block_journal()).await;
        let told = rig.el.calls().iter().any(|call| matches!(call,
            ElCall::NewPayload(_) | ElCall::NewPayloadBody(_) | ElCall::ForkchoiceUpdated(_)));
        assert_eq!(told, !refused, "{:?}", rig.el.calls());
        assert_eq!(rig.svc.engine.locked_qc().view, if refused { LOCK } else { ENTRY });
        if !refused {
            assert_eq!(replayed.expect("replayed"), 2);
            continue;
        }
        let reason = |told: Result<(), crate::ServiceError>| match told {
            Err(crate::ServiceError::Fatal { reason, .. }) => reason,
            told => panic!("{told:?}"),
        };
        assert_eq!(reason(replayed.map(|_| ())), crate::service::SAFETY_HALT_NOT_READ);
        assert_eq!(reason(rig.svc.step().await.map(|_| ())), crate::service::SAFETY_HALT_NOT_READ);
    }
}

/// Probe R2, the durable form.
#[tokio::test]
async fn a_durable_and_verified_entry_block_is_the_lock_after_a_restart() {
    for by_tc in [false, true] {
        let (rig, b, lock) = restart(Found { journalled: &[1, 2], by_tc, ..Found::default() }).await;
        assert_eq!(lock, ENTRY, "by_tc {by_tc}");
        assert_eq!(rig.svc.engine.proposal_parent(), b, "the next proposal extends it");
        assert_eq!(rig.svc.engine.persistable_lock().view, ENTRY, "and the lock may reach the disk");
    }
}

/// Probe R2, the other form: the body never reached this node's disk.
#[tokio::test]
async fn an_entry_block_not_durable_here_leaves_the_restored_lock() {
    let nothing: &[u64] = &[];
    // Not here at all; its parent alone; in the layer's memory only.
    for (journalled, in_layer, persisted) in [
        (nothing, nothing, PersistedHeight::Known(0)),
        (&[1], nothing, PersistedHeight::Known(0)),
        (&[1], &[2], PersistedHeight::Known(1)),
        (&[1], &[2], PersistedHeight::Unknown),
        (&[1], &[2], PersistedHeight::NotReported),
    ] {
        let (rig, b, lock) = restart(Found { journalled, in_layer, persisted, ..Found::default() }).await;
        assert_eq!(lock, LOCK, "journalled {journalled:?}, in the layer {in_layer:?}, persisted {persisted:?}");
        assert_ne!(rig.svc.engine.proposal_parent(), b, "the next proposal does not need a body nobody may have");
        assert_eq!(rig.svc.engine.persistable_lock().view, LOCK);
    }
}

/// The block is journalled and executes, but its parent is not durable here.
#[tokio::test]
async fn an_entry_block_with_a_missing_ancestor_leaves_the_restored_lock() {
    for (in_layer, sibling_canonical, persisted) in [
        (&[] as &[u64], false, PersistedHeight::Known(1)),
        // In the layer's memory only.
        (&[1], false, PersistedHeight::Known(0)),
        // At a persisted height, but another block is canonical there.
        (&[1], true, PersistedHeight::Known(1)),
    ] {
        let (_, _, lock) =
            restart(Found { journalled: &[2], in_layer, sibling_canonical, persisted, ..Found::default() }).await;
        assert_eq!(lock, LOCK, "parent in the layer {in_layer:?}, sibling {sibling_canonical}, persisted {persisted:?}");
    }
    // The same parent persisted and canonical completes the chain.
    let (_, _, lock) =
        restart(Found { journalled: &[2], in_layer: &[1], persisted: PersistedHeight::Known(1), ..Found::default() }).await;
    assert_eq!(lock, ENTRY);
}

/// The bodies are on this node's disk, but this node has no verdict of its
/// own on them: possession is not verification.
#[tokio::test]
async fn an_entry_block_durable_but_not_verified_leaves_the_restored_lock() {
    let invalid = alloy_rpc_types_engine::PayloadStatusEnum::Invalid { validation_error: "bad".to_owned() };
    for behaviour in [
        MockBehaviour { includability: None, ..Default::default() },
        MockBehaviour { includability: Some(Err("balance".to_owned())), ..Default::default() },
        MockBehaviour { new_payload_status: invalid, ..Default::default() },
    ] {
        let what = format!("{:?} {:?}", behaviour.includability, behaviour.new_payload_status);
        let (rig, b, lock) = restart(Found { journalled: &[1, 2], behaviour, ..Found::default() }).await;
        assert!(rig.svc.block_journal().expect("journal").contains(&b), "{what}: durable");
        assert_eq!(lock, LOCK, "{what}");
    }
}

/// The execution layer persisted the block itself: it executed it, unless it
/// came with a snapshot.
#[tokio::test]
async fn an_entry_block_the_layer_persisted_is_the_lock_unless_a_snapshot_brought_it() {
    for (lowest_available, want) in [(0, ENTRY), (2, ENTRY), (3, LOCK)] {
        let behaviour = MockBehaviour { lowest_available, ..Default::default() };
        let (rig, b, lock) =
            restart(Found { in_layer: &[1, 2], persisted: PersistedHeight::Known(2), behaviour, ..Found::default() }).await;
        assert_eq!(lock, want, "lowest available {lowest_available}");
        assert_eq!(rig.svc.engine.has_imported_block(&b), want == ENTRY, "the new lock's block is reported imported");
    }
}

/// Ruling 52 (d): the body arrives after the start. Imported alone it ends
/// nothing while the verdict fails; with the verdict it is journalled, the
/// lock follows, and the certificate is sent as it was restored.
#[tokio::test]
async fn a_body_that_arrives_later_ends_the_hold_back() {
    for by_tc in [false, true] {
        let (mut rig, b, lock) = restart(Found { journalled: &[1], by_tc, ..Found::default() }).await;
        assert_eq!(lock, LOCK, "by_tc {by_tc}");
        assert!(rig.svc.engine.withheld_entry(), "by_tc {by_tc}");
        assert!(rig.svc.engine.view_cert_reply(LOCK + 1).is_none(), "by_tc {by_tc}: held back");

        assert!(rig.svc.engine.view_report(B256::repeat_byte(1)).is_none(), "by_tc {by_tc}: no view report");

        // Not here: a re-check does nothing.
        within(rig.svc.recheck_withheld_entry()).await;
        assert!(rig.svc.engine.withheld_entry(), "by_tc {by_tc}");
        assert!(rig.svc.withheld_entry.said, "by_tc {by_tc}: the operator is told");

        // Here and executed, refused by the includability check.
        let (a, _, _) = block(1, ID.genesis_hash);
        let (_, header, body) = block(2, a);
        rig.svc.remember_block(b, &header);
        rig.svc.remember_body(b, body);
        rig.svc.engine.remember_parent(b, a);
        rig.svc.remember_imported(b);
        rig.el.set_behaviour(MockBehaviour { includability: Some(Err("balance".to_owned())), ..Default::default() });
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert!(rig.svc.engine.withheld_entry(), "by_tc {by_tc}: possession is not verification");
        assert_eq!(rig.svc.engine.locked_qc().view, LOCK, "by_tc {by_tc}");

        // The same block with a passed verdict: a drain after the pause.
        rig.el.set_behaviour(MockBehaviour::default());
        tokio::time::sleep(Duration::from_millis(600)).await;
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert!(rig.svc.block_journal().expect("journal").contains(&b), "by_tc {by_tc}: durable");
        assert_eq!(rig.svc.engine.locked_qc().view, ENTRY, "by_tc {by_tc}");
        assert!(!rig.svc.engine.withheld_entry(), "by_tc {by_tc}");
        assert!(rig.svc.engine.view_cert_reply(LOCK + 1).is_some(), "by_tc {by_tc}: sent again");
        assert!(rig.svc.engine.view_report(B256::repeat_byte(1)).is_some(), "by_tc {by_tc}: view reports again");
        assert!(!rig.svc.withheld_entry.said, "by_tc {by_tc}: and told of the release");
    }
}

/// Nothing arrives and no timer of a view ends: the next look at the block of
/// a certificate that is held back wakes the loop by itself.
#[tokio::test]
async fn a_hold_back_ends_on_a_chain_that_stands_still() {
    let (mut rig, b, _) = restart(Found { journalled: &[1], ..Found::default() }).await;
    let (a, _, _) = block(1, ID.genesis_hash);
    let (_, header, body) = block(2, a);
    rig.svc.remember_block(b, &header);
    rig.svc.remember_body(b, body);
    rig.svc.engine.remember_parent(b, a);
    rig.svc.remember_imported(b);
    rig.el.set_behaviour(MockBehaviour { includability: Some(Err("balance".to_owned())), ..Default::default() });
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert!(rig.svc.engine.withheld_entry(), "no passed verdict yet");
    rig.el.set_behaviour(MockBehaviour::default());
    let soon = std::time::Instant::now() + Duration::from_millis(600);
    assert!(rig.svc.retry_wake().is_some_and(|at| at <= soon), "the loop wakes for it");
    let view = rig.svc.engine.current_view();
    let end = tokio::time::Instant::now() + Duration::from_millis(1_200);
    while rig.svc.engine.withheld_entry()
        && let Ok(done) = tokio::time::timeout_at(end, rig.svc.step()).await
    {
        done.expect("a step");
    }
    assert!(!rig.svc.engine.withheld_entry(), "looked at again");
    assert_eq!(rig.svc.engine.current_view(), view, "by no change of the view");
}

/// The body arrived, but it cannot be made durable (no body to journal).
#[tokio::test]
async fn an_imported_block_that_cannot_be_journalled_stays_held_back() {
    let (mut rig, b, _) = restart(Found { journalled: &[1], ..Found::default() }).await;
    rig.svc.remember_imported(b);
    within(rig.svc.recheck_withheld_entry()).await;
    assert!(rig.svc.engine.withheld_entry());
    assert_eq!(rig.svc.engine.locked_qc().view, LOCK);
}

/// The execution layer still holds the block, above its persisted one and
/// without a copy in the journal: it is taken from there, with no peer. Not
/// one that came with a snapshot, and not one without a verdict.
#[tokio::test]
async fn a_block_the_own_layer_holds_ends_the_hold_back() {
    let unverified = MockBehaviour { includability: None, ..Default::default() };
    let snapshot = MockBehaviour { lowest_available: 3, ..Default::default() };
    for (behaviour, taken, released) in [(MockBehaviour::default(), true, true), (unverified, true, false), (snapshot, false, false)] {
        let found = Found { journalled: &[1], in_layer: &[1, 2], persisted: PersistedHeight::Known(1), behaviour, ..Found::default() };
        let (mut rig, b, lock) = restart(found).await;
        assert_eq!(lock, LOCK);
        assert!(rig.svc.engine.withheld_entry());
        assert!(rig.svc.transport.connected_peer_ids().is_empty());
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert_eq!(rig.svc.engine.withheld_entry(), !released);
        assert_eq!(rig.svc.engine.locked_qc().view, if released { ENTRY } else { LOCK });
        assert_eq!(rig.svc.engine.has_imported_block(&b), taken);
        if released {
            assert!(rig.svc.block_journal().expect("journal").contains(&b), "durable");
            assert!(rig.svc.withheld_entry.wish.is_none(), "no peer was asked");
        }
    }
}

/// Only this process restarted: the execution layer holds the block and its
/// parent, neither persisted nor journalled. The parent is taken from it too,
/// unless it came with a snapshot.
#[tokio::test]
async fn an_ancestor_only_the_own_layer_holds_is_proven_with_the_block() {
    for (lowest_available, released) in [(0, true), (2, false)] {
        let behaviour = MockBehaviour { lowest_available, ..Default::default() };
        let found = Found { in_layer: &[1, 2], persisted: PersistedHeight::Known(0), behaviour, ..Found::default() };
        let (mut rig, b, lock) = restart(found).await;
        let (a, _, _) = block(1, ID.genesis_hash);
        assert_eq!(lock, LOCK);
        assert!(rig.svc.engine.withheld_entry());
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert_eq!(rig.svc.engine.withheld_entry(), !released, "lowest available {lowest_available}");
        assert_eq!(rig.svc.engine.locked_qc().view, if released { ENTRY } else { LOCK });
        assert_eq!(rig.svc.imported.contains(&a), released);
        if released {
            let journal = rig.svc.block_journal().expect("journal");
            assert!(journal.contains(&a) && journal.contains(&b), "both durable");
        }
    }
}

/// Every block is here, but the QC does not verify: it is neither the lock
/// nor sent on. The restore drops it (V14-1), so nothing is held back and
/// nothing is looked for.
#[tokio::test]
async fn a_certificate_whose_qc_does_not_verify_is_dropped() {
    for journalled in [&[1u64, 2] as &[u64], &[1]] {
        let (mut rig, _, lock) = restart(Found { journalled, in_layer: &[2], forged: true, ..Found::default() }).await;
        assert_eq!(lock, LOCK, "journalled {journalled:?}");
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
        assert_eq!(rig.svc.engine.locked_qc().view, LOCK, "journalled {journalled:?}");
        assert!(rig.svc.engine.journalled_entry().is_none(), "journalled {journalled:?}");
        assert!(!rig.svc.engine.withheld_entry(), "journalled {journalled:?}");
        assert!(rig.svc.engine.view_cert_reply(LOCK + 1).is_none(), "journalled {journalled:?}");
        assert!(rig.svc.withheld_entry.wish.is_none(), "journalled {journalled:?}");
    }
}

/// The publish path: an own Timeout for a view behind goes to every peer
/// directly as well as over gossip, also before this process has sent a
/// Timeout for its own view, and between two sends of that one it does not
/// hide that the second is a re-send.
#[tokio::test]
async fn a_timeout_for_a_view_behind_leaves_directly_and_keeps_the_re_send_record() {
    let (mut rig, _, _) = restart(Found { journalled: &[1], ..Found::default() }).await;
    let own = |rig: &Rig, view: u64| {
        n42_h2_primitives::consensus::ConsensusMessage::Timeout(n42_h2_primitives::consensus::TimeoutMessage {
            view,
            high_qc: rig.svc.engine.locked_qc().clone(),
            sender: rig.svc.engine.my_index(),
            signature: rig.keys[0].sign(b"any"),
        })
    };
    let (now, behind) = (own(&rig, ENTRY + 1), own(&rig, ENTRY));
    // As on profile 1 (the rig's transport does not speak it).
    rig.svc.consensus_msg_on = true;
    assert_eq!(rig.svc.consensus_msg_targets(&behind, DuplicateTimeout::AllPeers), Some(DuplicateTimeout::AllPeers));
    assert_eq!(rig.svc.consensus_msg_targets(&now, DuplicateTimeout::AllPeers), None, "the first send is gossip's");
    assert_eq!(rig.svc.consensus_msg_targets(&behind, DuplicateTimeout::AllPeers), Some(DuplicateTimeout::AllPeers));
    assert_eq!(rig.svc.consensus_msg_targets(&now, DuplicateTimeout::AllPeers), Some(DuplicateTimeout::AllPeers));
}

/// The same through the message checks: a relay's copy of member 1's Timeout,
/// with a higher true QC in it, comes first and is answered. The member's own
/// copy is then an older one; asked again an interval later it is answered
/// again, though its view was over here from the start.
#[tokio::test]
async fn a_member_behind_is_answered_again_after_an_altered_copy() {
    set_profile1(true);
    let (mut rig, _, _) = restart(Found { journalled: &[1], ..Found::default() }).await;
    set_profile1(false);
    let peer = checks_tests::member(&mut rig);
    let interval = rig.svc.engine.pacemaker().timeout_duration(0);
    let answers = |rig: &mut Rig| {
        std::iter::from_fn(|| rig.svc.next_output())
            .filter(|o| {
                matches!(o, EngineOutput::BroadcastMessage(n42_h2_primitives::consensus::ConsensusMessage::Timeout(t))
                    if (t.view, t.sender) == (ENTRY, 0))
            })
            .count()
    };
    rig.svc.engine.on_timeout().expect("the timer");
    assert_eq!(answers(&mut rig), 0, "nobody asked yet");
    let altered = checks_tests::timeout(&rig, 1, 1, ENTRY, checks_tests::qc(&rig, LOCK + 1, B256::repeat_byte(0x51)));
    let genuine = checks_tests::timeout(&rig, 1, 1, ENTRY, checks_tests::genesis_qc());
    checks_tests::arrives(&mut rig, peer, altered).await;
    assert_eq!(answers(&mut rig), 1);
    checks_tests::arrives(&mut rig, peer, genuine.clone()).await;
    assert_eq!(answers(&mut rig), 0, "once in an interval");
    tokio::time::sleep(interval + Duration::from_millis(50)).await;
    checks_tests::arrives(&mut rig, peer, genuine).await;
    assert_eq!(answers(&mut rig), 1, "and again in the next");
}

/// Ruling 52 (e) over real transports: three members are in view w, one of
/// them asks, and the member ahead answers all three directly, for the view
/// below its own and for one more than eight views below. No gossip reaches
/// the three, so nothing else can bring them the answer.
#[tokio::test(flavor = "multi_thread")]
async fn one_member_asks_and_every_member_of_that_view_gets_the_timeout() {
    for w in [ENTRY, LOCK + 1] {
        set_profile1(true);
        let (ahead, _, _) = restart(Found { journalled: &[1], ..Found::default() }).await;
        assert!(ahead.svc.engine.withheld_entry());
        let set = ahead.svc.engine.epoch_manager().current_validator_set().clone();
        let low = ahead.svc.engine.locked_qc().clone();
        let (keys, addr) = (ahead.keys.clone(), ahead.addr.clone());
        let mut rigs = vec![ahead];
        for index in 1..4 {
            let mut rig = node_in(&keys, &set, index, Some(addr.clone())).await;
            let (tx, rx) = mpsc::channel(256);
            rig.svc.outputs = rx;
            rig.svc.engine = ConsensusEngine::with_recovered_state_and_vote_log(
                index as u32,
                keys[index].clone(),
                n42_h2_consensus::EpochManager::new(set.clone()),
                1_000,
                4_000,
                tx,
                w,
                low.clone(),
                low.clone(),
                0,
                LOCK,
                LOCK,
                Arc::new(n42_h2_consensus::NoopVoteLog),
            );
            rig.svc.engine.enable_h2_v4_signing(ID);
            rigs.push(rig);
        }
        set_profile1(false);
        let gossip = |event: &TransportEvent| {
            matches!(event, TransportEvent::Held { .. } | TransportEvent::Envelope { .. } | TransportEvent::Native { .. })
        };
        // Who got a Timeout of member 0 for w directly.
        let got = std::cell::RefCell::new(std::collections::BTreeSet::new());
        let deliver = |i: usize, event: &TransportEvent| {
            if let TransportEvent::ConsensusMsgRequest { bytes, .. } = event
                && let Ok(envelope) = n42_h2_wire::h2_v4::decode_envelope(bytes, ID)
                && let H2Message::Timeout(timeout) = &envelope.message
                && (timeout.view, timeout.sender) == (w, 0)
            {
                got.borrow_mut().insert(i);
            }
            i == 0 || !gossip(event)
        };
        loop_tests::pump_rigs("mesh", &mut rigs, 30, deliver, |rigs| {
            rigs[0].svc.transport.connected_peer_ids().len() == 3 && rigs.iter().all(|r| r.svc.transport.mesh_size() > 0)
        })
        .await;
        // The member ahead has given up its own view, and nobody asked yet.
        rigs[0].svc.engine.on_timeout().expect("the timer");
        rigs[1].svc.engine.on_timeout().expect("the timer");
        loop_tests::pump_rigs("the answer", &mut rigs, 30, deliver, |_| got.borrow().len() == 3).await;
        assert_eq!(rigs[0].svc.engine.current_view(), ENTRY + 1, "w {w}");
        assert!(rigs[2..].iter().all(|r| r.svc.engine.current_view() == w), "w {w}");
    }
}

/// An entry QC at or below the restored lock never lowers it. Each guard on
/// its own, so that one of them missing is seen: the entry is not offered,
/// and an adoption of a lower QC changes nothing.
#[tokio::test]
async fn an_entry_below_the_restored_lock_never_lowers_it() {
    for (entry_view, commit) in [(LOCK - 1, false), (LOCK - 1, true), (LOCK, false), (LOCK, true)] {
        let (mut rig, b, lock) = restart(Found { journalled: &[1, 2], entry_view, commit, ..Found::default() }).await;
        assert_eq!(lock, LOCK, "entry {entry_view}, commit {commit}");
        assert_eq!(rig.svc.engine.entry_qc_above_lock(), None, "entry {entry_view}: not offered");
        let lower = commit_qc_for(&rig, &[1, 2, 3], entry_view, b);
        let before = rig.svc.engine.locked_qc().clone();
        let adoption = rig.svc.engine.adopt_verified_qc_by(&lower, n42_h2_consensus::QcCarrier::AboveView).expect("nothing to write");
        assert_eq!(adoption, n42_h2_consensus::QcAdoption::Unchanged, "entry {entry_view}");
        assert_eq!(*rig.svc.engine.locked_qc(), before);
    }
}

/// Ruling 49 (b): an entry `CommitQC` is the lock although its block is not
/// here, and the block is asked for by hash as soon as a peer is connected,
/// taken from it and imported.
#[tokio::test]
async fn an_entry_commit_qc_is_the_lock_and_its_absent_block_is_fetched() {
    let mut peer = node(4, 1, None).await;
    let (a, header_a, body_a) = block(1, ID.genesis_hash);
    let (b, header_b, body_b) = block(2, a);
    for (hash, header, body) in [(a, header_a, body_a), (b, header_b, body_b)] {
        peer.svc.remember_block(hash, &header);
        peer.svc.remember_body(hash, body);
    }
    for by_tc in [false, true] {
        let found = Found { journalled: &[1], commit: true, by_tc, dial: Some(peer.addr.clone()), ..Found::default() };
        let (mut rig, wanted, lock) = restart(found).await;
        assert_eq!((wanted, lock), (b, ENTRY), "by_tc {by_tc}");
        assert_eq!(rig.svc.engine.persistable_lock().view, LOCK, "not written as the lock before the block is durable");
        assert_eq!(rig.svc.restored_lock_block, Some(LockBlockWish::new(b)));
        let (mut asks, mut no_body) = (0, false);
        within(async {
            let fetch = async {
                while !rig.svc.imported.contains(&b) {
                    no_body |= rig.svc.step().await.expect("a step").iter()
                        .any(|event| matches!(event, ServiceEvent::PayloadMissing { block_hash } if *block_hash == b));
                    asks = rig.svc.restored_lock_block.map_or(asks, |wish| wish.asks);
                }
            };
            let serve = async { while peer.svc.step().await.is_ok() {} };
            tokio::select! {
                () = fetch => {}
                () = serve => panic!("the peer stopped"),
            }
        })
        .await;
        assert!(asks > 0, "by_tc {by_tc}: asked for by hash");
        assert!(!no_body, "no vote waits for it: not reported as a missing body");
        rig.svc.request_restored_lock_block(std::time::Instant::now());
        assert_eq!(rig.svc.restored_lock_block, None, "here: not wanted any more");
    }
}

/// A restarted node locked on B by its entry `CommitQC`, connected to a peer
/// that holds nothing, the wish for B not asked yet. Returns B's hash too.
async fn wanting() -> Box<(Rig, Rig, B256)> {
    let mut nodes = connected(true).await;
    let (rig, _, b) = &mut *nodes;
    assert_eq!(rig.svc.engine.locked_qc().view, ENTRY);
    rig.svc.restored_lock_block = Some(LockBlockWish::new(*b));
    nodes
}

/// The same with a withheld entry `PrepareQC`: the lock stays, B is wanted
/// for the release.
async fn withholding() -> Box<(Rig, Rig, B256)> {
    let mut nodes = connected(false).await;
    let (rig, ..) = &mut *nodes;
    assert!(rig.svc.engine.withheld_entry());
    rig.svc.withheld_entry.wish = None;
    rig.svc.catch_up = None;
    nodes
}

/// The restarted node, connected to a peer that holds nothing.
async fn connected(commit: bool) -> Box<(Rig, Rig, B256)> {
    // The nodes stay in one box: a debug build copies them at every move, and
    // these helpers under a test fill the 2 MB stack of its thread.
    let mut peer = Box::new(Box::pin(node(4, 1, None)).await);
    let found = Found { journalled: &[1], commit, dial: Some(peer.addr.clone()), ..Found::default() };
    let mut restarted = Box::new(Box::pin(restart(found)).await);
    let (rig, b, _) = &mut *restarted;
    let b = *b;
    // Nothing is asked for while connecting: an answer still under way would
    // be a second body for the test.
    rig.svc.restored_lock_block = None;
    rig.svc.withheld_entry.given_up = Some(b);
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
    rig.svc.withheld_entry.given_up = None;
    let (rig, ..) = *restarted;
    Box::new((rig, *peer, b))
}

fn asks(rig: &Rig) -> Option<u64> {
    rig.svc.restored_lock_block.map(|wish| wish.asks)
}

/// Nobody has the block: the pauses double from 750 ms to 30 s, so an hour
/// takes 125 asks (4,801 without them); a newly connected peer is asked at
/// once and the pauses start again.
#[tokio::test]
async fn a_lock_block_nobody_has_is_asked_for_less_and_less() {
    let (mut rig, peer, _) = *Box::pin(wanting()).await;
    let start = std::time::Instant::now();
    let mut at = Vec::new();
    for tick in 0..=(3_600 * 4) {
        let before = asks(&rig);
        rig.svc.request_restored_lock_block(start + Duration::from_millis(250) * tick);
        if asks(&rig) != before {
            at.push(tick * 250);
        }
    }
    assert_eq!(at[..9], [0, 750, 2_250, 5_250, 11_250, 23_250, 47_250, 77_250, 107_250]);
    assert_eq!((at.len(), asks(&rig)), (125, Some(125)));

    let later = start + Duration::from_secs(3_601);
    rig.svc.request_restored_lock_block(later);
    assert_eq!(asks(&rig), Some(125), "not due");
    let connected = TransportEvent::PeerConnected(*peer.svc.transport.local_peer_id());
    rig.svc.handle_transport_event(connected).expect("handled");
    for (after, want) in [(0, 126), (500, 126), (750, 127), (1_500, 127), (2_250, 128)] {
        rig.svc.request_restored_lock_block(later + Duration::from_millis(after));
        assert_eq!(asks(&rig), Some(want), "{after} ms after the peer connected");
    }
}

/// The wish ends when the lock is on another block and when a commit at its
/// height is known; a pull only suspends it.
#[tokio::test]
async fn the_wish_for_the_lock_block_ends_and_waits_for_a_pull() {
    let (mut rig, peer, b) = *Box::pin(wanting()).await;
    let now = std::time::Instant::now();
    let peer_id = *peer.svc.transport.local_peer_id();

    rig.svc.catch_up = Some(CatchUp::new(peer_id, 1, 9));
    rig.svc.request_restored_lock_block(now);
    assert_eq!(asks(&rig), Some(0), "the pull brings it");
    rig.svc.catch_up = None;
    rig.svc.request_restored_lock_block(now);
    assert_eq!(asks(&rig), Some(1), "asked for once the pull is over");

    // A commit at its height: B's header is known, a block at 2 committed.
    let header = block(2, block(1, ID.genesis_hash).0).1;
    rig.svc.remember_block(b, &header);
    rig.svc.committed_height = Some(1);
    rig.svc.request_restored_lock_block(now);
    assert_eq!(asks(&rig), Some(1), "committed below it only");
    rig.svc.committed_height = Some(2);
    rig.svc.request_restored_lock_block(now);
    assert_eq!(asks(&rig), None);
    rig.svc.committed_height = Some(1);

    // The lock moves on.
    rig.svc.restored_lock_block = Some(LockBlockWish::new(b));
    let next = commit_qc_for(&rig, &[1, 2, 3], ENTRY + 1, B256::repeat_byte(0x33));
    rig.svc.engine.adopt_verified_qc_by(&next, n42_h2_consensus::QcCarrier::AboveView).expect("adopted");
    rig.svc.request_restored_lock_block(now + Duration::from_secs(1));
    assert_eq!(asks(&rig), None);
}

/// A node halted on a conflicting commit asks for nothing.
#[tokio::test]
async fn a_halt_ends_the_wish_for_the_lock_block() {
    let (mut rig, _peer, b) = *Box::pin(wanting()).await;
    let one = crate::sync_safety::Certified {
        hash: b,
        number: Some(2),
        qc: commit_qc_for(&rig, &[1, 2, 3], ENTRY, b),
        origin: crate::sync_safety::Origin::Committed,
    };
    let halt = crate::sync_safety::SyncHalt { kind: crate::sync_safety::HaltKind::Conflict, first: one.clone(), second: one };
    rig.svc.enter_safety_halt(&halt, "test", None);
    rig.svc.request_restored_lock_block(std::time::Instant::now());
    assert_eq!(asks(&rig), None);
}

/// The execution layer calls the block INVALID: it is executed once and not
/// fetched again. A refused body with other transactions than the header's is
/// a forgery and leaves the wish.
#[tokio::test]
async fn an_invalid_lock_block_is_fetched_once() {
    let (mut rig, mut peer, b) = *Box::pin(wanting()).await;
    let (_, header, body) = block(2, block(1, ID.genesis_hash).0);
    let mut forged = rig.svc.decode_body(&body).expect("decodes");
    forged.transactions.push(vec![1, 2, 3].into());
    rig.svc.note_refused_body(&forged, "bad", false);
    assert_eq!(asks(&rig), Some(0), "a forgery");

    peer.svc.remember_block(b, &header);
    peer.svc.remember_body(b, body);
    let invalid = alloy_rpc_types_engine::PayloadStatusEnum::Invalid { validation_error: "bad".to_owned() };
    rig.el.set_behaviour(MockBehaviour { new_payload_status: invalid, ..Default::default() });
    let before = new_payloads(&rig);
    within(async {
        let refuse = async {
            while asks(&rig).is_some() {
                rig.svc.step().await.expect("a step");
            }
            // Longer than the first pauses together.
            let until = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::timeout_at(until, rig.svc.step()).await.is_ok() {}
        };
        let serve = async { while peer.svc.step().await.is_ok() {} };
        tokio::select! {
            () = refuse => {}
            () = serve => panic!("the peer stopped"),
        }
    })
    .await;
    assert!(!rig.svc.imported.contains(&b));
    assert_eq!(new_payloads(&rig) - before, 1);
}

/// What was logged on this thread while it is installed.
#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Records what is logged on this thread for as long as it lives.
pub(super) struct Recording {
    log: Log,
    _guard: tracing::subscriber::DefaultGuard,
    _second: tracing::Dispatch,
}

impl Recording {
    pub(super) fn start() -> Self {
        // A second subscriber alive, for the reason below.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        Self { log, _guard: tracing::subscriber::set_default(subscriber), _second }
    }

    /// What was logged since the last call.
    pub(super) fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.log.0.lock().expect("the log"))).expect("utf-8")
    }
}

/// The end of the wish names the refusal it was given. A block whose parent
/// lost its height never reached the execution layer, and the log must not
/// say that the layer called it INVALID.
#[tokio::test]
async fn the_end_of_the_wish_names_the_refusal() {
    let (mut rig, _peer, b) = *Box::pin(wanting()).await;
    rig.svc.request_restored_lock_block(std::time::Instant::now());
    assert_eq!(asks(&rig), Some(1));
    let (_, _, body) = block(2, block(1, ID.genesis_hash).0);
    rig.svc.remember_body(b, body);

    // With a single subscriber alive, a callsite first reached on another
    // test's thread asks that thread's default (none) and is off for good;
    // with a second one alive every subscriber is asked.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let reason = "its parent lost its height to a committed block";
    {
        let _guard = tracing::subscriber::set_default(subscriber);
        let refused = DriverAction::Rejected { block_hash: b, reason: reason.to_owned() };
        rig.svc.apply_driver_action(refused, &mut Vec::new()).expect("applied");
    }
    assert_eq!(asks(&rig), None);
    let log = String::from_utf8(log.0.lock().expect("the log").clone()).expect("utf-8");
    let end = log.lines().find(|line| line.contains("no longer asking for the restored lock's block")).expect("the end is logged");
    assert!(end.contains(reason) && !end.contains("INVALID"), "{end}");
}

fn new_payloads(rig: &Rig) -> usize {
    rig.el.calls().iter().filter(|call| format!("{call:?}").starts_with("NewPayload")).count()
}

fn withheld_asks(rig: &Rig) -> u64 {
    rig.svc.withheld_entry.wish.map_or(0, |wish| wish.asks)
}

/// The block of a withheld certificate is asked for with the same pauses as
/// the restored lock's, and a newly connected peer is asked at once.
#[tokio::test]
async fn a_withheld_block_nobody_has_is_asked_for_less_and_less() {
    let (mut rig, peer, b) = *Box::pin(withholding()).await;
    let start = std::time::Instant::now();
    let mut at = Vec::new();
    for tick in 0..=(3_600 * 4) {
        let before = withheld_asks(&rig);
        rig.svc.fetch_withheld_block(b, start + Duration::from_millis(250) * tick);
        if withheld_asks(&rig) != before {
            at.push(tick * 250);
        }
    }
    assert_eq!(at[..9], [0, 750, 2_250, 5_250, 11_250, 23_250, 47_250, 77_250, 107_250]);
    assert_eq!(at.len(), 125);

    let later = start + Duration::from_secs(3_601);
    rig.svc.fetch_withheld_block(b, later);
    assert_eq!(withheld_asks(&rig), 125, "not due");
    let connected = TransportEvent::PeerConnected(*peer.svc.transport.local_peer_id());
    rig.svc.handle_transport_event(connected).expect("handled");
    rig.svc.fetch_withheld_block(b, later);
    assert_eq!(withheld_asks(&rig), 126, "a peer connected");
}

/// A node that votes no more neither asks for the block nor proves it.
#[tokio::test]
async fn a_voting_halt_ends_the_work_on_a_withheld_certificate() {
    let (mut rig, _peer, b) = *Box::pin(withholding()).await;
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 1, "asked for before the halt");
    rig.svc.engine.halt_voting("test");
    rig.svc.withheld_entry = Default::default();
    rig.svc.body_requested_at.clear();
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 0);
    let (_, header, body) = block(2, block(1, ID.genesis_hash).0);
    rig.svc.remember_block(b, &header);
    rig.svc.remember_body(b, body);
    rig.svc.remember_imported(b);
    within(rig.svc.recheck_withheld_entry()).await;
    assert!(!rig.svc.block_journal().expect("journal").contains(&b));
    assert!(rig.svc.engine.withheld_entry());
}

/// Every pause is over: whatever may be asked for is asked for now.
fn everything_is_due(rig: &mut Rig) {
    rig.svc.body_requested_at.clear();
    rig.svc.lock_wish_peer_up();
}

/// The execution layer calls the block INVALID: not asked for again. A
/// forged body under its hash changes nothing.
#[tokio::test]
async fn an_invalid_withheld_block_is_given_up() {
    let (mut rig, _peer, b) = *Box::pin(withholding()).await;
    let (_, _, body) = block(2, block(1, ID.genesis_hash).0);
    let refused = rig.svc.decode_body(&body).expect("decodes");
    let mut forged = refused.clone();
    forged.transactions.push(vec![1, 2, 3].into());
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 1);
    rig.svc.note_refused_body(&forged, "bad", false);
    assert_eq!(rig.svc.withheld_entry.given_up, None, "a forgery");
    everything_is_due(&mut rig);
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 2, "still wanted");
    rig.svc.note_refused_body(&refused, "bad", false);
    assert_eq!(rig.svc.withheld_entry.given_up, Some(b));
    everything_is_due(&mut rig);
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 2, "not asked for again");
    assert!(rig.svc.engine.withheld_entry());
}

/// Refused without having been executed, because its parent lost its height
/// to a commit: not asked for again either.
#[tokio::test]
async fn a_withheld_block_on_a_dead_parent_is_given_up() {
    let (mut rig, _peer, b) = *Box::pin(withholding()).await;
    let (_, _, body) = block(2, block(1, ID.genesis_hash).0);
    rig.svc.remember_body(b, body);
    let reason = "its parent lost its height to a committed block".to_owned();
    rig.svc.apply_driver_action(DriverAction::Rejected { block_hash: b, reason }, &mut Vec::new()).expect("applied");
    assert_eq!(rig.svc.withheld_entry.given_up, Some(b));
    everything_is_due(&mut rig);
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 0);
}

/// A pull brings the bodies itself: nothing is asked for beside it.
#[tokio::test]
async fn a_withheld_block_is_not_asked_for_during_a_pull() {
    let (mut rig, peer, _) = *Box::pin(withholding()).await;
    rig.svc.catch_up = Some(CatchUp::new(*peer.svc.transport.local_peer_id(), 1, 9));
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 0);
    rig.svc.catch_up = None;
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(withheld_asks(&rig), 1);
}

/// With no peer connected nobody is asked, and the pause does not grow.
#[tokio::test]
async fn an_ask_that_reaches_nobody_does_not_count() {
    let (mut rig, b, _) = restart(Found { journalled: &[1], ..Found::default() }).await;
    assert!(rig.svc.transport.connected_peer_ids().is_empty());
    let start = std::time::Instant::now();
    for second in 0..60 {
        rig.svc.fetch_withheld_block(b, start + Duration::from_secs(second));
    }
    assert_eq!(rig.svc.withheld_entry.wish, Some(LockBlockWish::new(b)));
}

/// Refused at first, the block is imported by another road later: the proof
/// is tried as for any other.
#[tokio::test]
async fn a_refused_withheld_block_imported_after_all_ends_the_hold_back() {
    let (mut rig, _peer, b) = *Box::pin(withholding()).await;
    let (_, header, body) = block(2, block(1, ID.genesis_hash).0);
    let refused = rig.svc.decode_body(&body).expect("decodes");
    rig.svc.note_refused_body(&refused, "bad", false);
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(rig.svc.withheld_entry.given_up, Some(b));
    rig.svc.remember_block(b, &header);
    rig.svc.remember_body(b, body);
    rig.svc.remember_imported(b);
    within(rig.svc.recheck_withheld_entry()).await;
    assert_eq!(rig.svc.withheld_entry.given_up, None);
    assert!(!rig.svc.engine.withheld_entry());
    assert_eq!(rig.svc.engine.locked_qc().view, ENTRY);
}

/// A commit at or above its height ends the asking, one below does not.
#[tokio::test]
async fn a_commit_at_its_height_ends_the_asking_for_a_withheld_block() {
    let (mut rig, _peer, b) = *Box::pin(withholding()).await;
    let header = block(2, block(1, ID.genesis_hash).0).1;
    rig.svc.remember_block(b, &header);
    let now = std::time::Instant::now();
    rig.svc.committed_height = Some(1);
    rig.svc.fetch_withheld_block(b, now);
    assert_eq!(withheld_asks(&rig), 1, "committed below it only");
    rig.svc.committed_height = Some(2);
    rig.svc.fetch_withheld_block(b, now + Duration::from_secs(60));
    assert_eq!(withheld_asks(&rig), 1);
    assert!(rig.svc.engine.withheld_entry());
}
