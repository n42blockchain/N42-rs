// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ruling 49: a restart locks on the journalled entry certificate's QC only
//! when its block, with every ancestor, is durable and verified on this node.
//! An ordinary datadir (no anchor file): the lock on disk is at view 10, the
//! entry QC of view 20 certifies block B (2) on block A (1).

use super::halt_tests::commit_qc_for;
use super::net_tests::prepare_qc;
use super::*;
use crate::cp1_anchor::{seed_from_anchor, AnchorSeed};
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
        }
    }
}

/// `h2_validator`'s restart: the engine from the checkpoint, the entry
/// certificates, the anchor step (no anchor file), the block journal's
/// replay. Returns the rig, B's hash and the lock's view after the restart.
async fn restart(found: Found) -> (Rig, B256, u64) {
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
    let mut rig = node(4, 0, None).await;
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
    // A `PrepareQC`: a commit QC is never withheld.
    let wire = prepare_qc(&rig.svc, &rig.keys, &[1, 2, 3], found.entry_view, b);
    let wire = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
    let entry = wire_bridge::qc_to_engine(&wire, 4, "test").expect("an engine QC");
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
        EntryCertificate::Tc(TimeoutCertificate {
            view: ENTRY,
            aggregate_signature: entry.aggregate_signature.clone(),
            signers: entry.signers.clone(),
            high_qc: entry,
        })
    } else {
        EntryCertificate::Qc(entry)
    };
    engine.restore_entry_certificates_with_domains([(cert, QcDomain::Vote)]);
    assert_eq!(seed_from_anchor(&mut engine, None, true, None), AnchorSeed::JournalPresent);
    assert_eq!(engine.locked_qc().view, LOCK, "the seed proves nothing about the block: the restored lock stands");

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
    within(rig.svc.restore_block_journal()).await.expect("restore");
    let lock = rig.svc.engine.locked_qc().view;
    (rig, b, lock)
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
        assert!(rig.svc.withheld_entry_said, "by_tc {by_tc}: the operator is told");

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
        assert!(!rig.svc.withheld_entry_said, "by_tc {by_tc}: and told of the release");
    }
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
        let gossip = |event: &TransportEvent| matches!(event, TransportEvent::Envelope { .. } | TransportEvent::Native { .. });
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

/// An entry QC below the restored lock never lowers it.
#[tokio::test]
async fn an_entry_below_the_restored_lock_never_lowers_it() {
    let (_, _, lock) = restart(Found { journalled: &[1, 2], entry_view: LOCK - 1, ..Found::default() }).await;
    assert_eq!(lock, LOCK);
}
